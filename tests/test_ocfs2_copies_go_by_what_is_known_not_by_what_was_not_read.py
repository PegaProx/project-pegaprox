"""Copies onto OCFS2 datastores, and the fixes of guest drives there, by what was read, never by
what could not be.

  * a fast clone needs the datastore mounted on the node the new VM starts on too; a create
    whose answer got lost, or whose task was not seen to end with no VM there yet, is no
    "nothing kept"; and the VM is read once more right before the rollback deletes it
  * the fill check refuses a target it cannot tell from an OCFS2 one, and a volume without a
    size counts at its bound (EFI vars, TPM state) or refuses the copy
  * a named copy target that is a dir storage below a known mount is an OCFS2 target before
    the next look found it
  * the auto-fix reads no task list once its time is up
  * the drive fix writes only what the drive's datastore asks for now, and never into a VM
    that stopped since it was read while other changes are pending

MK Dec 2026
"""
import pytest
import requests

import _ocfs2_node as N
from _ocfs2_fake_clone import CID, QemuPve
from _ocfs2_pve import seed_domain
from pegaprox.background import ocfs2_aio as A
from pegaprox.background import ocfs2_drive_fix as DF
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ha, ocfs2_clone as C, ocfs2_fill as F
from test_ocfs2_fast_clone_refuses_what_it_cannot_copy_safely import facts
from test_ocfs2_fast_clone_reserves_the_vmid_before_it_copies import NEW, clone, order, world  # noqa: F401


# --- fast clone ---------------------------------------------------------------------------------

def test_a_clone_onto_another_node_needs_the_datastore_mounted_there_too():
    look = {'mounted_on': ['node1'], 'size_bytes': 100, 'used_bytes': 10, 'codes': set()}
    assert [i['code'] for i in C.refusals(facts(look=look))] == []
    got = C.refusals(facts(look=look, target_node='node2'))
    assert [i['code'] for i in got] == ['not_mounted'] and 'on node2' in got[0]['message']


def test_a_create_whose_answer_got_lost_is_partial_and_deletes_nothing(world):
    real = world.mgr._api_post.side_effect

    def post(url, **kw):
        got = real(url, **kw)
        if url.endswith('/nodes/node1/qemu'):
            # Proxmox VE took it, the answer never came back
            raise requests.ConnectionError('reset by peer')
        return got
    world.mgr._api_post.side_effect = post
    row = clone(world)
    assert row['state'] == 'partial', row
    assert 'gave no answer to making VM 101' in row['error'] and 'nothing kept' not in row['error']
    assert order(world) == ['create'] and world.shell['sent'] == []


def test_a_create_whose_task_was_not_seen_to_end_is_partial(world, monkeypatch):
    monkeypatch.setattr(C, '_ended', lambda mgr, node, upid: (False, 'the task did not end within 300 s'))
    monkeypatch.setattr(C, '_new_config', lambda mgr, node, vmid: None)
    row = clone(world)
    assert row['state'] == 'partial' and 'may make it yet' in row['error'], row
    assert 'destroy' not in order(world)


def test_a_vm_changed_while_its_images_were_deleted_is_not_deleted(world):
    world.pve.fail.add(('PUT', f'/nodes/node1/qemu/{NEW}/config'))

    def edit(method, path):
        if method == 'DELETE' and '/content/' in path:
            world.pve.guests[NEW]['config']['description'] = 'somebody took this one over'
    world.pve.before = edit
    row = clone(world)
    assert row['state'] == 'partial' and 'changed since this job made it' in row['error'], row
    assert 'destroy' not in order(world) and NEW in world.pve.guests


# --- the fill check -------------------------------------------------------------------------------

@pytest.fixture
def known(monkeypatch):
    """A cluster with the OCFS2 datastore ocfsdata, and a /storage list that cannot be read."""
    def storages(cid, listed=None):
        out = {'ocfsdata'}
        for e in listed or ():
            if str(e.get('path') or '').startswith('/mnt/pve/ocfsdata'):
                out.add(e['storage'])
        return out
    monkeypatch.setattr(A, 'ocfs2_storages', storages)
    monkeypatch.setattr(H, 'pve_list', lambda mgr, path, timeout=None: None)


def test_a_target_the_storage_list_could_not_tell_apart_is_refused(known):
    got = F.refusal(object(), CID, ['ocfsalias'], 'copy', {'ocfsalias': 1})
    assert got and 'ocfsalias' in got and 'cannot be read right now' in got


def test_a_target_the_storage_list_tells_is_on_no_ocfs2_goes(monkeypatch, known):
    monkeypatch.setattr(H, 'pve_list', lambda mgr, path, timeout=None: [
        {'storage': 'local-lvm', 'type': 'lvmthin'}])
    assert F.refusal(object(), CID, ['local-lvm'], 'copy', {'local-lvm': 1}) is None


@pytest.fixture
def sized(monkeypatch):
    seen = []
    monkeypatch.setattr(F, '_on_ocfs2', lambda mgr, cid, targets: ([t for t in targets if t == 'ocfsdata'], None))
    monkeypatch.setattr(F, 'refusal', lambda mgr, cid, targets, action='copy', adds=None: seen.append(adds))
    return seen


def test_a_clone_counts_an_efi_disk_without_a_size_at_its_bound(monkeypatch, sized):
    cfg = {'scsi0': 'local-lvm:vm-100-disk-0,size=8G', 'efidisk0': 'local-lvm:vm-100-disk-1,efitype=4m'}
    monkeypatch.setattr(F, '_config', lambda *a, **kw: cfg)
    assert F.clone_refusal(object(), CID, 'node1', 100, 'qemu', target_storage='ocfsdata') is None
    assert sized == [{'ocfsdata': 8 * 1024 ** 3 + F.SMALL_VOLUME_MAX}]


def test_a_clone_or_move_of_a_disk_without_a_size_onto_ocfs2_is_refused(monkeypatch, sized):
    cfg = {'scsi0': 'local-lvm:vm-100-disk-0,size=8G', 'scsi1': 'local-lvm:vm-100-disk-2'}
    monkeypatch.setattr(F, '_config', lambda *a, **kw: cfg)
    got = F.clone_refusal(object(), CID, 'node1', 100, 'qemu', target_storage='ocfsdata')
    assert got and 'scsi1' in got and 'unknown size' in got and sized == []
    got = F.drives_refusal(object(), CID, 'node1', 100, 'qemu', {'scsi1': 'ocfsdata'})
    assert got and 'scsi1' in got and sized == []
    # elsewhere it is none of the fill check's business
    assert F.drives_refusal(object(), CID, 'node1', 100, 'qemu', {'scsi1': 'local-lvm'}) is None


# --- copy targets -------------------------------------------------------------------------------------

class _Mgr:
    cluster_type, is_connected = 'proxmox', True


@pytest.fixture
def targets(monkeypatch):
    monkeypatch.setattr(A, '_managed_storeids', lambda cid: {'ocfsdata': N.CLUSTER})
    monkeypatch.setattr(H, 'storages_seen', lambda cid: {})
    listed = [{'storage': 'ocfsalias', 'type': 'dir', 'path': '/mnt/pve/ocfsdata/alias'},
              {'storage': 'local-lvm', 'type': 'lvmthin', 'thinpool': 'data'}]
    box = {'listed': listed}
    monkeypatch.setattr(H, 'pve_list', lambda mgr, path, timeout=None: box['listed'] if path == '/storage' else None)
    return box


def test_a_dir_storage_below_a_mount_is_an_ocfs2_target_before_a_look_found_it(targets):
    mgr = _Mgr()
    assert A.on_ocfs2(CID, 'ocfsdata', mgr=mgr) is True
    assert A.on_ocfs2(CID, 'ocfsalias', mgr=mgr) is True
    assert A.on_ocfs2(CID, 'local-lvm', mgr=mgr) is False


def test_a_target_whose_storage_list_cannot_be_read_counts_as_ocfs2(targets):
    assert A.on_ocfs2(CID, 'gone', mgr=_Mgr()) is False
    targets['listed'] = None
    assert A.on_ocfs2(CID, 'local-lvm', mgr=_Mgr()) is True


def test_a_copy_of_many_disks_asks_proxmox_for_the_storage_list_once(targets, monkeypatch):
    """MK Dec 2026 - each disk of a create or a clone on a storage the database does not know
    asked Proxmox VE for /storage again, and a list that did not come waited each time. One
    read stands for a few seconds, for the manager it went through."""
    asked = []
    listing = {'listed': targets['listed']}
    monkeypatch.setattr(H, 'pve_list', lambda mgr, path, timeout=None: asked.append(path) or listing['listed'])
    mgr = _Mgr()
    assert [A.on_ocfs2(CID, s, mgr=mgr) for s in ('ocfsalias', 'local-lvm', 'nfs', 'local-lvm')] == [
        True, False, False, False]
    assert asked == ['/storage']
    # another manager of the cluster reads again, and so does the first once the time is up
    assert A.on_ocfs2(CID, 'local-lvm', mgr=_Mgr()) is False and len(asked) == 2
    monkeypatch.setattr(A, 'STORAGE_LOOK_TTL', 0.0)
    listing['listed'] = None
    assert A.on_ocfs2(CID, 'local-lvm', mgr=mgr) is True and len(asked) == 3
    # a list that did not come is kept too, still taken for OCFS2
    monkeypatch.setattr(A, 'STORAGE_LOOK_TTL', 5.0)
    assert [A.on_ocfs2(CID, s, mgr=mgr) for s in ('nfs', 'local-lvm')] == [True, True] and len(asked) == 3


def test_a_cluster_without_ocfs2_asks_nothing(monkeypatch):
    monkeypatch.setattr(A, '_managed_storeids', lambda cid: {})
    monkeypatch.setattr(H, 'storages_seen', lambda cid: {})
    monkeypatch.setattr(H, 'pve_list', lambda *a, **kw: pytest.fail('asked Proxmox VE'))
    assert A.on_ocfs2(CID, 'anything', mgr=_Mgr()) is False


# --- the auto-fix pass ---------------------------------------------------------------------------

def test_the_auto_fix_reads_no_task_list_once_its_time_is_up(db, monkeypatch):
    asked = []

    class Mgr(_Mgr):
        def get_tasks(self, limit=None):
            asked.append(limit)
            return []
    monkeypatch.setattr(A.ocfs2_state, 'list_domains', lambda cid=None: [
        {'cluster_id': CID, 'name': N.CLUSTER, 'aio_autofix': True, 'datastores': [{'storeid': 'ocfsdata'}]}])
    monkeypatch.setitem(A.cluster_managers, CID, Mgr())
    A._run_autofix([5], until=A._mono() - 1)
    assert asked == []


# --- the drive fix -----------------------------------------------------------------------------------

DIGEST = 'a' * 40


@pytest.fixture
def guest(monkeypatch):
    """VM 101 on node1, running, scsi0 on ocfsdata and another change pending; writes kept."""
    g = {'status': 'running', 'reads': [], 'rows': [
        {'key': 'scsi0', 'value': 'ocfsdata:101/vm-101-disk-0.qcow2,size=8G'},
        {'key': 'memory', 'value': '2048', 'pending': '4096'}], 'put': []}

    def get(mgr, path):
        if path.endswith('/status/current'):
            g['reads'].append(path)
            return {'status': g['status'] if len(g['reads']) == 1 else g.get('later', g['status'])}
        return {'digest': DIGEST}
    monkeypatch.setattr(A, '_get', get)
    monkeypatch.setattr(H, 'pve_list', lambda mgr, path, timeout=None: [dict(r) for r in g['rows']])
    monkeypatch.setattr(ha, 'confirm_step', lambda what: True)

    class Mgr:
        host, api_port = 'pve', 8006

        def _api_put(self, url, data=None, timeout=None):
            g['put'].append(dict(data))
            return type('R', (), {'status_code': 200})()
    g['mgr'] = Mgr()
    return g


POLICY = {'ocfsdata': {'domain': N.CLUSTER, 'guest_trim': True, 'pause_on_error': True}}


def test_a_running_vm_that_stopped_before_the_write_gets_nothing(guest):
    guest['later'] = 'stopped'
    res = DF.fix_guest(guest['mgr'], 101, 'node1', {'scsi0': {'discard'}}, policy=POLICY)
    assert guest['put'] == [] and res['changed'] == []
    assert res['refused'] and 'other changes of this VM are pending' in res['refused'][0][1]
    assert len(guest['reads']) == 2


def test_a_drive_moved_off_the_datastore_gets_none_of_its_options(guest):
    guest['rows'][0]['value'] = 'local-lvm:vm-101-disk-0,size=8G'
    res = DF.fix_guest(guest['mgr'], 101, 'node1', {'scsi0': {'discard', 'error_policy'}}, policy=POLICY)
    assert guest['put'] == [] and res['refused'] == [('scsi0', 'it is on no OCFS2 datastore PegaProx manages any '
                                                                'more')]


def test_an_option_the_datastore_no_longer_asks_for_is_left_out(guest):
    guest['rows'].pop()
    policy = {'ocfsdata': dict(POLICY['ocfsdata'], guest_trim=False)}
    res = DF.fix_guest(guest['mgr'], 101, 'node1', {'scsi0': {'discard', 'error_policy'}}, policy=policy)
    assert guest['put'] and guest['put'][0]['scsi0'].endswith(',werror=stop,rerror=stop')
    assert 'discard' not in guest['put'][0]['scsi0']
    res = DF.fix_guest(guest['mgr'], 101, 'node1', {'scsi0': {'discard'}}, policy=policy)
    assert res['refused'] == [('scsi0', 'its datastore no longer asks for discard')]
