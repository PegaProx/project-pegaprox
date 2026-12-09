"""What the aio fix of background/ocfs2_aio.py leaves alone, and what its status shows.

A config write to a stopped VM makes Proxmox VE apply every pending change of it, a pending
deletion included: with other changes pending the fix writes nothing and says why. A running
VM's write hotplugs only what it sends, so there the fix goes on. A drive names its volume
with file= anywhere in the string, as Proxmox VE reads it. A write that did not read back as
written stays listed, for the one-click fix to try again, and a guest waiting for its stop and
start keeps its newest record when the status loop prunes the list. A dir storage made below an
OCFS2 mount since the last look gets aio on the disks PegaProx creates on it.

MK Nov 2026
"""
import pytest

import _ocfs2_node as N
from _ocfs2_guests import GuestApi, cache_domain
from _ocfs2_pve import CID, seed_domain
from pegaprox.background import ocfs2_aio as A
from pegaprox.background import ocfs2_health as H
from pegaprox.core import nodejobs
from pegaprox.globals import cluster_managers

DISK = 'ocfsdata:{v}/vm-{v}-disk-0.qcow2,size=32G'


@pytest.fixture(autouse=True)
def _room(monkeypatch):
    # every datastore has room here: the fill lock (core/ocfs2_fill.py) has tests of its own
    from pegaprox.core import ocfs2_fill
    for name in ('refusal', 'config_refusal', 'clone_refusal', 'drives_refusal', 'migrate_refusal',
                 'snapshot_refusal', 'restore_refusal'):
        monkeypatch.setattr(ocfs2_fill, name, lambda *a, **kw: None)


@pytest.fixture
def rig(db, monkeypatch):
    for name, empty in (('_dirty', {}), ('_follow', []), ('_tasks_seen', {}), ('_looked', {}), ('_fixed', {}),
                        ('_waiting', {}), ('_blocked', {}), ('_guest_locks', {})):
        monkeypatch.setattr(A, name, type(empty)())
    monkeypatch.setattr(A, '_board', nodejobs.Board('ocfs2-aio-test'))
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_discovered', {})
    import pegaprox.utils.audit as audit
    import pegaprox.utils.webhooks as webhooks
    monkeypatch.setattr(audit, 'log_audit', lambda *a, **kw: None)
    monkeypatch.setattr(webhooks, 'notify_lifecycle', lambda *a, **kw: None)
    monkeypatch.setattr(A, '_channels', lambda cid: [])
    seed_domain()
    api = GuestApi()
    cluster_managers[CID] = api.manager()
    yield api
    cluster_managers.pop(CID, None)


def _fix(api, vmid):
    return A.fix_guest(cluster_managers[CID], CID, vmid, 'node1', {'ocfsdata'})


# ---------------------------------------------------------------------------
# other pending changes
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('pending', [
    {'scsi1': 'ocfsdata:401/vm-401-disk-1.qcow2,cache=writeback'},     # another drive, changed
    {'net1': 'virtio=BC:24:11:00:00:01,bridge=vmbr0'},                  # a new key
    {'memory': '4096'},
], ids=['drive', 'new-key', 'option'])
def test_a_stopped_vm_with_other_changes_pending_is_not_written(rig, pending):
    rig.add(401, config={'scsi0': DISK.format(v=401), 'scsi1': 'ocfsdata:401/vm-401-disk-1.qcow2',
                         'memory': '2048'}, pending=pending)
    res = _fix(rig, 401)
    assert rig.puts == [] and res['changed'] == []
    why = dict(res['refused'])['scsi0']
    assert 'other changes of this VM are pending' in why and sorted(pending)[0] in why


def test_a_stopped_vm_with_a_pending_deletion_is_not_written(rig, monkeypatch):
    rig.add(402, config={'scsi0': DISK.format(v=402), 'scsi1': 'ocfsdata:402/vm-402-disk-1.qcow2'})
    rows = [{'key': 'scsi0', 'value': DISK.format(v=402)},
            {'key': 'scsi1', 'value': 'ocfsdata:402/vm-402-disk-1.qcow2', 'delete': 2}]
    real = H.pve_list
    monkeypatch.setattr(H, 'pve_list', lambda mgr, path, timeout=None: rows if path.endswith('/pending')
                        else real(mgr, path, timeout))
    res = _fix(rig, 402)
    assert rig.puts == [] and 'scsi1' in dict(res['refused'])['scsi0']


def test_a_stopped_vm_whose_only_pending_change_is_an_aio_is_written(rig):
    rig.add(403, config={'scsi0': DISK.format(v=403), 'scsi1': 'ocfsdata:403/vm-403-disk-1.qcow2'},
            pending={'scsi1': 'ocfsdata:403/vm-403-disk-1.qcow2,aio=native'})
    res = _fix(rig, 403)
    assert [p for p, _d in rig.puts] == ['/nodes/node1/qemu/403/config']
    assert res['waiting'] == ['scsi1'] and [c['drive'] for c in res['changed']] == ['scsi0']


def test_a_running_vm_with_other_changes_pending_still_gets_its_aio_as_pending(rig):
    rig.add(404, status='running', config={'scsi0': DISK.format(v=404), 'memory': '2048'},
            pending={'memory': '4096'})
    res = _fix(rig, 404)
    assert res['refused'] == [] and [c['state'] for c in res['changed']] == ['pending']
    assert rig.guests[404]['pending']['scsi0'] == DISK.format(v=404) + ',aio=native'


def test_other_pending_names_only_what_is_more_than_an_aio():
    rows = [{'key': 'scsi0', 'value': 'a:1/x.qcow2,size=8G', 'pending': 'a:1/x.qcow2,aio=native,size=8G'},
            {'key': 'scsi1', 'value': 'a:1/y.qcow2', 'pending': 'a:1/y.qcow2,cache=unsafe'},
            {'key': 'net0', 'value': 'virtio,bridge=vmbr0'},
            {'key': 'ide2', 'value': 'none,media=cdrom', 'delete': 1},
            {'key': 'tags', 'pending': 'x'}, 'junk', {'key': 5, 'pending': 'y'}]
    assert A.other_pending(rows) == ['ide2', 'scsi1', 'tags']


# ---------------------------------------------------------------------------
# where a drive names its volume
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('value,vol', [
    ('ocfsdata:32,cache=writeback', 'ocfsdata:32'),
    ('file=ocfsdata:32,cache=writeback', 'ocfsdata:32'),
    ('cache=writeback,file=ocfsdata:32', 'ocfsdata:32'),
    ('cache=writeback,volume=ocfsdata:32', 'ocfsdata:32'),
    # two volumes: PVE refuses it, PegaProx names none
    ('ocfsdata:32,file=other:8', ''),
    ('cache=writeback', ''),
])
def test_the_volume_is_found_wherever_the_drive_names_it(value, vol):
    assert A.drive_volume(value) == vol


def test_a_new_disk_named_after_another_option_gets_aio(rig):
    config = {'scsi1': 'cache=writeback,file=ocfsdata:32', 'scsi2': 'iothread=1,file=local-lvm:8'}
    assert A.native_on_ocfs2(CID, config) == ['scsi1']
    assert config == {'scsi1': 'cache=writeback,file=ocfsdata:32,aio=threads', 'scsi2': 'iothread=1,file=local-lvm:8'}


# ---------------------------------------------------------------------------
# a storage made below a mount since the last look
# ---------------------------------------------------------------------------

def test_a_new_disk_on_a_storage_below_a_mount_gets_aio_before_a_look_found_it(rig):
    mgr = rig.manager()
    config = {'scsi0': 'ocfschain:16', 'scsi1': 'local-lvm:8'}
    assert A.native_on_ocfs2(CID, config, mgr=mgr) == ['scsi0']
    assert config['scsi0'] == 'ocfschain:16,aio=native' and config['scsi1'] == 'local-lvm:8'
    # read once for the whole config
    assert rig.gets == ['/storage']
    # without the manager only the database and the cache count, as before
    config = {'scsi0': 'ocfschain:16'}
    assert A.native_on_ocfs2(CID, config) == [] and config == {'scsi0': 'ocfschain:16'}


def test_storage_is_not_read_where_the_storage_is_known_or_there_is_no_ocfs2(rig):
    mgr = rig.manager()
    assert A.native_on_ocfs2(CID, {'scsi0': 'ocfsdata:16'}, mgr=mgr) == ['scsi0']
    assert A.native_on_ocfs2('cluster_without_ocfs2', {'scsi0': 'local-lvm:16'}, mgr=mgr) == []
    assert rig.gets == []


def test_an_unreadable_storage_list_leaves_the_known_storages(rig):
    rig.fail.add('/storage')
    config = {'scsi0': 'ocfschain:16', 'scsi1': 'ocfsdata:8'}
    assert A.native_on_ocfs2(CID, config, mgr=rig.manager()) == ['scsi1']


def test_create_and_add_disk_pass_the_manager_along(rig):
    from pegaprox.core.manager import PegaProxManager
    from unittest.mock import MagicMock

    class _Manager(PegaProxManager):
        host, api_port, is_connected = '192.0.2.200', 8006, True
    m = _Manager.__new__(_Manager)
    m.id, m.api_timeout = CID, 5
    m.logger, m.config = MagicMock(), MagicMock()
    m._no_agent_vms = set()
    m._api_get, m._api_put, m._api_post = rig.get, rig.put, rig.post
    res = m.create_vm('node1', {'vmid': 410, 'name': 'a', 'cores': 1, 'sockets': 1, 'memory': 512,
                                'disk_size': '16', 'bios': 'seabios', 'storage': 'ocfschain'})
    # no controller chosen: the disk on OCFS2 comes with VirtIO SCSI single and its iothread
    assert res['success'] is True and rig.posts[-1][1]['scsi0'] == 'ocfschain:16,aio=native,iothread=1'
    assert rig.posts[-1][1]['scsihw'] == 'virtio-scsi-single'
    rig.add(411, config={'scsi0': DISK.format(v=411)})
    assert m.add_disk('node1', 411, 'qemu', {'disk_id': 'scsi1', 'storage': 'ocfschain', 'size': 8})['success']
    assert rig.guests[411]['config']['scsi1'] == 'ocfschain:8,aio=native'
    assert m.update_vm_config('node1', 411, 'qemu', {'scsi2': 'ocfschain:4'})['success']
    assert rig.guests[411]['config']['scsi2'] == 'ocfschain:4,aio=native'
    # a VM on VirtIO SCSI single: the disk added gets its iothread as a create gives it (the lab:
    # two disks added to a VM PegaProx had made landed under disk_no_iothread in its own look)
    rig.add(412, config={'scsi0': DISK.format(v=412) + ',iothread=1', 'scsihw': 'virtio-scsi-single'})
    assert m.add_disk('node1', 412, 'qemu', {'disk_id': 'scsi1', 'storage': 'ocfschain', 'size': 8})['success']
    assert rig.guests[412]['config']['scsi1'] == 'ocfschain:8,aio=native,iothread=1'
    # one chosen in the dialog stays as it is, and a virtio disk is no SCSI disk
    assert m.add_disk('node1', 412, 'qemu', {'disk_id': 'scsi2', 'storage': 'ocfschain', 'size': 8,
                                             'iothread': True})['success']
    assert rig.guests[412]['config']['scsi2'] == 'ocfschain:8,iothread=1,aio=native'
    assert m.add_disk('node1', 412, 'qemu', {'disk_id': 'virtio0', 'storage': 'ocfschain', 'size': 8})['success']
    assert rig.guests[412]['config']['virtio0'] == 'ocfschain:8,aio=native'


# ---------------------------------------------------------------------------
# what the status shows
# ---------------------------------------------------------------------------

def _record(vmid, drive, state, at):
    A._fixed[CID] = [{'at': at, 'vmid': vmid, 'name': f'vm{vmid}', 'node': 'node1', 'drive': drive,
                      'old': None, 'new': 'native', 'state': state, 'by': 'alice', 'domain': N.CLUSTER}]


def test_an_unverified_write_stays_listed_and_the_one_click_fix_may_take_it(rig):
    rig.add(420, config={'scsi0': DISK.format(v=420)})
    look = cache_domain(rig)
    _record(420, 'scsi0', 'unverified', look['checked_at'] + 1)
    g, = A.status(CID, N.CLUSTER)['pending']
    assert g['drives'] == ['scsi0'] and g['waiting'] == [] and g['needs_restart'] is False
    assert A.fixable(CID) == {420: {'scsi0'}}


@pytest.mark.parametrize('state,drives,waiting', [('pending', [], ['scsi0']), ('applied', [], [])])
def test_a_confirmed_write_leaves_the_list_or_waits_for_a_restart(rig, state, drives, waiting):
    rig.add(421, config={'scsi0': DISK.format(v=421)})
    look = cache_domain(rig)
    _record(421, 'scsi0', state, look['checked_at'] + 1)
    pending = A.status(CID, N.CLUSTER)['pending']
    assert [(g['drives'], g['waiting']) for g in pending] == ([(drives, waiting)] if waiting else [])


def test_pruning_keeps_a_wait_recorded_after_it_judged_the_old_one(rig, monkeypatch):
    rig.add(430, status='running', config={'scsi0': DISK.format(v=430)})
    A._waiting[CID] = {430: {'at': 100.0, 'node': 'node1', 'name': 'vm430', 'running': True,
                             'drives': {'scsi0': 'native'}, 'domain': N.CLUSTER}}
    look = {'checked_at': 200.0, 'items': []}

    def cached(cid, name):
        # a one-click fix records a new pending change of the same VM meanwhile
        A._waiting[CID][430] = dict(A._waiting[CID][430], at=300.0)
        return dict(look)
    monkeypatch.setattr(H, 'cached', cached)
    A._prune_waiting()
    assert A._waiting[CID][430]['at'] == 300.0


def test_pruning_drops_a_wait_a_newer_look_found_fine_and_reads_each_look_once(rig, monkeypatch):
    A._waiting[CID] = {v: {'at': 100.0, 'node': 'node1', 'name': f'vm{v}', 'running': True,
                           'drives': {'scsi0': 'native'}, 'domain': N.CLUSTER} for v in (431, 432, 433)}
    reads = []

    def cached(cid, name):
        reads.append(name)
        return {'checked_at': 200.0, 'items': [{'code': 'disk_io_uring', 'vmid': 432, 'disk': 'scsi0',
                                                'pending_fix': True}],
                'guests_read': [431, 432], 'guests_whole': True}
    monkeypatch.setattr(H, 'cached', cached)
    A._prune_waiting()
    # 433 was not read by a look that read every guest on the datastores: it has no disk there now
    assert sorted(A._waiting[CID]) == [432] and reads == [N.CLUSTER]


# ---------------------------------------------------------------------------
# the guest list
# ---------------------------------------------------------------------------

def test_the_guest_list_is_indexed_as_it_was_searched():
    rows = [{'vmid': 'x'}, {'vmid': 500, 'node': 'node1', 'type': 'qemu'}, {'vmid': '500', 'node': 'node2', 'type': 'lxc'},
            {'vmid': 501, 'node': 'bad node', 'type': 'qemu'}, {'vmid': 502, 'node': 'node3', 'type': 'lxc'}]
    assert A._places(rows) == {500: ('node1', 'qemu'), 501: None, 502: ('node3', 'lxc')}
    assert A._where(rows, 500) == ('node1', 'qemu') and A._where(rows, 501) is None and A._where(rows, 9) is None
