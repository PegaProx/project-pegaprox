"""A VM from Incus to Proxmox VE (core/xhm_incus_vm.py, direction incus_to_pve, #542 phase 4a).

The plan names the root disk, the firmware PVE gets and the targets, and refuses what does
not move: a running VM, a VM with an attached volume, a container. The run reads the disk out
of a temporary backup (incus_transfer.xhm_export), writes it with dd onto a raw volume of the
target node and makes a VM of it: scsi0 on virtio-scsi-single, the mapped bridges, a new MAC
unless the source goes. The temporary backup is deleted on every exit; a failed or cancelled
copy frees the partial volume, a VM that cannot take its disk is deleted again. The VM is made
before the copy (MK Jan 2027), so nothing lies under a VM ID no VM holds.

On the lab fake with real 7.0.2 tarballs and the PVE stub of tests/_incus_fake_xhm.py.
MK Dec 2026
"""
import hashlib
import time
import types

import pytest

import pegaprox.core.xhm as xhm
from _incus_backup_env import _go_like_sockets, _nothing_held_after, manager  # noqa: F401
from _incus_env import lab_fake
from _incus_fake import _set_status
from _incus_fake_tar import Block
from _incus_fake_xhm import PveCluster, shell_problem
from pegaprox.core import incus_backups
from pegaprox.core import xhm_incus_vm as xvm
from pegaprox.core.incus_policy import Caller
from pegaprox.core.xhm import XHMigrationTask
from pegaprox.globals import cluster_managers

INC = 'inc0a4pv'
ADMIN = Caller('admin', 'root', INC)
MIB = 1 << 20


@pytest.fixture
def lab(tmp_path):
    with lab_fake(incus3='Online') as fake:
        fake.workdir = str(tmp_path / 'fake')
        fake.real_backups = True
        yield fake


@pytest.fixture
def inc(db, lab, monkeypatch):
    m = manager(lab, cid=INC)
    monkeypatch.setitem(cluster_managers, INC, m)
    yield m
    m.stop()


@pytest.fixture
def pve(tmp_path, monkeypatch):
    p = PveCluster(workdir=tmp_path / 'pve')
    p.patch(monkeypatch, xhm)
    monkeypatch.setitem(cluster_managers, p.id, p)
    monkeypatch.setattr(xvm, 'POLL', 0.02)
    return p


def _vmid(mgr, name='vm1'):
    return next(r['vmid'] for r in mgr.get_vm_resources() if r['name'] == name and r.get('project', 'default') ==
                'default')


def _stopped(lab, mgr, name='vm1', size=3 * MIB + 512):
    lab.set_disk(name, size=size, seed=b'incus-root')
    _set_status(lab.instance(name), 'Stopped', lab.now())
    assert mgr.refresh_cache(force=True)
    return lab.instance(name)['_content']


def _task(inc, mid='b4b4b4b4', node='pve3', **cfg):
    config = {'network_map': {'incusbr0': 'vmbr0'}, 'start_after': True, 'remove_source': False}
    config.update(cfg)
    return XHMigrationTask(mid, 'incus_to_pve', INC, '', str(_vmid(inc)), 'pve-lab', node, 'local-lvm',
                           vm_name='', config=config, vm_type='qemu', user='root', ip='10.1.2.3',
                           target_project='', target_member='', caller=ADMIN, target_caller=None)


def _new(pve, node='pve3'):
    return {v: g for v, g in pve.guests.items() if g['node'] == node and g['type'] == 'qemu'}


def _volumes(pve, node='pve3'):
    return sorted(k for (n, k) in pve.volumes if n == node)


def _sha_of(pve, node, vol, size):
    h, left = hashlib.sha256(), size
    with open(pve.volumes[(node, vol)]['file'], 'rb') as f:
        while left:
            piece = f.read(min(left, MIB))
            assert piece, f'{vol} ends {left} bytes before {size}'
            h.update(piece)
            left -= len(piece)
    return h.hexdigest()


def _backups_made(lab):
    return [c for c in lab.calls if c.method == 'POST' and c.path.endswith('/backups')]


# -- the plan ------------------------------------------------------------------------------

def test_the_plan_names_the_root_disk_the_firmware_pve_gets_and_the_targets(inc, lab, pve):
    _stopped(lab, inc)
    plan = xvm.plan_incus_to_pve(INC, '', str(_vmid(inc)), 'pve-lab', vm_type='qemu', caller=ADMIN)
    assert plan['direction'] == 'incus_to_pve', plan
    assert plan['firmware'] == {'bios': 'ovmf', 'pre_enrolled_keys': '0', 'scsihw': 'virtio-scsi-single'}
    assert [d['id'] for d in plan['source']['disks']] == ['root']
    assert plan['source']['networks'][0]['network'] == 'incusbr0'
    [target] = plan['targets']
    assert target['type'] == 'proxmox' and target['nodes'] == ['pve2', 'pve3']
    assert 'vmbr0' in target['bridges']['pve3']
    assert any('EFI variables' in w for w in plan['warnings'])


def test_a_running_vm_and_a_container_are_refused_in_the_plan(inc, lab, pve):
    plan = xvm.plan_incus_to_pve(INC, '', str(_vmid(inc)), 'pve-lab', caller=ADMIN)
    assert (plan['http_status'], plan['code']) == (409, 'XHM_SOURCE_RUNNING')
    plan = xvm.plan_incus_to_pve(INC, '', str(_vmid(inc, 'alp1')), 'pve-lab', caller=ADMIN)
    assert plan['success'] is False and plan['http_status'] in (400, 404)


def test_a_vm_with_an_attached_volume_is_refused_with_the_list(inc, lab, pve):
    lab.instance('vm1')['devices']['data'] = {'type': 'disk', 'pool': 'local', 'source': 'vol1', 'path': '/srv'}
    _stopped(lab, inc)
    plan = xvm.plan_incus_to_pve(INC, '', str(_vmid(inc)), 'pve-lab', caller=ADMIN)
    assert plan['code'] == 'XHM_DISKS_REFUSED' and plan['disks'] == ['data'], plan


def test_a_vm_of_another_architecture_than_x86_64_is_refused(inc, lab, pve):
    lab.instance('vm1')['architecture'] = 'aarch64'
    _stopped(lab, inc)
    plan = xvm.plan_incus_to_pve(INC, '', str(_vmid(inc)), 'pve-lab', caller=ADMIN)
    assert plan['code'] == 'XHM_ARCH_REFUSED' and 'aarch64' in plan['error'], plan


def test_the_plan_needs_the_admin_caller_of_the_source(inc, lab, pve):
    _stopped(lab, inc)
    for caller in (None, Caller('user', 'ursula', INC), Caller('admin', 'root', 'inc0other')):
        plan = xvm.plan_incus_to_pve(INC, '', str(_vmid(inc)), 'pve-lab', caller=caller)
        assert plan['http_status'] == 403, (caller, plan)


# -- the run -------------------------------------------------------------------------------

def test_a_vm_moves_onto_a_raw_volume_of_the_node_and_runs(inc, lab, pve):
    content = _stopped(lab, inc)
    task = _task(inc)
    xvm.run_incus_to_pve(task)
    assert task.status == 'completed', task.log_lines
    [(vmid, g)] = _new(pve).items()
    cfg = g['config']
    assert vmid == task.target_vmid and g['status'] == 'running'
    vol = cfg['scsi0'].split(',')[0]
    assert pve.volumes[('pve3', vol)]['format'] == 'raw' and _sha_of(pve, 'pve3', vol, content.size) == \
        content.sha256()
    assert (cfg['bios'], cfg['scsihw'], cfg['boot'], cfg['ostype']) == ('ovmf', 'virtio-scsi-single',
                                                                       'order=scsi0', 'l26')
    assert 'pre-enrolled-keys=0' in cfg['efidisk0'] and cfg['net0'] == 'virtio,bridge=vmbr0'
    assert (cfg['memory'], cfg['cores'], cfg['name']) == ('384', '1', 'vm1')
    # the temporary backup is gone, the source stays, nothing of the export is held
    assert lab.instance('vm1')['_backups'] == {} and len(_backups_made(lab)) == 1
    assert incus_backups.exports_running() == 0 and ('default', 'vm1') in lab.instances


def test_the_disk_is_written_with_quoted_commands_only(inc, lab, pve):
    _stopped(lab, inc)
    xvm.run_incus_to_pve(_task(inc))
    assert all(shell_problem(r.cmd) is None for r in pve.runs), pve.runs
    [dd] = [r for r in pve.runs if r.argv and r.argv[0] == 'dd']
    assert dd.argv[1].startswith('of=/dev/pve/vm-') and dd.argv[2:] == ['bs=4M', 'conv=notrunc,fdatasync',
                                                                         'status=none']
    assert dd.node == 'pve3' and dd.rc == 0


def test_a_nic_without_a_bridge_in_the_map_is_refused_before_the_backup(inc, lab, pve):
    _stopped(lab, inc)
    lab.clear_calls()
    task = _task(inc, network_map={})
    xvm.run_incus_to_pve(task)
    assert task.status == 'failed' and 'map every NIC' in task.error and 'eth0 (incusbr0)' in task.error
    assert _backups_made(lab) == [] and pve.runs == []


@pytest.mark.parametrize('bridge', ['vmbr9', 'vmbr0,firewall=1', 'vmbr0 '])
def test_a_bridge_the_node_lacks_or_one_that_is_no_name_is_refused(inc, lab, pve, bridge):
    _stopped(lab, inc)
    task = _task(inc, network_map={'incusbr0': bridge})
    xvm.run_incus_to_pve(task)
    assert task.status == 'failed' and 'has no such bridge' in task.error, task.error
    assert _backups_made(lab) == [] and _new(pve) == {}


def test_a_failed_write_frees_the_partial_volume_and_deletes_the_backup(inc, lab, pve):
    _stopped(lab, inc)
    pve.fail_run(r'^dd of=', rc=1, stderr="dd: error writing '/dev/pve/x': No space left on device\n")
    task = _task(inc)
    xvm.run_incus_to_pve(task)
    assert task.status == 'failed' and 'No space left on device' in task.error, task.error
    assert _volumes(pve) == [] and _new(pve) == {}
    assert lab.instance('vm1')['_backups'] == {} and incus_backups.exports_running() == 0


def test_a_cut_export_frees_the_partial_volume_and_deletes_the_backup(inc, lab, pve):
    _stopped(lab, inc, size=12 * MIB)
    lab.cut_next_export()
    task = _task(inc)
    xvm.run_incus_to_pve(task)
    assert task.status == 'failed', task.log_lines
    assert _volumes(pve) == [] and _new(pve) == {}
    assert lab.instance('vm1')['_backups'] == {} and incus_backups.exports_running() == 0


def test_a_cancel_during_the_copy_frees_the_volume_and_deletes_the_backup(inc, lab, pve, monkeypatch):
    _stopped(lab, inc, size=16 * MIB)
    task = _task(inc)
    real = task.update_progress

    def progress(key, copied, total):
        real(key, copied, total)
        if copied >= 4 * MIB:
            task.cancel_event.set()
    monkeypatch.setattr(task, 'update_progress', progress)
    xvm.run_incus_to_pve(task)
    assert task.status == 'failed' and task.error.startswith('Cancelled'), task.error
    # the copy stopped there: dd got less than the disk, and the VM made before it (MK Jan 2027)
    # was deleted again
    [dd] = [r for r in pve.runs if r.argv and r.argv[0] == 'dd']
    assert dd.stdin < 8 * MIB and len([c for c in pve.calls if c[0] == 'POST' and c[1] == '/nodes/pve3/qemu']) == 1
    assert 'deleted again' in task.error, task.error
    assert _volumes(pve) == [] and _new(pve) == {} and lab.instance('vm1')['_backups'] == {}
    assert ('default', 'vm1') in lab.instances


def test_a_cancel_once_the_vm_runs_deletes_it_and_the_source_stays(inc, lab, pve, monkeypatch):
    _stopped(lab, inc)
    task = _task(inc, remove_source=True)
    real = xhm._pve_target_runs

    def runs(*a, **k):
        task.cancel_event.set()
        return real(*a, **k)
    monkeypatch.setattr(xhm, '_pve_target_runs', runs)
    xvm.run_incus_to_pve(task)
    assert task.status == 'failed' and 'Cancelled' in task.error and 'deleted again' in task.error, task.error
    assert _new(pve) == {} and _volumes(pve) == [] and ('default', 'vm1') in lab.instances


def test_a_vm_that_cannot_take_its_disk_is_deleted_again(inc, lab, pve):
    _stopped(lab, inc)
    pve.fail(r'/qemu/\d+/config$', status=500, message='unable to parse drive options', method='PUT')
    task = _task(inc)
    xvm.run_incus_to_pve(task)
    assert task.status == 'failed' and 'could not be attached' in task.error, task.error
    assert 'unable to parse drive options' in task.error and 'deleted again' in task.error
    assert _new(pve) == {} and _volumes(pve) == [] and lab.instance('vm1')['_backups'] == {}


def test_a_create_that_is_refused_frees_the_volume(inc, lab, pve):
    _stopped(lab, inc)
    pve.fail(r'/nodes/pve3/qemu$', status=500, message='unable to create VM - no such storage', method='POST')
    task = _task(inc)
    xvm.run_incus_to_pve(task)
    assert task.status == 'failed' and 'no such storage' in task.error and _volumes(pve) == []


def test_a_lost_answer_of_the_create_is_read_back_and_never_sent_again(inc, lab, pve, monkeypatch):
    _stopped(lab, inc)
    real = pve._api_post
    sent = []

    def post(url, data=None, **kw):
        r = real(url, data=data, **kw)
        if url.endswith('/nodes/pve3/qemu'):
            sent.append(url)
            raise ConnectionError('the answer was lost')
        return r
    monkeypatch.setattr(pve, '_api_post', post)
    task = _task(inc)
    xvm.run_incus_to_pve(task)
    assert task.status == 'completed', task.log_lines
    assert len(sent) == 1 and len(_new(pve)) == 1


def test_the_vmid_is_held_by_the_moves_vm_while_the_disk_copies(inc, lab, pve, monkeypatch):
    """MK Jan 2027 - the VM ID was free when the move began and held by nothing while the disk
    copied: a VM made meanwhile took it, with the copied volume listed as its own. The move's
    VM is made first now, and a guest made during the copy gets the next number."""
    _stopped(lab, inc)
    real, theirs = xvm._copy_to_pve, []

    def copy_and_meanwhile(task, tgt, exp, **kw):
        ours = pve.guests.get(int(task.target_vmid))
        assert ours and xvm._vm_marker(task) in ours['config'].get('description', ''), ours
        theirs.append(int(xhm._next_pve_vmid(pve)))
        pve.add_vm(theirs[0], node='pve3', name='theirs', disk=Block(MIB, seed=b'theirs'))
        return real(task, tgt, exp, **kw)
    monkeypatch.setattr(xvm, '_copy_to_pve', copy_and_meanwhile)
    task = _task(inc)
    xvm.run_incus_to_pve(task)
    assert task.status == 'completed', (task.error, task.log_lines[-6:])
    assert theirs[0] != int(task.target_vmid)
    guests = _new(pve)
    assert guests[theirs[0]]['config']['name'] == 'theirs'
    ours = guests[int(task.target_vmid)]['config']['scsi0'].split(',')[0]
    assert ours.startswith(f'local-lvm:vm-{task.target_vmid}-') and ours not in str(guests[theirs[0]]['config'])


def test_a_lost_create_answer_waits_for_the_create_that_still_holds_its_lock(inc, lab, pve, monkeypatch):
    import threading
    _stopped(lab, inc)
    real = pve._api_post

    def post(url, data=None, **kw):
        r = real(url, data=data, **kw)
        if url.endswith('/nodes/pve3/qemu'):
            # PVE writes the config under its create lock first, the name and the rest at the end
            g = pve.guests[int(data['vmid'])]
            whole, g['config'] = g['config'], {'lock': 'create'}
            threading.Timer(0.3, lambda: g.update(config=whole)).start()
            raise ConnectionError('the answer was lost')
        return r
    monkeypatch.setattr(pve, '_api_post', post)
    task = _task(inc)
    xvm.run_incus_to_pve(task)
    assert task.status == 'completed', (task.error, task.log_lines)
    assert len(_new(pve)) == 1 and _new(pve)[task.target_vmid]['status'] == 'running'


def test_a_volume_pvesm_cannot_look_up_is_said_to_stay(inc, lab, pve, monkeypatch):
    _stopped(lab, inc)
    # the VM comes before the copy (MK Jan 2027): the disk it does not take is what is taken back
    pve.fail(r'/qemu/\d+/config$', status=500, message='unable to create VM - no such storage', method='PUT')
    real = xhm._pve_node_exec

    def node_exec(mgr, node, cmd, **kw):
        if cmd.startswith('pvesm path '):
            return 2, '', "storage 'local-lvm' is not online\n"
        return real(mgr, node, cmd, **kw)
    monkeypatch.setattr(xhm, '_pve_node_exec', node_exec)
    task = _task(inc)
    xvm.run_incus_to_pve(task)
    assert task.status == 'failed' and 'no such storage' in task.error, task.error
    [vol] = _volumes(pve)
    assert f"the volume {vol} (pvesm path: storage 'local-lvm' is not online)" in task.error, task.error


def test_the_volume_of_a_vm_the_take_back_cannot_read_stays_with_it(inc, lab, pve, monkeypatch):
    """The VM was left as not read, and its volume was freed all the same: the root disk of a
    VM that stays."""
    _stopped(lab, inc)
    task = _task(inc)
    real_runs, real_raw, real_exists = xhm._pve_target_runs, xvm._pve_raw, xvm._pve_exists

    def runs(*a, **k):
        task.cancel_event.set()
        return real_runs(*a, **k)
    monkeypatch.setattr(xhm, '_pve_target_runs', runs)
    monkeypatch.setattr(xvm, '_pve_raw', lambda mgr, node, vmid: (None, 'not read') if task.cancel_event.is_set()
                        else real_raw(mgr, node, vmid))
    monkeypatch.setattr(xvm, '_pve_exists', lambda mgr, node, vmid: None if task.cancel_event.is_set()
                        else real_exists(mgr, node, vmid))
    xvm.run_incus_to_pve(task)
    (vmid, g), = _new(pve).items()
    vol = g['config']['scsi0'].split(',')[0]
    assert task.status == 'failed' and f'VM {vmid} (it could not be read' in task.error, task.error
    assert f'the volume {vol}, which stays with VM {vmid}' in task.error, task.error
    assert vol in _volumes(pve) and not [r for r in pve.runs if r.argv[:2] == ['pvesm', 'free']]


def test_a_storage_pvesm_does_not_know_is_no_volume_that_is_gone(inc, lab, pve, monkeypatch):
    _stopped(lab, inc)
    pve.fail(r'/qemu/\d+/config$', status=500, message='unable to create VM - no such storage', method='PUT')
    real = xhm._pve_node_exec

    def node_exec(mgr, node, cmd, **kw):
        if cmd.startswith('pvesm path '):
            return 255, '', "storage 'local-lvm' does not exist\n"
        return real(mgr, node, cmd, **kw)
    monkeypatch.setattr(xhm, '_pve_node_exec', node_exec)
    task = _task(inc)
    xvm.run_incus_to_pve(task)
    [vol] = _volumes(pve)
    assert f"the volume {vol} (pvesm path: storage 'local-lvm' does not exist)" in task.error, task.error


def test_a_create_that_still_holds_its_lock_at_the_deadline_is_left_and_named(inc, lab, pve, monkeypatch):
    """No answer, and the create held its lock past OP_WAIT: what it holds is not known, so nothing
    is taken back (the take back went on while PVE still created the VM)."""
    _stopped(lab, inc)
    monkeypatch.setattr(xvm, 'OP_WAIT', 0.3)
    real = pve._api_post

    def post(url, data=None, **kw):
        r = real(url, data=data, **kw)
        if url.endswith('/nodes/pve3/qemu'):
            pve.guests[int(data['vmid'])]['config'] = {'lock': 'create'}
            raise ConnectionError('the answer was lost')
        return r
    monkeypatch.setattr(pve, '_api_post', post)
    task = _task(inc)
    xvm.run_incus_to_pve(task)
    (vmid, g), = _new(pve).items()
    assert task.status == 'failed' and 'still holds the lock create' in task.error, task.error
    # before the copy now (MK Jan 2027): the VM is named, no disk was copied
    assert f'VM {vmid}: look at it once the create ended' in task.error and 'nothing was copied' in task.error
    assert not [r for r in pve.runs if r.argv and r.argv[0] == 'dd'], pve.runs
    assert g['config'] == {'lock': 'create'} and not [r for r in pve.runs if r.argv[:2] == ['pvesm', 'free']]
    assert ('default', 'vm1') in lab.instances


def test_a_vm_of_another_at_that_id_that_names_the_volume_keeps_it(inc, lab, pve, monkeypatch):
    """A VM made at the VM ID once the move's own was deleted during the copy is left alone and gets
    no disk, and the volume of the move stays when that VM has it (a rescan lists it as unused0, or
    someone attached it)."""
    _stopped(lab, inc)
    real = xvm._copy_to_pve

    def copy_and_meanwhile(task, tgt, exp, **kw):
        vol = real(task, tgt, exp, **kw)
        # the move's VM deleted during the copy (MK Jan 2027), and another made at its ID
        pve.guests.pop(int(task.target_vmid))
        pve.add_vm(task.target_vmid, node='pve3', name='theirs', disk=Block(MIB, seed=b'theirs'),
                   extra={'unused0': vol})
        return vol
    monkeypatch.setattr(xvm, '_copy_to_pve', copy_and_meanwhile)
    task = _task(inc)
    xvm.run_incus_to_pve(task)
    (vmid, g), = _new(pve).items()
    vol = g['config']['unused0']
    assert task.status == 'failed' and f'the volume {vol}, which stays with VM {vmid}' in task.error, task.error
    assert ('pve3', vol) in pve.volumes and g['config']['name'] == 'theirs'


def test_the_volume_of_a_vm_of_the_move_that_stays_goes_when_its_config_does_not_name_it(inc, lab, pve,
                                                                                        monkeypatch):
    """Its delete failed before the disk was attached: the volume is no disk of it, it goes."""
    _stopped(lab, inc)
    pve.fail(r'/nodes/pve3/qemu/\d+$', status=500, message='VM is locked (backup)', method='DELETE')
    pve.fail(r'/qemu/\d+/config$', status=500, message='unable to parse drive options', method='PUT')
    task = _task(inc)
    xvm.run_incus_to_pve(task)
    (vmid, g), = _new(pve).items()
    assert task.status == 'failed' and f'VM {vmid}' in task.error, task.error
    assert 'which stays with VM' not in task.error and 'scsi0' not in g['config']
    assert [v for v in _volumes(pve) if g['config'].get('efidisk0', '').startswith(v)] == _volumes(pve)


def test_a_create_not_read_until_the_deadline_is_left_and_named(inc, lab, pve, monkeypatch):
    """No answer, the config not read until OP_WAIT ended, then it held the lock of its create
    and no mark: the take back went on and freed the volume."""
    _stopped(lab, inc)
    monkeypatch.setattr(xvm, 'OP_WAIT', 0.3)
    real_post, real_raw, late = pve._api_post, xvm._pve_raw, []

    def post(url, data=None, **kw):
        r = real_post(url, data=data, **kw)
        if url.endswith('/nodes/pve3/qemu'):
            pve.guests[int(data['vmid'])]['config'] = {'lock': 'create'}
            late.append(time.monotonic() + 0.3)
            raise ConnectionError('the answer was lost')
        return r
    monkeypatch.setattr(pve, '_api_post', post)
    monkeypatch.setattr(xvm, '_pve_raw', lambda mgr, node, vmid: (None, 'not read')
                        if late and time.monotonic() < late[0] else real_raw(mgr, node, vmid))
    monkeypatch.setattr(xvm, '_pve_exists', lambda mgr, node, vmid: None)
    task = _task(inc)
    xvm.run_incus_to_pve(task)
    (vmid, g), = _new(pve).items()
    assert task.status == 'failed' and 'its config could not be read' in task.error, task.error
    assert f'VM {vmid}: look at it' in task.error and g['config'] == {'lock': 'create'}
    assert not [r for r in pve.runs if r.argv[:2] == ['pvesm', 'free']]


def test_only_an_active_bridge_of_the_node_takes_a_nic():
    class _Resp:
        status_code = 200

        @staticmethod
        def json():
            return {'data': [{'iface': 'vmbr0', 'type': 'bridge', 'active': 1},
                             {'iface': 'vmbr9', 'type': 'bridge'}, {'type': 'OVSBridge', 'active': 1},
                             {'iface': 'eno1', 'type': 'eth', 'active': 1}]}
    mgr = types.SimpleNamespace(host='pve', api_port=8006, _api_get=lambda url, **kw: _Resp())
    assert xvm._pve_bridges(mgr, 'pve3') == ['vmbr0']


def test_the_mac_goes_along_only_when_the_source_is_removed(inc, lab, pve):
    mac = '10:66:6a:4a:bb:01'
    lab.instance('vm1')['config']['volatile.eth0.hwaddr'] = mac
    _stopped(lab, inc)
    task = _task(inc, remove_source=True)
    xvm.run_incus_to_pve(task)
    assert task.status == 'completed', task.log_lines
    [(_vmid_new, g)] = _new(pve).items()
    assert g['config']['net0'] == f'virtio={mac.upper()},bridge=vmbr0'
    assert ('default', 'vm1') not in lab.instances


def test_a_backup_that_cannot_be_made_leaves_nothing_on_the_node(inc, lab, pve):
    _stopped(lab, inc)
    lab.fail('/1.0/instances/vm1/backups', status=500, message='backup refused (fake)', method='POST')
    task = _task(inc)
    xvm.run_incus_to_pve(task)
    assert task.status == 'failed' and 'backup refused' in task.error, task.error
    assert pve.runs == [] and _volumes(pve) == []


def test_an_incus_without_the_layout_is_refused_before_the_backup(inc, lab, pve):
    _stopped(lab, inc)
    inc.server['environment']['server_version'] = '6.21.0'
    lab.clear_calls()
    task = _task(inc)
    xvm.run_incus_to_pve(task)
    assert task.status == 'failed' and '7.0' in task.error and _backups_made(lab) == []


# -- the backups of a source that goes ------------------------------------------------------

def test_the_plan_names_the_backups_that_would_go_with_the_source(inc, lab, pve):
    _stopped(lab, inc)
    lab.add_backup('vm1', 'nightly')
    plan = xvm.plan_incus_to_pve(INC, '', str(_vmid(inc)), 'pve-lab', vm_type='qemu', caller=ADMIN)
    assert plan['source']['backups'] == ['nightly'], plan
    assert any('nightly' in w and 'removes the source is refused' in w for w in plan['warnings']), plan['warnings']


def test_a_move_that_removes_a_source_with_backups_is_refused_before_anything_is_made(inc, lab, pve):
    _stopped(lab, inc)
    lab.add_backup('vm1', 'nightly')
    lab.clear_calls()
    task = _task(inc, remove_source=True)
    xvm.run_incus_to_pve(task)
    assert task.status == 'failed' and 'nightly' in task.error and 'delete them first' in task.error, task.error
    assert _backups_made(lab) == [] and pve.runs == [] and _volumes(pve) == [] and _new(pve) == {}
    assert ('default', 'vm1') in lab.instances and list(lab.instance('vm1')['_backups']) == ['nightly']
    # kept, the source with its backups moves as before
    task = _task(inc, mid='b5b5b5b5')
    xvm.run_incus_to_pve(task)
    assert task.status == 'completed', task.log_lines
    assert list(lab.instance('vm1')['_backups']) == ['nightly']


def test_a_backup_made_during_the_move_keeps_the_source(inc, lab, pve, monkeypatch):
    _stopped(lab, inc)
    real = xvm._create_on_pve

    def create(*a, **kw):
        lab.add_backup('vm1', 'late')      # a schedule while the disk was copied
        return real(*a, **kw)
    monkeypatch.setattr(xvm, '_create_on_pve', create)
    task = _task(inc, remove_source=True)
    xvm.run_incus_to_pve(task)
    assert task.status == 'completed', task.log_lines
    assert len(_new(pve)) == 1
    assert ('default', 'vm1') in lab.instances and list(lab.instance('vm1')['_backups']) == ['late']
    assert any('has backups now (late)' in line for line in task.log_lines), task.log_lines


# -- MK Dec 2026: the NICs by their device name (#542, review of phase 4a) --------------------------------

def test_the_nics_go_by_their_device_name_wherever_they_sit_and_a_new_one_is_refused():
    """The dialog keys an Incus NIC by its device name: eth0 and eth1 keep their bridge after their places
    changed, and a NIC added after the plan (eth9) is unmapped and refused, not given another one's."""
    task = types.SimpleNamespace(network_map={'eth0': 'vmbr0', 'eth1': 'vmbr1'}, target_node='pve1')
    nics = [{'id': 'eth1', 'network': 'incusbr0'}, {'id': 'eth0', 'network': 'incusbr1'}]
    got = xvm._map_to_pve(task, nics, {'vmbr0', 'vmbr1'})
    assert [(nic['id'], bridge) for nic, bridge in got] == [('eth1', 'vmbr1'), ('eth0', 'vmbr0')]
    why = xvm._map_to_pve(task, nics + [{'id': 'eth9', 'network': 'incusbr0'}], {'vmbr0', 'vmbr1'})
    assert isinstance(why, str) and 'eth9 (incusbr0)' in why and 'map every NIC' in why
    # a caller of the API keeps the network name and the place
    by_net = types.SimpleNamespace(network_map={'incusbr0': 'vmbr0', '1': 'vmbr1'}, target_node='pve1')
    assert [(n['id'], b) for n, b in xvm._map_to_pve(by_net, nics, {'vmbr0', 'vmbr1'})] == [('eth1', 'vmbr0'),
                                                                                           ('eth0', 'vmbr1')]


# MK Dec 2026 - device names and network names share the keys of network_map (#542)
_ETH1_ON_ETH0 = [{'id': 'eth0', 'network': 'incusbr0'}, {'id': 'eth1', 'network': 'eth0'}]


def test_a_nic_on_a_network_named_like_a_mapped_device_does_not_take_its_bridge():
    """The dialog mapped eth0 by its device name; eth1 came after the plan, on a network called eth0, and took the
    bridge of eth0 through the network. A map that names one NIC by its device name names them all so."""
    task = types.SimpleNamespace(network_map={'eth0': 'vmbr0'}, target_node='pve1')
    why = xvm._map_to_pve(task, _ETH1_ON_ETH0, {'vmbr0', 'vmbr1'})
    assert isinstance(why, str) and 'eth1 (eth0)' in why and 'map every NIC' in why, why


def test_a_map_by_network_that_names_a_device_puts_no_two_nics_on_one_bridge():
    """A caller maps by network, incusbr0 and a network called eth0. The key eth0 is the device eth0 as well, which
    took vmbr1, and eth1 on the network eth0 too: read by device name, eth1 has no entry and is refused."""
    task = types.SimpleNamespace(network_map={'incusbr0': 'vmbr0', 'eth0': 'vmbr1'}, target_node='pve1')
    why = xvm._map_to_pve(task, _ETH1_ON_ETH0, {'vmbr0', 'vmbr1'})
    assert isinstance(why, str) and 'eth1 (eth0)' in why and 'map every NIC' in why, why


def test_a_map_by_network_or_by_place_still_maps_the_nics():
    nics = [{'id': 'eth0', 'network': 'incusbr0'}, {'id': 'eth1', 'network': 'lan'}]
    for nmap, want in (({'incusbr0': 'vmbr0', 'lan': 'vmbr1'}, ['vmbr0', 'vmbr1']),
                       ({'0': 'vmbr1', '1': 'vmbr0'}, ['vmbr1', 'vmbr0']),
                       ({'eth0': 'vmbr1', 'eth1': 'vmbr0', 'lan': 'vmbr1'}, ['vmbr1', 'vmbr0'])):
        task = types.SimpleNamespace(network_map=nmap, target_node='pve1')
        assert [b for _n, b in xvm._map_to_pve(task, nics, {'vmbr0', 'vmbr1'})] == want, nmap
