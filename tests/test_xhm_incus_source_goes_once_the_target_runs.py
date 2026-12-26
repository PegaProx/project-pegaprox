"""remove_source of a VM move between Proxmox VE and Incus (core/xhm_incus_vm.py, #542 phase 4a):
the source goes last.

Only once the target was read back (running when the move starts it) and checked by its
identity (the Incus uuid the import answered, the PVE VM with its name and its volume), and
the source is still the guest that was copied (the PVE smbios1, vmgenid and meta; the Incus
uuid of the vmid) and stopped. A target that does not run, or a source that changed, stays
where it is and the log says so. A lost answer of the delete is read back, never sent again.

MK Dec 2026
"""
import threading

import pytest

import pegaprox.core.xhm as xhm
from _incus_backup_env import _go_like_sockets, _nothing_held_after, manager  # noqa: F401
from _incus_env import lab_fake
from _incus_fake import _set_status
from _incus_fake_tar import Block
from _incus_fake_xhm import PveCluster
from pegaprox.core import incus_tarball as tb
from pegaprox.core import xhm_incus_vm as xvm
from pegaprox.core.incus_policy import Caller
from pegaprox.core.xhm import XHMigrationTask
from pegaprox.globals import cluster_managers

INC = 'inc0a4go'
ADMIN = Caller('admin', 'root', INC)
MIB = 1 << 20


@pytest.fixture
def lab(tmp_path):
    with lab_fake(incus3='Online') as fake:
        fake.workdir = str(tmp_path / 'fake')
        fake.real_backups = True
        for member in fake.members:
            fake.set_spool(member, backups_volume='local/backups')
        yield fake


@pytest.fixture
def inc(db, lab, monkeypatch):
    lab.listen_as('incus-2')
    m = manager(lab, cid=INC)
    monkeypatch.setitem(cluster_managers, INC, m)
    yield m
    m.stop()


@pytest.fixture
def pve(tmp_path, monkeypatch):
    p = PveCluster(workdir=tmp_path / 'pve')
    p.get_storage_list = lambda node, strict=False, **kw: [dict(s) for s in p.storages[node].values()]
    p.patch(monkeypatch, xhm)
    monkeypatch.setitem(cluster_managers, p.id, p)
    monkeypatch.setattr(xvm, 'POLL', 0.02)
    monkeypatch.setattr(xvm, 'RUN_WAIT', 0.5)
    monkeypatch.setattr(tb, 'free_bytes', lambda path: 64 << 30)
    return p


def _to_incus(pve, tmp_path, **cfg):
    config = {'network_map': {'vmbr0': 'incusbr0'}, 'start_after': True, 'remove_source': True}
    config.update(cfg)
    t = XHMigrationTask('c4c4c4c4', 'pve_to_incus', pve.id, 'pve2', '100', INC, 'incus-2', 'local', config=config,
                        vm_type='qemu', user='root', target_project='default', target_member='incus-2',
                        target_caller=ADMIN)
    t.scratch = str(tmp_path / 'scratch')
    return t


def _vmid(mgr, name='vm1'):
    return next(r['vmid'] for r in mgr.get_vm_resources() if r['name'] == name and r.get('project', 'default') ==
                'default')


def _to_pve(inc, **cfg):
    config = {'network_map': {'incusbr0': 'vmbr0'}, 'start_after': True, 'remove_source': True}
    config.update(cfg)
    return XHMigrationTask('d4d4d4d4', 'incus_to_pve', INC, '', str(_vmid(inc)), 'pve-lab', 'pve3', 'local-lvm',
                           config=config, vm_type='qemu', user='root', caller=ADMIN)


def _stopped(lab, inc):
    lab.set_disk('vm1', size=2 * MIB, seed=b'vm1')
    _set_status(lab.instance('vm1'), 'Stopped', lab.now())
    assert inc.refresh_cache(force=True)


def _seen_when(monkeypatch, name, check):
    """What check() said at the moment xvm.<name> was called, one entry per call."""
    seen, real = [], getattr(xvm, name)

    def spy(*a, **k):
        seen.append(check())
        return real(*a, **k)
    monkeypatch.setattr(xvm, name, spy)
    return seen


# -- Proxmox VE to Incus ---------------------------------------------------------------------

def test_the_pve_source_goes_once_the_incus_vm_runs_and_was_read_back(inc, lab, pve, tmp_path, monkeypatch):
    pve.add_vm(100, disk=Block(2 * MIB, seed=b'a'))
    reads = _seen_when(monkeypatch, '_incus_guest', lambda: 100 in pve.guests)
    seen = _seen_when(monkeypatch, '_destroy_pve_source',
                      lambda: (lab.instance('vm100')['status'], 100 in pve.guests))
    task = _to_incus(pve, tmp_path)
    xvm.run_pve_to_incus(task)
    assert task.status == 'completed', task.log_lines
    assert seen == [('Running', True)] and 100 not in pve.guests
    assert reads and all(reads), 'the target is read back while the source is still there'
    assert 'Source VM destroyed on Proxmox VE' in '\n'.join(task.log_lines)


def test_a_target_that_does_not_run_keeps_the_pve_source(inc, lab, pve, tmp_path, monkeypatch):
    pve.add_vm(100, disk=Block(2 * MIB, seed=b'a'))
    monkeypatch.setattr(type(inc), 'vm_action', lambda self, *a, **k: {'success': False, 'error': 'no start (test)'})
    task = _to_incus(pve, tmp_path)
    xvm.run_pve_to_incus(task)
    assert task.status == 'completed' and 100 in pve.guests
    assert 'does not run on Incus - the source VM stays on Proxmox VE' in '\n'.join(task.log_lines)


def test_without_a_start_the_pve_source_goes_once_the_target_is_read_back(inc, lab, pve, tmp_path):
    pve.add_vm(100, disk=Block(2 * MIB, seed=b'a'))
    task = _to_incus(pve, tmp_path, start_after=False)
    xvm.run_pve_to_incus(task)
    assert task.status == 'completed' and 100 not in pve.guests
    assert lab.instance('vm100')['status'] == 'Stopped'


def test_a_pve_source_that_is_another_guest_now_stays(inc, lab, pve, tmp_path, monkeypatch):
    pve.add_vm(100, disk=Block(2 * MIB, seed=b'a'))
    real = xvm._incus_runs

    def runs(*a, **k):
        # meanwhile VM 100 was deleted and made again: a new smbios1 uuid
        pve.guests[100]['config']['smbios1'] = 'uuid=00000000-0000-4000-8000-000000000001'
        return real(*a, **k)
    monkeypatch.setattr(xvm, '_incus_runs', runs)
    task = _to_incus(pve, tmp_path)
    xvm.run_pve_to_incus(task)
    assert task.status == 'completed' and 100 in pve.guests
    assert 'no longer the guest that was copied' in '\n'.join(task.log_lines)


def test_a_pve_source_that_was_started_meanwhile_stays(inc, lab, pve, tmp_path, monkeypatch):
    pve.add_vm(100, disk=Block(2 * MIB, seed=b'a'))
    real = xvm._incus_runs

    def runs(*a, **k):
        pve.guests[100]['status'] = 'running'
        return real(*a, **k)
    monkeypatch.setattr(xvm, '_incus_runs', runs)
    task = _to_incus(pve, tmp_path)
    xvm.run_pve_to_incus(task)
    assert task.status == 'completed' and 100 in pve.guests
    assert 'not stopped any more' in '\n'.join(task.log_lines)


def test_an_incus_target_that_is_another_guest_now_keeps_the_pve_source(inc, lab, pve, tmp_path, monkeypatch):
    pve.add_vm(100, disk=Block(2 * MIB, seed=b'a'))
    monkeypatch.setattr(xvm, '_incus_guest', lambda mgr, vmid, uuid: False)
    monkeypatch.setattr(xvm, '_incus_runs', lambda *a, **k: True)
    task = _to_incus(pve, tmp_path)
    xvm.run_pve_to_incus(task)
    assert task.status == 'completed' and 100 in pve.guests
    assert 'could not be read back on Incus - the source VM stays' in '\n'.join(task.log_lines)


def test_a_lost_answer_of_the_pve_delete_is_read_back_and_never_sent_again(inc, lab, pve, tmp_path, monkeypatch):
    pve.add_vm(100, disk=Block(2 * MIB, seed=b'a'))
    real, sent = pve._api_delete, []

    def delete(url, **kw):
        # PVE took it and runs the destroy as a task, the answer never came
        sent.append(url)
        threading.Timer(0.3, lambda: real(url, **kw)).start()
        raise ConnectionError('the answer was lost')
    monkeypatch.setattr(pve, '_api_delete', delete)
    task = _to_incus(pve, tmp_path)
    xvm.run_pve_to_incus(task)
    assert task.status == 'completed' and 100 not in pve.guests and len(sent) == 1
    assert 'Source VM destroyed on Proxmox VE' in '\n'.join(task.log_lines)


# -- Incus to Proxmox VE ---------------------------------------------------------------------

def test_the_incus_source_goes_once_the_pve_vm_runs_and_was_read_back(inc, lab, pve, monkeypatch):
    _stopped(lab, inc)
    seen = _seen_when(monkeypatch, '_incus_delete', lambda: (
        sorted((g['status'], g['config'].get('name')) for g in pve.guests.values()),
        lab.instance('vm1')['_backups']))
    task = _to_pve(inc)
    xvm.run_incus_to_pve(task)
    assert task.status == 'completed', task.log_lines
    # the PVE VM runs and the temporary backup is gone before the source is touched
    assert seen == [([('running', 'vm1')], {})]
    assert ('default', 'vm1') not in lab.instances


def test_a_pve_target_that_does_not_run_keeps_the_incus_source(inc, lab, pve):
    _stopped(lab, inc)
    pve.start_fails = True
    task = _to_pve(inc)
    xvm.run_incus_to_pve(task)
    assert task.status == 'completed' and ('default', 'vm1') in lab.instances
    assert 'does not run - the source VM stays on Incus' in '\n'.join(task.log_lines)


def test_an_incus_source_that_is_another_guest_now_stays(inc, lab, pve, monkeypatch):
    _stopped(lab, inc)
    real = xhm._pve_target_runs

    def runs(*a, **k):
        lab.instance('vm1')['config']['volatile.uuid'] = '00000000-0000-4000-8000-0000000000aa'
        return real(*a, **k)
    monkeypatch.setattr(xhm, '_pve_target_runs', runs)
    task = _to_pve(inc)
    xvm.run_incus_to_pve(task)
    assert task.status == 'completed' and ('default', 'vm1') in lab.instances
    assert not [c for c in lab.calls if c.method == 'DELETE' and c.path == '/1.0/instances/vm1']
    assert 'nothing deleted on Incus' in '\n'.join(task.log_lines)


def test_an_incus_source_that_was_started_meanwhile_stays(inc, lab, pve, monkeypatch):
    _stopped(lab, inc)
    real = xhm._pve_target_runs

    def runs(*a, **k):
        _set_status(lab.instance('vm1'), 'Running', lab.now())
        return real(*a, **k)
    monkeypatch.setattr(xhm, '_pve_target_runs', runs)
    task = _to_pve(inc)
    xvm.run_incus_to_pve(task)
    assert task.status == 'completed' and ('default', 'vm1') in lab.instances
    assert 'stays on Incus (VM' in '\n'.join(task.log_lines)


def test_a_lost_answer_of_the_incus_delete_is_read_back_and_never_sent_again(inc, lab, pve):
    _stopped(lab, inc)
    lab.fail('/1.0/instances/vm1', kind='lost', method='DELETE', exact=True)
    task = _to_pve(inc)
    xvm.run_incus_to_pve(task)
    assert task.status == 'completed', task.log_lines
    assert len([c for c in lab.calls if c.method == 'DELETE' and c.path == '/1.0/instances/vm1']) == 1
    assert ('default', 'vm1') not in lab.instances
    assert 'Source VM deleted on Incus' in '\n'.join(task.log_lines)


def test_a_pve_target_without_its_disk_keeps_the_incus_source(inc, lab, pve, monkeypatch):
    _stopped(lab, inc)
    real = xhm._pve_target_runs

    def runs(tgt, node, vmid, **k):
        pve.guests[int(vmid)]['config']['scsi0'] = 'local-lvm:vm-999-disk-0,size=1G'
        return real(tgt, node, vmid, **k)
    monkeypatch.setattr(xhm, '_pve_target_runs', runs)
    task = _to_pve(inc)
    xvm.run_incus_to_pve(task)
    assert task.status == 'completed' and ('default', 'vm1') in lab.instances
    assert 'could not be read back with its disk' in '\n'.join(task.log_lines)
