"""A VM from Proxmox VE to Incus (core/xhm_incus_vm.py, direction pve_to_incus, #542 phase 4a).

The plan names the disk, the firmware Incus gets, the NICs and the targets, and refuses what
does not move: a running VM, a disk that is no raw image, a VM with more than its root disk.
The run reads the root disk raw with dd on the node and imports it as a crafted backup
tarball (incus_transfer.xhm_import): the guest lands on the member asked for, or the one with
the most room, with its content, the mapped networks, a new MAC unless the source goes.
Nothing runs on the node while the target still refuses; every NIC needs a network of the
map before anything is read; a cancel or a cut read leaves no guest, no import hold, no spool.

On the lab fake with real 7.0.2 tarballs and the PVE stub of tests/_incus_fake_xhm.py.
MK Dec 2026
"""
import hashlib
import os

import pytest

import pegaprox.core.xhm as xhm
from _incus_backup_env import _go_like_sockets, _nothing_held_after, manager  # noqa: F401
from _incus_env import lab_fake
from _incus_fake_tar import Block
from _incus_fake_xhm import PveCluster, shell_problem
from pegaprox.core import incus_tarball as tb
from pegaprox.core import xhm_incus_vm as xvm
from pegaprox.core.incus_backups import import_busy
from pegaprox.core.incus_policy import Caller
from pegaprox.core.xhm import XHMigrationTask
from pegaprox.globals import cluster_managers

INC = 'inc0a4vm'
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
    return p


@pytest.fixture
def roomy(monkeypatch):
    """The PegaProx host has room for a gzip spool."""
    monkeypatch.setattr(tb, 'free_bytes', lambda path: 64 << 30)


def _task(pve, tmp_path, mid='a4a4a4a4', member='incus-2', **cfg):
    config = {'network_map': {'vmbr0': 'incusbr0'}, 'start_after': True, 'remove_source': False}
    config.update(cfg)
    t = XHMigrationTask(mid, 'pve_to_incus', pve.id, 'pve2', '100', INC, member, 'local', vm_name='',
                        config=config, vm_type='qemu', user='root', ip='10.1.2.3', target_project='default',
                        target_member=member, caller=None, target_caller=ADMIN)
    t.scratch = str(tmp_path / f'scratch-{mid}')
    return t


def _disk(size=3 * MIB + 4096):
    return Block(size, seed=b'pve-root')


def _writes(lab):
    return [c for c in lab.calls if c.method != 'GET']


# -- the plan ------------------------------------------------------------------------------

def test_the_plan_names_the_disk_the_firmware_incus_gets_and_the_targets(inc, pve):
    pve.add_vm(100, disk=_disk(), bios='seabios', net0='virtio=BC:24:11:00:00:01,bridge=vmbr0')
    plan = xvm.plan_pve_to_incus(pve.id, 'pve2', '100', INC, vm_type='qemu', caller=None, target_caller=ADMIN)
    assert plan['direction'] == 'pve_to_incus' and plan['vm_type'] == 'qemu', plan
    assert plan['firmware'] == {'security.csm': True, 'security.secureboot': False, 'bus': 'virtio-scsi'}
    [disk] = plan['source']['disks']
    assert disk['key'] == 'scsi0' and disk['volume'].startswith('local-lvm:vm-100-disk-')
    [nic] = plan['source']['networks']
    assert (nic['bridge'], nic['target_device'], nic['mac']) == ('vmbr0', 'eth0', 'BC:24:11:00:00:01')
    [target] = plan['targets']
    assert target['type'] == 'incus' and 'default' in target['projects']
    assert {m['name'] for m in target['members']} == {'incus-1', 'incus-2', 'incus-3'}
    assert {n['name'] for n in target['networks']} == {'incusbr0', 'incusbr1'}
    assert any(p['name'] == 'local' and p['member'] == 'incus-2' for p in target['pools'])
    assert any('MAC' in w for w in plan['warnings'])


def test_a_running_vm_is_refused_in_the_plan(inc, pve):
    pve.add_vm(100, disk=_disk(), status='running')
    plan = xvm.plan_pve_to_incus(pve.id, 'pve2', '100', INC, target_caller=ADMIN)
    assert (plan['http_status'], plan['code']) == (409, 'XHM_SOURCE_RUNNING')


@pytest.mark.parametrize('extra,word', [
    ({'scsi1': 'local-lvm:vm-100-disk-9,size=1G', 'virtio2': 'local-lvm:vm-100-disk-8,size=1G'}, 'scsi1'),
])
def test_a_vm_with_more_than_its_root_disk_is_refused_with_the_list(inc, pve, extra, word):
    pve.add_vm(100, disk=_disk(), extra=extra)
    plan = xvm.plan_pve_to_incus(pve.id, 'pve2', '100', INC, target_caller=ADMIN)
    assert plan['code'] == 'XHM_DISKS_REFUSED' and plan['disks'] == ['scsi1', 'virtio2'], plan
    assert 'scsi1 (local-lvm:vm-100-disk-9)' in plan['error'] and 'virtio2' in plan['error']


def test_a_cd_drive_and_a_cloud_init_drive_are_no_disk_of_the_move(inc, pve):
    pve.add_vm(100, disk=_disk(), extra={'ide2': 'local-lvm:vm-100-cloudinit,media=cdrom', 'ide0': 'none,media=cdrom'})
    plan = xvm.plan_pve_to_incus(pve.id, 'pve2', '100', INC, target_caller=ADMIN)
    assert len(plan['source']['disks']) == 1 and any('ide0, ide2' in w for w in plan['warnings']), plan


@pytest.mark.parametrize('fmt,storage,word', [('qcow2', 'local', 'qcow2 image'), ('raw', 'ceph', 'rbd image')])
def test_a_disk_that_is_no_raw_image_is_refused_with_the_advice_to_move_it(inc, pve, fmt, storage, word):
    if storage == 'ceph':
        pve.add_storage('pve2', 'ceph', 'rbd', 'images')
    pve.add_vm(100, disk=_disk(), storage=storage, fmt=fmt)
    plan = xvm.plan_pve_to_incus(pve.id, 'pve2', '100', INC, target_caller=ADMIN)
    assert plan['code'] == 'XHM_DISK_FORMAT' and word in plan['error'], plan
    assert 'the copy to Incus streams raw images only' in plan['error'] and 'Move Disk' in plan['error']


def test_the_plan_needs_the_admin_caller_of_the_target(inc, pve):
    pve.add_vm(100, disk=_disk())
    for caller in (None, Caller('user', 'ursula', INC), Caller('admin', 'root', 'inc0other')):
        plan = xvm.plan_pve_to_incus(pve.id, 'pve2', '100', INC, target_caller=caller)
        assert plan['http_status'] == 403, (caller, plan)


def test_a_vm_of_an_architecture_the_incus_cluster_does_not_run_is_refused(inc, pve):
    pve.add_vm(100, disk=_disk(), extra={'arch': 'aarch64'})
    plan = xvm.plan_pve_to_incus(pve.id, 'pve2', '100', INC, target_caller=ADMIN)
    assert plan['code'] == 'XHM_ARCH_REFUSED' and 'aarch64' in plan['error'], plan


def test_a_windows_guest_and_a_disk_on_another_bus_get_warnings(inc, pve):
    pve.add_vm(100, disk=_disk(), ostype='win11', bios='ovmf')
    cfg = pve.guests[100]['config']
    cfg['virtio0'] = cfg.pop('scsi0')
    plan = xvm.plan_pve_to_incus(pve.id, 'pve2', '100', INC, target_caller=ADMIN)
    said = ' '.join(plan['warnings'])
    assert 'no IDE or SATA bus' in said and 'virtio0 on Proxmox VE and on virtio-scsi' in said
    assert 'EFI variables stay behind' in said and plan['source']['is_windows'] is True


# -- the run -------------------------------------------------------------------------------

def test_a_vm_moves_with_its_disk_onto_the_member_asked_for_and_runs(inc, lab, pve, tmp_path, roomy):
    data = _disk()
    pve.add_vm(100, disk=data, bios='seabios', memory=768, cores=2)
    task = _task(pve, tmp_path)
    xvm.run_pve_to_incus(task)
    assert task.status == 'completed', task.log_lines
    inst = lab.instance('vm100')
    assert inst['location'] == 'incus-2' and inst['status'] == 'Running'
    assert inst['_content'].sha256() == data.sha256()
    cfg = inst['config']
    assert (cfg['limits.cpu'], cfg['limits.memory']) == ('2', '768MiB')
    assert (cfg['security.csm'], cfg['security.secureboot']) == ('true', 'false')
    assert inst['devices']['eth0']['network'] == 'incusbr0' and 'hwaddr' not in inst['devices']['eth0']
    assert inst['devices']['root'] == {'type': 'disk', 'path': '/', 'pool': 'local', 'size': str(data.size)}
    assert task.target_vmid == next(r['vmid'] for r in inc.get_vm_resources() if r['name'] == 'vm100')
    # the source stays, the PegaProx host keeps nothing, the cluster no hold
    assert 100 in pve.guests and not os.path.exists(task.scratch)
    assert not import_busy(INC) and inc._bk_held() == {}
    [up] = [c for c in lab.calls if c.method == 'POST' and c.path == '/1.0/instances']
    assert up.body[:2] == b'\x1f\x8b'
    # the read of the disk into the spool, then its upload: each to its end
    assert task.disk_progress['disk-0']['copied'] == task.disk_progress['disk-0']['total'] == data.size
    assert task.disk_progress['upload']['copied'] == task.disk_progress['upload']['total'] == len(up.body)


def test_without_room_on_the_pegaprox_host_the_disk_goes_raw(inc, lab, pve, tmp_path, monkeypatch):
    monkeypatch.setattr(tb, 'free_bytes', lambda path: 1 << 20)
    data = _disk()
    pve.add_vm(100, disk=data)
    task = _task(pve, tmp_path, start_after=False)
    xvm.run_pve_to_incus(task)
    assert task.status == 'completed', task.log_lines
    [up] = [c for c in lab.calls if c.method == 'POST' and c.path == '/1.0/instances']
    assert up.body[257:262] == b'ustar' and int(up.headers['Content-Length']) > data.size
    assert lab.instance('vm100')['_content'].sha256() == data.sha256()
    assert lab.instance('vm100')['status'] == 'Stopped'


def test_the_disk_is_read_with_quoted_commands_only(inc, lab, pve, tmp_path, roomy):
    pve.add_vm(100, disk=_disk())
    xvm.run_pve_to_incus(_task(pve, tmp_path))
    path = pve.volumes[('pve2', pve.guests[100]['config']['scsi0'].split(',')[0])]['path']
    assert all(shell_problem(r.cmd) is None for r in pve.runs), pve.runs
    argv = [r.argv for r in pve.runs]
    assert ['blockdev', '--getsize64', path] in argv and ['lvchange', '-ay', path] in argv
    assert ['dd', f'if={path}', 'bs=4M', 'status=none'] in argv


def test_a_crafted_volume_id_reaches_pvesm_as_one_word_and_nothing_else_runs(inc, lab, pve, tmp_path):
    pve.add_vm(100, disk=_disk())
    cfg = pve.guests[100]['config']
    cfg['scsi0'] = 'local-lvm:vm-100-disk-0;printf${IFS}INJECTED,size=4M'
    task = _task(pve, tmp_path)
    xvm.run_pve_to_incus(task)
    assert task.status == 'failed' and 'pvesm path' in task.error
    [run] = [r for r in pve.runs if r.argv and r.argv[0] == 'pvesm']
    assert run.argv == ['pvesm', 'path', 'local-lvm:vm-100-disk-0;printf${IFS}INJECTED'] and run.rc == 255
    assert all(shell_problem(r.cmd) is None for r in pve.runs) and _writes(lab) == []


def test_a_nic_without_a_network_in_the_map_is_refused_before_anything_is_read(inc, lab, pve, tmp_path):
    pve.add_vm(100, disk=_disk(), extra={'net1': 'virtio=BC:24:11:00:00:09,bridge=vmbr7'})
    lab.clear_calls()
    task = _task(pve, tmp_path)
    xvm.run_pve_to_incus(task)
    assert task.status == 'failed' and 'net1 (bridge vmbr7)' in task.error and 'map every NIC' in task.error
    assert pve.runs == [] and _writes(lab) == []


def test_a_nic_mapped_to_a_network_the_target_lacks_is_refused_before_anything_is_read(inc, lab, pve, tmp_path):
    pve.add_vm(100, disk=_disk())
    task = _task(pve, tmp_path, network_map={'0': 'nosuchnet'})
    xvm.run_pve_to_incus(task)
    assert task.status == 'failed' and 'no such managed network' in task.error and pve.runs == []


def test_two_nics_on_one_bridge_of_incus_are_refused(inc, lab, pve, tmp_path):
    pve.add_vm(100, disk=_disk(), extra={'net1': 'virtio=BC:24:11:00:00:09,bridge=vmbr1'})
    task = _task(pve, tmp_path, network_map={'vmbr0': 'incusbr0', 'vmbr1': 'incusbr0'})
    xvm.run_pve_to_incus(task)
    assert task.status == 'failed' and 'both map to incusbr0' in task.error and pve.runs == []


def test_nothing_runs_on_the_node_while_the_target_refuses(inc, lab, pve, tmp_path, roomy):
    pve.add_vm(100, disk=_disk(), name='vm1')          # vm1 is taken on Incus
    task = _task(pve, tmp_path)
    xvm.run_pve_to_incus(task)
    assert task.status == 'failed' and 'already' in task.error, task.error
    assert not any(r.argv and r.argv[0] == 'dd' for r in pve.runs)


def test_a_qcow2_disk_found_at_the_run_is_refused_before_any_write(inc, lab, pve, tmp_path, roomy):
    # the volume id reads raw, the file pvesm names now is a qcow2 image
    pve.add_vm(100, disk=_disk(), storage='local')
    vol = pve.guests[100]['config']['scsi0'].split(',')[0]
    row = pve.volumes[('pve2', vol)]
    qcow2 = row['path'][:-4] + '.qcow2'
    pve.files[('pve2', qcow2)] = pve.files.pop(('pve2', row['path']))
    row['path'] = qcow2
    lab.clear_calls()
    task = _task(pve, tmp_path)
    xvm.run_pve_to_incus(task)
    assert task.status == 'failed' and 'qcow2 image' in task.error, task.error
    assert _writes(lab) == [] and not any(r.argv and r.argv[0] == 'dd' for r in pve.runs)


def test_a_cut_read_on_the_node_makes_no_guest_and_holds_nothing(inc, lab, pve, tmp_path, monkeypatch):
    monkeypatch.setattr(tb, 'free_bytes', lambda path: 1 << 20)
    pve.add_vm(100, disk=_disk(8 * MIB))
    real = xvm._NodeDisk.read

    def short(self, n=-1):
        return b'' if self.got >= 2 * MIB else real(self, n)
    monkeypatch.setattr(xvm._NodeDisk, 'read', short)
    task = _task(pve, tmp_path)
    xvm.run_pve_to_incus(task)
    assert task.status == 'failed' and 'ended after' in task.error, task.error
    assert ('default', 'vm100') not in lab.instances and not import_busy(INC) and inc._bk_held() == {}
    assert 100 in pve.guests


@pytest.mark.parametrize('spool', [True, False])
def test_a_cancel_during_the_copy_makes_no_guest_and_leaves_no_spool(inc, lab, pve, tmp_path, monkeypatch, spool):
    monkeypatch.setattr(tb, 'free_bytes', lambda path: (64 << 30) if spool else 1 << 20)
    pve.add_vm(100, disk=_disk(16 * MIB))
    task = _task(pve, tmp_path)
    real, read_to = xvm._NodeDisk.read, []

    def read(self, n=-1):
        if self.got >= 4 * MIB:
            task.cancel_event.set()
        read_to.append(self.got)
        return real(self, n)
    monkeypatch.setattr(xvm._NodeDisk, 'read', read)
    xvm.run_pve_to_incus(task)
    assert task.status == 'failed' and task.error.startswith('Cancelled'), task.error
    # the copy stopped there, the disk was not read on to its end
    assert max(read_to) < 8 * MIB
    assert ('default', 'vm100') not in lab.instances and not import_busy(INC) and inc._bk_held() == {}
    assert not os.path.exists(task.scratch) and 100 in pve.guests


def test_a_cancel_once_the_guest_is_made_deletes_it_and_the_source_stays(inc, lab, pve, tmp_path, roomy, monkeypatch):
    pve.add_vm(100, disk=_disk())
    task = _task(pve, tmp_path, remove_source=True)
    real = xvm._incus_runs

    def runs(mgr, vmid, uuid, wait=None):
        task.cancel_event.set()
        return real(mgr, vmid, uuid, wait)
    monkeypatch.setattr(xvm, '_incus_runs', runs)
    xvm.run_pve_to_incus(task)
    assert task.status == 'failed' and 'Cancelled' in task.error and 'deleted again' in task.error, task.error
    assert ('default', 'vm100') not in lab.instances and 100 in pve.guests and task.target_vmid is None


def test_a_disk_attached_to_the_source_during_the_copy_keeps_the_source(inc, lab, pve, tmp_path, roomy,
                                                                          monkeypatch):
    """Its identity keys stay as they were, and the destroy of the source took the disk the copy
    does not have."""
    pve.add_vm(100, disk=Block(2 * MIB, seed=b'a'))
    extra = pve.alloc('pve2', 'local-lvm', 100, MIB)
    real = inc.xhm_import

    def imported_and_attached(*args, **kw):
        got = real(*args, **kw)
        pve.guests[100]['config']['scsi1'] = f'{extra},size=1M'
        return got
    monkeypatch.setattr(inc, 'xhm_import', imported_and_attached)
    task = _task(pve, tmp_path, remove_source=True)
    xvm.run_pve_to_incus(task)
    assert task.status == 'completed', (task.error, task.log_lines)
    assert 100 in pve.guests and ('pve2', extra) in pve.volumes
    assert 'no longer the guest that was copied' in '\n'.join(task.log_lines)


def test_a_member_left_open_is_the_one_with_the_most_room_on_the_pool(inc, lab, pve, tmp_path, roomy):
    lab.listen_as('incus-3')
    for name, free in (('incus-1', 2), ('incus-2', 5), ('incus-3', 9)):
        lab.members[name]['_pools']['local'] = ((22 - free) << 30, 22 << 30)
    assert inc.refresh_cache(force=True)
    assert {r['node']: r['avail'] for r in inc.get_cluster_storages()}['incus-3'] == 9 << 30
    pve.add_vm(100, disk=_disk())
    task = _task(pve, tmp_path, member='')
    xvm.run_pve_to_incus(task)
    assert task.status == 'completed', task.log_lines
    assert lab.instance('vm100')['location'] == 'incus-3' == task.target_member == task.target_node


def test_the_mac_goes_along_only_when_the_source_is_removed(inc, lab, pve, tmp_path, roomy):
    pve.add_vm(100, disk=_disk(), net0='virtio=BC:24:11:AA:BB:01,bridge=vmbr0')
    task = _task(pve, tmp_path, remove_source=True)
    xvm.run_pve_to_incus(task)
    assert task.status == 'completed', task.log_lines
    assert lab.instance('vm100')['devices']['eth0']['hwaddr'] == 'bc:24:11:aa:bb:01'
    assert 100 not in pve.guests


def test_every_exit_reaches_a_terminal_phase(inc, lab, pve, tmp_path, monkeypatch):
    pve.add_vm(100, disk=_disk())

    def boom(*a, **k):
        raise RuntimeError('the node went away')
    monkeypatch.setattr(xvm, '_node_size', boom)
    task = _task(pve, tmp_path)
    xvm.run_pve_to_incus(task)
    assert task.status == 'failed' and 'the node went away' in task.error
    assert task.completed_at is not None


def test_a_disk_past_the_cap_is_refused_before_it_is_read(inc, lab, pve, tmp_path, monkeypatch):
    monkeypatch.setenv('PEGAPROX_INCUS_XHM_MAX_GB', '0.001')
    pve.add_vm(100, disk=_disk(4 * MIB))
    lab.clear_calls()
    task = _task(pve, tmp_path)
    xvm.run_pve_to_incus(task)
    assert task.status == 'failed' and 'PEGAPROX_INCUS_XHM_MAX_GB' in task.error
    assert not any(r.argv and r.argv[0] == 'dd' for r in pve.runs) and _writes(lab) == []


def test_the_disk_size_comes_from_the_node_not_the_config(inc, lab, pve, tmp_path, roomy):
    data = _disk(3 * MIB + 512)
    pve.add_vm(100, disk=data)
    cfg = pve.guests[100]['config']
    cfg['scsi0'] = cfg['scsi0'].split(',')[0] + ',size=4M'
    task = _task(pve, tmp_path)
    xvm.run_pve_to_incus(task)
    assert task.status == 'completed', task.log_lines
    inst = lab.instance('vm100')
    assert inst['devices']['root']['size'] == str(data.size)
    assert inst['_content'].sha256() == hashlib.sha256(b''.join(data.chunks())).hexdigest()
