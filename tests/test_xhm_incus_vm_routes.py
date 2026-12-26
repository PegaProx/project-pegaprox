"""The VM legs between Proxmox VE and Incus behind the hypervisor migration routes (#542, phase 4a).

/api/xhm/plan and /api/xhm/migrate with the real plan and run of core/xhm_incus_vm (the route
seams themselves are pinned with stand-ins in tests/test_xhm_incus_route_seams.py): the plan
answers as JSON with the targets of the other side, a refusal keeps its status and code, a
started move runs in its job to the end, both ways, and an operator gets nothing of either.

On the lab fake with real 7.0.2 tarballs and the PVE stub of tests/_incus_fake_xhm.py.
MK Dec 2026
"""
import time

import pytest

import pegaprox.api.xhm as xhm_api
import pegaprox.core.xhm as xhm
import pegaprox.globals as ppglobals
from _incus_backup_env import _go_like_sockets, _nothing_held_after, manager  # noqa: F401
from _incus_env import lab_fake
from _incus_fake import _set_status
from _incus_fake_tar import Block
from _incus_fake_xhm import PveCluster
from pegaprox.core import incus_tarball as tb
from pegaprox.core import xhm_incus_vm as xvm

INC = 'inc0a4rt'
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
def env(api, seed, db, lab, tmp_path, monkeypatch):
    lab.listen_as('incus-2')
    inc = manager(lab, cid=INC)
    pve = PveCluster(workdir=tmp_path / 'pve')
    pve.get_storage_list = lambda node, strict=False, **kw: [dict(s) for s in pve.storages[node].values()]
    pve.patch(monkeypatch, xhm)
    api.set_manager(INC, inc)
    api.set_manager(pve.id, pve)
    reg = {}
    monkeypatch.setattr(ppglobals, '_xhm_migrations', reg)
    monkeypatch.setattr(xhm_api, '_xhm_migrations', reg)
    monkeypatch.setattr(xvm, 'POLL', 0.02)
    monkeypatch.setattr(tb, 'free_bytes', lambda path: 64 << 30)
    monkeypatch.setattr(xhm.XHMigrationTask, '__init__', _scratch_in(tmp_path))
    yield {'inc': inc, 'pve': pve, 'reg': reg, 'admin': api.as_user(seed.user('root4v', role='admin')),
           'oper': api.as_user(seed.user('oper4v', role='user'))}
    inc.stop()
    ppglobals.cluster_managers.pop(INC, None)
    ppglobals.cluster_managers.pop(pve.id, None)


def _scratch_in(tmp_path):
    real = xhm.XHMigrationTask.__init__

    def init(self, *a, **k):
        real(self, *a, **k)
        self.scratch = str(tmp_path / f'scratch-{self.id}')
    return init


def _ended(reg, mid, timeout=30):
    end = time.monotonic() + timeout
    while reg[mid].status == 'running':
        if time.monotonic() > end:
            raise AssertionError(reg[mid].log_lines)
        time.sleep(0.05)
    return reg[mid]


def test_a_pve_vm_moves_to_incus_through_the_routes(env, lab):
    env['pve'].add_vm(100, disk=Block(2 * MIB, seed=b'rt'), name='web7')
    r = env['admin'].get(f'/api/xhm/plan?source_cluster=pve-lab&source_vmid=100&source_node=pve2'
                         f'&target_cluster={INC}&vm_type=qemu')
    assert r.status_code == 200, r.get_json()
    plan = r.get_json()
    assert plan['direction'] == 'pve_to_incus' and plan['targets'][0]['type'] == 'incus'
    r = env['admin'].post('/api/xhm/migrate', json={
        'source_cluster': 'pve-lab', 'source_vmid': '100', 'source_node': 'pve2', 'target_cluster': INC,
        'target_storage': 'local', 'target_member': 'incus-2', 'vm_type': 'qemu',
        'network_map': {'vmbr0': 'incusbr0'}, 'start_after': True, 'remove_source': False})
    assert r.status_code == 202, r.get_json()
    task = _ended(env['reg'], r.get_json()['migration_id'])
    assert task.status == 'completed', task.log_lines
    assert lab.instance('web7')['status'] == 'Running' and 100 in env['pve'].guests


def test_an_incus_vm_moves_to_pve_through_the_routes(env, lab):
    inc = env['inc']
    lab.set_disk('vm1', size=2 * MIB, seed=b'rt')
    _set_status(lab.instance('vm1'), 'Stopped', lab.now())
    assert inc.refresh_cache(force=True)
    vmid = next(r['vmid'] for r in inc.get_vm_resources() if r['name'] == 'vm1')
    r = env['admin'].get(f'/api/xhm/plan?source_cluster={INC}&source_vmid={vmid}&target_cluster=pve-lab'
                         f'&vm_type=qemu')
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['targets'][0]['type'] == 'proxmox'
    r = env['admin'].post('/api/xhm/migrate', json={
        'source_cluster': INC, 'source_vmid': str(vmid), 'target_cluster': 'pve-lab', 'target_node': 'pve3',
        'target_storage': 'local-lvm', 'vm_type': 'qemu', 'network_map': {'incusbr0': 'vmbr0'}})
    assert r.status_code == 202, r.get_json()
    task = _ended(env['reg'], r.get_json()['migration_id'])
    assert task.status == 'completed', task.log_lines
    assert [g['config']['name'] for g in env['pve'].guests.values() if g['node'] == 'pve3'] == ['vm1']
    assert lab.instance('vm1')['_backups'] == {}


def test_a_refusal_of_the_plan_keeps_its_status_and_code(env, lab):
    env['pve'].add_vm(100, disk=Block(MIB), extra={'scsi1': 'local-lvm:vm-100-disk-7,size=1G'})
    r = env['admin'].get(f'/api/xhm/plan?source_cluster=pve-lab&source_vmid=100&source_node=pve2'
                         f'&target_cluster={INC}')
    assert r.status_code == 400 and r.get_json()['code'] == 'XHM_DISKS_REFUSED' and r.get_json()['disks'] == ['scsi1']
    env['pve'].guests[100]['status'] = 'running'
    r = env['admin'].get(f'/api/xhm/plan?source_cluster=pve-lab&source_vmid=100&source_node=pve2'
                         f'&target_cluster={INC}')
    assert (r.status_code, r.get_json()['code']) == (409, 'XHM_SOURCE_RUNNING')


def test_an_operator_gets_neither_plan_nor_move(env, lab):
    env['pve'].add_vm(100, disk=Block(MIB))
    calls = len(env['pve'].calls)
    r = env['oper'].get(f'/api/xhm/plan?source_cluster=pve-lab&source_vmid=100&source_node=pve2'
                        f'&target_cluster={INC}')
    assert r.status_code == 403
    r = env['oper'].post('/api/xhm/migrate', json={
        'source_cluster': 'pve-lab', 'source_vmid': '100', 'source_node': 'pve2', 'target_cluster': INC,
        'target_storage': 'local', 'target_member': 'incus-2', 'network_map': {'vmbr0': 'incusbr0'}})
    assert r.status_code == 403 and env['reg'] == {} and len(env['pve'].calls) == calls
