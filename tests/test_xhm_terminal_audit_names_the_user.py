"""The completed and failed rows of a hypervisor migration name the user who started it.

xhm.migration.started carried the request user, the terminal rows of XHMigrationTask.set_phase
said 'system' for every direction: who moved a guest was read from the start row alone, and a
filter on the user missed every outcome. The task keeps the user and the address of the request
that made it, and every xhm.migration.* row names them, the directions before Incus included
(#542, phase 4a). A task made without a user still says 'system'.

MK Dec 2026
"""
import types

import pytest

import pegaprox.api.xhm as xhm_api
import pegaprox.core.xhm as xhm_core
import pegaprox.globals as ppglobals
from pegaprox.core import xhm_incus_ct, xhm_incus_remote, xhm_incus_vm

INC, INC2, PVE, XCP, ESX = 'inc4t', 'inc4u', 'pve4t', 'xcp4t', 'esx4t'
KINDS = {INC: 'incus', INC2: 'incus', PVE: 'proxmox', XCP: 'xcpng', ESX: 'esxi'}
DIRECTIONS = {  # direction: (source, target, vm_type, the module of its runner or None, runner)
    'pve_to_xcpng': (PVE, XCP, None, None, '_run_pve_to_xcpng'),
    'xcpng_to_pve': (XCP, PVE, None, None, '_run_xcpng_to_pve'),
    'esxi_to_pve': (ESX, PVE, None, None, '_run_esxi_to_pve'),
    'esxi_to_xcpng': (ESX, XCP, None, None, '_run_esxi_to_xcpng'),
    'pve_to_incus': (PVE, INC, 'qemu', xhm_incus_vm, 'run_pve_to_incus'),
    'incus_to_pve': (INC, PVE, 'lxc', xhm_incus_ct, 'run_incus_ct_to_pve'),
    'incus_to_incus': (INC, INC2, 'qemu', xhm_incus_remote, 'run_incus_to_incus'),
}


@pytest.fixture
def env(api, seed, monkeypatch):
    reg, rows = {}, []
    monkeypatch.setattr(ppglobals, '_xhm_migrations', reg)
    monkeypatch.setattr(xhm_api, '_xhm_migrations', reg)
    for cid, kind in KINDS.items():
        m = api.make_fake_manager(cid, cluster_type=kind)
        m.config = types.SimpleNamespace(name=cid)
        api.set_manager(cid, m)
    monkeypatch.setitem(ppglobals.vmware_managers, ESX, types.SimpleNamespace(linked_clusters=[], host='10.0.0.5'))
    monkeypatch.setattr(xhm_api.threading, 'Thread',
                        lambda target=None, args=(), **k: types.SimpleNamespace(start=lambda: target(*args)))
    monkeypatch.setattr(xhm_api, 'log_audit', lambda user, action, *a, **k: rows.append((user, action, k)))
    monkeypatch.setattr(xhm_core, 'log_audit', lambda user, action, *a, **k: rows.append((user, action, k)))
    return types.SimpleNamespace(reg=reg, rows=rows, admin=api.as_user(seed.user('nadia4t', role='admin')))


@pytest.mark.parametrize('end', ['completed', 'failed'])
@pytest.mark.parametrize('direction', sorted(DIRECTIONS))
def test_every_row_of_a_migration_names_the_user_who_started_it(env, monkeypatch, direction, end):
    src, tgt, vm_type, module, runner = DIRECTIONS[direction]

    def run(task):
        task.set_phase(end, 'the copy broke' if end == 'failed' else None)
    monkeypatch.setattr(module or xhm_api, runner, run, raising=module is None)
    body = {'source_cluster': src, 'source_vmid': '105', 'source_node': 'pve1', 'target_cluster': tgt,
            'target_node': 'pve1', 'target_storage': 'local', **({'vm_type': vm_type} if vm_type else {})}
    r = env.admin.post('/api/xhm/migrate', json=body)
    assert r.status_code == 202, r.get_data(as_text=True)
    task = env.reg[r.get_json()['migration_id']]
    assert task.user == 'nadia4t' and task.ip
    assert [(u, a) for u, a, _k in env.rows] == [('nadia4t', f'xhm.migration.{end}'),
                                                ('nadia4t', 'xhm.migration.started')]
    # the terminal row names the address the start came from, not the worker's 'system'
    assert env.rows[0][2]['ip_address'] == task.ip != 'system'


def test_a_task_made_without_a_user_still_says_system(monkeypatch):
    rows = []
    monkeypatch.setattr(xhm_core, 'log_audit', lambda user, action, *a, **k: rows.append((user, action, k)))
    t = xhm_core.XHMigrationTask('7e570000', 'pve_to_xcpng', PVE, 'pve1', '105', XCP, '', 'sr1')
    t.set_phase('failed', 'no')
    assert rows == [('system', 'xhm.migration.failed', {'ip_address': None, 'cluster': XCP, 'cluster_id': XCP})]
