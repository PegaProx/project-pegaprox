"""Move Disk of an Incus guest: the Incus arm of POST .../disks/<disk>/move (#542, phase 4a).

The arm hands the root disk's pool move to the manager (move_root_pool, a stand-in here):
the pool, restart, drop_backups and the disk device the caller named, with the caller it
checked. vm.config on the guest, not a confined caller, vm.stop for a move with restart. A
pool move deletes the guest's backups, so the manager refuses a guest with backups unless
drop_backups names each of them (a list of names, true is refused), and the answer carries the
backups it names. No move while the
guest is the source of a running hypervisor migration: the move would take that run's
temporary backup along. A Proxmox VE cluster moves its disks as before.

MK Dec 2026
"""
import types

import pytest

import pegaprox.api.vms as vms
import pegaprox.api.xhm as xhm_api
import pegaprox.core.xhm as xhm_core
import pegaprox.globals as ppglobals
from pegaprox.core import incus_routes
from pegaprox.core.incus_policy import ADMIN, Caller

INC, PVE = 'inc4d', 'pve4d'
URL = '/api/clusters/{cid}/vms/{node}/{kind}/{vmid}/disks/{disk}/move'


def _url(cid=INC, node='incus-1', kind='qemu', vmid=105, disk='root'):
    return URL.format(cid=cid, node=node, kind=kind, vmid=vmid, disk=disk)


@pytest.fixture
def env(api, seed, monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | {'vms.move_disk_api'})
    reg, audit = {}, []
    monkeypatch.setattr(ppglobals, '_xhm_migrations', reg)
    monkeypatch.setattr(xhm_api, '_xhm_migrations', reg)
    monkeypatch.setattr(vms, 'log_audit', lambda *a, **k: audit.append(a))
    monkeypatch.setattr(vms, 'push_immediate_update', lambda *a, **k: None)
    inc = api.make_fake_manager(INC, cluster_type='incus',
                                move_root_pool={'success': True, 'message': 'Moving', 'task': 'incus:op1'})
    inc.config = types.SimpleNamespace(name='lab-incus')
    pve = api.make_fake_manager(PVE, cluster_type='proxmox',
                                move_disk={'success': True, 'message': 'moved', 'task': 'UPID:pve1:1'})
    pve.config = types.SimpleNamespace(name='lab-pve')
    api.set_manager(INC, inc)
    api.set_manager(PVE, pve)
    return types.SimpleNamespace(api=api, seed=seed, reg=reg, audit=audit, inc=inc, pve=pve,
                                 admin=api.as_user(seed.user('root4d', role='admin')))


def _moved(env):
    """(args, kwargs) of each move_root_pool call."""
    return [(c.args, c.kwargs) for c in env.inc.move_root_pool.call_args_list]


def test_the_root_disk_moves_with_what_the_caller_asked(env):
    r = env.admin.post(_url(), json={'storage': 'fast', 'restart': True, 'drop_backups': ['nightly-1', 'pre-update']})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json() == {'message': 'Moving', 'task': 'incus:op1'}
    (args, kw), = _moved(env)
    assert args == (105, 'qemu', 'fast')
    busy = kw.pop('busy')
    assert kw == {'restart': True, 'drop_backups': ['nightly-1', 'pre-update'], 'disk': 'root',
                  'caller': Caller(ADMIN, 'root4d', INC, 'default', None)}
    assert busy() is None
    (user, action, text, *_), = env.audit
    assert (user, action) == ('root4d', 'vm.disk_moved')
    assert text == 'QEMU 105 - disk root moved to fast (restart) (its backups dropped)'


def test_a_container_root_moves_cold_by_default(env):
    r = env.admin.post(_url(kind='lxc', disk='rootfs'), json={'storage': 'fast'})
    assert r.status_code == 200, r.get_data(as_text=True)
    (args, kw), = _moved(env)
    assert args == (105, 'lxc', 'fast') and (kw['restart'], kw['drop_backups'], kw['disk']) == (False, [], 'rootfs')


def test_a_guest_with_backups_is_refused_with_the_backups_named(env):
    env.inc.move_root_pool.return_value = {
        'success': False, 'http_status': 409, 'code': 'INCUS_HAS_BACKUPS',
        'error': 'Guest 105 has backups, and a pool move deletes them: nightly-1, pre-update',
        'backups': ['nightly-1', 'pre-update']}
    r = env.admin.post(_url(), json={'storage': 'fast'})
    assert r.status_code == 409, r.get_data(as_text=True)
    assert r.get_json() == {'error': 'Guest 105 has backups, and a pool move deletes them: nightly-1, pre-update',
                            'code': 'INCUS_HAS_BACKUPS', 'backups': ['nightly-1', 'pre-update']}
    assert env.audit == []


@pytest.mark.parametrize('body, disk', [
    ({}, 'root'),
    ({'storage': 'a/b'}, 'root'),
    ({'storage': 'fast', 'restart': 'yes'}, 'root'),
    ({'storage': 'fast', 'drop_backups': 1}, 'root'),
    # MK Dec 2026 - the names of the backups that may go, not a flag
    ({'storage': 'fast', 'drop_backups': True}, 'root'),
    ({'storage': 'fast', 'drop_backups': 'nightly-1'}, 'root'),
    ({'storage': 'fast', 'drop_backups': ['nightly-1', 7]}, 'root'),
    # Incus keeps a backup as a file of its name: 255 bytes at most
    ({'storage': 'fast', 'drop_backups': ['x' * 256]}, 'root'),
    ({'storage': 'fast', 'drop_backups': ['\u00e4' * 128]}, 'root'),
    ({'storage': 'fast', 'delete': False}, 'root'),
    ({'storage': 'fast'}, 'root$'),
])
def test_a_body_the_move_cannot_take_is_400_and_nothing_moves(env, body, disk):
    r = env.admin.post(_url(disk=disk), json=body)
    assert r.status_code == 400, r.get_data(as_text=True)
    assert _moved(env) == [] and env.audit == []


def test_delete_true_is_what_the_move_does_anyway(env):
    assert env.admin.post(_url(), json={'storage': 'fast', 'delete': True}).status_code == 200


def test_a_confined_caller_moves_no_disk(env):
    env.seed.vm_acl(INC, 105, ['tina4d'], inherit_role=True)
    tina = env.api.as_user(env.seed.user('tina4d', role='user'))
    r = tina.post(_url(), json={'storage': 'fast'})
    assert r.status_code == 403 and 'whole cluster' in r.get_json()['error'], r.get_data(as_text=True)
    assert _moved(env) == []


def test_a_move_with_restart_needs_vm_stop(env):
    op = env.api.as_user(env.seed.user('ops4d', role='user', denied=['vm.stop']))
    r = op.post(_url(), json={'storage': 'fast', 'restart': True})
    assert r.status_code == 403 and 'vm.stop' in r.get_json()['error'], r.get_data(as_text=True)
    assert _moved(env) == []
    # cold it is vm.config's
    assert op.post(_url(), json={'storage': 'fast'}).status_code == 200
    (_args, kw), = _moved(env)
    assert kw['caller'].username == 'ops4d'


def test_no_disk_move_while_the_guest_moves_to_another_cluster(env, monkeypatch):
    monkeypatch.setattr(xhm_core, 'log_audit', lambda *a, **k: None)
    t = env.reg['a1b2c3d4'] = xhm_core.XHMigrationTask('a1b2c3d4', 'incus_to_pve', INC, 'incus-1', '105',
                                                       PVE, 'pve1', 'local')
    r = env.admin.post(_url(), json={'storage': 'fast', 'drop_backups': ['nightly-1']})
    assert r.status_code == 409, r.get_data(as_text=True)
    assert r.get_json()['code'] == 'XHM_SOURCE_BUSY' and r.get_json()['migration_id'] == 'a1b2c3d4'
    assert _moved(env) == []
    # another guest moves its disk, and this one once the migration has ended
    assert env.admin.post(_url(vmid=106), json={'storage': 'fast'}).status_code == 200
    t.set_phase('completed')
    assert env.admin.post(_url(), json={'storage': 'fast'}).status_code == 200


def test_the_manager_asks_again_for_a_migration_that_started_after_the_route_checked(env, monkeypatch):
    monkeypatch.setattr(xhm_core, 'log_audit', lambda *a, **k: None)

    def move(vmid, vm_type, pool, *, busy, **kw):
        # the migration registers between the check of the route and the hold of the manager
        env.reg['a1b2c3d4'] = xhm_core.XHMigrationTask('a1b2c3d4', 'incus_to_pve', INC, 'incus-1', '105', PVE,
                                                       'pve1', 'local')
        mid = busy()
        return {'success': False, 'http_status': 409, 'code': 'XHM_SOURCE_BUSY', 'migration_id': mid,
                'error': f'moving to another cluster (migration {mid})'}
    env.inc.move_root_pool.side_effect = move
    r = env.admin.post(_url(), json={'storage': 'fast'})
    assert r.status_code == 409 and r.get_json()['migration_id'] == 'a1b2c3d4', r.get_data(as_text=True)
    assert env.audit == []


def test_the_answer_after_a_slow_shutdown_names_the_task_of_the_shutdown(env):
    env.inc.move_root_pool.return_value = {'success': True, 'message': 'shutting down', 'task': 'incus:op7',
                                           'data': 'incus:op7', 'stop_task': 'incus:op7', 'warnings': []}
    r = env.admin.post(_url(), json={'storage': 'fast', 'restart': True})
    assert r.status_code == 200 and r.get_json()['stop_task'] == 'incus:op7', r.get_data(as_text=True)


def test_a_manager_without_the_move_is_not_on_incus(env):
    del env.inc.move_root_pool
    r = env.admin.post(_url(), json={'storage': 'fast'})
    assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS', r.get_data(as_text=True)


def test_a_proxmox_cluster_moves_its_disk_as_before(env, monkeypatch):
    monkeypatch.setattr(xhm_core, 'log_audit', lambda *a, **k: None)
    # a running migration of the guest never held a Proxmox VE disk move back
    env.reg['b1c2d3e4'] = xhm_core.XHMigrationTask('b1c2d3e4', 'pve_to_incus', PVE, 'pve1', '105', INC, '', 'local')
    r = env.admin.post(_url(cid=PVE, node='pve1', disk='scsi0'),
                       json={'storage': 'local-lvm', 'delete': False, 'drop_backups': 'ignored'})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json() == {'message': 'moved', 'task': 'UPID:pve1:1'}
    env.pve.move_disk.assert_called_once_with('pve1', 105, 'qemu', 'scsi0', 'local-lvm', False)
    assert _moved(env) == []


def test_dropping_the_backups_needs_what_a_backup_delete_needs(env):
    op = env.api.as_user(env.seed.user('ops4e', role='user', denied=['backup.delete']))
    r = op.post(_url(), json={'storage': 'fast', 'drop_backups': ['nightly-1']})
    assert r.status_code == 403 and r.get_json()['code'] == 'MISSING_PERMISSION', r.get_data(as_text=True)
    assert r.get_json()['required'] == 'backup.delete'
    assert _moved(env) == [] and env.audit == []
    # a guest without backups moves for vm.config (an empty list names none), and so does the admin's drop
    assert op.post(_url(), json={'storage': 'fast', 'drop_backups': []}).status_code == 200
    assert env.admin.post(_url(vmid=106), json={'storage': 'fast', 'drop_backups': ['nightly-1']}).status_code == 200
    assert [kw['drop_backups'] for _a, kw in _moved(env)] == [[], ['nightly-1']]


def test_drop_backups_true_is_refused_before_anything_is_asked(env):
    """MK Dec 2026 - true let a backup made between the dialog's read and the request go unnamed.
    No released client sends it: it is refused, and names go to the manager as they came (once)."""
    r = env.admin.post(_url(), json={'storage': 'fast', 'drop_backups': True})
    assert r.status_code == 400, r.get_data(as_text=True)
    assert (r.get_json()['code'], r.get_json()['field']) == ('INVALID_FIELD', 'drop_backups')
    assert 'names' in r.get_json()['error']
    assert _moved(env) == [] and env.audit == []
    r = env.admin.post(_url(), json={'storage': 'fast', 'drop_backups': ['b1', 'b2', 'b1']})
    assert r.status_code == 200, r.get_data(as_text=True)
    # whole names: one longer than 64, as Incus may keep it
    long = 'x' * 64 + '-one'
    assert env.admin.post(_url(), json={'storage': 'fast', 'drop_backups': [long, 'a;b']}).status_code == 200
    assert [kw['drop_backups'] for _a, kw in _moved(env)] == [['b1', 'b2'], [long, 'a;b']]


def test_the_route_docstring_says_a_running_guest_needs_restart_true():
    """MK Dec 2026 - it said restart true or false, and false answers 409 INCUS_RUNNING for a running guest;
    docs/openapi.json carries the same text."""
    import json
    import os
    doc = ' '.join(vms.move_disk_api.__doc__.split())
    assert 'A running guest moves only with restart true' in doc and '409 INCUS_RUNNING' in doc
    assert 'restart (true or false)' not in doc
    spec = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'docs', 'openapi.json')
    path = '/api/clusters/{cluster_id}/vms/{node}/{vm_type}/{vmid}/disks/{disk_id}/move'
    with open(spec, encoding='utf-8') as fh:
        op = json.load(fh)['paths'][path]['post']
    assert 'A running guest moves only with restart true' in ' '.join(op['description'].split())
