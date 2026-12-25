"""Scheduled actions on an Incus cluster (core/incus_schedule.py, api/schedules.py).

Both schedulers run their power tasks through the manager, over vm_action: the uuid check,
the state check, PUT /1.0/instances/<name>/state, the operation as the task. Nothing of them
takes a Proxmox VE path: the fake answers /1.0 only, and the calls it saw are all there.
The scheduled task of background/scheduler.py finds start_vm, stop_vm, restart_vm and
shutdown_vm by name; the scheduled action of /api/schedules goes the same way, a snapshot
over create_snapshot for the schedule's creator as checked at run time.

MK Dec 2026 (#542)
"""
import pytest

import pegaprox.globals as ppglobals
from _incus_env import manager_from_db, stop_incus_managers, store, trusted_identity
from _incus_fake import IncusFake
from pegaprox.background import scheduler
from pegaprox.core.incus_policy import ADMIN, Caller

CID = 'inc0sched'


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_instance('web1')
    f.add_instance('db1', status='Stopped')
    f.add_instance('vm1', itype='virtual-machine')
    yield f
    f.settle()
    f.stop()


@pytest.fixture
def mgr(db, seed, fake, monkeypatch):
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    monkeypatch.setitem(ppglobals.cluster_managers, CID, m)
    yield m
    stop_incus_managers({CID: m})


def _ids(mgr):
    return {r['name']: r['vmid'] for r in mgr.get_vm_resources()}


def _writes(fake):
    return [(c.method, c.path, c.json) for c in fake.calls if c.method != 'GET']


def _only_incus(fake):
    assert fake.calls and all(c.path == '/1.0' or c.path.startswith('/1.0/') for c in fake.calls), \
        [c.path for c in fake.calls]


@pytest.mark.parametrize('action,name,body', [
    ('stop', 'web1', {'action': 'stop', 'force': True}),
    ('shutdown', 'web1', {'action': 'stop', 'force': False, 'timeout': 600}),
    ('restart', 'vm1', {'action': 'restart', 'force': False, 'timeout': 600}),
    ('start', 'db1', {'action': 'start'}),
])
def test_a_scheduled_task_runs_its_power_action_on_incus(mgr, fake, action, name, body):
    vmid = _ids(mgr)[name]
    kind = 'qemu' if name == 'vm1' else 'lxc'
    assert scheduler.task_refusal(CID, action) is None
    fake.clear_calls()
    got = scheduler.execute_scheduled_task({'cluster_id': CID, 'action': action, 'target_type': kind,
                                            'target_id': str(vmid), 'target_node': 'incus1', 'name': 'nightly'})
    assert got is None, got
    assert _writes(fake) == [('PUT', f'/1.0/instances/{name}/state', body)]
    _only_incus(fake)


def test_a_task_row_of_another_type_is_looked_up_by_its_vmid(mgr, fake):
    vmid = _ids(mgr)['web1']
    fake.clear_calls()
    assert mgr.stop_vm('incus1', vmid, 'vm')['success']
    assert _writes(fake) == [('PUT', '/1.0/instances/web1/state', {'action': 'stop', 'force': True})]


def test_a_task_that_cannot_run_says_why_and_does_nothing(mgr, fake):
    ids = _ids(mgr)
    fake.clear_calls()
    # db1 is stopped already: the state check refuses, nothing is sent
    got = scheduler.execute_scheduled_task({'cluster_id': CID, 'action': 'stop', 'target_type': 'lxc',
                                            'target_id': str(ids['db1']), 'target_node': 'incus1', 'name': 't'})
    assert got and got[0] == 500 and 'not running' in got[1]
    # the type of the row is checked against the guest
    assert not mgr.start_vm('incus1', ids['db1'], 'qemu')['success']
    assert not mgr.start_vm('incus1', 99999, 'lxc')['success']
    assert _writes(fake) == []
    # MK Dec 2026 - phase 3a: a backup task runs (tests/test_incus_scheduled_backup.py); an
    # action there is no task for is still refused by name
    assert scheduler.task_refusal(CID, 'backup') is None
    assert 'Unknown action' in scheduler.task_refusal(CID, 'migrate')


def _schedule(vmid, action, vm_type='lxc', creator='root'):
    return {'id': 'a1', 'cluster_id': CID, 'vmid': vmid, 'vm_type': vm_type, 'action': action,
            'created_by': creator}


@pytest.mark.parametrize('action,name,body', [
    ('stop', 'web1', {'action': 'stop', 'force': True}),
    ('reboot', 'web1', {'action': 'restart', 'force': False, 'timeout': 600}),
    ('start', 'db1', {'action': 'start'}),
])
def test_a_scheduled_action_goes_through_the_manager_not_a_pve_path(mgr, fake, seed, action, name, body):
    from pegaprox.api.schedules import execute_scheduled_action
    seed.user('root', role='admin')
    vmid = _ids(mgr)[name]
    fake.clear_calls()
    execute_scheduled_action(_schedule(vmid, action))
    assert _writes(fake) == [('PUT', f'/1.0/instances/{name}/state', body)]
    _only_incus(fake)


def test_a_scheduled_snapshot_is_made_for_its_creator(mgr, fake, seed, monkeypatch):
    from pegaprox.api.schedules import execute_scheduled_action
    seed.user('root', role='admin')
    vmid = _ids(mgr)['web1']
    made = []
    monkeypatch.setattr(mgr, 'create_snapshot', lambda *a, **kw: made.append((a, kw)) or {'success': True},
                        raising=False)
    execute_scheduled_action(_schedule(vmid, 'snapshot'))
    [(args, kw)] = made
    assert args[:3] == ('incus1', vmid, 'lxc') and args[3].startswith('scheduled_') and args[4:] == (
        'Scheduled snapshot', False)
    assert isinstance(kw['caller'], Caller) and kw['caller'].kind == ADMIN and kw['caller'].username == 'root'


def test_a_creator_who_may_no_longer_act_runs_nothing(mgr, fake, seed):
    from pegaprox.api.schedules import execute_scheduled_action
    seed.user('looker', role='viewer')
    vmid = _ids(mgr)['web1']
    fake.clear_calls()
    execute_scheduled_action(_schedule(vmid, 'stop', creator='looker'))
    execute_scheduled_action(_schedule(vmid, 'stop', creator='gone'))
    assert _writes(fake) == []


def test_an_unread_guest_list_runs_nothing_and_says_so(mgr, fake, seed, monkeypatch, caplog):
    """Not 'VM not found': the list was not read, which says nothing about the guest."""
    import logging
    from pegaprox.api.schedules import execute_scheduled_action
    from pegaprox.core.manager import UnreadList
    seed.user('root', role='admin')
    vmid = _ids(mgr)['web1']
    monkeypatch.setattr(mgr, 'get_vm_resources', lambda *a, **kw: UnreadList('not read yet'))
    fake.clear_calls()
    with caplog.at_level(logging.ERROR):
        execute_scheduled_action(_schedule(vmid, 'stop'))
    assert _writes(fake) == []
    said = caplog.text
    assert 'could not be read' in said and 'not found' not in said, said
