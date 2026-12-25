"""What the routes and loops of PegaProx take from every cluster manager, held for the
IncusManager: the attributes they read, the methods with the arguments their callers
pass (by position, as most do), the same parameters as PegaProxManager where both have a
method, answers of the right kind on the protocol fake, and none of the acting methods
whose mere presence turns a refusal elsewhere into a silent failure.

MK Dec 2026 (#542)
"""
import inspect
import time

import pytest

import pegaprox.globals as ppglobals
from _incus_env import manager_from_db, store, trusted_identity, wait_for
from _incus_fake import IncusFake
from pegaprox.core.incus import IncusManager
from pegaprox.core.manager import PegaProxManager

CID = 'inc0cont'
UPID = '0e1d4e0c-1c1a-4d2d-9a5e-0123456789ab'

# what is read of every manager (background/broadcast.py, metrics.py, alerts.py, the
# sidebar, api/helpers.py get_connected_manager, ...)
ATTRIBUTES = ('id', 'config', 'cluster_type', 'running', 'thread', 'stop_event', 'last_run', 'is_connected',
              'connection_error', 'current_host', 'logger', 'nodes_in_maintenance', 'maintenance_lock',
              'nodes_updating', 'update_lock', 'ha_enabled', 'ha_node_status', 'ha_lock',
              'ha_recovery_in_progress', 'last_migration_log', '_last_reconnect_attempt', '_cached_nodes',
              'host', 'raw_host', 'nodes')

# (method, args, kwargs) as their callers pass them
CALLS = [
    ('start', (), {}),
    ('connect_to_proxmox', (), {}),                             # background/broadcast.py
    ('get_node_status', (), {}),                                # broadcast, alerts, metrics, reports
    ('get_vm_resources', (), {}),                               # ~80 sites
    ('get_vm_resources', (), {'max_age': 6}),                   # api/clusters.py /resources
    ('get_tasks', (), {'limit': 50}),                           # broadcast, clusters.py /tasks
    ('get_tasks', (), {'limit': 50, 'force': True}),            # utils/realtime.py push_immediate_update
    ('get_tasks', (100,), {}),
    ('get_nodes', (), {}),
    ('get_vms', (), {}),                                        # core/federation.py fallback
    ('get_storages', (), {}),
    ('get_cluster_status', (), {}),
    ('member_node_ip', ('incus1',), {}),
    ('get_node_ip', ('incus1',), {}),
    ('get_task_status', ('incus1', UPID), {}),                  # start_tasks, bulk_migrate, nodes.py
    ('get_task_log', ('incus1', UPID, 1000), {}),
    ('get_node_tasks', ('incus1', 0, 50, False), {}),           # api/nodes.py
    ('get_node_task_log', ('incus1', UPID, 0, 500), {}),        # api/nodes.py
    ('stop_task', ('incus1', UPID), {}),                        # api/clusters.py cancel_task
    ('vm_action', ('incus1', 99999, 'qemu', 'stop'), {'force': False}),     # api/vms.py vm_action_api
    ('vm_action', ('incus1', 99999, 'qemu', 'start'), {}),      # site_recovery.py, blueprints.py
    ('get_vm_config', ('incus1', 99999, 'qemu'), {}),
    ('get_vm_rrd', ('incus1', 99999, 'qemu', 'hour'), {}),
    ('get_node_rrddata', ('incus1', 'hour'), {}),
    ('get_node_summary', ('incus1',), {}),
    ('get_guest_info', ('incus1', 99999, 'qemu'), {}),
    ('stop', (), {}),
]

# what acts on a guest or node, or reaches into the PVE REST API: absent until it works (the
# scheduler's power methods are there since phase 2, tests/test_incus_scheduled_actions.py;
# update_vm_config too, tests/test_incus_config_write.py; MK Dec 2026 - the create, clone,
# delete and snapshot methods of phase 2, tests/test_incus_create_guest.py and the others)
NOT_YET = ('reboot_vm', 'suspend_vm', 'resume_vm',
           # MK Dec 2026 - phase 3a: backup_vm works (tests/test_incus_backups.py)
           # MK Dec 2026 - phase 3a: migrate_vm_manual and the maintenance work
           # (tests/test_incus_migrate.py, tests/test_incus_evacuate_restore.py)
           'migrate_vm',
           # MK Dec 2026 - phase 3a: start_node_update works (tests/test_incus_node_update.py)
           'get_vnc_ticket', 'node_guests_action',
           '_api_get', '_api_post', '_api_put', '_api_delete', '_create_session', 'api_port')


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_instance('web1')
    yield f
    f.stop()


@pytest.fixture
def mgr(db, fake):
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    yield m
    m.stop()


def test_the_attributes_every_manager_has(mgr):
    # built, not started, not connected: as a paused cluster or one that does not answer
    for name in ATTRIBUTES:
        assert hasattr(mgr, name), name
    assert mgr.cluster_type == 'incus' and mgr.running is False and mgr.is_connected is False
    assert isinstance(mgr.nodes_in_maintenance, dict) and isinstance(mgr.ha_node_status, dict)
    assert mgr.nodes == {} and mgr.host == mgr.raw_host == mgr.config.host


@pytest.mark.parametrize('name,args,kw', CALLS, ids=lambda x: x if isinstance(x, str) else '')
def test_the_methods_take_what_their_callers_pass(name, args, kw):
    inspect.signature(getattr(IncusManager, name)).bind(None, *args, **kw)


def _shared():
    return sorted(n for n in dir(IncusManager) if not n.startswith('_') and callable(getattr(IncusManager, n))
                  and callable(getattr(PegaProxManager, n, None)))


@pytest.mark.parametrize('name', _shared())
def test_a_method_both_have_takes_the_parameters_of_proxmox_ve(name):
    """By name and place: a caller written for PegaProxManager passes them positionally,
    and one it may leave out has a default here too."""
    ours = [p for p in inspect.signature(getattr(IncusManager, name)).parameters.values()][1:]
    theirs = [p for p in inspect.signature(getattr(PegaProxManager, name)).parameters.values()][1:]
    assert [p.name for p in ours[:len(theirs)]] == [p.name for p in theirs], name
    for o, t in zip(ours, theirs):
        if t.default is not inspect.Parameter.empty:
            assert o.default is not inspect.Parameter.empty, (name, o.name)
    assert all(p.default is not inspect.Parameter.empty for p in ours[len(theirs):]), name


def test_the_shared_methods_are_the_ones_the_loops_need():
    assert {'get_tasks', 'get_task_status', 'get_task_log', 'stop_task', 'get_node_tasks', 'get_node_task_log',
            'vm_action', 'get_vm_resources', 'get_node_status', 'connect_to_proxmox', 'start', 'stop'} <= set(_shared())


def test_nothing_acts_before_it_works(mgr):
    for name in NOT_YET:
        assert not hasattr(mgr, name), name


def test_the_scheduler_refuses_its_tasks_for_an_incus_cluster(mgr, monkeypatch):
    """MK Dec 2026 - phase 2 runs the power tasks (tests/test_incus_scheduled_actions.py); what
    the manager has no method for stays refused by name. Phase 3a runs a backup
    (tests/test_incus_backups.py): on this manager, not connected, it is a failed task."""
    from pegaprox.background import scheduler
    monkeypatch.setitem(ppglobals.cluster_managers, CID, mgr)
    for action in ('start', 'stop', 'restart', 'shutdown'):
        assert scheduler.task_refusal(CID, action) is None, action
    for action in set(scheduler._ACTION_METHODS) - {'start', 'stop', 'restart', 'shutdown'}:
        if hasattr(mgr, scheduler._ACTION_METHODS[action]):
            continue
        why = scheduler.task_refusal(CID, action)
        assert why and 'not supported' in why, action
    assert scheduler.execute_scheduled_task({'cluster_id': CID, 'action': 'backup', 'target_type': 'lxc',
                                             'target_id': '100', 'target_node': 'incus1', 'name': 't'})[0] == 500


def test_each_call_answers_in_kind_on_the_fake(mgr, fake):
    assert mgr.connect(), mgr.connection_error
    assert mgr.refresh_cache(force=True)
    fake.clear_calls()
    kinds = {'connect_to_proxmox': bool, 'get_node_status': dict, 'get_vm_resources': list, 'get_tasks': list,
             'get_nodes': list, 'get_vms': list, 'get_storages': list, 'get_cluster_status': dict,
             'member_node_ip': str, 'get_node_ip': str, 'get_task_status': type(None), 'get_task_log': str,
             'get_node_tasks': list, 'get_node_task_log': list, 'stop_task': bool, 'vm_action': dict,
             'get_vm_config': dict, 'get_vm_rrd': dict, 'get_node_rrddata': dict, 'get_node_summary': dict,
             'get_guest_info': dict}
    for name, args, kw in CALLS:
        if name in ('start', 'stop'):
            continue
        got = getattr(mgr, name)(*args, **kw)
        assert isinstance(got, kinds[name]), (name, got)
    # what needs no word with Incus asked it nothing: the reads come from the cache, the
    # unknown operation was looked up where it would be, and the summary reads the
    # member's GET /1.0 once in a while (incus_nodes._member_environment)
    asked = {(c.method, c.path) for c in fake.calls}
    assert asked <= {('GET', f'/1.0/operations/{UPID}'), ('GET', '/1.0')}, asked


def test_a_task_row_is_one_of_proxmox_ve(mgr, fake):
    assert mgr.connect() and mgr.refresh_cache(force=True)
    vmid = mgr.get_vm_resources()[0]['vmid']
    upid = mgr.vm_action('incus1', vmid, 'lxc', 'stop')['data']
    (row,) = mgr.get_tasks()
    assert {'upid', 'node', 'type', 'status', 'starttime', 'endtime', 'user', 'id', 'vmid',
            'pegaprox_user'} <= set(row)
    # Unix seconds, the TaskBar compares it with Date.now() / 1000 (#738)
    assert isinstance(row['starttime'], int) and abs(row['starttime'] - time.time()) < 120
    assert row['upid'] == upid and row['id'] == str(vmid) and row['status'] in ('running', 'OK')
    assert wait_for(lambda: mgr.get_tasks()[0]['status'] == 'OK')
    assert mgr.get_tasks()[0]['exitstatus'] == 'OK' and isinstance(mgr.get_tasks()[0]['endtime'], int)
    assert set(mgr.get_task_status('incus1', upid)) >= {'status', 'exitstatus', 'type', 'id', 'node', 'upid'}
    # every caller gets a copy: one that writes into a row changes nothing here (api/settings.py)
    mgr.get_tasks()[0]['cluster_id'] = 'x'
    assert 'cluster_id' not in mgr.get_tasks()[0]
