"""The maintenance state of Incus members as Incus has it (core/incus_maintenance.py): a member
someone evacuated with the CLI shows as in maintenance, also in a PegaProx that was restarted
since (a fresh manager knows nothing of it), and leaves it once it is restored there. A list
of the members read before PegaProx changed a member's maintenance is never taken as news. The
routes of the node, with the real manager behind them, show the same.

MK Dec 2026 (#542)
"""
import pytest

import pegaprox.globals as ppglobals
from _incus_env import lab_fake, manager_from_db, stop_incus_managers, store, trusted_identity, wait_for
from pegaprox.core import incus_maintenance as imn
from pegaprox.core import incus_routes
from pegaprox.core.config import save_config
from test_ha_api import _admin

CID = 'inc0mnt2'
ENDPOINTS = {'vms.set_maintenance_mode', 'vms.get_maintenance_status', 'vms.exit_maintenance_mode_api',
             'vms.get_node_progress'}


@pytest.fixture
def fake():
    f = lab_fake(incus3='Online').start()
    yield f
    f.settle()
    f.stop()


@pytest.fixture
def mgr(db, fake):
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    yield m
    m.stop()


def _restarted(db):
    """A manager as a restart of PegaProx builds it: nothing of before in memory."""
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    return m


def test_a_cli_evacuation_shows_after_a_restart(mgr, fake, db):
    assert fake.evacuate_member('incus-2') == []
    fresh = _restarted(db)
    try:
        # MK Dec 2026 - phase 3a: the maintenance step of the core (incus.py REFRESH_STEPS) finds it
        # at the first pass of the fresh manager, before any route asks
        assert 'incus-2' in fresh.nodes_in_maintenance
        assert fresh.refresh_maintenance_status() == {'incus-2'}
        task = fresh.nodes_in_maintenance['incus-2']
        assert isinstance(task, imn.IncusMaintenanceTask) and task.discovered and task.status == 'completed'
        d = fresh.get_maintenance_status('incus-2')
        assert d['discovered'] is True and d['incus_status'] == 'Evacuated' and 'outside PegaProx' in d['note']
        # a node update and the rolling update find it in maintenance
        assert fresh.refresh_maintenance_status() == {'incus-2'}
        assert fresh.nodes_in_maintenance['incus-2'] is task
        # and its exit restores it in Incus
        assert fresh.exit_maintenance_mode('incus-2', who='root', wait=True) is True
        assert fake.members['incus-2']['status'] == 'Online'
        assert fresh.refresh_maintenance_status() == set() and fresh.nodes_in_maintenance == {}
    finally:
        fresh.stop()


def test_an_exit_of_a_cli_evacuated_member_restores_it_without_a_refresh_before(mgr, fake):
    assert fake.evacuate_member('incus-2') == []
    assert mgr.nodes_in_maintenance == {}
    assert mgr.exit_maintenance_mode('incus-2', who='root', wait=True) is True
    assert fake.members['incus-2']['status'] == 'Online'


def test_a_cli_restore_ends_the_maintenance_here(mgr, fake):
    task = mgr.enter_maintenance_mode('incus-2', who='root')
    assert wait_for(lambda: task.status == 'completed'), task.to_dict()
    assert mgr.refresh_maintenance_status() == {'incus-2'}
    assert fake.restore_member('incus-2') == []
    assert mgr.refresh_maintenance_status() == set()
    assert 'incus-2' not in mgr.nodes_in_maintenance


def test_a_member_list_from_before_is_no_news(mgr, fake):
    """The cache still says Online right after the evacuation ended (the loop has not read
    the members since): the maintenance stays. And after an exit the cache still says
    Evacuated: no maintenance is made up of it."""
    task = mgr.enter_maintenance_mode('incus-2', who='root')
    assert wait_for(lambda: task.status == 'completed')
    # what the loop had read before the evacuation
    with mgr._cache_lock:
        for m in mgr._cache['members']:
            if m['name'] == 'incus-2':
                m['status'] = 'Online'
    mgr._step_ok['members'] = task._done_at - 1
    assert 'incus-2' in mgr._mnt_sync() and mgr.nodes_in_maintenance['incus-2'] is task
    assert mgr.exit_maintenance_mode('incus-2', who='root', wait=True) is True
    with mgr._cache_lock:
        for m in mgr._cache['members']:
            if m['name'] == 'incus-2':
                m['status'] = 'Evacuated'
    mgr._step_ok['members'] = mgr._mnt_left()['incus-2'] - 1
    mgr._mnt_sync()
    assert mgr.nodes_in_maintenance == {}


def test_a_maintenance_of_pegaprox_alone_stays_while_incus_says_online(mgr, fake):
    task = mgr.enter_maintenance_mode('incus-2', skip_evacuation=True, who='root')
    assert mgr.refresh_maintenance_status() == {'incus-2'}
    assert mgr.nodes_in_maintenance['incus-2'] is task


def test_a_cli_evacuation_under_way_shows_as_evacuating_and_then_completed(mgr, fake):
    fake.set_member('incus-2', status='Evacuating')
    assert mgr.refresh_maintenance_status() == {'incus-2'}
    task = mgr.nodes_in_maintenance['incus-2']
    assert task.status == 'evacuating' and task.discovered
    # its exit waits for it
    assert mgr.exit_maintenance_mode('incus-2', who='root') is False
    fake.set_member('incus-2', status='Evacuated')
    mgr.refresh_maintenance_status()
    assert task.status == 'completed'


def test_the_refresh_step_does_the_same_when_the_core_lists_it(mgr, fake, monkeypatch):
    """_refresh_maintenance is a refresh step: run by a pass once REFRESH_STEPS has it."""
    steps = tuple(type(mgr).REFRESH_STEPS) + (('maintenance', 8),)
    monkeypatch.setattr(mgr, 'REFRESH_STEPS', steps)
    assert fake.evacuate_member('incus-3') == []
    assert mgr.refresh_cache(force=True)
    assert 'incus-3' in mgr.nodes_in_maintenance and mgr.nodes_in_maintenance['incus-3'].discovered
    assert mgr.get_node_status()['incus-3']['maintenance_mode'] is True


def test_a_member_that_left_the_cluster_takes_its_maintenance_along(mgr, fake):
    task = mgr.enter_maintenance_mode('incus-3', skip_evacuation=True, who='root')
    assert task.status == 'completed'
    with fake.lock:
        fake.members.pop('incus-3')
        for key in [k for k, i in fake.instances.items() if i['location'] == 'incus-3']:
            fake.instances.pop(key)
    mgr.refresh_maintenance_status()
    assert 'incus-3' not in mgr.nodes_in_maintenance


# -- the routes, with the real manager ----------------------------------------------------------

@pytest.fixture
def served(api, seed, db, fake, monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | ENDPOINTS)
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    api.set_manager(CID, m)
    save_config()
    yield api, m
    stop_incus_managers(ppglobals.cluster_managers)


def test_the_node_routes_evacuate_show_and_restore(served, seed, fake):
    api, m = served
    admin = _admin(api, seed)
    url = f'/api/clusters/{CID}/nodes/incus-2/maintenance'
    r = admin.put(url, json={'enable': True, 'mode': 'migrate'})
    assert r.status_code == 200, r.data
    assert r.get_json()['task']['status'] == 'evacuating' and r.get_json()['task']['mode'] == 'migrate'
    task = m.nodes_in_maintenance['incus-2']
    assert wait_for(lambda: task.status == 'completed'), task.to_dict()
    got = admin.get(url).get_json()
    assert got['status'] == 'completed' and got['total_vms'] == 2 and got['migrated_vms'] == 2, got
    progress = admin.get(f'/api/clusters/{CID}/node-progress').get_json()['nodes']
    assert progress['incus-2']['maintenance_mode'] is True
    r = admin.delete(url)
    assert r.status_code == 200, r.data
    assert wait_for(lambda: 'incus-2' not in m.nodes_in_maintenance)
    assert fake.members['incus-2']['status'] == 'Online'
    assert admin.get(url).get_json() == {'maintenance_mode': False}


def test_a_refused_evacuation_is_a_409_with_its_code(served, seed, fake):
    api, m = served
    fake.add_backup('vm1')
    r = _admin(api, seed).put(f'/api/clusters/{CID}/nodes/incus-2/maintenance', json={'enable': True})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_HAS_BACKUPS', r.data
    assert m.nodes_in_maintenance == {}


def test_the_route_shows_a_cli_evacuation(served, seed, fake):
    api, m = served
    assert fake.evacuate_member('incus-3') == []
    got = _admin(api, seed).get(f'/api/clusters/{CID}/nodes/incus-3/maintenance').get_json()
    assert got['status'] == 'completed' and got['discovered'] is True, got
