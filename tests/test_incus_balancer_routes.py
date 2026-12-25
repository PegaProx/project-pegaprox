"""The balancer routes with a real Incus manager behind them (api/clusters.py, history.py):
Balance Now says first why an Incus cluster is not balanced (Incus balances it itself) and
starts the check otherwise, which in a dry run writes its proposal into the history the
balance history route reads; the members and VMs excluded from balancing are rows of our
own database the balancer honours; the edit of the cluster takes the balancer settings of
an Incus cluster, checked, and leaves out what an Incus balancer does not do. A Proxmox VE
cluster goes through each of these as before.

MK Dec 2026 (#542)
"""
import pytest

import pegaprox.globals as ppglobals
from _incus_balance_env import lab, loaded, writes
from _incus_env import stop_incus_managers, wait_for
from pegaprox.core import incus_routes
from pegaprox.core.config import save_config
from pegaprox.core.db import get_db
from pegaprox.core.manager import PegaProxManager
from pegaprox.models.tasks import PegaProxConfig
from test_ha_api import _admin

CID = 'inc0bal2'
ENDPOINTS = {'clusters.trigger_balance_now', 'clusters.get_excluded_nodes', 'clusters.set_excluded_nodes',
             'clusters.add_excluded_node', 'clusters.remove_excluded_node', 'clusters.get_excluded_vms',
             'clusters.add_excluded_vm', 'clusters.remove_excluded_vm', 'history.get_balance_history',
             'clusters.get_migration_log'}


@pytest.fixture
def served(api, seed, db, monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | ENDPOINTS)
    fake, mgr, clock = lab(db, CID, dry_run=True)
    api.set_manager(CID, mgr)
    save_config()
    yield api, fake, mgr, clock
    stop_incus_managers(ppglobals.cluster_managers)
    fake.settle()
    fake.stop()


def test_balance_now_runs_a_dry_run_whose_proposal_the_history_shows(served, seed):
    api, fake, mgr, clock = served
    ids = loaded(fake, mgr, clock)
    fake.clear_calls()
    admin = _admin(api, seed)
    r = admin.post(f'/api/clusters/{CID}/balance-now')
    assert r.status_code == 200, r.data
    assert wait_for(lambda: get_db().list_balancer_moves(CID, limit=5))
    body = admin.get(f'/api/clusters/{CID}/balance-history').get_json()
    [row] = body['entries']
    assert (row['vmid'], row['status'], row['target_node']) == (ids['vm1'], 'dry_run', 'incus-3'), row
    log = admin.get(f'/api/clusters/{CID}/migrations').get_json()
    assert log[-1]['vmid'] == ids['vm1'] and log[-1]['dry_run'] is True
    assert writes(fake) == []


def test_balance_now_says_that_incus_balances_itself_and_starts_nothing(served, seed, monkeypatch):
    api, fake, mgr, _clock = served
    started = []
    monkeypatch.setattr(mgr, 'run_balance_check', lambda force=False: started.append(force))
    fake.server_config['cluster.rebalance.interval'] = '10'
    mgr._ha_forget()
    admin = _admin(api, seed)
    r = admin.post(f'/api/clusters/{CID}/balance-now')
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_SELF_BALANCING', r.data
    fake.server_config.pop('cluster.rebalance.interval')
    mgr._ha_forget()
    r = admin.post(f'/api/clusters/{CID}/balance-now')
    assert r.status_code == 200, r.data
    assert wait_for(lambda: started == [True])
    # a confined caller is refused before anything is asked, as on Proxmox VE
    fake.clear_calls()
    looker = api.as_user(seed.user('bob', role='user', permissions=['cluster.config']))
    seed.vm_acl(CID, 102, ['bob'])
    from pegaprox.utils.rbac import invalidate_vm_acls_cache
    invalidate_vm_acls_cache()
    assert looker.post(f'/api/clusters/{CID}/balance-now').status_code == 403
    assert fake.calls == []


def test_balance_now_on_a_proxmox_cluster_asks_nothing_new(api, seed):
    pve = api.make_fake_manager('pvelab1')
    pve.is_connected = True
    ran = []
    pve.run_balance_check = lambda force=False: ran.append(force)
    api.set_manager('pvelab1', pve)
    r = _admin(api, seed).post('/api/clusters/pvelab1/balance-now')
    assert r.status_code == 200 and r.get_json() == {'message': 'Balance check started'}
    assert wait_for(lambda: ran == [True])
    assert not pve.balance_refusal.called


def test_the_excluded_members_and_vms_are_kept_and_honoured(served, seed):
    api, fake, mgr, clock = served
    ids = loaded(fake, mgr, clock)
    admin = _admin(api, seed)
    base = f'/api/clusters/{CID}'
    r = admin.put(f'{base}/excluded-nodes', json={'excluded_nodes': ['incus-3']})
    assert r.status_code == 200 and mgr.config.excluded_nodes == ['incus-3'], r.data
    assert admin.post(f'{base}/excluded-nodes/incus-1').get_json()['excluded_nodes'] == ['incus-3', 'incus-1']
    assert admin.delete(f'{base}/excluded-nodes/incus-1').get_json()['excluded_nodes'] == ['incus-3']
    assert admin.get(f'{base}/excluded-nodes').get_json()['excluded_nodes'] == ['incus-3']
    r = admin.post(f"{base}/excluded-vms/{ids['vm1']}", json={'reason': 'licensed to incus-2'})
    assert r.status_code == 200, r.data
    rows = admin.get(f'{base}/excluded-vms').get_json()['excluded_vms']
    assert [(x['vmid'], x['name'], x['reason']) for x in rows] == [(ids['vm1'], 'vm1', 'licensed to incus-2')]
    got = mgr.run_balance_check(force=True)
    assert got['proposal']['vmid'] == ids['vm2'] and got['proposal']['target'] == 'incus-1', got
    assert admin.delete(f"{base}/excluded-vms/{ids['vm1']}").status_code == 200
    assert admin.get(f'{base}/excluded-vms').get_json()['excluded_vms'] == []
    # the guest is checked as on Proxmox VE: vm.config on it
    viewer = api.as_user(seed.user('looker', role='viewer', permissions=['cluster.config']))
    assert viewer.post(f"{base}/excluded-vms/{ids['vm1']}", json={}).status_code == 403


# -- the edit of the cluster ---------------------------------------------------------------------

def test_the_edit_takes_the_balancer_settings_of_an_incus_cluster(served, seed, db):
    api, _fake, mgr, _clock = served
    assert mgr.config.dry_run is True
    admin = _admin(api, seed)
    r = admin.patch(f'/api/clusters/{CID}/config', json={
        'auto_migrate': True, 'dry_run': False, 'enabled': True, 'migration_threshold': 25,
        'migration_tolerance': 5, 'migration_cooldown': 1800, 'excluded_nodes': ['incus-3'],
        'balance_containers': True, 'balance_local_disks': True, 'predictive_balancing': True})
    body = r.get_json()
    assert r.status_code == 200, r.data
    assert body['updated_fields'] == ['auto_migrate', 'dry_run', 'enabled', 'excluded_nodes', 'migration_cooldown',
                                      'migration_threshold', 'migration_tolerance']
    c = mgr.config
    assert (c.auto_migrate, c.dry_run, c.migration_threshold, c.migration_tolerance, c.migration_cooldown,
            c.excluded_nodes) == (True, False, 25, 5, 1800, ['incus-3'])
    # containers are never balanced (D12), a local disk of a stateful VM goes along anyway, and
    # there is no forecast on Incus
    assert c.balance_containers is False and c.balance_local_disks is False and c.predictive_balancing is False
    row = db.get_cluster(CID)
    assert (bool(row['auto_migrate']), bool(row['dry_run']), row['migration_threshold']) == (True, False, 25)


@pytest.mark.parametrize('bad', [{'auto_migrate': 'true'}, {'dry_run': 0}, {'enabled': None},
                                 {'migration_threshold': 0},
                                 {'migration_threshold': 101}, {'migration_threshold': True},
                                 {'migration_tolerance': -1}, {'migration_tolerance': '5'},
                                 {'migration_cooldown': 5}, {'excluded_nodes': 'incus-3'},
                                 {'excluded_nodes': ['x' * 300]}])
def test_a_bad_balancer_setting_is_refused_before_any_is_set(served, seed, bad):
    api, _fake, mgr, _clock = served
    before = (mgr.config.auto_migrate, mgr.config.dry_run, mgr.config.migration_threshold, mgr.config.name)
    r = _admin(api, seed).put(f'/api/clusters/{CID}', json=dict({'name': 'renamed', 'auto_migrate': True}, **bad))
    assert r.status_code == 400, (bad, r.data)
    assert (mgr.config.auto_migrate, mgr.config.dry_run, mgr.config.migration_threshold, mgr.config.name) == before


@pytest.fixture
def pve(api, seed):
    seed.db.save_cluster('pvelab1', {'name': 'pve-lab', 'host': '10.0.0.1', 'user': 'root@pam', 'pass': 'pw'})
    m = PegaProxManager('pvelab1', PegaProxConfig(seed.db.get_cluster('pvelab1')))
    api.set_manager('pvelab1', m)
    return m


def test_the_edit_of_a_proxmox_cluster_is_as_before(api, seed, pve):
    """The checks above are the Incus edit's: Proxmox VE takes what it took."""
    r = _admin(api, seed).patch('/api/clusters/pvelab1/config', json={
        'balance_containers': True, 'migration_threshold': 150, 'predictive_balancing': True})
    assert r.status_code == 200, r.data
    assert (pve.config.balance_containers, pve.config.migration_threshold, pve.config.predictive_balancing) == \
        (True, 150, True)
