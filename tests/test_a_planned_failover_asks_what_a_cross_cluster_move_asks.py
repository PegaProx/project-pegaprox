"""A planned failover and a failback ask a confined caller what moving a guest asks.

Both runs migrate each guest of the plan to the other cluster with delete=1, a move and a
removal where the guest was. The per-guest gate of the Site Recovery routes
(_authz_plan_vms) asked a caller held by VM-ACL rows or a pool grant for vm.start alone,
the question of an emergency failover. A row with vm.view and vm.start on the source
was enough to have every guest of a plan moved to the target and deleted at home, while
POST /api/cross-cluster-migrate and the delete route refused the same caller: they ask
for vm.migrate and vm.delete. The two routes ask for both now, on every guest of the plan.

Unchanged: the emergency failover and the test failover (vm.start), and a caller who is
confined on neither cluster (site_recovery.failover alone).
"""
import pytest

import pegaprox.api.site_recovery as srapi

from test_sr_per_guest_failover import SRC, TGT, GUESTS, site, _done, _state  # noqa: F401 (site is a fixture)

START = ['vm.view', 'vm.start']
ROLE = ['site_recovery.failover', 'vm.migrate', 'vm.delete']


def _confined(site, name, perms, cluster=SRC):
    """A user of tenant_a whose role lacks nothing and who holds a VM-ACL row on each guest
    of the plan that allows `perms` and no more: the rows decide."""
    user = site.user(name, role='user', tenant_id='tenant_a', permissions=ROLE)
    for vmid, _name in GUESTS:
        site.vm_acl(cluster, vmid, [name], inherit_role=False, permissions=perms)
    return user


@pytest.fixture
def spawned(monkeypatch):
    """The runs the routes would have started, recorded in place of the worker."""
    runs = []
    monkeypatch.setattr(srapi, '_safe_spawn_failover', lambda func, *a: runs.append((func.__name__,) + a))
    return runs


def _status(site):
    return site.db.query_one("SELECT status FROM site_recovery_plans WHERE id = 'p1'")['status']


def test_start_alone_does_not_move_the_guests_away(api, site, spawned):
    before = _state(site.db)
    carol = _confined(site, 'carol', START)

    r = api.as_user(carol).post('/api/site-recovery/plans/p1/failover')

    assert r.status_code == 403, r.get_data(as_text=True)
    assert 'vm.migrate' in r.get_json()['error']
    assert spawned == [] and site.did.migrated == []
    assert _state(site.db) == before and _status(site) == 'ready'


def test_migrate_without_delete_does_not_remove_the_guest_at_home(api, site, spawned):
    dave = _confined(site, 'dave', START + ['vm.migrate'])

    r = api.as_user(dave).post('/api/site-recovery/plans/p1/failover')

    assert r.status_code == 403, r.get_data(as_text=True)
    assert 'vm.delete' in r.get_json()['error']
    assert spawned == []


def test_a_default_row_does_not_remove_the_guest_at_home(api, site, spawned):
    """A row that inherits the role gives vm.migrate at most; vm.delete is not among what
    it can give (ACL_INHERITED_VM_PERMISSIONS)."""
    ivan = site.user('ivan', role='user', tenant_id='tenant_a', permissions=ROLE)
    for vmid, _name in GUESTS:
        site.vm_acl(SRC, vmid, ['ivan'], inherit_role=True)

    r = api.as_user(ivan).post('/api/site-recovery/plans/p1/failover')

    assert r.status_code == 403, r.get_data(as_text=True)
    assert 'vm.delete' in r.get_json()['error']
    assert spawned == []


def test_one_guest_short_refuses_the_whole_plan(api, site, spawned):
    erin = _confined(site, 'erin', START + ['vm.migrate', 'vm.delete'])
    # the last guest of the plan stops at starting
    site.vm_acl(SRC, 102, ['erin'], inherit_role=False, permissions=START)

    r = api.as_user(erin).post('/api/site-recovery/plans/p1/failover')

    assert r.status_code == 403, r.get_data(as_text=True)
    assert spawned == []


def test_a_failback_asks_the_same_of_the_guests_where_they_are(api, site, spawned):
    """After a failover the guests are on the target, and the failback moves them off it."""
    site.db.execute("UPDATE site_recovery_vms SET failed_over = 'planned'")
    gina = _confined(site, 'gina', START, cluster=TGT)

    r = api.as_user(gina).post('/api/site-recovery/plans/p1/failback', json={'vmids': [100]})

    assert r.status_code == 403, r.get_data(as_text=True)
    assert 'vm.migrate' in r.get_json()['error']
    assert spawned == [] and site.did.migrated == []


def test_who_may_migrate_and_delete_each_guest_moves_them(api, site):
    frank = _confined(site, 'frank', START + ['vm.migrate', 'vm.delete'])

    r = api.as_user(frank).post('/api/site-recovery/plans/p1/failover')

    assert r.status_code == 200, r.get_data(as_text=True)
    _done(site.db, 'planned')
    assert sorted(site.did.migrated) == [(SRC, vmid) for vmid, _name in GUESTS]


def test_an_emergency_failover_still_takes_start(api, site):
    """It starts the replica; no guest is migrated or deleted."""
    carol = _confined(site, 'carol', START)

    r = api.as_user(carol).post('/api/site-recovery/plans/p1/emergency', json={'vmids': [100]})

    assert r.status_code == 200, r.get_data(as_text=True)
    _done(site.db, 'emergency')
    assert site.did.started == [100] and site.did.migrated == []


def test_a_test_failover_still_takes_start(api, site, spawned):
    carol = _confined(site, 'carol', START)

    r = api.as_user(carol).post('/api/site-recovery/plans/p1/test')

    assert r.status_code == 200, r.get_data(as_text=True)
    assert [run[0] for run in spawned] == ['execute_test_failover']


def test_an_unconfined_operator_is_asked_nothing_more(api, site, spawned):
    """A custom role with site_recovery.failover and neither a VM-ACL row nor a pool grant."""
    oscar = site.user('oscar', role='viewer', tenant_id='tenant_a', permissions=['site_recovery.failover'])

    r = api.as_user(oscar).post('/api/site-recovery/plans/p1/failover')

    assert r.status_code == 200, r.get_data(as_text=True)
    assert [run[0] for run in spawned] == ['execute_failover']
