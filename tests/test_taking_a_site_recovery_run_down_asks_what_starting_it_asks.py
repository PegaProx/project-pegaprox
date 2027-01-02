"""Cleaning up a site recovery test, or cancelling a run, asks what starting one asks.

The four routes that start a run ask a confined caller for vm.start on every guest of the
plan and refuse one confined on the target (_authz_plan_vms with starts_vms). The test
cleanup, which stops and deletes the clones on the target, and the cancel, which stops a
run another operator started, asked only vm.view: a pool grant that could only read the
plan's guests took a running test down.

MK Jan 2027
"""
import pytest

import pegaprox.api.site_recovery as srapi
from test_sr_per_guest_failover import GUESTS, SRC, TGT, _pool_membership, site  # noqa: F401

ROUTES = ('test/cleanup', 'cancel')


@pytest.fixture
def spawned(monkeypatch):
    runs = []
    monkeypatch.setattr(srapi, '_safe_spawn_failover', lambda func, *a: runs.append(func.__name__))
    return runs


@pytest.fixture
def stops(monkeypatch):
    asked = []
    import pegaprox.background.site_recovery as srw
    monkeypatch.setattr(srw, 'ask_to_stop', lambda plan_id: asked.append(plan_id) or False)
    return asked


def _pooled(site, name, perms):
    u = site.user(name, role='viewer', tenant_id='tenant_a', permissions=['site_recovery.failover'])
    site.pool(SRC, 'pool_1', name, perms)
    _pool_membership(SRC, {vmid: 'pool_1' for vmid, _ in GUESTS})
    _pool_membership(TGT, {})
    return u


def _status(site):
    return site.db.query_one("SELECT status FROM site_recovery_plans WHERE id = 'p1'")['status']


@pytest.mark.parametrize('route', ROUTES)
@pytest.mark.parametrize('status', ['testing', 'running'])
def test_a_read_only_grant_on_the_plans_guests_takes_no_run_down(api, site, spawned, stops, route, status):
    site.db.execute("UPDATE site_recovery_plans SET status = ? WHERE id = 'p1'", (status,))
    carol = api.as_user(_pooled(site, 'carol', ['pool.view', 'vm.view']))
    # she sees the plan, and may not start its test
    assert carol.get('/api/site-recovery/plans/p1').status_code == 200
    assert carol.post('/api/site-recovery/plans/p1/test').status_code == 403
    r = carol.post(f'/api/site-recovery/plans/p1/{route}')
    assert r.status_code == 403, r.get_data(as_text=True)
    assert spawned == [] and stops == []
    assert _status(site) == status


@pytest.mark.parametrize('route', ROUTES)
def test_the_same_grant_with_vm_start_still_does(api, site, spawned, stops, route):
    site.db.execute("UPDATE site_recovery_plans SET status = 'testing' WHERE id = 'p1'")
    dave = api.as_user(_pooled(site, 'dave', ['pool.view', 'vm.view', 'vm.start']))
    r = dave.post(f'/api/site-recovery/plans/p1/{route}')
    assert r.status_code == 200, r.get_data(as_text=True)
    if route == 'test/cleanup':
        assert spawned == ['cleanup_test']
    else:
        assert stops == ['p1'] and _status(site) == 'ready'


@pytest.mark.parametrize('route', ROUTES)
def test_a_caller_confined_on_the_target_takes_no_run_down(api, site, spawned, stops, route):
    """vm.start at the source, and a pool grant on the target: confined there."""
    site.db.execute("UPDATE site_recovery_plans SET status = 'testing' WHERE id = 'p1'")
    erin = _pooled(site, 'erin', ['pool.view', 'vm.view', 'vm.start'])
    site.pool(TGT, 'pool_9', 'erin', ['pool.view', 'vm.view'])
    _pool_membership(TGT, {900: 'pool_9'})
    r = api.as_user(erin).post(f'/api/site-recovery/plans/p1/{route}')
    assert r.status_code == 403, r.get_data(as_text=True)
    assert spawned == [] and stops == []
