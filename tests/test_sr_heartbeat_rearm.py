"""Auto-failover stays armed after a run that went through, not after one that failed (#806).

A run ends with the plan 'completed' or 'failed', and the heartbeat only looked at 'ready'
plans: after the first failover, partial or not, and after a failback the guests at the
source had no auto-failover any more and nothing said so. A completed plan is armed again; a
failed one waits until an admin re-arms it (POST .../rearm). A guest another plan failed
over is not weighed.
MK Dec 2026
"""
from test_sr_per_guest_failover import SRC, TGT, _job, _mgr, _plan, heartbeat  # noqa: F401 (fixture)
from test_sr_per_guest_failover import _beat


def _armed(db, status, **kw):
    _plan(db, guests=((100, 'web01'), (101, 'db01')), links={100: 'j100', 101: 'j101'}, auto_failover=1,
          failover_timeout=0, status=status, **kw)
    _job(db, 'j100', 100)
    _job(db, 'j101', 101)
    db.execute("UPDATE cross_cluster_replications SET last_status = 'ok'")


def test_a_plan_whose_last_run_went_through_is_armed_again(db, heartbeat):
    _armed(db, 'completed')
    _beat()
    assert heartbeat == [('p1', 'emergency')]
    assert db.query_one("SELECT status FROM site_recovery_plans WHERE id = 'p1'")['status'] == 'running'


def test_a_plan_whose_last_run_failed_waits_for_an_admin(db, heartbeat):
    _armed(db, 'failed')
    _beat(3)
    assert heartbeat == []


def test_rearm_arms_a_failed_plan_and_nothing_else(api, seed, heartbeat):
    seed.tenant('tenant_a', clusters=[SRC, TGT])
    _armed(seed.db, 'failed')
    api.set_manager(SRC, _mgr(SRC, connected=False))
    api.set_manager(TGT, _mgr(TGT))
    c = api.as_user(seed.user('root', role='admin'))
    r = c.post('/api/site-recovery/plans/p1/rearm')
    assert r.status_code == 200 and r.get_json()['status'] == 'ready'
    assert c.post('/api/site-recovery/plans/p1/rearm').status_code == 409
    viewer = api.as_user(seed.user('v', role='viewer', tenant_id='tenant_a'))
    seed.db.execute("UPDATE site_recovery_plans SET status = 'failed'")
    assert viewer.post('/api/site-recovery/plans/p1/rearm').status_code == 403
    assert c.post('/api/site-recovery/plans/p1/rearm').status_code == 200
    _beat()
    assert heartbeat == [('p1', 'emergency')]


def test_a_guest_another_plan_failed_over_is_not_weighed(db, heartbeat):
    _armed(db, 'ready')
    db.execute("UPDATE cross_cluster_replications SET last_status = 'error' WHERE id = 'j101'")
    _beat()
    assert heartbeat == [], 'an unhealthy replication of 101 must block the plan'
    _plan(db, plan_id='p2', guests=((101, 'db01'),), moved=(101,))
    import pegaprox.background.site_recovery as srw
    srw._cooldowns.clear()
    _beat()
    assert heartbeat == [('p1', 'emergency')]
