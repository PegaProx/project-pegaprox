"""Three things a run decided from the wrong evidence.

  * Two plans may hold the same guest of a cluster. Two emergency runs at once each asked
    whether another plan had it failed over, both before either wrote its mark, and both
    started a copy on the target. The guest is claimed for the check and the step now; the
    second run asks after the first one's step and is refused.
  * A test failover that passed over every guest (failed over by another plan) cloned
    nothing, failed nothing, and still marked the test and the plan failed, which also took
    the plan out of the auto-failover. It is a test with nothing to clone now; the plan
    keeps the status it had.
  * The auto-failover lets a replication job whose last run the outage failed through. A
    run that failed after it had deleted the replica (a replacement) passed the same way;
    the replica the start needs has to be on the target for that.

MK Dec 2026
"""
import time
from datetime import datetime

import gevent
import pytest

import pegaprox.background.site_recovery as srw
import pegaprox.background.sr_fence as sr_fence
import pegaprox.globals as ppglobals

from _sr_two_sites import audit, done, job, pair, plan, row


@pytest.fixture
def two(db, monkeypatch):
    a, b, clock = pair(monkeypatch)
    return db, a, b, clock


def test_two_plans_with_the_same_guest_do_not_both_fail_it_over(two, monkeypatch):
    db, a, b, clock = two
    a.add(100, status='stopped')
    plan(db, [(100, 'qemu', 'j100')], plan_id='p1', name='DR one')
    plan(db, [(100, 'qemu', 'j100')], plan_id='p2', name='DR two')
    job(db, 'j100', 100, target_vmid=9100)
    rep = b.replica_of(a, 100, 'j100', at=9100)
    a.go_dark()
    real = sr_fence.set_phase

    def slow(row_id, phase, *x, **k):
        # the step's first write yields, as a sync of the database off the hub does
        if phase == 'failing_over':
            gevent.sleep(0.05)
        return real(row_id, phase, *x, **k)
    monkeypatch.setattr(sr_fence, 'set_phase', slow)
    runs = [gevent.spawn(srw.execute_failover, pid, 'emergency') for pid in ('p1', 'p2')]
    gevent.joinall(runs, timeout=30)
    marks = {pid: row(db, 100, plan_id=pid)['failed_over'] for pid in ('p1', 'p2')}
    assert sorted(marks.values()) == ['', 'emergency'], marks
    lost = 'p2' if marks['p1'] else 'p1'
    ev = done(db, 'emergency', plan_id=lost)
    assert 'failed over already' in ev['details']['100']['error']
    assert rep.status == 'running'


@pytest.fixture
def two_api(api, seed, monkeypatch):
    seed.tenant('tenant_a', clusters=['site_a', 'site_b'])
    a, b, clock = pair(monkeypatch)
    return seed.db, a, b, clock, api.as_user(seed.user('root', role='admin'))


def test_a_test_failover_with_every_guest_passed_over_fails_nothing(two_api):
    """Plan p2 holds guest 100, which plan p1 has failed over: p2's test passes it over (its
    copy on the target is the running guest). Nothing to clone, nothing failed."""
    db, a, b, clock, admin = two_api
    a.add(100, status='stopped')
    plan(db, [(100, 'qemu', 'j100')], plan_id='p1', name='DR one')
    plan(db, [(100, 'qemu', 'j100')], plan_id='p2', name='DR two', status='completed')
    job(db, 'j100', 100, target_vmid=9100)
    b.replica_of(a, 100, 'j100', at=9100)
    srw.execute_failover('p1', 'emergency')
    assert done(db, 'emergency')['status'] == 'completed'
    r = admin.post('/api/site-recovery/plans/p2/test', json={})
    assert r.status_code == 200, r.get_json()
    ev = done(db, 'test', plan_id='p2')
    assert ev['status'] == 'completed', ev['status']
    assert ev['details']['results']['100'].get('skipped') is True
    for _ in range(100):
        if not srw.run_alive('p2'):
            break
        gevent.sleep(0.02)
    after = db.query_one("SELECT status FROM site_recovery_plans WHERE id = 'p2'")['status']
    assert after == 'completed', after


def _stamp(t):
    return datetime.fromtimestamp(t).isoformat()


@pytest.fixture
def heart(two, monkeypatch):
    db, a, b, clock = two
    a.add(100, status='running', onboot=1)
    plan(db, [(100, 'qemu', 'j100')], auto_failover=1, failover_timeout=0)
    job(db, 'j100', 100, target_vmid=9100)
    rep = b.replica_of(a, 100, 'j100', at=9100)
    for cid in [c for c in list(ppglobals.cluster_managers) if c not in ('site_a', 'site_b')]:
        monkeypatch.delitem(ppglobals.cluster_managers, cid)
    monkeypatch.setattr(srw, '_cooldowns', {})
    monkeypatch.setattr(srw, '_last_fail_times', {})
    now = time.time()
    db.execute("UPDATE cross_cluster_replications SET schedule = '*/5 * * * *', last_status = 'error', "
               "last_error = 'Cluster not connected', last_run = ?, last_ok_at = ? WHERE id = 'j100'",
               (_stamp(now - 30), _stamp(now - 200)))
    a.go_dark()
    srw._last_fail_times['p1'] = now - 60
    return db, a, b, clock, rep


def test_a_run_the_outage_failed_after_it_took_the_replica_away_holds_the_failover(heart):
    db, a, b, clock, rep = heart
    del b.guests[9100]
    srw._heartbeat_check()
    assert db.query("SELECT * FROM site_recovery_events WHERE event_type = 'emergency'") == []
    said = audit(db, 'site_recovery.auto_failover_blocked')
    assert said and 'not on the target' in said[-1], said
    assert row(db, 100)['failed_over'] == '' and row(db, 100)['fence_state'] == ''


def test_a_run_the_outage_failed_with_the_replica_in_place_still_fails_over(heart):
    db, a, b, clock, rep = heart
    srw._heartbeat_check()
    assert done(db, 'emergency')['status'] == 'completed' and rep.status == 'running'


def test_a_transfer_that_could_not_be_cut_off_starts_no_replica(two):
    """An emergency failover cuts off a replication transfer into the replica it starts. A
    cut-off that raised answered as one that went, and the replica started after the short
    wait while the writer might still be at work on its disks. It starts nothing now, says
    why, and the copy at the source counts again."""
    from pegaprox.background import cross_cluster_replication as xcr
    db, a, b, clock = two
    a.add(100, status='stopped')
    plan(db, [(100, 'qemu', 'j100')])
    job(db, 'j100', 100, target_vmid=9100)
    rep = b.replica_of(a, 100, 'j100', at=9100)
    a.lose_quorum()
    a.go_dark()
    assert xcr._claim_job('j100')

    def broken():
        raise OSError('the source session would not close')
    xcr.on_abort('j100', broken)
    try:
        srw.execute_failover('p1', 'emergency')
        ev = done(db, 'emergency')
    finally:
        xcr._release_job('j100')
    assert ev['status'] == 'failed' and 'could not be cut off' in ev['details']['100']['error']
    assert rep.status != 'running' and row(db, 100)['failed_over'] == ''
