"""An emergency failover fences the source copy first where it can, and makes the copy it
starts the authoritative one (#806).

A source cluster that answers and holds the guest stopped is the case where a node died and
PVE HA is about to bring the guest back there: the copy is fenced before the target starts.
A source that cannot be fenced while it has quorum refuses the guest; one without quorum
cannot start anything either, so the loop takes over. The copy started on the target stops
looking like a replica (no job tag, pegaprox-sr-active, the source's onboot) and the job's
incremental base moves off the job. A start that fails takes all of that back.
MK Dec 2026
"""
import pytest

import pegaprox.background.site_recovery as srw
import pegaprox.background.sr_fence as sr_fence

from _sr_two_sites import Reply, done, job, pair, plan, row


@pytest.fixture
def two(db, monkeypatch):
    a, b, clock = pair(monkeypatch)
    return db, a, b, clock


def _guest(db, a, b, status='stopped', ha_=None, node='n1'):
    """Guest 100 at home (stopped: onboot brings it back at the next boot; an HA resource in
    state `ha_`), its replica as 9100 on the DR site."""
    g = a.add(100, status=status, node=node)
    if ha_:
        a.add_ha(100, state=ha_)
    plan(db, [(100, 'qemu', 'j100')])
    job(db, 'j100', 100, target_vmid=9100, onboot=1, last_snapshot='xcincr-j100-1')
    rep = b.replica_of(a, 100, 'j100', at=9100)
    return g, rep


def _first(log, site, method, suffix):
    return next(i for i, (s, m, p, _d) in enumerate(log) if s == site and m == method and p.endswith(suffix))


def test_a_reachable_source_with_the_guest_stopped_is_fenced_before_the_target_starts(two):
    db, a, b, clock = two
    g, rep = _guest(db, a, b)
    srw.execute_failover('p1', 'emergency')
    ev = done(db, 'emergency')
    assert ev['status'] == 'completed', ev
    log = clock.log
    start = _first(log, 'site_b', 'POST', '/qemu/9100/status/start')
    fence = [i for i, (s, *_rest) in enumerate(log) if s == 'site_a']
    assert fence and max(fence) < start, 'the target started before the source copy was fenced'
    assert g.config['onboot'] == 0 and g.link_up() == [] and sr_fence.TAG_FENCED in g.tags
    r = row(db, 100)
    assert (r['failed_over'], r['failed_over_vmid'], r['fence_state'], r['sr_phase']) == \
           ('emergency', 9100, 'fenced', '')
    assert rep.status == 'running'


def test_the_copy_it_starts_stops_looking_like_a_replica(two):
    db, a, b, clock = two
    g, rep = _guest(db, a, b)
    srw.execute_failover('p1', 'emergency')
    done(db, 'emergency')
    assert rep.tags == [sr_fence.TAG_ACTIVE]
    # the source's onboot, which the job recorded; the replica was kept at 0
    assert rep.config['onboot'] == 1
    j = db.query_one("SELECT last_snapshot FROM cross_cluster_replications WHERE id = 'j100'")
    assert j['last_snapshot'] == ''
    assert row(db, 100)['failback_base'] == 'xcincr-j100-1'


def test_a_node_that_died_with_the_guest_gets_ha_off_and_the_failover_goes_on(two):
    """The guest's node is down, the cluster is fine: HA is disabled cluster-wide before the
    start, the rest waits for the node. When it comes back nothing starts the copy, and the
    loop finishes the fence."""
    db, a, b, clock = two
    g, rep = _guest(db, a, b, node='n2', ha_='started')
    a.node_down('n2')
    srw.execute_failover('p1', 'emergency')
    assert done(db, 'emergency')['status'] == 'completed'
    assert a.ha['vm:100']['state'] == 'disabled' and rep.status == 'running'
    r = row(db, 100)
    assert r['fence_state'] == 'failed' and 'node n2 is offline' in r['fence_note']
    a.node_up('n2')
    assert g.status == 'stopped', 'PVE brought the copy back beside the one on the target'
    sr_fence.tick()
    assert row(db, 100)['fence_state'] == 'fenced' and g.config['onboot'] == 0


def test_a_quorate_source_that_refuses_the_fence_refuses_the_guest_and_takes_the_fence_back(two):
    db, a, b, clock = two
    # an HA resource an admin stopped through HA: the CRM keeps it stopped
    g, rep = _guest(db, a, b, ha_='stopped')
    before = dict(g.config)
    a.refuse[('PUT', '/cluster/ha/resources/vm:100')] = (500, 'permission denied')
    srw.execute_failover('p1', 'emergency')
    ev = done(db, 'emergency')
    assert ev['status'] == 'failed'
    assert 'could not be fenced' in ev['details']['100']['error'] and 'planned failover' in ev['details']['100']['error']
    assert rep.status == 'stopped' and not [w for w in b.writes if w[1].endswith('/status/start')]
    r = row(db, 100)
    assert (r['failed_over'], r['fence_state'], r['sr_phase']) == ('', 'release', '')
    # the network cut that did go through is undone by the loop
    sr_fence.tick()
    assert g.config == before and row(db, 100)['fence_state'] == ''


def test_a_source_without_quorum_is_left_to_the_loop(two):
    db, a, b, clock = two
    g, rep = _guest(db, a, b, status='stopped')
    a.lose_quorum()
    srw.execute_failover('p1', 'emergency')
    assert done(db, 'emergency')['status'] == 'completed'
    assert a.writes == [] and rep.status == 'running'
    assert row(db, 100)['fence_state'] == 'owed'


def test_an_unreachable_source_is_owed_its_fence(two):
    db, a, b, clock = two
    g, rep = _guest(db, a, b)
    a.go_dark()
    srw.execute_failover('p1', 'emergency')
    assert done(db, 'emergency')['status'] == 'completed'
    r = row(db, 100)
    assert (r['failed_over'], r['fence_state']) == ('emergency', 'owed')
    a.come_back()
    sr_fence.tick()
    assert row(db, 100)['fence_state'] == 'fenced'


def test_a_start_that_fails_takes_the_mark_the_target_and_the_fence_back(two):
    db, a, b, clock = two
    g, rep = _guest(db, a, b)
    b.refuse[('POST', '/qemu/9100/status/start')] = (500, 'no space left')
    srw.execute_failover('p1', 'emergency')
    ev = done(db, 'emergency')
    assert ev['status'] == 'failed'
    r = row(db, 100)
    assert (r['failed_over'], r['fence_state'], r['sr_phase'], r['failback_base']) == ('', 'release', '', '')
    # the replica is the job's replica again, and its base is back: it never ran
    assert set(rep.tags) == {'pegaprox-replica', 'xcrepl-job-j100'} and rep.config['onboot'] == 0
    j = db.query_one("SELECT last_snapshot FROM cross_cluster_replications WHERE id = 'j100'")
    assert j['last_snapshot'] == 'xcincr-j100-1'
    sr_fence.tick()
    assert g.config['onboot'] == 1 and g.link_up() == ['net0']


def test_a_guest_another_plan_failed_over_is_refused(two):
    db, a, b, clock = two
    g, rep = _guest(db, a, b)
    plan(db, [(100, 'qemu', '')], plan_id='p2', name='Other plan')
    db.execute("UPDATE site_recovery_vms SET failed_over = 'emergency', fence_state = 'fenced' "
               "WHERE plan_id = 'p2'")
    srw.execute_failover('p1', 'emergency')
    ev = done(db, 'emergency')
    assert "recovery plan 'Other plan' has this guest failed over already" in ev['details']['100']['error']
    assert a.writes == [] and b.writes == []


def test_a_copy_still_being_released_is_refused(two):
    db, a, b, clock = two
    _guest(db, a, b)
    db.execute("UPDATE site_recovery_vms SET fence_state = 'release' WHERE vmid = 100")
    srw.execute_failover('p1', 'emergency')
    assert 'being undone' in done(db, 'emergency')['details']['100']['error']
    assert b.writes == []


def test_a_planned_failover_takes_the_ha_resource_off_first_and_records_it(two):
    db, a, b, clock = two
    g = a.add(100, status='running')
    a.add_ha(100, group='prod')
    plan(db, [(100, 'qemu', '')])
    srw.execute_failover('p1', 'planned')
    assert done(db, 'planned')['status'] == 'completed'
    assert 'vm:100' not in a.ha and 100 in b.guests and 100 not in a.guests
    assert sr_fence.TAG_ACTIVE in b.guests[100].tags
    r = row(db, 100)
    assert (r['failed_over'], r['fence_state'], r['sr_phase']) == ('planned', 'gone', '')
    assert '"group": "prod"' in r['source_restore']


def test_a_planned_failover_that_fails_puts_the_ha_resource_back(two, monkeypatch):
    db, a, b, clock = two
    a.add(100, status='running')
    a.add_ha(100, group='prod')
    plan(db, [(100, 'qemu', '')])
    monkeypatch.setattr(a, 'migrate_to', lambda *x, **k: (None, 'tunnel broke'))
    srw.execute_failover('p1', 'planned')
    assert done(db, 'planned')['status'] == 'failed'
    assert a.ha['vm:100']['group'] == 'prod' and a.ha['vm:100']['state'] == 'started'
    r = row(db, 100)
    assert (r['failed_over'], r['sr_phase'], r['source_restore']) == ('', '', '')
