"""What an emergency failover takes back, and what it never may (#806).

- A start that answers an error is no proof that nothing started: a read timeout or a lost
  connection after PVE forked the start answers the same. PVE decides: a copy that runs
  counts, one that ran or whose start cannot be read keeps the mark (the copy at the source
  stays held), only one PVE says never started is taken back.
- An undo of a failover goes by what PegaProx saw (target_started), and for the rest by a
  task list read from well before the mark: a node clock a few seconds behind PegaProx's
  filed the start after the mark as one from before it.
- A replication run of the guest's job under way at the failover is stopped: its transfer
  into the replica is cut off, and every later step that writes to the replica asks again
  whether the guest was failed over meanwhile, with the plan rows claimed for the step.
- A release still pending is taken over when the source does not answer (its copy still
  carries the fence), and a guest that is the copy another plan failed over is not moved
  by a plan of its own cluster.
MK Dec 2026
"""
import inspect

import pytest

import pegaprox.background.site_recovery as srw
import pegaprox.background.sr_fence as sr_fence
from pegaprox.background import cross_cluster_replication as xcr

from _sr_two_sites import audit, done, job, pair, plan, row


@pytest.fixture
def two(db, monkeypatch):
    a, b, clock = pair(monkeypatch)
    return db, a, b, clock


@pytest.fixture
def two_api(api, seed, monkeypatch):
    seed.tenant('tenant_a', clusters=['site_a', 'site_b'])
    a, b, clock = pair(monkeypatch)
    admin = api.as_user(seed.user('root', role='admin'))
    return seed.db, a, b, clock, admin


def _guest(db, a, b, status='stopped', base='xcincr-j100-1'):
    g = a.add(100, status=status, onboot=1)
    plan(db, [(100, 'qemu', 'j100')])
    job(db, 'j100', 100, target_vmid=9100, onboot=1, last_snapshot=base, mode='incremental')
    rep = b.replica_of(a, 100, 'j100', at=9100)
    return g, rep


def _job(db):
    return dict(db.query_one("SELECT * FROM cross_cluster_replications WHERE id = 'j100'"))


def _start_answers(monkeypatch, b, error, then=None):
    """The start reaches PVE, and PegaProx gets an error back all the same."""
    real = b.vm_action

    def answered(node, vmid, vm_type, action, force=False):
        real(node, vmid, vm_type, action, force)
        if then:
            then(b.guests[int(vmid)])
        return {'success': False, 'error': error}
    monkeypatch.setattr(b, 'vm_action', answered)


TIMEOUT = "HTTPSConnectionPool(host='site_b', port=8006): Read timed out."


# --- the start that answered an error -----------------------------------------------------------

def test_a_start_that_answered_an_error_but_runs_counts(two, monkeypatch):
    db, a, b, clock = two
    g, rep = _guest(db, a, b)
    _start_answers(monkeypatch, b, TIMEOUT)
    srw.execute_failover('p1', 'emergency')
    assert done(db, 'emergency')['status'] == 'completed'
    r = row(db, 100)
    assert (r['failed_over'], r['fence_state'], r['target_started'], r['failback_base']) == \
        ('emergency', 'fenced', 1, 'xcincr-j100-1')
    assert rep.status == 'running' and rep.tags == [sr_fence.TAG_ACTIVE]
    assert _job(db)['last_snapshot'] == '' and srw.replication_held_by(_job(db)) == 'DR plan'
    assert sr_fence.start_refusals('site_a', [100])[100][0] == 'SR_NOT_AUTHORITATIVE'
    assert audit(db, 'site_recovery.start_answered_error')
    # the next boot of the home node leaves the stale copy down
    sr_fence.tick()
    a.node_down('n1')
    a.node_up('n1')
    assert g.status == 'stopped' and rep.status == 'running'


def test_the_same_with_the_source_away_leaves_its_copy_owed(two, monkeypatch):
    db, a, b, clock = two
    g, rep = _guest(db, a, b)
    a.lose_quorum()
    a.go_dark()
    _start_answers(monkeypatch, b, TIMEOUT)
    srw.execute_failover('p1', 'emergency')
    assert done(db, 'emergency')['status'] == 'completed'
    assert (row(db, 100)['failed_over'], row(db, 100)['fence_state']) == ('emergency', 'owed')
    a.come_back(quorate=True)          # PVE starts the stale copy at quorum
    sr_fence.tick()
    assert g.status == 'stopped' and rep.status == 'running' and row(db, 100)['fence_state'] == 'fenced'


def test_a_copy_that_started_and_stopped_again_keeps_the_mark(two, monkeypatch):
    db, a, b, clock = two
    g, rep = _guest(db, a, b)

    def crashed(guest):
        guest.status, guest.started_at = 'stopped', None
    _start_answers(monkeypatch, b, TIMEOUT, then=crashed)
    srw.execute_failover('p1', 'emergency')
    ev = done(db, 'emergency')
    assert ev['status'] == 'failed' and 'started the copy' in ev['details']['100']['error']
    r = row(db, 100)
    assert (r['failed_over'], r['fence_state'], r['target_started']) == ('emergency', 'fenced', 1)
    # it ran: no replica tags back, no old incremental base back on the job
    assert rep.tags == [sr_fence.TAG_ACTIVE] and _job(db)['last_snapshot'] == ''


def test_a_start_that_never_began_is_taken_back(two, monkeypatch):
    db, a, b, clock = two
    g, rep = _guest(db, a, b)
    monkeypatch.setattr(b, 'vm_action', lambda *x, **k: {'success': False, 'error': 'storage offline'})
    srw.execute_failover('p1', 'emergency')
    ev = done(db, 'emergency')
    assert ev['status'] == 'failed' and ev['details']['100']['error'] == 'storage offline'
    r = row(db, 100)
    assert (r['failed_over'], r['fence_state'], r['target_started']) == ('', 'release', 0)
    assert set(rep.tags) == {'pegaprox-replica', 'xcrepl-job-j100'} and rep.config['onboot'] == 0
    assert _job(db)['last_snapshot'] == 'xcincr-j100-1'


def test_a_start_whose_end_cannot_be_read_keeps_the_mark_and_can_be_undone_once_it_can(two_api, monkeypatch):
    db, a, b, clock, admin = two_api
    g, rep = _guest(db, a, b)
    monkeypatch.setattr(b, 'vm_action', lambda *x, **k: {'success': False, 'error': TIMEOUT})
    real_get = b._api_get

    def blind(url, params=None, **kw):
        if url.endswith('/tasks'):
            return type('R', (), {'status_code': 500, 'text': 'pveproxy busy', 'json': lambda self: {}})()
        return real_get(url, params=params, **kw)
    monkeypatch.setattr(b, '_api_get', blind)
    srw.execute_failover('p1', 'emergency')
    ev = done(db, 'emergency')
    assert ev['status'] == 'failed' and 'could not be read' in ev['details']['100']['error']
    r = row(db, 100)
    assert (r['failed_over'], r['fence_state'], r['target_started']) == ('emergency', 'fenced', 0)
    assert rep.status == 'stopped' and srw.replication_held_by(_job(db)) == 'DR plan'
    # PVE answers again: no start of the copy, the failover can be undone
    monkeypatch.setattr(b, '_api_get', real_get)
    db.execute("UPDATE site_recovery_plans SET status = 'failed' WHERE id = 'p1'")
    r = admin.post('/api/site-recovery/plans/p1/authority', json={'vmids': [100], 'side': 'source', 'confirm': 'DR plan'})
    assert r.status_code == 200, r.get_json()
    assert row(db, 100)['failed_over'] == '' and _job(db)['last_snapshot'] == 'xcincr-j100-1'


# --- undo goes by what PegaProx saw, and a task list read from well before ------------------------

def test_an_undo_is_refused_for_a_copy_pegaprox_saw_start(two_api):
    db, a, b, clock, admin = two_api
    g, rep = _guest(db, a, b)
    a.lose_quorum()
    a.go_dark()
    srw.execute_failover('p1', 'emergency')
    assert row(db, 100)['target_started'] == 1
    # it ran an hour and was stopped; its start task has gone from the node's list since
    clock.pause(3600)
    rep.status, rep.started_at = 'stopped', None
    b.tasks.clear()
    r = admin.post('/api/site-recovery/plans/p1/authority', json={'vmids': [100], 'side': 'source', 'confirm': 'DR plan'})
    assert r.status_code == 409 and r.get_json()['code'] == 'SR_TARGET_RAN', r.get_json()
    assert row(db, 100)['failed_over'] == 'emergency' and rep.tags == [sr_fence.TAG_ACTIVE]


@pytest.mark.parametrize('lag', [8, 540])
def test_an_undo_counts_a_start_a_lagging_node_clock_filed_before_the_mark(two_api, lag):
    db, a, b, clock, admin = two_api
    a.add(100, status='stopped', tags='prod')
    plan(db, [(100, 'qemu', 'j100')])
    job(db, 'j100', 100, target_vmid=9100, last_snapshot='', mode='incremental')
    rep = b.replica_of(a, 100, 'j100', at=9100)
    db.execute("UPDATE site_recovery_vms SET failed_over = 'emergency', failed_over_at = ?, failed_over_vmid = 9100, "
               "fence_state = 'owed', failback_base = 'xcincr-j100-7' WHERE vmid = 100", (sr_fence._stamp(),))
    rep.config['tags'] = sr_fence.TAG_ACTIVE
    sr_fence.tick()
    clock.pause(1)
    b.pve_start(9100)                          # a second after the mark ...
    list(b.tasks.values())[-1].start -= lag    # ... filed by a node whose clock lags
    clock.pause(3600)
    rep.status, rep.started_at = 'stopped', None
    r = admin.post('/api/site-recovery/plans/p1/authority', json={'vmids': [100], 'side': 'source', 'confirm': 'DR plan'})
    assert r.status_code == 409 and r.get_json()['code'] == 'SR_TARGET_RAN', r.get_json()
    assert row(db, 100)['failed_over'] == 'emergency'
    assert db.query_one("SELECT last_snapshot FROM cross_cluster_replications WHERE id = 'j100'")['last_snapshot'] == ''


def test_a_restart_after_a_start_pegaprox_saw_keeps_the_mark_whatever_the_task_list_says(two):
    db, a, b, clock = two
    g, rep = _guest(db, a, b)
    a.lose_quorum()
    a.go_dark()
    srw.execute_failover('p1', 'emergency')
    # as if the restart cut the run between its start and its last write
    db.execute("UPDATE site_recovery_vms SET sr_phase = 'failing_over', sr_phase_task = ? WHERE vmid = 100",
               ('{"step": "start", "since": "%s"}' % sr_fence._stamp(),))
    rep.status, rep.started_at = 'stopped', None
    b.tasks.clear()
    sr_fence.tick()
    r = row(db, 100)
    assert (r['failed_over'], r['sr_phase']) == ('emergency', '') and rep.tags == [sr_fence.TAG_ACTIVE]


# --- a replication run under way at the failover -------------------------------------------------

def test_an_emergency_cuts_off_the_transfer_of_a_run_under_way(two):
    db, a, b, clock = two
    g, rep = _guest(db, a, b)
    a.lose_quorum()
    a.go_dark()
    assert xcr._claim_job('j100')
    cut = []
    xcr.on_abort('j100', lambda: cut.append(row(db, 100)['failed_over']))
    try:
        srw.execute_failover('p1', 'emergency')
        assert done(db, 'emergency')['status'] == 'completed'
        # cut after the mark went in, before the start
        assert cut == ['emergency'] and xcr.abort_asked('j100')
    finally:
        xcr._release_job('j100')
    assert not xcr.abort_asked('j100')


def test_a_replication_step_asks_again_with_the_rows_claimed(two):
    from pegaprox.api import vms
    db, a, b, clock = two
    g, rep = _guest(db, a, b)
    j = _job(db)
    with vms._replica_step(j) as why:
        assert why is None
        # the failover waits for the step: the row is the step's
        assert not sr_fence.claim('p1-100')
    assert sr_fence.claim('p1-100')
    with vms._replica_step(j) as why:
        assert 'acting on the guest' in why
    sr_fence.let_go('p1-100')
    srw.execute_failover('p1', 'emergency')
    with vms._replica_step(j) as why:
        assert "failed the guest over while this run copied" in why
    # and a run of a guest no plan holds: nothing claimed, nothing refused
    job(db, 'j200', 200)
    with vms._replica_step(_job_of(db, 'j200')) as why:
        assert why is None


def _job_of(db, job_id):
    return dict(db.query_one('SELECT * FROM cross_cluster_replications WHERE id = ?', (job_id,)))


def test_a_run_asked_to_stop_writes_nothing_more(two):
    from pegaprox.api import vms
    db, a, b, clock = two
    job(db, 'j200', 200)
    assert xcr._claim_job('j200')
    try:
        assert xcr.abort_run('j200') is False     # nothing registered to cut off
        with vms._replica_step(_job_of(db, 'j200')) as why:
            assert 'stopped this run' in why
    finally:
        xcr._release_job('j200')


def test_the_replication_paths_ask_before_each_write_to_the_replica():
    """Where the steps are (the runs need a PVE pair this harness does not have): the full
    path asks before it stops and purges the old replica and before it tags the new one; the
    incremental path before it removes or writes into the replica, hands its transfer over
    for a cut inside that check, and asks again before the shell, the tags and the base."""
    from pegaprox.api import vms
    full = inspect.getsource(vms._execute_replication)
    assert full.index('with _replica_step(job)') < full.index('/status/stop') < full.index('_api_delete(del_url')
    i = full.index('with _replica_step(job)', full.index('_api_delete(del_url'))
    assert i < full.index('_restore_vm_identity(') and i < full.index('_tag_as_replica(')
    incr = inspect.getsource(vms._execute_replication_incremental)
    first = incr.index('with _replica_step(job)')
    assert first < incr.index('on_abort(job_id') < incr.index('_xcincr_remove_existing_replica(')
    assert incr.index('on_abort(job_id') < incr.index('rbd_replicate_disk(')
    second = incr.index('with _replica_step(job)', incr.index('rbd_replicate_disk('))
    assert second < incr.index('_build_incremental_replica_vm(') < incr.index('last_snapshot=?')


# --- a release still pending, a copy another plan holds ------------------------------------------

def test_a_release_still_pending_is_taken_over_while_the_source_is_away(two):
    db, a, b, clock = two
    g, rep = _guest(db, a, b)
    prior = {'onboot': 1, 'nets': {'net0': g.config['net0']}, 'tags': '', 'recorded_at': '2026-12-01T00:00:00',
             'fingerprint': sr_fence.fingerprint('qemu', g.config)}
    import json
    db.execute("UPDATE site_recovery_vms SET fence_state = 'release', source_restore = ? WHERE vmid = 100",
               (json.dumps(prior),))
    g.config['onboot'] = 0                       # still fenced
    a.lose_quorum()
    a.go_dark()
    srw.execute_failover('p1', 'emergency')
    assert done(db, 'emergency')['status'] == 'completed' and rep.status == 'running'
    r = row(db, 100)
    assert (r['failed_over'], r['fence_state']) == ('emergency', 'owed')
    assert json.loads(r['source_restore'])['onboot'] == 1     # the record from before the first fence
    a.come_back(quorate=True)
    sr_fence.tick()
    assert row(db, 100)['fence_state'] == 'fenced' and g.status == 'stopped'


def test_a_release_still_pending_is_finished_first_where_the_source_answers(two):
    db, a, b, clock = two
    g, rep = _guest(db, a, b)
    db.execute("UPDATE site_recovery_vms SET fence_state = 'release', source_restore = ? WHERE vmid = 100",
               ('{"onboot": 1, "nets": {}, "recorded_at": "2026-12-01T00:00:00"}',))
    srw.execute_failover('p1', 'emergency')
    ev = done(db, 'emergency')
    assert ev['status'] == 'failed' and 'still carries the fence' in ev['details']['100']['error']
    assert rep.status == 'stopped'


def test_a_second_plan_does_not_move_the_copy_that_counts(two):
    db, a, b, clock = two
    g, rep = _guest(db, a, b)
    srw.execute_failover('p1', 'emergency')
    assert done(db, 'emergency')['status'] == 'completed'
    plan(db, [(9100, 'qemu', '')], plan_id='p2', name='reverse', src='site_b', tgt='site_a')
    for kind in ('planned', 'emergency'):
        db.execute("UPDATE site_recovery_plans SET status = 'ready' WHERE id = 'p2'")
        srw.execute_failover('p2', kind)
        ev = done(db, kind, plan_id='p2')
        assert ev['status'] == 'failed', kind
        assert "the copy recovery plan 'DR plan' failed guest 100 over to" in ev['details']['9100']['error']
    assert rep.status == 'running' and 9100 in b.guests and 9100 not in a.guests
    assert row(db, 9100, plan_id='p2')['failed_over'] == ''
    # nor cloned for a test: that clone would be its twin
    db.execute("UPDATE site_recovery_plans SET status = 'ready' WHERE id = 'p2'")
    srw.execute_test_failover('p2')
    ev = done(db, 'test', plan_id='p2')
    got = ev['details']['results']['9100']
    assert got.get('skipped') and "plan 'DR plan'" in got['reason']
