"""Steps of a failback or a discard stay open until Proxmox VE says how they ended.

  * An offline failback shuts the copy on the DR site down; when the move then fails and
    the DR copy does not start again, the step was closed all the same, and nothing tried
    the start again. The step stays open now, and the fence loop starts the copy.
  * A delete of the stale copy (failback) or of the copy at the source (discard) still
    running when the wait ran out was taken for a failed one: the step closed, and PVE
    deleted the copy later behind PegaProx's back. Its task is settled by the loop now.
  * A discard that deletes the copy at the source first makes sure the copy on the DR site
    is there: without it the delete purged the only copy of the guest left.
  * A discard switched off the replication jobs of the guest in the plan's direction only;
    a job from the DR site back home, which the plan held as well, ran again once the guest
    left the plan.
  * A discard cancelled after its first guest said completed, and left the plan in
    'cancelling'.

MK Dec 2026
"""
import gevent
import pytest

import pegaprox.background.site_recovery as srw
import pegaprox.background.sr_fence as sr_fence

from _sr_two_sites import done, job, pair, plan, row


@pytest.fixture
def two(api, seed, monkeypatch):
    seed.tenant('tenant_a', clusters=['site_a', 'site_b'])
    a, b, clock = pair(monkeypatch)
    admin = api.as_user(seed.user('root', role='admin'))
    return seed.db, a, b, clock, admin


def _failed_over(db, a, b, vmids=(100,)):
    guests = {}
    for v in vmids:
        guests[v] = a.add(v, status='stopped', tags='prod')
    plan(db, [(v, 'qemu', f'j{v}') for v in vmids])
    reps = {}
    for v in vmids:
        job(db, f'j{v}', v, target_vmid=9000 + v, onboot=1)
        reps[v] = b.replica_of(a, v, f'j{v}', at=9000 + v)
    srw.execute_failover('p1', 'emergency')
    assert done(db, 'emergency')['status'] == 'completed'
    for v in vmids:
        assert row(db, v)['fence_state'] == 'fenced' and reps[v].status == 'running'
    return guests, reps


def _task_of(site, kind, vmid):
    return [t for t in site.tasks.values() if t.kind == kind and t.vmid == vmid][-1]


# --- the failback ---------------------------------------------------------------------------

def test_a_dr_copy_that_does_not_start_again_keeps_the_step_open_and_the_loop_starts_it(two, monkeypatch):
    db, a, b, clock, admin = two
    guests, reps = _failed_over(db, a, b)
    rep = reps[100]
    real = b.migrate_to
    monkeypatch.setattr(b, 'migrate_to', lambda *x, **k: real(*x, **dict(k, fail='tunnel refused')))
    b.refuse[('POST', '/qemu/9100/status/start')] = (500, 'start refused')
    r = admin.post('/api/site-recovery/plans/p1/failback', json={'confirm': 'DR plan', 'offline': True})
    assert r.status_code == 200, r.get_json()
    ev = done(db, 'failback')
    assert ev['status'] == 'failed' and 'could not be started again' in ev['details']['100']['error']
    assert rep.status == 'stopped'
    r = row(db, 100)
    assert (r['failed_over'], r['sr_phase']) == ('emergency', 'failing_back'), 'the restart is no longer owed'
    # the loop tries again while the start is refused, and starts it once it is not
    sr_fence.tick()
    assert rep.status == 'stopped' and row(db, 100)['sr_phase'] == 'failing_back'
    b.refuse.clear()
    sr_fence.tick()
    assert rep.status == 'running' and row(db, 100)['sr_phase'] == ''


def test_a_delete_of_the_stale_copy_still_running_is_settled_by_the_loop(two):
    db, a, b, clock, admin = two
    _failed_over(db, a, b)
    a.task_reads = 10 ** 6
    r = admin.post('/api/site-recovery/plans/p1/failback', json={'confirm': 'DR plan'})
    assert r.status_code == 200, r.get_json()
    ev = done(db, 'failback')
    assert ev['status'] == 'failed' and 'not ended' in ev['details']['100']['error']
    r = row(db, 100)
    assert r['sr_phase'] == 'failing_back' and r['fence_state'] == 'fenced'
    # PVE ends the delete; the loop takes it from the task
    _task_of(a, 'qmdestroy', 100).left = 1
    sr_fence.tick()
    r = row(db, 100)
    assert 100 not in a.guests
    assert (r['sr_phase'], r['fence_state']) == ('', 'gone')


# --- the discard ----------------------------------------------------------------------------

def _discard(admin, mode, vmids=(100,)):
    return admin.post('/api/site-recovery/plans/p1/discard',
                      json={'vmids': list(vmids), 'mode': mode, 'confirm': 'DR plan'})


def test_a_discard_delete_still_running_is_settled_by_the_loop(two):
    db, a, b, clock, admin = two
    _failed_over(db, a, b)
    a.task_reads = 10 ** 6
    assert _discard(admin, 'delete').status_code == 200
    ev = done(db, 'discard')
    assert ev['status'] == 'failed' and 'not ended' in ev['details']['100']['error']
    assert row(db, 100)['sr_phase'] == 'discarding'
    _task_of(a, 'qmdestroy', 100).left = 1
    sr_fence.tick()
    assert row(db, 100) is None and 100 not in a.guests


def test_a_discard_does_not_delete_the_copy_at_the_source_when_the_dr_copy_is_gone(two):
    db, a, b, clock, admin = two
    _failed_over(db, a, b)
    del b.guests[9100]
    assert _discard(admin, 'delete').status_code == 200
    ev = done(db, 'discard')
    assert ev['status'] == 'failed' and '9100' in ev['details']['100']['error']
    assert 100 in a.guests and row(db, 100) is not None
    assert row(db, 100)['sr_phase'] == ''


def test_a_discard_switches_off_the_job_back_home_the_plan_held(two):
    db, a, b, clock, admin = two
    _failed_over(db, a, b)
    # a job from the DR site home that copies the guest's copy there
    job(db, 'back100', 9100, src='site_b', tgt='site_a', target_vmid=100)
    assert _discard(admin, 'keep').status_code == 200
    assert done(db, 'discard')['status'] == 'completed'
    enabled = {r['id']: r['enabled'] for r in db.query('SELECT id, enabled FROM cross_cluster_replications')}
    assert enabled == {'j100': 0, 'back100': 0}, enabled


def test_a_discard_cancelled_after_its_first_guest_says_cancelled(two, monkeypatch):
    db, a, b, clock, admin = two
    _failed_over(db, a, b, vmids=(100, 101))
    real = srw._discard_one

    def then_cancel(plan, vm, *x, **k):
        out = real(plan, vm, *x, **k)
        # the cancel route: the worker asked to stop, the plan said cancelling
        assert srw.ask_to_stop('p1')
        db.execute("UPDATE site_recovery_plans SET status = 'cancelling' WHERE id = 'p1'")
        return out
    monkeypatch.setattr(srw, '_discard_one', then_cancel)
    assert _discard(admin, 'keep', (100, 101)).status_code == 200
    ev = done(db, 'discard')
    assert ev['status'] == 'cancelled', ev['status']
    assert ev['details']['100']['success'] is True and ev['details']['101'].get('cancelled') is True
    for _ in range(100):
        if not srw.run_alive('p1'):
            break
        gevent.sleep(0.02)
    status = db.query_one("SELECT status FROM site_recovery_plans WHERE id = 'p1'")['status']
    assert status not in ('cancelling', 'running'), status


# --- the planned failover ---------------------------------------------------------------------

def test_a_refused_move_keeps_the_ha_record_until_the_resource_is_back(two, monkeypatch):
    """A planned failover takes the guest's PVE HA resource off at the source before the
    move. The move is refused, and putting the resource back is refused as well: the record
    went with the mark, and the guest stayed outside PVE HA for good. The record and the step
    stay now, and the fence loop puts the resource back, then takes the mark back."""
    db, a, b, clock, admin = two
    a.add(100, status='running')
    a.add_ha(100, state='started', group='prod')
    a.groups = {'prod'}
    plan(db, [(100, 'qemu', '')])
    monkeypatch.setattr(srw, '_migrate_vm_cross_cluster', lambda *x, **k: (False, 'tunnel refused'))
    a.refuse[('POST', '/cluster/ha/resources')] = (500, 'cfs lock timeout')
    srw.execute_failover('p1', 'planned')
    ev = done(db, 'planned')
    assert ev['status'] == 'failed' and 'tunnel refused' in ev['details']['100']['error']
    assert 'vm:100' not in a.ha
    r = row(db, 100)
    assert (r['failed_over'], r['sr_phase']) == ('planned', 'failing_over')
    assert 'prod' in str(r['source_restore'])
    a.refuse.clear()
    sr_fence.tick()
    assert a.ha.get('vm:100', {}).get('group') == 'prod'
    r = row(db, 100)
    assert (r['failed_over'], r['sr_phase'], r['source_restore']) == ('', '', '')
