"""A step a restart or a new active finds half done is finished or undone (#806).

Each step of a failover, a failback and a discard writes what it is doing (sr_phase) and
the PVE task it waits on (sr_phase_task). The fence loop takes a row with a phase and no
worker of this process on its plan, and asks PVE how the task ended: a start that never
happened takes the mark back, a migration that went through finishes, one that failed is
taken back. A guest that came home while PegaProx was down is never taken for the stale
copy. A worker still on the plan is left alone.
MK Dec 2026
"""
import json

import pytest

import pegaprox.background.site_recovery as srw
import pegaprox.background.sr_fence as sr_fence

from _sr_two_sites import Task, job, pair, plan, row


@pytest.fixture
def two(db, monkeypatch):
    a, b, clock = pair(monkeypatch)
    plan(db, [(100, 'qemu', 'j100')])
    job(db, 'j100', 100, target_vmid=9100, last_snapshot='')
    return db, a, b, clock


def _phase(db, phase, task, **cols):
    sets = {'sr_phase': phase, 'sr_phase_task': json.dumps(task)}
    sets.update(cols)
    db.execute(f"UPDATE site_recovery_vms SET {', '.join(f'{k} = ?' for k in sets)} WHERE vmid = 100",
               tuple(sets.values()))


def _task(site, node, kind, vmid, reads=1, ok=True, end=None):
    t = Task(site, node, kind, vmid, reads=reads, ok=ok, end=end)
    site.tasks[t.upid] = t
    return t


def test_a_mark_whose_start_never_happened_is_taken_back(two):
    db, a, b, clock = two
    g = a.add(100, status='stopped')
    rep = b.replica_of(a, 100, 'j100', at=9100)
    rep.config['tags'] = sr_fence.TAG_ACTIVE
    # pre-fenced, marked, then the process went before the start
    sr_fence.fence_now(dict(sr_fence.row('p1-100'), failed_over_at=sr_fence._stamp(), failed_over_vmid=9100))
    _phase(db, 'failing_over', {'step': 'start', 'since': sr_fence._stamp(), 'cluster': 'site_b'},
           failed_over='emergency', failed_over_at=sr_fence._stamp(), failed_over_vmid=9100)
    sr_fence.tick()
    # taken back, and in the same pass the fence released: the source copy counts again
    r = row(db, 100)
    assert (r['failed_over'], r['sr_phase'], r['fence_state']) == ('', '', '')
    assert set(rep.tags) == {'pegaprox-replica', 'xcrepl-job-j100'}
    assert g.config['onboot'] == 1 and g.link_up() == ['net0']
    assert any('never started' in d for d in __import__('_sr_two_sites').audit(db, 'site_recovery.reconciled'))


def test_a_start_that_went_through_keeps_the_mark_and_owes_the_fence(two):
    db, a, b, clock = two
    a.add(100, status='stopped')
    a.go_dark()
    rep = b.replica_of(a, 100, 'j100', at=9100)
    _phase(db, 'failing_over', {'step': 'start', 'since': sr_fence._stamp(), 'cluster': 'site_b'},
           failed_over='emergency', failed_over_at=sr_fence._stamp(), failed_over_vmid=9100)
    clock.pause(1)
    b.pve_start(9100)
    sr_fence.tick()
    r = row(db, 100)
    assert (r['failed_over'], r['sr_phase'], r['fence_state']) == ('emergency', '', 'owed')


def test_a_mark_that_never_went_in_releases_what_the_fence_before_it_changed(two):
    db, a, b, clock = two
    g = a.add(100, status='stopped')
    b.replica_of(a, 100, 'j100', at=9100)
    sr_fence.fence_now(dict(sr_fence.row('p1-100'), failed_over_at=sr_fence._stamp(), failed_over_vmid=9100))
    _phase(db, 'failing_over', {'step': 'prefence', 'since': sr_fence._stamp()})
    assert g.config['onboot'] == 0
    sr_fence.tick()
    assert row(db, 100)['fence_state'] == '' and g.link_up() == ['net0'] and g.config['onboot'] == 1


@pytest.mark.parametrize('end', ['running', 'ok', 'failed'])
def test_a_planned_move_is_read_from_its_task(two, end):
    db, a, b, clock = two
    g = a.add(100, status='running')
    t, _ = a.migrate_to(100, b, 100, online=True, fail=None if end != 'failed' else 'tunnel broke')
    t.left = 99 if end == 'running' else 1
    _phase(db, 'failing_over', {'step': 'migrate', 'since': sr_fence._stamp(), 'cluster': 'site_a',
                                'upid': t.upid, 'node': 'n1'},
           failed_over='planned', failed_over_at=sr_fence._stamp(), failed_over_vmid=100,
           source_restore=json.dumps({'ha': {'sid': 'vm:100', 'state': 'started', 'group': 'g1'},
                                      'recorded_at': sr_fence._stamp()}))
    sr_fence.tick()
    r = row(db, 100)
    if end == 'running':
        assert (r['failed_over'], r['sr_phase']) == ('planned', 'failing_over')
    elif end == 'ok':
        assert (r['failed_over'], r['sr_phase'], r['fence_state']) == ('planned', '', 'gone')
        assert sr_fence.TAG_ACTIVE in b.guests[100].tags
    else:
        assert (r['failed_over'], r['sr_phase']) == ('', '')
        assert a.ha['vm:100']['group'] == 'g1', 'the HA resource taken off for the move is not back'


@pytest.mark.parametrize('where', ['moved', 'home'])
def test_a_planned_move_without_a_task_noted_is_read_from_where_the_guest_is(two, where):
    db, a, b, clock = two
    if where == 'moved':
        b.add(100, status='running')
    else:
        a.add(100, status='running')
    _phase(db, 'failing_over', {'step': 'migrate', 'since': sr_fence._stamp(), 'cluster': 'site_a'},
           failed_over='planned', failed_over_at=sr_fence._stamp(), failed_over_vmid=100)
    sr_fence.tick()
    r = row(db, 100)
    assert r['sr_phase'] == ''
    assert r['failed_over'] == ('planned' if where == 'moved' else '')


@pytest.mark.parametrize('end', ['running', 'ok', 'failed'])
def test_a_failback_move_is_finished_from_its_task(two, end):
    """The move ended while PegaProx was down: the guest is home, and authority comes back
    with its HA resource. The loop never takes it for the stale copy."""
    db, a, b, clock = two
    old = a.add(100, status='stopped')
    rep = b.add(9100, status='running')
    rep.config['tags'] = sr_fence.TAG_ACTIVE
    sr_fence.fence_now(dict(sr_fence.row('p1-100'), failed_over_at=sr_fence._stamp(), failed_over_vmid=9100))
    db.execute("UPDATE site_recovery_vms SET failed_over = 'emergency', failed_over_vmid = 9100, "
               "fence_state = 'gone', source_restore = ? WHERE vmid = 100",
               (json.dumps({'ha': {'sid': 'vm:100', 'state': 'started'}, 'recorded_at': sr_fence._stamp(),
                            'fingerprint': old.config['smbios1'] + ',ctime=1700000000'}),))
    del a.guests[100]                          # the stale copy was deleted by the failback
    t, _ = b.migrate_to(9100, a, 100, fail=None if end != 'failed' else 'disk full')
    t.left = 99 if end == 'running' else 1
    _phase(db, 'failing_back', {'step': 'migrate', 'since': sr_fence._stamp(), 'cluster': 'site_b',
                                'upid': t.upid, 'node': 'n1'})
    sr_fence.tick()
    r = row(db, 100)
    if end == 'running':
        assert (r['failed_over'], r['sr_phase']) == ('emergency', 'failing_back')
        return
    if end == 'ok':
        assert (r['failed_over'], r['sr_phase'], r['fence_state']) == ('', '', '')
        assert a.ha['vm:100']['state'] == 'started' and a.guests[100].status == 'running'
        clock.pause(sr_fence.VERIFY_EVERY)
        n = len(a.writes)
        sr_fence.tick()
        assert a.guests[100].status == 'running' and a.writes[n:] == []
    else:
        assert (r['failed_over'], r['sr_phase']) == ('emergency', '')
        assert rep.status == 'running'


def test_a_stale_copy_deleted_for_a_failback_is_gone_and_the_failback_runs_again(two):
    db, a, b, clock = two
    old = a.add(100, status='stopped')
    t = _task(a, 'n1', 'qmdestroy', 100, reads=1, end=lambda: a.guests.pop(100, None))
    db.execute("UPDATE site_recovery_vms SET failed_over = 'emergency', failed_over_vmid = 9100, "
               "fence_state = 'fenced' WHERE vmid = 100")
    _phase(db, 'failing_back', {'step': 'delete', 'since': sr_fence._stamp(), 'cluster': 'site_a',
                                'upid': t.upid, 'node': 'n1'})
    sr_fence.tick()
    r = row(db, 100)
    assert (r['failed_over'], r['sr_phase'], r['fence_state']) == ('emergency', '', 'gone')


def test_a_discard_whose_delete_went_through_finishes(two):
    db, a, b, clock = two
    a.add(100, status='stopped')
    b.add(9100, status='running')
    t = _task(a, 'n1', 'qmdestroy', 100, reads=1, end=lambda: a.guests.pop(100, None))
    db.execute("UPDATE site_recovery_vms SET failed_over = 'emergency', failed_over_vmid = 9100, "
               "fence_state = 'fenced' WHERE vmid = 100")
    _phase(db, 'discarding', {'step': 'delete', 'since': sr_fence._stamp(), 'cluster': 'site_a',
                              'upid': t.upid, 'node': 'n1'})
    sr_fence.tick()
    assert row(db, 100) is None
    assert db.query_one("SELECT enabled FROM cross_cluster_replications WHERE id = 'j100'")['enabled'] == 0


def test_a_row_whose_worker_still_runs_is_left_to_it(two, monkeypatch):
    db, a, b, clock = two
    a.add(100, status='stopped')
    _phase(db, 'failing_over', {'step': 'start', 'since': sr_fence._stamp()},
           failed_over='emergency', failed_over_at=sr_fence._stamp(), failed_over_vmid=9100)
    monkeypatch.setattr(srw, 'run_alive', lambda plan_id: 'emergency')
    sr_fence.tick()
    r = row(db, 100)
    assert (r['failed_over'], r['sr_phase']) == ('emergency', 'failing_over')
    assert a.writes == [] and b.writes == []


def test_a_task_list_that_cannot_be_read_keeps_the_mark_until_it_can(two, monkeypatch):
    db, a, b, clock = two
    a.add(100, status='stopped')
    b.replica_of(a, 100, 'j100', at=9100)
    _phase(db, 'failing_over', {'step': 'start', 'since': sr_fence._stamp()},
           failed_over='emergency', failed_over_at=sr_fence._stamp(), failed_over_vmid=9100)
    real = b._api_get
    monkeypatch.setattr(b, '_api_get', lambda url, params=None, **kw:
                        (_ for _ in ()).throw(ConnectionError('no')) if url.endswith('/tasks') else
                        real(url, params=params, **kw))
    sr_fence.tick()
    r = row(db, 100)
    assert (r['failed_over'], r['sr_phase']) == ('emergency', 'failing_over')
