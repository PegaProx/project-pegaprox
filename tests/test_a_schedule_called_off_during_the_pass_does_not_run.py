"""A schedule deleted, switched off or changed while the pass is under way runs as it is now.

The scheduled actions loop read the table once per pass and ran the due rows of every
tenant one after the other, each waiting for its cluster. A row was not read again before
it ran, so a stop its owner deleted, or a shutdown switched off, while an earlier action
waited on another cluster still went out. The rolling update and the scheduled task loops
did the same. Each reads the table again after a wait now: a row that went, was switched
off or is no longer due in that minute is left out, an edited one runs as edited.

NS Jan 2027
"""
import types
from datetime import datetime

import pytest

import pegaprox.api.schedules as sched
import pegaprox.background.scheduler as scheduler
from pegaprox.core import ha as _ha

AT = datetime(2026, 10, 8, 2, 0)            # a Thursday, 02:00


class _Stop(BaseException):
    pass


def _seed(db, aid, cluster_id, vmid, action='stop', time_='02:00', schedule_type='daily', date=None):
    db.conn.execute(
        "INSERT INTO scheduled_actions (id, cluster_id, vmid, vm_type, action, schedule_type, "
        "schedule_time, schedule_days, schedule_date, enabled, name, created_by) "
        "VALUES (?, ?, ?, 'qemu', ?, ?, ?, '[]', ?, 1, ?, 'root')",
        (aid, cluster_id, vmid, action, schedule_type, time_, date, f'{action} {vmid}'))
    db.conn.commit()


def _row(db, aid):
    r = db.conn.execute('SELECT * FROM scheduled_actions WHERE id = ?', (aid,)).fetchone()
    return dict(r) if r else None


@pytest.fixture
def tick(db, monkeypatch):
    """One pass of the real loop over the real table at 02:00:30; execute_scheduled_action
    records what went out and runs what r.during holds for that row while it 'waits'."""
    r = types.SimpleNamespace(ran=[], during={})
    wall = AT.timestamp() + 30.5
    monkeypatch.setattr(sched, 'time', types.SimpleNamespace(time=lambda: wall, monotonic=lambda: 1000.0,
                                                             sleep=lambda s: None))
    monkeypatch.setattr(_ha, 'schedule_now', lambda: AT.replace(second=30))

    def execute(action):
        r.ran.append((action['id'], action['action'], action['vmid']))
        hook = r.during.pop(action['id'], None)
        if hook:
            hook()
    monkeypatch.setattr(sched, 'execute_scheduled_action', execute)
    monkeypatch.setattr(sched, 'check_scheduled_updates', lambda *a: None)
    monkeypatch.setattr(sched, 'cleanup_deleted_scripts', lambda: None)
    monkeypatch.setattr(sched, 'cleanup_orphaned_excluded_vms', lambda: None)
    monkeypatch.setattr(sched, '_scheduler_running', True)

    def stop():
        raise _Stop()
    monkeypatch.setattr(sched, '_wait_a_minute', stop)

    def go():
        with pytest.raises(_Stop):
            sched.check_schedules()
    r.go = go
    _seed(db, 1, 'cluster_1', 100)              # runs first and waits for its cluster
    _seed(db, 2, 'cluster_2', 200)              # another tenant's
    return r


def _sql(db, sql, *args):
    def run():
        db.conn.execute(sql, args)
        db.conn.commit()
    return run


def test_untouched_both_run(tick, db):
    tick.go()
    assert tick.ran == [(1, 'stop', 100), (2, 'stop', 200)]
    assert _row(db, 2)['last_run'] == '2026-10-08 02:00'


def test_one_deleted_while_the_one_before_it_runs_does_not_run(tick, db):
    tick.during[1] = _sql(db, 'DELETE FROM scheduled_actions WHERE id = 2')
    tick.go()
    assert tick.ran == [(1, 'stop', 100)]
    assert _row(db, 2) is None


def test_one_switched_off_meanwhile_neither_runs_nor_is_stamped(tick, db):
    tick.during[1] = _sql(db, 'UPDATE scheduled_actions SET enabled = 0 WHERE id = 2')
    tick.go()
    assert tick.ran == [(1, 'stop', 100)]
    row = _row(db, 2)
    assert row['enabled'] == 0 and row['last_run'] is None


def test_one_moved_to_another_minute_meanwhile_waits_for_it(tick, db):
    tick.during[1] = _sql(db, "UPDATE scheduled_actions SET schedule_time = '03:00' WHERE id = 2")
    tick.go()
    assert tick.ran == [(1, 'stop', 100)]
    assert _row(db, 2)['last_run'] is None


def test_one_edited_meanwhile_runs_as_edited(tick, db):
    tick.during[1] = _sql(db, "UPDATE scheduled_actions SET action = 'shutdown' WHERE id = 2")
    tick.go()
    assert tick.ran == [(1, 'stop', 100), (2, 'shutdown', 200)]
    assert _row(db, 2)['last_run'] == '2026-10-08 02:00'


def test_the_run_of_a_row_deleted_meanwhile_lands_on_no_row_that_has_its_id_now(tick, db):
    """A one-time stop is deleted while it runs and its id is another tenant's row by the time
    the run is written down: that row is neither switched off nor stamped."""
    db.conn.execute('DELETE FROM scheduled_actions')
    db.conn.commit()
    _seed(db, 1, 'cluster_1', 100, schedule_type='once', date='2026-10-08')

    def reuse():
        db.conn.execute('DELETE FROM scheduled_actions WHERE id = 1')
        db.conn.commit()
        _seed(db, 1, 'cluster_2', 200, action='snapshot', time_='05:00')
    tick.during[1] = reuse
    tick.go()
    assert tick.ran == [(1, 'stop', 100)]
    row = _row(db, 1)
    assert (row['cluster_id'], row['enabled'], row['last_run']) == ('cluster_2', 1, None)


# --- the rolling updates ----------------------------------------------------------------------

@pytest.fixture
def updates(api, monkeypatch):
    r = types.SimpleNamespace(started=[], during={}, store={})
    for cid in ('c1', 'c2'):
        m = api.make_fake_manager(cid)
        m.is_connected = True
        m.config.paused = False
        api.set_manager(cid, m)
        r.store[cid] = {'enabled': True, 'schedule_type': 'recurring', 'day': 'daily', 'time': '03:00',
                        'created_by': 'root'}
    monkeypatch.setattr(_ha, 'schedule_now', lambda: datetime(2026, 10, 8, 3, 0, 10))
    monkeypatch.setattr(_ha, 'schedule_fire_first', lambda: False)
    monkeypatch.setattr(sched, 'load_all_update_schedules',
                        lambda: {k: dict(v) for k, v in r.store.items() if v.get('enabled')})
    monkeypatch.setattr(sched, 'update_schedule_last_run', lambda *a: None)
    monkeypatch.setattr(sched, '_creator_may_update', lambda cid, s: True)
    monkeypatch.setattr(sched.rolling_runs, 'busy', lambda mgr, cid: None)

    def start(mgr, cid, action):
        r.started.append(cid)
        hook = r.during.pop(cid, None)
        if hook:
            hook()
    monkeypatch.setattr(sched, 'execute_scheduled_rolling_update', start)
    r.go = lambda: sched.check_scheduled_updates([datetime(2026, 10, 8, 3, 0)])
    return r


def test_an_update_switched_off_while_the_one_before_starts_does_not_start(updates):
    updates.during['c1'] = lambda: updates.store['c2'].update(enabled=False)
    updates.go()
    assert updates.started == ['c1']


def test_an_update_removed_meanwhile_does_not_start_either(updates):
    updates.during['c1'] = lambda: updates.store.pop('c2')
    updates.go()
    assert updates.started == ['c1']


def test_untouched_both_updates_start(updates):
    updates.go()
    assert updates.started == ['c1', 'c2']


# --- the scheduled tasks ----------------------------------------------------------------------

@pytest.fixture
def tasks(monkeypatch):
    r = types.SimpleNamespace(ran=[], during={}, store={})
    monkeypatch.setattr(_ha, 'schedule_now', lambda: datetime(2026, 10, 8, 2, 0, 20))
    monkeypatch.setattr(scheduler, 'load_scheduled_tasks',
                        lambda: {'tasks': [dict(t) for t in r.store.values()]})
    monkeypatch.setattr(scheduler, '_touch_last_run', lambda tid, when: r.store.get(tid, {}).update(last_run=when))

    def execute(task):
        r.ran.append((task['id'], task['action']))
        hook = r.during.pop(task['id'], None)
        if hook:
            hook()
    monkeypatch.setattr(scheduler, 'execute_scheduled_task', execute)
    for tid in ('t1', 't2'):
        r.store[tid] = {'id': tid, 'name': tid, 'enabled': True, 'schedule_type': 'daily',
                        'schedule_time': '02:00', 'schedule_day': 0, 'last_run': None, 'action': 'snapshot'}
    r.go = lambda: scheduler.run_scheduled_tasks()
    return r


def test_a_task_deleted_while_the_one_before_runs_does_not_run(tasks):
    tasks.during['t1'] = lambda: tasks.store.pop('t2')
    tasks.go()
    assert tasks.ran == [('t1', 'snapshot')]


def test_a_task_switched_off_meanwhile_neither_runs_nor_is_stamped(tasks):
    tasks.during['t1'] = lambda: tasks.store['t2'].update(enabled=False)
    tasks.go()
    assert tasks.ran == [('t1', 'snapshot')] and tasks.store['t2']['last_run'] is None


def test_a_task_edited_meanwhile_runs_as_edited_and_untouched_ones_run(tasks):
    tasks.during['t1'] = lambda: tasks.store['t2'].update(action='backup')
    tasks.go()
    assert tasks.ran == [('t1', 'snapshot'), ('t2', 'backup')]
