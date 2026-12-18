"""Schema changes, deletes and batches of the database land whole or not at all.

- A column added on its own committed at once (sqlite3 runs ALTER outside a transaction):
  the fence columns of site_recovery_vms were looked for by the first one only, so an
  upgrade that stopped after it left the rest out for good, and the replica VM ID of the
  replication jobs was added before it was filled, so a fill that failed was never tried
  again. Both go in as one unit now, and a table with only some fence columns is finished.
- delete_cluster committed the SMART history of the cluster away before the cluster: a
  failure after that kept the cluster without its history, and a database without the
  table (its creation failed at the start) could not delete a cluster at all.
- The SMART batch and the session snapshot left their rows in an open transaction when
  the commit failed, for the next commit on the connection to land.
- The thinning of the SMART history keeps the earliest reading of an hour by its time, and
  starts where the last pruning stood.
- release_connection said True for a connection whose close failed.

MK Dec 2026
"""
import sqlite3

import pytest

SQLITE_ALTER_TABLE, SQLITE_UPDATE, SQLITE_OK, SQLITE_DENY = 26, 23, 0, 1
NOW = 1_765_000_000 - (1_765_000_000 % 3600)
DAY = 86400


def _cols(db, table):
    return [r[1] for r in db.conn.execute(f'PRAGMA table_info({table})').fetchall()]


def _deny(db, pred):
    """An authorizer that refuses what pred(action, arg1, arg2) names, once."""
    state = {'left': 1}

    def auth(action, arg1, arg2, dbname, trigger):
        if state['left'] and pred(action, arg1, arg2):
            state['left'] -= 1
            return SQLITE_DENY
        return SQLITE_OK
    db.conn.set_authorizer(auth)
    return state


FENCE = ('fence_state', 'fence_note', 'fence_at', 'source_diverged', 'source_restore', 'sr_phase',
         'sr_phase_task', 'failback_base')


def _drop_fence_columns(db, keep=()):
    db.conn.execute('DROP INDEX IF EXISTS idx_sr_vms_fence')
    for col in FENCE:
        if col not in keep:
            db.conn.execute(f'ALTER TABLE site_recovery_vms DROP COLUMN {col}')
    db.conn.commit()


def _add_vm(db, vid, failed_over, **cols):
    names = ['id', 'plan_id', 'vmid', 'failed_over'] + list(cols)
    db.conn.execute(f"INSERT INTO site_recovery_vms ({', '.join(names)}) VALUES ({', '.join('?' * len(names))})",
                    (vid, 'p1', 100 + len(vid), failed_over, *cols.values()))
    db.conn.commit()


def _fence_of(db, vid):
    return db.conn.execute('SELECT fence_state FROM site_recovery_vms WHERE id = ?', (vid,)).fetchone()[0]


def test_an_upgrade_that_stops_after_the_first_fence_column_is_done_again(db):
    _drop_fence_columns(db)
    _add_vm(db, 'em', 'emergency')
    _add_vm(db, 'pl', 'planned')
    altered = {'n': 0}

    def second_alter(action, arg1, arg2):
        if action == SQLITE_ALTER_TABLE and arg2 == 'site_recovery_vms':
            altered['n'] += 1
            return altered['n'] == 2
        return False
    _deny(db, second_alter)
    db._init_db()
    db.conn.set_authorizer(None)
    assert not set(FENCE) & set(_cols(db, 'site_recovery_vms')), 'half a migration stayed'

    db._init_db()
    assert set(FENCE) <= set(_cols(db, 'site_recovery_vms'))
    assert (_fence_of(db, 'em'), _fence_of(db, 'pl')) == ('review', 'gone')
    # the fence loop's query reads the columns
    db.conn.execute("SELECT sr_phase, sr_phase_task FROM site_recovery_vms WHERE sr_phase != ''").fetchall()


def test_a_table_left_with_only_some_fence_columns_is_finished_and_keeps_its_marks(db):
    _drop_fence_columns(db, keep=('fence_state',))
    _add_vm(db, 'em', 'emergency')
    _add_vm(db, 'done', 'emergency', fence_state='fenced')
    db._init_db()
    assert set(FENCE) <= set(_cols(db, 'site_recovery_vms'))
    assert _fence_of(db, 'em') == 'review'
    assert _fence_of(db, 'done') == 'fenced', 'a mark a fence wrote was overwritten'


def test_the_replica_vmid_fill_that_failed_is_tried_again(db):
    db.conn.execute('ALTER TABLE cross_cluster_replications DROP COLUMN replica_vmid')
    db.conn.execute("INSERT INTO cross_cluster_replications (id, vmid, source_cluster, target_cluster, "
                    "schedule, target_vmid, last_ok_at, last_error) "
                    "VALUES ('j1', 100, 'c1', 'c1', '*/15 * * * *', 9100, '2026-12-01T00:00:00', '')")
    db.conn.commit()
    _deny(db, lambda action, arg1, arg2: action == SQLITE_UPDATE and arg1 == 'cross_cluster_replications'
          and arg2 == 'replica_vmid')
    db._init_db()
    db.conn.set_authorizer(None)
    assert 'replica_vmid' not in _cols(db, 'cross_cluster_replications')

    db._init_db()
    row = db.conn.execute("SELECT replica_vmid FROM cross_cluster_replications WHERE id = 'j1'").fetchone()
    assert row[0] == 9100


def _lab(db, cluster_id='c1'):
    """The row of a cluster: a sample lands only while the row of its cluster is there."""
    db.save_cluster(cluster_id, {'name': 'lab', 'host': '10.0.0.1', 'user': 'root@pam', 'pass': 'pw'})


def _smart(db, cluster_id, n=5):
    db.add_smart_samples(cluster_id, 'n1', [('serial:a', '/dev/sda', NOW + i, 'PASSED', 97, 0, 0, None, 31, 1)
                                            for i in range(n)])


def _smart_count(db, cluster_id):
    return db.conn.execute('SELECT COUNT(*) FROM smart_history WHERE cluster_id = ?', (cluster_id,)).fetchone()[0]


def test_a_cluster_delete_that_fails_keeps_the_cluster_with_its_history(db):
    db.save_cluster('c1', {'name': 'lab', 'host': '10.0.0.1', 'user': 'root@pam', 'pass': 'pw'})
    _smart(db, 'c1')
    _deny(db, lambda action, arg1, arg2: action == 9 and arg1 == 'clusters')     # SQLITE_DELETE
    with pytest.raises(Exception, match='not authorized'):
        db.delete_cluster('c1')
    db.conn.set_authorizer(None)
    assert db.get_cluster('c1') is not None
    assert _smart_count(db, 'c1') == 5
    assert not db.conn.in_transaction

    db.delete_cluster('c1')
    assert db.get_cluster('c1') is None and _smart_count(db, 'c1') == 0


def test_a_database_without_the_smart_table_still_deletes_a_cluster(db):
    db.save_cluster('c1', {'name': 'lab', 'host': '10.0.0.1', 'user': 'root@pam', 'pass': 'pw'})
    db.conn.execute('DROP TABLE smart_history')
    db.conn.commit()
    db.delete_cluster('c1')
    assert db.get_cluster('c1') is None


def test_a_smart_batch_whose_commit_fails_leaves_nothing_open(db, monkeypatch):
    _lab(db)
    real = db.conn

    class _Failing:
        def __getattr__(self, name):
            return getattr(real, name)

        def commit(self):
            raise sqlite3.OperationalError('disk I/O error')
    monkeypatch.setattr(type(db), 'conn', property(lambda self: _Failing()))
    with pytest.raises(sqlite3.OperationalError):
        _smart(db, 'c1')
    with pytest.raises(sqlite3.OperationalError):
        db.save_all_sessions({'tok': {'user': 'ada', 'created': 'x', 'expires': 'y'}})
    monkeypatch.undo()
    assert not real.in_transaction
    real.commit()
    assert _smart_count(db, 'c1') == 0
    assert real.execute('SELECT COUNT(*) FROM sessions').fetchone()[0] == 0


def test_the_earliest_reading_of_an_hour_is_kept_also_when_it_was_stored_later(db):
    _lab(db)
    old = NOW - 3 * DAY + 3600
    # a clock that went back: 10:05 stored first, 10:02 after it
    db.add_smart_samples('c1', 'n1', [('serial:a', '/dev/sda', old + 300, 'PASSED', 90, 0, 0, None, 30, 1)])
    db.add_smart_samples('c1', 'n1', [('serial:a', '/dev/sda', old + 120, 'PASSED', 91, 0, 0, None, 30, 1)])
    db.prune_smart_history(NOW)
    assert [r['ts'] for r in db.smart_history('c1', 'n1', 'serial:a', 0)] == [old + 120]


def test_a_sample_that_was_dated_ahead_does_not_cut_a_gap_into_the_thinning(db):
    """Passes every quarter hour, prune then store, as the collector runs them; one sample of
    another disk was dated ahead to the middle of a later interval. When that time came it was
    the newest sample, and the thinning started at it instead of at the last pass."""
    _lab(db)
    start = NOW - 3 * DAY
    ahead = start + DAY + 7 * 900 + 600
    db._smart_thinned_at = 0
    for i in range(3 * 24 * 4 + 1):
        ts = start + 900 * i
        db.prune_smart_history(ts)
        rows = [('serial:a', '/dev/sda', ts, 'PASSED', 97, 0, 0, None, 31, 1)]
        if i == 1:
            rows.append(('serial:x', '/dev/sdx', ahead, 'PASSED', 97, 0, 0, None, 31, 1))
        db.add_smart_samples('c1', 'n1', rows)
    a = [r['ts'] for r in db.smart_history('c1', 'n1', 'serial:a', 0)]
    older = [ts for ts in a if ts < NOW - DAY]
    assert older, 'no sample landed: the thinning was looked at in an empty table'
    hours = [ts // 3600 for ts in older]
    assert len(hours) == len(set(hours)), f'more than one sample in an hour: {older}'


def test_a_connection_whose_close_fails_is_not_released(db):
    class _Conn:
        in_transaction = False

        def close(self):
            raise sqlite3.ProgrammingError('cannot close')
    stuck = _Conn()
    db._local.conn = stuck
    try:
        assert db.release_connection() is False
        assert db._local.conn is stuck
    finally:
        db._local.conn = None
