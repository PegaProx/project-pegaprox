"""The syslog retention prune runs beside the flushes and deletes in slices.

_drain_loop wrote the queued messages and, once an hour, ran the prune in the same loop: no
batch was written while it ran. The prune deleted an hour of expired rows in one statement,
each firing the FTS trigger (about 150 us a row), and the size cap deleted a tenth of the
table per step: at 300 msg/s from 200 nodes that is about 1.08M rows and 164 s, against an
ingest queue of 20000 (about 67 s), so about 29k messages a hour were dropped. The prune now
runs in a thread of its own, one at a time, and commits every _PRUNE_SLICE rows.

MK Dec 2026
"""
import datetime
import time as _time_module
import queue
import threading

import gevent
import pytest
from gevent import monkey

import pegaprox.background.syslog_server as sl

_real_sleep = monkey.get_original('time', 'sleep')


@pytest.fixture
def syslog_db(tmp_path, monkeypatch):
    monkeypatch.setattr(sl, 'DB_FILE', str(tmp_path / 'syslog.db'))
    conn = sl._open_db()
    conn.execute("CREATE TABLE IF NOT EXISTS logs (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                 "timestamp TEXT, hostname TEXT, severity TEXT, message TEXT)")
    conn.commit()
    conn.close()
    import pegaprox.api.helpers as helpers
    monkeypatch.setattr(helpers, 'load_server_settings',
                        lambda: {'syslog_retention_days': 30, 'syslog_max_db_mb': 0})
    return str(tmp_path / 'syslog.db')


def _fill(rows, age_days):
    when = (datetime.datetime.now() - datetime.timedelta(days=age_days)).isoformat()
    conn = sl._open_db()
    conn.executemany("INSERT INTO logs (timestamp, hostname, severity, message) VALUES (?,?,?,?)",
                     [(when, 'h', 'info', 'm') for _ in range(rows)])
    conn.commit()
    conn.close()


def test_the_retention_delete_commits_a_slice_at_a_time(syslog_db, monkeypatch):
    monkeypatch.setattr(sl, '_PRUNE_SLICE', 100, raising=False)
    monkeypatch.setattr(sl, '_PRUNE_PAUSE_S', 0, raising=False)
    _fill(1050, age_days=40)
    _fill(30, age_days=1)
    per_commit = []
    real_open = sl._open_db

    def open_db(*a, **kw):
        conn = real_open(*a, **kw)

        class _Counted:
            def __init__(self):
                self.seen = 0

            def __getattr__(self, name):
                return getattr(conn, name)

            def commit(self):
                per_commit.append(conn.total_changes - self.seen)
                self.seen = conn.total_changes
                return conn.commit()
        return _Counted()
    monkeypatch.setattr(sl, '_open_db', open_db)

    sl._prune_old_logs()

    monkeypatch.setattr(sl, '_open_db', real_open)
    conn = real_open()
    left = conn.execute('SELECT COUNT(*) FROM logs').fetchone()[0]
    conn.close()
    assert left == 30
    deleted = [n for n in per_commit if n]
    assert sum(deleted) == 1050
    assert max(deleted) <= 100, f'one transaction deleted {max(deleted)} rows'


def test_the_first_prune_runs_soon_after_the_start_of_a_freshly_booted_host(monkeypatch):
    # MK Dec 2026 - the monotonic clock counts from the boot: a host up for minutes waited an
    # hour for its first prune, and the test below never saw one on a fresh CI runner
    monkeypatch.setattr(sl, '_stop_event', threading.Event())
    monkeypatch.setattr(sl, '_LOG_QUEUE', queue.Queue(maxsize=100))
    # two minutes after the boot, for the drain loop only: the queue's own waits keep the
    # real clock
    class _Booted:
        def __getattr__(self, name):
            return getattr(_time_module, name)

        @staticmethod
        def monotonic():
            return 120.0
    monkeypatch.setattr(sl, 'time', _Booted())
    pruned = []
    monkeypatch.setattr(sl, '_flush_batch', lambda batch: None)
    monkeypatch.setattr(sl, '_prune_old_logs', lambda: pruned.append(1))

    loop = gevent.spawn(sl._drain_loop)
    try:
        sl._LOG_QUEUE.put_nowait(('first',))
        for _ in range(500):
            if pruned:
                break
            gevent.sleep(0.01)
        assert pruned, 'no prune after the start of a host booted two minutes ago'
    finally:
        sl._stop_event.set()
        loop.join(timeout=5)


def test_the_flushes_go_on_while_a_prune_runs(monkeypatch):
    monkeypatch.setattr(sl, '_stop_event', threading.Event())
    monkeypatch.setattr(sl, '_LOG_QUEUE', queue.Queue(maxsize=100))
    flushed, prune = [], {'running': False, 'release': False}

    def flush(batch):
        flushed.append(len(batch))

    def slow_prune():
        prune['running'] = True
        # MK Dec 2026 - up to 30 s, released at the end: on a loaded CI runner the threadpool
        # took over 3 s to start it, and the waits below stop as soon as they see their state
        for _ in range(3000):
            if prune['release']:
                break
            _real_sleep(0.01)
        prune['running'] = False
    monkeypatch.setattr(sl, '_flush_batch', flush)
    monkeypatch.setattr(sl, '_prune_old_logs', slow_prune)

    loop = gevent.spawn(sl._drain_loop)
    try:
        sl._LOG_QUEUE.put_nowait(('first',))
        for _ in range(2000):
            if flushed and prune['running']:
                break
            gevent.sleep(0.01)
        assert flushed and prune['running'], (flushed, prune)
        sl._LOG_QUEUE.put_nowait(('second',))
        for _ in range(2000):
            if len(flushed) >= 2:
                break
            gevent.sleep(0.01)
        assert len(flushed) >= 2 and prune['running'], \
            f'no batch was written while the prune ran: {flushed}, {prune}'
    finally:
        prune['release'] = True
        sl._stop_event.set()
        loop.join(timeout=5)
