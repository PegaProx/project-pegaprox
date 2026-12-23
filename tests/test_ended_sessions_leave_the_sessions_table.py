"""The sessions table holds the live sessions, written in one transaction.

save_sessions() runs on every login, logout, expiry and rotation. It upserted each live
session with a commit of its own (60 commits and about 26 ms on the hub at 25 users) and never
removed the row of a session that had ended, so a job that logs in every minute left 1440 rows
a day until the next restart. The table now mirrors the live sessions, in one commit.

MK Dec 2026
"""
import time

import pegaprox.utils.auth as authmod


def _rows(db):
    return db.conn.execute('SELECT COUNT(*) FROM sessions').fetchone()[0]


def _save():
    # the integration app swaps save_sessions for a no-op and keeps the real one aside
    getattr(authmod, '_real_save_sessions', authmod.save_sessions)()


def test_the_table_follows_the_live_sessions_in_one_commit(db, monkeypatch):
    now = time.time()
    sessions = {f'tok{i}': {'user': f'u{i % 5}', 'last_activity': now, 'ip': '10.0.0.1'}
                for i in range(60)}
    monkeypatch.setattr(authmod, 'active_sessions', sessions)
    monkeypatch.setattr(authmod, 'get_session_timeout', lambda: 3600)
    seen = []
    db.conn.set_trace_callback(seen.append)
    try:
        _save()
    finally:
        db.conn.set_trace_callback(None)
    commits = [s for s in seen if s.strip().upper() == 'COMMIT']
    assert _rows(db) == 60
    assert len(commits) == 1, f'{len(commits)} commits for 60 sessions'

    # 50 logouts and a login: 11 live sessions, 11 rows
    for i in range(50):
        sessions.pop(f'tok{i}')
    sessions['fresh'] = {'user': 'u1', 'last_activity': now}
    _save()
    assert _rows(db) == 11

    # and an expired one goes with the next save
    sessions['fresh']['last_activity'] = now - 7200
    _save()
    assert _rows(db) == 10
