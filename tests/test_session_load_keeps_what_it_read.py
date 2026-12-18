"""The start reads the sessions, then deletes the rows of the expired ones.

A failed delete of an expired row went down the same branch as a failed read: the log said
the process started without sessions while the ones read were in use, and the loop stopped
at the first failure, so the expired sessions after it stayed in memory. The read and the
cleanup fail apart now, and every expired session is out of memory before a row goes.

MK Dec 2026
"""
import logging
import time

import pytest

import pegaprox.utils.auth as auth


class _Db:
    def __init__(self, sessions, delete_fails=False, read_fails=False):
        self.sessions, self.delete_fails, self.read_fails = sessions, delete_fails, read_fails
        self.deleted = []

    def get_all_sessions(self):
        if self.read_fails:
            raise RuntimeError('database is locked')
        return dict(self.sessions)

    def delete_session(self, sid):
        if self.delete_fails:
            raise RuntimeError('database is locked')
        self.deleted.append(sid)


@pytest.fixture
def loaded(monkeypatch):
    monkeypatch.setattr(auth, 'active_sessions', {}, raising=False)
    monkeypatch.setattr(auth, 'get_session_timeout', lambda: 3600)
    now = time.time()

    def run(db):
        monkeypatch.setattr(auth, 'get_db', lambda: db)
        auth.load_sessions()
        return auth.active_sessions
    sessions = {'live': {'user': 'ada', 'last_activity': now - 60},
                'old1': {'user': 'bob', 'last_activity': now - 7200},
                'old2': {'user': 'eve', 'last_activity': now - 9000}}
    return run, sessions


def test_a_failed_cleanup_keeps_the_sessions_read_and_drops_every_expired_one(loaded, caplog):
    run, sessions = loaded
    with caplog.at_level(logging.INFO):
        got = run(_Db(sessions, delete_fails=True))
    assert set(got) == {'live'}
    said = caplog.text
    assert 'starting without sessions' not in said
    assert 'expired' in said and 'Loaded 1 sessions' in said


def test_the_expired_rows_go_when_the_database_takes_it(loaded):
    run, sessions = loaded
    db = _Db(sessions)
    assert set(run(db)) == {'live'}
    assert sorted(db.deleted) == ['old1', 'old2']


def test_a_failed_read_starts_without_sessions(loaded, caplog):
    run, sessions = loaded
    with caplog.at_level(logging.INFO):
        assert run(_Db(sessions, read_fails=True)) == {}
    assert 'starting without sessions' in caplog.text
