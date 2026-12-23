"""Sessions the database cannot give are none, not the ones of an old file.

When load_sessions could not read the sessions table it fell back to sessions.enc or
sessions.json, the files of the time before SQLite. The move to the database imports them
once and leaves them where they are, so on an instance that came from back then every
session of that time, a revoked one included, came back into memory, and nothing pruned
the expired ones on that path. users.enc was moved aside for the same reason (#1053).

Now an unreadable table starts the process without sessions: everyone signs in again. MK
"""
import json

from pegaprox.utils import auth


def _broken():
    raise RuntimeError('database disk image is malformed')


def test_an_unreadable_session_table_brings_no_old_session_back(monkeypatch, tmp_path):
    legacy = tmp_path / 'sessions.json'
    legacy.write_text(json.dumps({'token-of-back-then': {
        'user': 'admin', 'role': 'admin', 'created': 1, 'last_activity': 1}}))
    monkeypatch.setattr(auth, 'SESSIONS_FILE', str(legacy))
    monkeypatch.setattr(auth, 'SESSIONS_FILE_ENCRYPTED', str(tmp_path / 'sessions.enc'))
    monkeypatch.setattr(auth, 'get_db', _broken)
    monkeypatch.setattr(auth, 'active_sessions', {})

    auth.load_sessions()

    assert auth.active_sessions == {}, f'old sessions came back: {list(auth.active_sessions)}'


def test_a_readable_session_table_is_what_is_loaded(monkeypatch):
    now = auth.time.time()

    class _Db:
        def get_all_sessions(self):
            return {'live': {'user': 'u', 'role': 'admin', 'last_activity': now}}

        def delete_session(self, sid):
            raise AssertionError(f'{sid} is not expired')

    monkeypatch.setattr(auth, 'get_db', lambda: _Db())
    monkeypatch.setattr(auth, 'get_session_timeout', lambda: 3600)
    monkeypatch.setattr(auth, 'active_sessions', {})

    auth.load_sessions()

    assert list(auth.active_sessions) == ['live']
