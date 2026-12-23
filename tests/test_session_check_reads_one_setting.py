"""An authenticated request reads the session timeout by its key, not the whole settings table.

validate_session asks get_session_timeout() on every request of a session, and that went
through load_server_settings(): SELECT * FROM server_settings, json.loads of every row and a
merge over about 200 defaults, 0.3-0.9 ms on the hub per request (a few percent of it at
25 users polling). It reads the one row now, with the same default.

MK Dec 2026
"""
import pytest

from pegaprox.constants import SESSION_TIMEOUT
from pegaprox.utils.auth import get_session_timeout


def test_the_timeout_is_one_keyed_read(db):
    for i in range(150):
        db.save_server_setting(f'filler_{i}', {'n': i, 'list': list(range(20))})
    seen = []
    db.conn.set_trace_callback(seen.append)
    try:
        assert get_session_timeout() == SESSION_TIMEOUT
        db.save_server_setting('session_timeout', 900)
        seen.clear()
        assert get_session_timeout() == 900
    finally:
        db.conn.set_trace_callback(None)
    reads = [s for s in seen if 'server_settings' in s]
    assert len(reads) == 1 and 'WHERE key' in reads[0], reads


def test_an_authenticated_request_does_not_read_every_setting(api, seed, db):
    for i in range(150):
        db.save_server_setting(f'filler_{i}', i)
    client = api.as_user(seed.user('ops', role='user'))
    # a route that reads no setting of its own (the auth check does, for what it reports)
    client.get('/api/clusters')
    seen = []
    db.conn.set_trace_callback(seen.append)
    try:
        r = client.get('/api/clusters')
    finally:
        db.conn.set_trace_callback(None)
    assert r.status_code == 200, r.status_code
    whole = [s for s in seen if 'FROM server_settings' in s and 'WHERE' not in s]
    assert whole == [], f'{len(whole)} reads of the whole settings table for one request'


@pytest.mark.parametrize('stored,want', [(None, SESSION_TIMEOUT), (1800, 1800)])
def test_a_stored_value_and_a_missing_one(db, stored, want):
    if stored is not None:
        db.save_server_setting('session_timeout', stored)
    assert get_session_timeout() == want
