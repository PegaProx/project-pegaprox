"""The SSE token of a revoked API token opens no stream.

An SSE token is bound to the session or API token that minted it (sid / token_id)
and can be reused for its whole TTL (SSE_TOKEN_TTL, 600 s). Signing out drops the
session's SSE tokens, but revoking an API token (DELETE /api/auth/tokens/<id>, by its
owner or by an admin) drops none, and /api/sse/updates opened a stream on the SSE token
alone. Only the stream's own re-check, 30 s later, asked whether the API token still
stood. Whoever had minted an SSE token with a stolen API token kept opening streams for
up to ten minutes after the owner revoked it, each one fed live frames of the clusters.

The stream route now asks, when a stream opens, whether the API token behind the SSE
token still stands, and answers 401 when it does not. A session's SSE tokens already go
with the session. A live API token and a live session still get their streams and frames.
"""
import pytest

import pegaprox.api.realtime as rt
import pegaprox.globals as ppglobals
import pegaprox.utils.auth as authmod
import pegaprox.utils.realtime as rtu

ROW = {'vmid': 100, 'type': 'qemu', 'name': 'payroll-db', 'node': 'pve1', 'status': 'running'}


@pytest.fixture
def alice(api, seed):
    ppglobals.sse_tokens.clear()
    ppglobals.sse_clients.clear()
    seed.user('alice', role='user')
    yield api.as_user({'username': 'alice', 'role': 'user'})
    ppglobals.sse_tokens.clear()
    ppglobals.sse_clients.clear()


def _sse_token(client, headers=None):
    r = client.post('/api/sse/token', json={}, headers=headers)
    assert r.status_code == 200, r.get_json()
    return r.get_json()['token']


def _stream(app, token):
    """Open the stream as the server runs it; (status, the first frame after the connect
    envelope, or None)."""
    before = set(ppglobals.sse_clients)
    with app.test_request_context(f'/api/sse/updates?token={token}&clusters=cluster_1'):
        resp = rt.sse_updates()
    if isinstance(resp, tuple):
        return resp[1], None
    if resp.status_code != 200:
        return resp.status_code, None
    gen = resp.response
    try:
        next(gen)                                   # the connect envelope
        assert set(ppglobals.sse_clients) - before, 'the stream did not register'
        rtu.broadcast_sse('resources', [dict(ROW)], 'cluster_1')
        return 200, next(gen)
    finally:
        gen.close()


def _stolen_token(api):
    res = authmod.create_api_token('alice', 'ci', role='user')
    stolen = {'Authorization': f"Bearer {res['token']}"}
    return res['token_id'], stolen, _sse_token(api.anon(), headers=stolen)


def test_the_owner_revoking_the_api_token_refuses_its_sse_token(api, alice):
    token_id, stolen, token = _stolen_token(api)

    r = alice.delete(f'/api/auth/tokens/{token_id}')
    assert r.status_code == 200, r.get_json()
    assert api.anon().get('/api/auth/tokens', headers=stolen).status_code == 401

    status, frame = _stream(api.app, token)
    assert status == 401, (
        f'a stream opened with the SSE token of a revoked API token answered {status} '
        f'and received: {(frame or b"")[:160]!r}')


def test_an_admin_revoking_the_api_token_refuses_its_sse_token(api, seed, alice):
    token_id, _stolen, token = _stolen_token(api)
    admin = api.as_user(seed.user('root', role='admin'))

    r = admin.delete(f'/api/auth/tokens/{token_id}')
    assert r.status_code == 200, r.get_json()

    status, _frame = _stream(api.app, token)
    assert status == 401


def test_a_live_api_token_still_streams(api, alice):
    """Control: nothing revoked, the same SSE token opens a stream that gets the frame."""
    _token_id, _stolen, token = _stolen_token(api)

    status, frame = _stream(api.app, token)

    assert status == 200
    assert b'payroll-db' in frame, frame


def test_a_live_session_still_streams_and_a_signed_out_one_does_not(api, alice):
    """Control on the session side: it streams while the session stands, and signing out
    refuses the SSE token as before."""
    token = _sse_token(alice)
    status, frame = _stream(api.app, token)
    assert status == 200 and b'payroll-db' in frame, (status, frame)

    assert alice.post('/api/auth/logout', json={}).status_code == 200
    status, _frame = _stream(api.app, token)
    assert status == 401
