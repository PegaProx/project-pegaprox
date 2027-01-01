"""An open console ends with the session or API token it was opened under.

The consoles ask again every 30 s whether the account may still use them
(vms._RecheckedConsole), but they asked about the account only. A ws token minted with an
API token recorded nothing of that token, so a console opened with it went on taking keys
after the token was revoked or ran out, while the token itself got 401 on every route. A
session that ended while its console was still opening (the ws token spent, the socket not
yet held, so end_session_channels found nothing) left that console relaying.

The ws token records the API token now, the recheck asks for the session or API token
before the account, a console whose credential is gone by the time its relay starts is
hung up at its first read, and revoking an API token hangs up what it opened at once.
The clock of the console code is moved on as in
test_open_consoles_end_when_the_right_is_taken_away. MK Jan 2027
"""
from datetime import datetime, timedelta

import pytest

import pegaprox.api.vms as vms
import pegaprox.globals as ppglobals
import pegaprox.utils.auth as authmod
import pegaprox.utils.realtime as rtu
import test_vm_terminal_main_port as term
from test_open_consoles_end_when_the_right_is_taken_away import (  # noqa: F401
    _TermPage, _later, _relay_to_pve, _terminal, clock)
from test_vm_terminal_main_port import pve  # noqa: F401

VNC = '/api/clusters/cluster_1/vms/pve2/qemu/100/vncwebsocket'


def _vnc(api, monkeypatch, query, page):
    forwarded = []
    monkeypatch.setattr(vms, '_vnc_relay', _relay_to_pve(forwarded))
    view = api.app.view_functions['__flask_sock.vnc_websocket_proxy'].__wrapped__
    with api.app.test_request_context(f'{VNC}?{query}'):
        view(page, 'cluster_1', 'pve2', 'qemu', 100)
    return forwarded


def _bearer_token(api, api_token):
    r = api.anon().post('/api/ws/token', json={}, headers={'Authorization': f'Bearer {api_token}'})
    assert r.status_code == 200, r.get_json()
    return r.get_json()['token']


@pytest.fixture
def vera(api, seed):
    """A viewer of the default tenant (it opens consoles) with an API token."""
    term._cluster(api)
    seed.user('vera', role='viewer')
    return authmod.create_api_token('vera', 'ci', role='viewer')


def _revoke(db, token_id):
    def change():
        db.conn.execute('UPDATE api_tokens SET revoked = 1 WHERE id = ?', (token_id,))
        db.conn.commit()
    return change


def _expire(db, token_id):
    def change():
        db.conn.execute('UPDATE api_tokens SET expires_at = ? WHERE id = ?',
                        ((datetime.now() - timedelta(minutes=1)).isoformat(), token_id))
        db.conn.commit()
    return change


# --- the API token ----------------------------------------------------------------------------

def test_the_ws_token_names_the_api_token_it_was_minted_with(api, vera):
    tok = _bearer_token(api, vera['token'])
    assert ppglobals.ws_tokens[tok]['token_id'] == vera['token_id']
    assert ppglobals.ws_tokens[tok]['sid'] is None


@pytest.mark.parametrize('change', ['revoked', 'expired', 'kept'])
def test_the_vnc_console_of_an_api_token_takes_no_key_once_the_token_is_gone(api, db, vera, clock,
                                                                             monkeypatch, change):
    what = {'revoked': _revoke, 'expired': _expire}.get(change)
    page = _TermPage(b'key-down', _later(clock, what(db, vera['token_id']) if what else None), b'key-after')
    forwarded = _vnc(api, monkeypatch, f"token={_bearer_token(api, vera['token'])}", page)

    assert b'key-down' in forwarded, forwarded
    if what:
        assert b'key-after' not in forwarded, f'the console took a key after its API token was {change}'
        assert page.closed == (1008, 'Permission denied'), page.closed
    else:
        assert b'key-after' in forwarded, forwarded


def test_the_terminal_of_a_revoked_api_token_takes_no_more_input(api, db, vera, clock, pve):
    page = _terminal(api, term._query(f"token={_bearer_token(api, vera['token'])}"),
                     _TermPage('ls\n', _later(clock, _revoke(db, vera['token_id'])), 'cat /etc/shadow\n'))
    sent = pve.sockets[0].sent[1:]
    assert '0:3:ls\n' in sent, sent
    assert not any('shadow' in m for m in sent), sent
    assert term._errors(page) == ['Permission denied'], page.sent


@pytest.mark.parametrize('who', ['owner', 'admin'])
def test_revoking_the_api_token_hangs_up_what_it_opened_at_once(api, seed, vera, who):
    """Not on the next check: the revoke route ends the consoles held with the token and
    drops the ws tokens it minted and did not spend yet."""
    ended = []
    key, held = rtu.hold_console('vera', lambda: ended.append('console'), token_id=vera['token_id'])
    assert held is True
    other_key, _ = rtu.hold_console('vera', lambda: ended.append('another console'))
    unspent = _bearer_token(api, vera['token'])
    client = api.as_user(seed.db.get_user('vera') | {'username': 'vera'}) if who == 'owner' \
        else api.as_user(seed.user('root', role='admin'))
    r = client.delete(f"/api/auth/tokens/{vera['token_id']}")
    assert r.status_code == 200, r.get_json()
    assert ended == ['console']
    assert key not in rtu._held_ws and other_key in rtu._held_ws
    assert unspent not in ppglobals.ws_tokens


# --- the session ------------------------------------------------------------------------------

def _signs_out_while_it_opens(monkeypatch, sid):
    """_console_authz, with the session signed out while it runs: the ws token is spent and
    the socket not held yet, so the sign-out has nothing to end."""
    real = vms._console_authz

    def authz(*a, **kw):
        authmod.invalidate_session(sid)
        return real(*a, **kw)
    monkeypatch.setattr(vms, '_console_authz', authz)


def test_a_console_whose_session_ended_while_it_opened_relays_nothing(api, seed, monkeypatch):
    term._cluster(api)
    tok = term._token(api, seed.user('walt', role='viewer'))
    _signs_out_while_it_opens(monkeypatch, ppglobals.ws_tokens[tok]['sid'])
    page = _TermPage(b'key-down')
    forwarded = _vnc(api, monkeypatch, f'token={tok}', page)
    assert forwarded == [], 'the console relayed for a session that had signed out'
    assert page.closed == (1008, 'Permission denied'), page.closed


def test_a_console_of_a_session_the_expiry_sweep_dropped_ends(api, seed, clock, monkeypatch):
    """A ?session= console. The sweep drops an expired session without asking what it opened
    (cleanup_expired_sessions); the console's next check finds it gone."""
    term._cluster(api)
    seed.user('walt', role='viewer')
    with api.app.test_request_context('/'):
        sid = authmod.create_session('walt', 'viewer')

    def swept():
        with authmod.sessions_lock:
            authmod.active_sessions.pop(sid, None)
    page = _TermPage(b'key-down', _later(clock, swept), b'key-after')
    forwarded = _vnc(api, monkeypatch, f'session={sid}', page)
    assert b'key-down' in forwarded and b'key-after' not in forwarded, forwarded


def test_a_console_another_site_opened_here_is_left_to_that_site(api, seed, clock, monkeypatch):
    """Its ws token carries the other site's session (fed:<home>:<handle>), which no session
    of this instance is: that site ends the tunnel (federation_console)."""
    term._cluster(api)
    seed.user('walt', role='viewer')
    tok = rtu.create_ws_token('walt', 'viewer', sid='fed:site-a:handle')
    page = _TermPage(b'key-down', _later(clock), b'key-after')
    forwarded = _vnc(api, monkeypatch, f'token={tok}', page)
    assert b'key-after' in forwarded, forwarded
