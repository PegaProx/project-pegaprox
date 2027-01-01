"""A console of another site's guest ends with the session it was opened under.

federation_console spends this instance's ws token, asks the other site twice (the console
token, the console server) and only then holds the socket. A sign-out in between found no
socket to end, and nothing asked again while it relayed: the tunnel took keys for as long
as the page kept it open. The session is asked once the socket is held, and again every
CONSOLE_REAUTHZ_INTERVAL seconds while it relays. MK Jan 2027
"""
import websocket

import pegaprox.api.vms as vms
import pegaprox.utils.auth as authmod
import tests.test_federation_relay as tfr
from tests.test_federation import _defaults_out_of_the_config_dir, _fresh_budgets  # noqa: F401
from tests.test_federation_relay import _FakeUpstream, _FakeWS, _console, _fresh_relay, linked, relay  # noqa: F401


class _ScriptedWS(_FakeWS):
    """The browser's side, where a callable among `incoming` runs in place of a frame."""

    def receive(self, timeout=None):
        if self.incoming and callable(self.incoming[0]):
            self.incoming.pop(0)()
            return None
        return super().receive(timeout)


def test_a_sign_out_while_it_opens_leaves_nothing_relayed(linked, monkeypatch):
    a, b = linked
    real = relay.take_tunnel

    def take(username, iid_):
        # lands while the other site is asked for its console token
        authmod.invalidate_all_user_sessions(username)
        return real(username, iid_)
    monkeypatch.setattr(relay, 'take_tunnel', take)
    upstream = _FakeUpstream()
    ws, opened = _console(a, b, monkeypatch, upstream=upstream)
    assert upstream.sent == [], 'the tunnel relayed for a session that had signed out'
    assert upstream.closed


def test_a_sign_out_while_it_relays_ends_it(linked, monkeypatch):
    monkeypatch.setattr(vms, 'CONSOLE_REAUTHZ_INTERVAL', 0)
    monkeypatch.setattr(tfr, '_FakeWS', _ScriptedWS)
    a, b = linked
    upstream = _FakeUpstream()
    _console(a, b, monkeypatch, upstream=upstream,
             incoming=('before', lambda: authmod.invalidate_all_user_sessions('alice'), 'after'))
    assert upstream.sent == [(websocket.ABNF.OPCODE_TEXT, 'before')], upstream.sent


def test_a_session_that_stands_keeps_relaying(linked, monkeypatch):
    monkeypatch.setattr(vms, 'CONSOLE_REAUTHZ_INTERVAL', 0)
    monkeypatch.setattr(tfr, '_FakeWS', _ScriptedWS)
    a, b = linked
    upstream = _FakeUpstream()
    _console(a, b, monkeypatch, upstream=upstream, incoming=('before', lambda: None, 'after'))
    assert upstream.sent == [(websocket.ABNF.OPCODE_TEXT, 'before'), (websocket.ABNF.OPCODE_TEXT, 'after')]
