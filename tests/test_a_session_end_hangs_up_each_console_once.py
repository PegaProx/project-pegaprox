"""The end of a session hangs up each of its consoles once.

end_session_channels collected the held consoles of the session with _hang_up_held, which hangs
them up with the lock held, and then hung up each one it got back a second time: a socket was shut
down twice and a polling console's end() ran twice.

MK Dec 2026
"""
from pegaprox.utils import realtime as rt


def test_a_polling_console_of_an_ended_session_is_ended_once():
    ended = []
    key, ok = rt.hold_console('once-alice', lambda: ended.append('end'), sid='s-once')
    assert key is not None and ok is True
    try:
        n = rt.end_session_channels('once-alice', sids={'s-once'})
        assert ended == ['end'], ended
        assert n >= 1
        # gone from the count: a second end of the session finds nothing to hang up
        assert rt.end_session_channels('once-alice', sids={'s-once'}) == 0
        assert ended == ['end'], ended
    finally:
        rt.release_websocket(key)


def test_another_session_of_the_account_keeps_its_console():
    ended = []
    key, ok = rt.hold_console('once-bob', lambda: ended.append('end'), sid='s-keep')
    assert ok is True
    try:
        rt.end_session_channels('once-bob', sids={'s-other'})
        assert ended == []
    finally:
        rt.release_websocket(key)
