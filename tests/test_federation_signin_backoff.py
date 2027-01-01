"""The renewal of a sign-in assertion at a home that does not answer.

Every request of an account that signed in here through its home asks principal(), and
once the assertion is near its end that renews it at the home. A home that is down must not
park the request pool here: it is asked once, not by every request of every session one after
the other, and not again for RENEW_BACKOFF seconds; a request whose assertion is still good
does not wait for another session's renewal, one whose assertion ran out waits RENEW_WAIT
seconds at most.

MK Dec 2026
"""
import json
import threading
import time

import pytest

from pegaprox.core import federation as fed
from pegaprox.core import federation_signin as fsign
from pegaprox.utils import auth

HOME = 'h' * 32


@pytest.fixture
def home_down(monkeypatch):
    """A home that takes 0.3 s to give no answer; the sessions here are not written."""
    dials = []

    def call_peer(iid, method, path, body=None, read_timeout=10, **kw):
        dials.append(path)
        time.sleep(0.3)
        return 0, None, {}
    monkeypatch.setattr(fed, 'call_peer', call_peer)
    monkeypatch.setattr(auth, 'save_sessions', lambda *a, **k: None)
    made = []

    def session(name, exp):
        sid = f'fed-renew-{name}'
        asr = {'a': json.dumps({'home': HOME, 'born': '', 'exp': exp}), 's': 'x'}
        with auth.sessions_lock:
            auth.active_sessions[sid] = {'user': name, 'fed_assert': asr, 'fed_sh': 'sh'}
        made.append(sid)
        return sid
    yield dials, session
    with auth.sessions_lock:
        for sid in made:
            auth.active_sessions.pop(sid, None)


def _all_at_once(fn, items):
    out, threads = {}, []

    def one(item):
        started = time.monotonic()
        got = fn(item)
        out[item] = (time.monotonic() - started, got)
    for item in items:
        threads.append(threading.Thread(target=one, args=(item,)))
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    return out


def test_ten_sessions_of_a_silent_home_ask_it_once(home_down):
    dials, session = home_down
    now = int(time.time())
    sids = [session(f'u{i}', now + 30) for i in range(10)]
    got = _all_at_once(lambda sid: fsign.principal(sid, sid.split('-')[-1], ''), sids)
    assert dials == [fsign.RENEW_PATH]
    # nobody waited behind the one renewal, and every assertion still good was handed out
    assert max(wait for wait, _p in got.values()) < 1.0
    assert all(p is not None for _w, p in got.values())


def test_a_failed_renewal_is_not_tried_again_at_once(home_down):
    dials, session = home_down
    sid = session('u1', int(time.time()) + 30)
    fsign.principal(sid, 'u1', '')
    fsign.principal(sid, 'u1', '')
    other = session('u2', int(time.time()) + 30)
    fsign.principal(other, 'u2', '')
    assert len(dials) == 1
    # once the backoff is over the home is asked again
    fed._runtime['renew_failed'][HOME] -= fsign.RENEW_BACKOFF + 1
    fsign.principal(sid, 'u1', '')
    assert len(dials) == 2


def test_an_assertion_that_ran_out_waits_a_little_at_most(home_down, monkeypatch):
    dials, session = home_down
    monkeypatch.setattr(fsign, 'RENEW_WAIT', 0.2)
    sids = [session(f'o{i}', int(time.time()) - 600) for i in range(5)]
    got = _all_at_once(lambda sid: fsign.principal(sid, sid.split('-')[-1], ''), sids)
    assert dials == [fsign.RENEW_PATH]
    assert all(p is None for _w, p in got.values())
    assert max(wait for wait, _p in got.values()) < 1.0


def test_an_answer_of_the_home_ends_the_backoff():
    fsign._note_renewal(HOME, 0)
    assert fsign._home_quiet(HOME)
    fsign._note_renewal(HOME, 403)
    assert not fsign._home_quiet(HOME)
    for status in (429, 503):
        fsign._note_renewal(HOME, status)
        assert fsign._home_quiet(HOME)
        fsign._note_renewal(HOME, 200)


def test_a_slow_home_holds_up_no_request_behind_it(home_down, monkeypatch):
    """A home that answers, slowly: the sessions whose assertion is still good do not queue
    behind the one renewal under way, they renew at a later request."""
    dials, session = home_down

    def slow(iid, method, path, body=None, read_timeout=10, **kw):
        dials.append(path)
        time.sleep(0.4)
        return 200, {}, {}
    monkeypatch.setattr(fed, 'call_peer', slow)
    now = int(time.time())
    sids = [session(f's{i}', now + 30) for i in range(8)]
    got = _all_at_once(lambda sid: fsign.principal(sid, sid.split('-')[-1], ''), sids)
    assert len(dials) < 3, dials
    assert max(wait for wait, _p in got.values()) < 1.0
    assert all(p is not None for _w, p in got.values())
