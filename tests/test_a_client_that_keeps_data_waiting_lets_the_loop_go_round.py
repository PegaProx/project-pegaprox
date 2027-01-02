"""A client that keeps its data waiting does not keep the event loop from everybody else.

A greenlet gives the hub back only where it has to wait, and a read waits only while the
socket is empty. Three ways to keep it from ever being empty, none of them needs a login:
requests queued on one connection (pipelining: the next request line is in the buffer, a
route like /api/health does no I/O), a body sent in endless one-byte chunks (pywsgi parses
it a byte at a time), and websocket frames without payload (the reader parses 682 of them
from each recv and reads again). While it lasted no other request was answered and no timer
ran, the clocks that are meant to end such a connection among them.

Now the loop gets its turn once it went _HUB_HELD without one (utils.concurrent.hub_held, one
clock for all connections): before the next request of a connection, in the reads of a
request body, and after each batch of websocket frames. A client that waits for each answer
pays nothing. The real mixin runs on a real gevent pywsgi server, the client is a greenlet
of the same hub.
MK Jan 2027
"""
import io
import socket
import time
import types

import gevent
import pytest
from gevent.pool import Pool
from gevent.pywsgi import Input, WSGIHandler, WSGIServer

import pegaprox.app as app_mod
from pegaprox.utils import concurrent as cc

GET = b'GET /api/health HTTP/1.1\r\nHost: localhost\r\n\r\n'
# what one request keeps the hub for here without any I/O, like the health check
STEP = 0.002
QUEUED = 200


def _spin(seconds):
    until = time.perf_counter() + seconds
    while time.perf_counter() < until:
        pass


def _busy_app(environ, start_response):
    _spin(STEP)
    start_response('200 OK', [('Content-Type', 'text/plain'), ('Content-Length', '2')])
    return [b'ok']


@pytest.fixture
def port():
    handler = type('Handler', (app_mod._IdleTimeoutMixin, WSGIHandler), {})
    srv = WSGIServer(('127.0.0.1', 0), _busy_app, handler_class=handler, spawn=Pool(4),
                     log=None, error_log=None)
    srv.start()
    yield srv.server_port
    srv.stop(timeout=1)


def _answers(s, wanted):
    data = b''
    while data.count(b'HTTP/1.1 200') < wanted:
        chunk = s.recv(65536)
        assert chunk, 'the server closed the connection'
        data += chunk
    return data


def _longest_gap_while(work):
    """(the longest a 5 ms timer went without running, how long work() took)"""
    gaps, stop = [], []

    def tick():
        last = time.perf_counter()
        while not stop:
            gevent.sleep(0.005)
            now = time.perf_counter()
            gaps.append(now - last)
            last = now
    ticker = gevent.spawn(tick)
    gevent.sleep(0.05)
    start = time.perf_counter()
    try:
        work()
    finally:
        wall = time.perf_counter() - start
        gevent.sleep(0.02)
        stop.append(1)
        ticker.join()
    return max(gaps), wall


# --- queued requests -------------------------------------------------------------------------

def test_queued_requests_do_not_hold_the_loop(port):
    s = socket.create_connection(('127.0.0.1', port), timeout=30)

    def pipelined():
        s.sendall(GET * QUEUED)
        _answers(s, QUEUED)
    gap, wall = min(_longest_gap_while(pipelined), _longest_gap_while(pipelined))
    s.close()
    assert wall >= QUEUED * STEP
    assert gap < wall / 3, f'{gap:.2f}s of {wall:.2f}s went by without a round of the loop'


def test_another_connection_is_answered_while_one_has_requests_queued(port):
    attacker = socket.create_connection(('127.0.0.1', port), timeout=30)
    other = socket.create_connection(('127.0.0.1', port), timeout=30)
    answered = []

    def ask():
        gevent.sleep(0.05)
        other.sendall(GET)
        _answers(other, 1)
        answered.append(time.perf_counter())
    start = time.perf_counter()
    asking = gevent.spawn(ask)
    attacker.sendall(GET * QUEUED)
    _answers(attacker, QUEUED)
    wall = time.perf_counter() - start
    asking.join(timeout=10)
    attacker.close()
    other.close()
    assert answered and answered[0] - start < wall / 2, \
        f'the answer came {answered[0] - start:.2f}s into a queue of {wall:.2f}s'


def test_a_connection_that_waits_for_each_answer_pays_no_turn(port, monkeypatch):
    turns, turn = [], cc.yield_to_hub
    monkeypatch.setattr(cc, 'yield_to_hub', lambda: turns.append(1) or turn())
    s = socket.create_connection(('127.0.0.1', port), timeout=30)
    for _ in range(100):
        s.sendall(GET)
        _answers(s, 1)
    s.close()
    assert len(turns) <= 5, f'100 requests, each one waited for, took {len(turns)} turns'


# --- a body in one-byte chunks ---------------------------------------------------------------

class _Endless(io.RawIOBase):
    """One-byte chunks for as long as anybody reads, or until `give_up` seconds went by
    (so the test ends on a server that reads without end)."""

    def __init__(self, give_up):
        self.stop_at = time.monotonic() + give_up
        self.pending = b''

    def readable(self):
        return True

    def readinto(self, b):
        if time.monotonic() > self.stop_at:
            return 0
        while len(self.pending) < len(b):
            self.pending += b'1\r\nx\r\n' * 1024
        n = len(b)
        b[:n], self.pending = self.pending[:n], self.pending[n:]
        return n


def test_an_endless_chunked_body_ends_at_its_deadline_and_lets_others_run():
    raw = io.BufferedReader(_Endless(give_up=3.0))
    clock = app_mod._BodyDeadline(Input(raw, None, chunked_input=True), 0.2)
    done = []

    def discard():
        clock._discard()
        done.append(time.monotonic())
    start = time.monotonic()
    gap, _wall = _longest_gap_while(lambda: gevent.spawn(discard).join(timeout=10))
    assert done and done[0] - start < 1.5, 'the discard read on past the deadline of the body'
    assert clock.expired
    assert gap < 0.2, f'the loop went {gap:.2f}s without a round'
    # simple-websocket still finds the socket file itself
    assert clock.rfile is raw


def test_a_body_read_in_turn_comes_through_whole():
    data = b''.join(b'%x\r\n%s\r\n' % (len(p), p) for p in [b'a' * 5000, b'b' * 17, b'c' * 70000]) + b'0\r\n\r\n'
    clock = app_mod._BodyDeadline(Input(io.BufferedReader(io.BytesIO(data)), None, chunked_input=True), 5)
    assert clock.read() == b'a' * 5000 + b'b' * 17 + b'c' * 70000
    fixed = b'x=1&y=2'
    clock = app_mod._BodyDeadline(Input(io.BufferedReader(io.BytesIO(fixed)), len(fixed)), 5)
    assert clock.read() == fixed


# --- websocket frames ------------------------------------------------------------------------

def test_the_websocket_reader_gives_the_loop_its_turn_after_a_batch(monkeypatch):
    import simple_websocket
    assert app_mod._note_websocket_servers()
    turns = []
    monkeypatch.setattr(cc, 'yield_to_hub', lambda: turns.append(1))
    fake = types.SimpleNamespace(ws=types.SimpleNamespace(events=lambda: iter(())), sock=None)
    monkeypatch.setattr(cc, 'hub_held', lambda: 0.0)
    assert simple_websocket.Server._handle_events(fake) is True and turns == []
    monkeypatch.setattr(cc, 'hub_held', lambda: 1.0)
    assert simple_websocket.Server._handle_events(fake) is True and turns == [1]


# --- the clock -------------------------------------------------------------------------------

def test_hub_held_counts_from_the_last_round_of_the_loop():
    cc.yield_to_hub()
    assert cc.hub_held() < 0.02
    _spin(0.05)
    assert cc.hub_held() >= 0.05
    # sleep(0) comes back before the loop polled anything: the hub still counts as held
    gevent.sleep(0)
    assert cc.hub_held() >= 0.05
    cc.yield_to_hub()
    assert cc.hub_held() < 0.02


def test_hub_held_is_nothing_in_a_thread_without_a_hub():
    assert gevent.get_hub().threadpool.apply(cc.hub_held) == 0.0
