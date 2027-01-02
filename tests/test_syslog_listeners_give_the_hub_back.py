"""A peer that keeps the syslog port fed does not keep the hub from everybody else.

A gevent socket's recv() and recvfrom() only switch to the hub when there is nothing to
read. With one TCP connection writing one-character lines to :1514 (no account needed,
about 400 KB/s) the handler greenlet never stopped: for as long as the peer sent, the web
server, the API and all background jobs got no turn, /api/health among them. A fast sender
of small datagrams did the same through the UDP listener.

The listeners take turns now (_ListenerTurn), with one account for all connections: the
receiver as a whole works for a slice and then keeps off the hub for as long as that work
took. The lock is held through the pause, and the listener that paused lets the waiting
ones go first before it reads again, or the flooding peer would be the only one still read.
NS Jan 2027
"""
import gc
import socket
import subprocess
import sys
import threading
import time

import gevent
import pytest

import pegaprox.background.syslog_server as sl

GAP = 0.3          # a listener that holds the hub holds it for the whole one-second flood
FLOOD_SECONDS = 1.0

_SENDER = r'''
import socket, sys, time
kind, port, seconds = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
end = time.monotonic() + seconds
if kind == 'tcp':
    s = socket.create_connection(('127.0.0.1', port), timeout=30)
    while time.monotonic() < end:
        s.sendall(b'a\n' * 512)         # waits on full buffers, so the receiver sets the rate
else:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    while time.monotonic() < end:
        s.sendto(b'a', ('127.0.0.1', port))
s.close()
'''


class _Receiver:
    """The TCP and the UDP listener on loopback, each on a port the kernel picked. Lines
    are counted, not queued."""

    def __init__(self, monkeypatch):
        self.lines, self.over = 0, False
        monkeypatch.setattr(sl, '_enqueue_log', self._count)
        monkeypatch.setattr(sl, '_stop_event', threading.Event())
        monkeypatch.setattr(sl, '_tcp_sock', None)
        monkeypatch.setattr(sl, '_udp_sock', None)
        monkeypatch.setattr(sl, '_turn_worked', [0.0], raising=False)
        self.listeners = [gevent.spawn(sl._tcp_listener, '127.0.0.1', 0),
                          gevent.spawn(sl._udp_listener, '127.0.0.1', 0)]
        end = time.monotonic() + 5
        while (sl._tcp_sock is None or sl._udp_sock is None) and time.monotonic() < end:
            gevent.sleep(0.01)
        self.port = {'tcp': sl._tcp_sock.getsockname()[1], 'udp': sl._udp_sock.getsockname()[1]}

    def _count(self, entry):
        if self.over:
            raise RuntimeError('the test is over')
        self.lines += 1

    def hub_gap_under(self, kind):
        """How long the hub was held at worst while a separate process sends `kind` as fast
        as the receiver reads it. No garbage collection during the measurement, as in
        test_hub_stays_free_at_scale: collecting the suite's heap is not the receiver's doing."""
        gaps, stop = [], []

        def tick():
            last = time.perf_counter()
            while not stop:
                gevent.sleep(0.005)
                now = time.perf_counter()
                gaps.append(now - last)
                last = now
        gc.collect()
        gc.disable()
        ticker = gevent.spawn(tick)
        try:
            sender = subprocess.Popen([sys.executable, '-c', _SENDER, kind, str(self.port[kind]),
                                       str(FLOOD_SECONDS)])
            end = time.monotonic() + 60
            while sender.poll() is None and time.monotonic() < end:
                gevent.sleep(0.01)
            assert sender.wait(timeout=5) == 0
            gevent.sleep(0.02)
        finally:
            stop.append(1)
            ticker.join()
            gc.enable()
        return max(gaps)

    def close(self):
        self.over = True
        sl._stop_event.set()
        for s in (sl._tcp_sock, sl._udp_sock):
            try:
                s.close()
            except Exception:
                pass
        gevent.killall(self.listeners)
        gevent.sleep(0.05)


@pytest.fixture
def receiver(monkeypatch):
    r = _Receiver(monkeypatch)
    yield r
    r.close()


@pytest.mark.parametrize('kind', ['tcp', 'udp'])
def test_a_peer_that_keeps_the_socket_filled_does_not_hold_the_hub(receiver, kind):
    # the better of two runs: an outside pause seldom hits both, a held hub is in each
    gap = min(receiver.hub_gap_under(kind) for _ in range(2))
    assert receiver.lines > 1000, 'the flood did not arrive, nothing was measured'
    assert gap < GAP, f'the hub was held {gap:.2f}s of a {FLOOD_SECONDS:.0f}s flood over {kind}'


def test_a_second_sender_is_read_while_one_floods(receiver, monkeypatch):
    got = []

    def count(entry):
        if receiver.over:
            raise RuntimeError('the test is over')
        receiver.lines += 1
        if entry[6] == 'app: line':
            got.append(entry[7])
    monkeypatch.setattr(sl, '_enqueue_log', count)
    flooder = subprocess.Popen([sys.executable, '-c', _SENDER, 'tcp', str(receiver.port['tcp']), '2.0'])
    try:
        gevent.sleep(0.3)
        c = socket.create_connection(('127.0.0.1', receiver.port['tcp']), timeout=5)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for _ in range(200):
            c.sendall(b'<14>Oct  6 10:00:00 pve1 app: line\n')
            u.sendto(b'<14>Oct  6 10:00:00 pve1 app: line', ('127.0.0.1', receiver.port['udp']))
            gevent.sleep(0.002)
        c.close()
        u.close()
        end = time.monotonic() + 5
        while len(got) < 400 and time.monotonic() < end:
            gevent.sleep(0.01)
    finally:
        flooder.wait(timeout=30)
    assert got.count('TCP') == 200 and got.count('UDP') == 200, (got.count('TCP'), got.count('UDP'))


def test_lines_still_arrive_whole_and_in_order(receiver, monkeypatch):
    got = []
    monkeypatch.setattr(sl, '_enqueue_log', got.append)
    c = socket.create_connection(('127.0.0.1', receiver.port['tcp']), timeout=5)
    c.sendall(b'<14>Oct  6 10:00:00 pve1 app: one\n\n<11>Oct  6 10:00:01 pve2 app: tw')
    gevent.sleep(0.05)
    c.sendall(b'o\n')
    c.close()
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.sendto(b'<14>Oct  6 10:00:02 pve3 app: three', ('127.0.0.1', receiver.port['udp']))
    u.sendto(b' \n', ('127.0.0.1', receiver.port['udp']))
    u.close()
    end = time.monotonic() + 5
    while len(got) < 3 and time.monotonic() < end:
        gevent.sleep(0.01)
    gevent.sleep(0.05)
    assert sorted(e[1:] for e in got) == [
        ('127.0.0.1', 'pve1', 1, 6, 'info', 'app: one', 'TCP'),
        ('127.0.0.1', 'pve2', 1, 3, 'error', 'app: two', 'TCP'),
        ('127.0.0.1', 'pve3', 1, 6, 'info', 'app: three', 'UDP'),
    ]


class _Clock:
    """Time as the receiver sees it: the test sets how long a turn worked, and a sleep is
    over the moment it is asked for."""

    def __init__(self):
        self.now, self.slept = 1000.0, []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


@pytest.fixture
def clock(monkeypatch):
    c = _Clock()
    monkeypatch.setattr(sl, 'time', c)
    monkeypatch.setattr(sl, '_turn_worked', [0.0], raising=False)
    return c


def _turn(clock, worked):
    with sl._ListenerTurn():
        clock.now += worked


def test_the_receiver_pauses_for_as_long_as_it_worked(clock):
    _turn(clock, 0.004)
    _turn(clock, 0.004)
    assert clock.slept == []                    # 8 ms so far: still inside the slice
    _turn(clock, 0.004)
    # the 12 ms are spent off the hub, and the waiting listeners go before this one
    assert clock.slept == [pytest.approx(0.012), 0]
    _turn(clock, 0.004)
    assert len(clock.slept) == 2                # the account was set back to nothing


def test_quick_turns_do_not_pay_a_pause_each(clock):
    for _ in range(5000):                       # 25 ms of work, a datagram each
        _turn(clock, 0.000005)
    assert [s for s in clock.slept if s] == [pytest.approx(0.01, abs=0.0001)] * 2


def test_a_turn_that_fails_is_counted_and_gives_the_lock_back(clock):
    with pytest.raises(ValueError):
        with sl._ListenerTurn():
            clock.now += 0.02
            raise ValueError('a listener failed in its turn')
    assert clock.slept == [pytest.approx(0.02), 0]
    assert sl._turn_lock.acquire(False)
    sl._turn_lock.release()


def _burn(seconds):
    end = time.perf_counter() + seconds
    while time.perf_counter() < end:
        pass


def test_no_listener_works_through_the_pause(monkeypatch):
    """The pause is the receiver's, like the account: another connection whose socket has
    data does not start before it is over. If each connection paused on its own, a thousand
    of them would pass the hub around among themselves."""
    monkeypatch.setattr(sl, '_turn_worked', [0.0], raising=False)
    at = {}

    def first():
        with sl._ListenerTurn():
            _burn(0.05)
            at['worked'] = time.perf_counter()

    def second():
        with sl._ListenerTurn():
            at['second'] = time.perf_counter()
    a = gevent.spawn(first)
    gevent.sleep(0)                             # back once `first` has begun its pause
    b = gevent.spawn(second)
    gevent.joinall([a, b], timeout=5)
    assert at['second'] - at['worked'] >= 0.04


def test_a_listener_that_always_has_data_lets_the_others_in(monkeypatch):
    monkeypatch.setattr(sl, '_turn_worked', [0.0], raising=False)
    turns, stop = {'flooded': 0, 'other': 0}, []

    def flooded():                              # its recv() never has to wait
        while not stop:
            with sl._ListenerTurn():
                turns['flooded'] += 1
                _burn(0.002)

    def other():
        while not stop:
            with sl._ListenerTurn():
                turns['other'] += 1
            gevent.sleep(0.001)                 # the wait for its peer's next line
    listeners = [gevent.spawn(flooded), gevent.spawn(other)]
    gevent.sleep(0.3)
    stop.append(1)
    gevent.joinall(listeners, timeout=5)
    assert turns['flooded'] > 10 and turns['other'] >= 5, turns
