"""Connections that only wait for their client give their slot to a connection that wants one.

The main port gives each connection a slot of its request pool from accept to close, and
gevent accepts nobody while the pool is full. Every phase in which a connection waits for its
client has a clock, but a clock ends one connection and nothing bounded how many wait at once:
`workers` sockets that finished the TLS handshake and said nothing held every slot for the
75 s of the request line, and the same number in the listen backlog took the slots as they
came free. A client without an account shut the port with 64 sockets. And the handshake clock
was a socket timeout, which starts again with every byte: a hello sent a byte at a time held
its slot for days.

Now a wait for the client that is in a slot is registered (_ClientWait), the first message of
a websocket nobody signed in for among them. When one begins with the pool full, a wait past
its grace is ended as its own clock would end it: of the address with the most of those, the
oldest. The grace is each wait's own. Split between the waits of an address, it cut an office
behind one NAT address: 32 handshakes at 31 ms each, less than a round trip, while nobody else
waited. A route at work and an answer on its way are no wait. The handshake has one clock for
the whole of it.

A wait's age also went on while the server did not get round to reading, behind a route
that held the loop or in a process that did not get the CPU, and a client whose request
waited unread in its socket was cut as a slow one. A wait whose client has sent what is still
unread starts its clock again; one that sends nothing, or a byte now and then that is read as
it comes, still gives way.

The real server runs in a subprocess with a pool of four and a handshake timeout of two
seconds. MK Jan 2027
"""
import os
import socket
import ssl
import subprocess
import sys
import time

import gevent
import pytest

from test_redirect_head_deadline import _free_port, _https_get, _tls_files

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HANDSHAKE = 2.0
POOL = 4
# loopback, another address than the one the test asks from
OTHER = '127.0.0.9'
BIG = 4 * 1024 * 1024
# how long /hold keeps the server's loop to itself, past the grace of 1 s
HOLD = 1.5

_SERVER = r'''
import gevent.monkey; gevent.monkey.patch_all()
import sys
import time
import gevent
from flask import Flask, Response
import pegaprox.app as app_mod

app_mod._start_console_servers = lambda *a, **k: None
web = Flask('waits-test')


@web.route('/ping')
def ping():
    return 'pong'


@web.route('/big')
def big():
    return b'x' * %d


@web.route('/hold')
def hold():
    # says so, keeps the loop for HOLD seconds without a turn, then waits a second in its slot
    def steps():
        yield b'holding\n'
        end = time.monotonic() + %r
        while time.monotonic() < end:
            pass
        gevent.sleep(1.0)
        yield b'done'
    return Response(steps())


app_mod._start_gevent_server(web, '127.0.0.1', int(sys.argv[1]), (sys.argv[2], sys.argv[3]),
                             None, int(sys.argv[4]))
''' % (BIG, HOLD)


@pytest.fixture(scope='module')
def server(tmp_path_factory):
    where = tmp_path_factory.mktemp('waits')
    cert, key = _tls_files(where)
    port = _free_port()
    log = open(where / 'server.log', 'w')
    env = {**os.environ, 'PYTHONPATH': REPO, 'PEGAPROX_CONFIG_DIR': str(where / 'config'),
           'PEGAPROX_HANDSHAKE_TIMEOUT': str(HANDSHAKE)}
    for name in ('PEGAPROX_KEEPALIVE_TIMEOUT', 'PEGAPROX_SLOT_GRACE'):
        env.pop(name, None)
    proc = subprocess.Popen([sys.executable, '-c', _SERVER, str(port), cert, key, str(POOL)],
                            cwd=str(where), env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        end = time.monotonic() + 60
        while True:
            try:
                if b'pong' in _https_get(port, timeout=2):
                    break
            except OSError:
                pass
            if proc.poll() is not None or time.monotonic() > end:
                log.flush()
                pytest.fail('test server did not come up:\n' + (where / 'server.log').read_text())
            gevent.sleep(0.2)
        yield port
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(5)
        log.close()


def _ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _silent_after_hello(port, n):
    """n TLS connections from OTHER that finish the handshake where they are let in, then say
    nothing. Returns the raw sockets; the handshakes run on in greenlets."""
    raws = []
    for _ in range(n):
        raw = socket.socket()
        raw.bind((OTHER, 0))
        raw.settimeout(10)
        raw.connect(('127.0.0.1', port))
        raws.append(raw)

    def hello(raw):
        try:
            raws[raws.index(raw)] = _ctx().wrap_socket(raw)
        except OSError:
            pass
    for raw in list(raws):
        gevent.spawn(hello, raw)
    return raws


def _closed_by_server(s, within):
    s.settimeout(within)
    try:
        return s.recv(1) == b''
    except socket.timeout:
        return False
    except (OSError, ssl.SSLError):
        return True


def _asked(port, timeout):
    t0 = time.monotonic()
    try:
        answer = _https_get(port, timeout=timeout)
    except OSError as e:
        answer = repr(e).encode()
    return answer, time.monotonic() - t0


def test_silent_sockets_of_one_address_give_way_to_another(server):
    held = _silent_after_hello(server, 2 * POOL)
    try:
        gevent.sleep(0.5)                   # the slots are theirs now, the rest in the backlog
        answer, took = _asked(server, timeout=10)
        assert answer.endswith(b'pong'), f'{2 * POOL} silent sockets held a pool of {POOL}: {answer[:120]!r}'
        assert took < 4, f'answered after {took:.1f}s'
    finally:
        for s in held:
            s.close()


def test_a_handshake_sent_a_byte_at_a_time_ends_at_the_handshake_timeout(server):
    s = socket.create_connection(('127.0.0.1', server), timeout=10)
    try:
        # a TLS record header that announces 16384 bytes, then one byte every 0.3 s
        s.sendall(b'\x16\x03\x01\x40\x00')
        start, closed = time.monotonic(), False
        while time.monotonic() - start < HANDSHAKE + 3:
            try:
                s.sendall(b'\x00')
            except OSError:
                closed = True
                break
            if _closed_by_server(s, 0.3):
                closed = True
                break
        took = time.monotonic() - start
        assert closed, f'the dripped handshake was still open after {took:.1f}s'
        assert took < HANDSHAKE + 1.5, f'closed after {took:.1f}s'
    finally:
        s.close()


def test_a_download_on_its_way_is_not_cut_when_the_pool_is_full(server):
    """Writing an answer is no wait for the client: a slow reader of a large answer gets all
    of it while waits of another address give way around it."""
    raw = socket.socket()
    raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32 * 1024)
    raw.settimeout(20)
    raw.connect(('127.0.0.1', server))
    dl = _ctx().wrap_socket(raw)
    dl.sendall(b'GET /big HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
    got = []

    def read_slowly():
        total = 0
        while True:
            chunk = dl.recv(16384)
            if not chunk:
                break
            total += len(chunk)
            gevent.sleep(0.004)
        got.append(total)
    reader = gevent.spawn(read_slowly)
    held = _silent_after_hello(server, POOL)
    try:
        gevent.sleep(0.5)
        answer, _took = _asked(server, timeout=10)
        assert answer.endswith(b'pong'), answer[:120]
        reader.join(timeout=30)
        assert got and got[0] > BIG, f'the download was cut after {got} bytes'
    finally:
        dl.close()
        for s in held:
            s.close()


def test_an_ordinary_client_is_served_as_before(server):
    for _ in range(3):
        answer, took = _asked(server, timeout=5)
        assert answer.endswith(b'pong') and took < 2, (answer[:120], took)


def test_more_clients_of_one_address_than_slots_are_all_served(server):
    """An office behind one NAT address, reconnecting after a restart: three times as many
    connections at once as the pool has slots, each with a round trip of 0.3 s before its
    hello. They queue for the slots as before, and none is cut. One context for all of them,
    made before they connect: loading the CA store took each client 30 ms of CPU after its
    round trip, and on a busy runner the last of twelve sent its hello more than a second
    late, a client that really was slow."""
    results = []
    ctx = _ctx()

    def client():
        raw = socket.socket()
        raw.bind((OTHER, 0))
        raw.settimeout(15)
        try:
            raw.connect(('127.0.0.1', server))
            gevent.sleep(0.3)
            s = ctx.wrap_socket(raw)
            s.sendall(b'GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
            data = b''
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
            results.append(data.endswith(b'pong') or data[:80])
        except OSError as e:
            results.append(repr(e))
        finally:
            raw.close()
    gevent.joinall([gevent.spawn(client) for _ in range(3 * POOL)], timeout=30)
    assert results.count(True) == 3 * POOL, results


def _answer(s):
    data = b''
    try:
        while True:
            chunk = s.recv(4096)
            if not chunk:
                return data
            data += chunk
    except OSError as e:
        return data + repr(e).encode()


def test_requests_sent_while_the_loop_was_held_are_not_cut(server):
    """Three connections of one address wait in the pool for their request line, a route of
    the fourth keeps the loop for longer than the grace, and meanwhile the three send their
    requests. When the loop comes round, the look for a slot runs before their reads: their
    requests wait unread in the server's sockets, the time was the server's, and all three
    are answered."""
    ctx = _ctx()
    waiting = []
    hold = None
    try:
        for _ in range(POOL - 1):
            raw = socket.socket()
            raw.bind((OTHER, 0))
            raw.settimeout(15)
            raw.connect(('127.0.0.1', server))
            waiting.append(ctx.wrap_socket(raw))
        hold = ctx.wrap_socket(socket.create_connection(('127.0.0.1', server), timeout=15))
        hold.sendall(b'GET /hold HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
        head = b''
        while b'holding' not in head:
            chunk = hold.recv(4096)
            assert chunk, head
            head += chunk
        # the loop is held from here on, the requests wait in the server's socket buffers
        for s in waiting:
            s.sendall(b'GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
        answers = [_answer(s) for s in waiting]
        assert all(a.endswith(b'pong') for a in answers), \
            f'a request sent within the grace was cut while the loop was held: {answers}'
        assert b'done' in head + _answer(hold)
    finally:
        for s in waiting + [hold]:
            if s is not None:
                s.close()


def test_clients_that_drip_or_stop_halfway_through_their_headers_still_give_way(server):
    """What the server read of them is all they sent: half of them stop after their first
    header line, the other half send a byte of the next one every 0.2 s. Nothing of theirs
    waits unread when a slot is wanted, so past the grace they give way as silent ones do."""
    ctx = _ctx()
    socks = []

    def slow(drips):
        raw = socket.socket()
        raw.bind((OTHER, 0))
        raw.settimeout(10)
        socks.append(raw)
        try:
            raw.connect(('127.0.0.1', server))
            s = ctx.wrap_socket(raw)
            socks.append(s)
            s.sendall(b'GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\n')
            while drips:
                gevent.sleep(0.2)
                s.sendall(b'X')
        except OSError:
            pass
    clients = [gevent.spawn(slow, i % 2 == 1) for i in range(2 * POOL)]
    try:
        gevent.sleep(0.5)
        answer, took = _asked(server, timeout=10)
        assert answer.endswith(b'pong'), f'{2 * POOL} slow heads held a pool of {POOL}: {answer[:120]!r}'
        assert took < 4, f'answered after {took:.1f}s'
    finally:
        gevent.killall(clients, timeout=5)
        for s in socks:
            s.close()


# --- which wait gives way ----------------------------------------------------------------------

@pytest.fixture
def waits(monkeypatch):
    """(pool, wait) on a pool of `size` with a grace of 0.2 s. wait(address, name, hold, sock,
    reads) waits in the pool as a connection waits for its client, on `sock` if given and
    reading it if `reads`; names that gave way are in pool.ended."""
    import gevent.pool
    import pegaprox.app as app_mod
    W = app_mod._ClientWait
    monkeypatch.setattr(app_mod, '_SLOT_GRACE', 0.2)
    monkeypatch.setattr(W, '_waiting', {})
    monkeypatch.setattr(W, '_of', {})
    made = []

    class _Cut(Exception):
        pass

    def make(size):
        pool = gevent.pool.Pool(size)
        pool.ended, pool.again = [], []
        monkeypatch.setattr(W, 'slots', pool)
        made.append(pool)

        def wait(address, name, hold=3.0, sock=None, reads=False):
            cut = _Cut(name)
            try:
                with W((address, 1), cut, sock=sock):
                    if reads:
                        # reads what comes as it comes, as a connection reads its client
                        while sock.recv(1):
                            pass
                    else:
                        gevent.sleep(hold)
            except _Cut:
                pool.ended.append(name)
                # a connection that gave way does not get to wait again
                try:
                    with W((address, 1), cut):
                        pool.again.append(name)
                except _Cut:
                    pass
        return pool, wait
    yield make
    for pool in made:
        pool.kill(block=True, timeout=2)


def test_the_busiest_address_gives_way_first_and_its_oldest_wait(waits):
    pool, wait = waits(5)
    pool.spawn(wait, '10.0.0.1', 'user')
    gevent.sleep(0.05)
    pool.spawn(wait, '10.0.0.9', 'flood-1')
    gevent.sleep(0.05)
    pool.spawn(wait, '10.0.0.9', 'flood-2')
    gevent.sleep(0.05)
    pool.spawn(wait, '10.0.0.9', 'flood-3')
    gevent.sleep(0.2)                         # all of them past the grace now
    pool.spawn(wait, '10.0.0.5', 'new')       # the pool is full with this one
    gevent.sleep(0.1)
    assert pool.ended == ['flood-1'] and pool.again == [], (pool.ended, pool.again)


def test_no_wait_within_the_grace_is_cut_however_many_its_address_has(waits):
    """Three times as many waits of one address as the pool has slots, each over after
    0.15 s, within the grace of 0.2 s: they queue for the slots, and none gives way."""
    pool, wait = waits(8)
    for i in range(24):
        pool.spawn(wait, '10.0.0.9', f'office-{i}', 0.15)
    pool.join(timeout=5)
    assert pool.ended == [], pool.ended


def test_a_wait_of_a_client_spread_over_addresses_goes_before_an_office_with_more(waits):
    """One wait each from many addresses, past the grace, and an office with two: one past
    the grace, one not. The oldest of the waits past the grace goes, not the office's."""
    pool, wait = waits(5)
    for i in range(3):
        pool.spawn(wait, f'10.0.1.{i}', f'spread-{i}')
        gevent.sleep(0.01)
    gevent.sleep(0.07)
    pool.spawn(wait, '10.0.0.1', 'office-1')
    gevent.sleep(0.25)
    pool.spawn(wait, '10.0.0.1', 'office-2')   # the pool is full with this one
    gevent.sleep(0.1)
    assert pool.ended == ['spread-0'], pool.ended


def test_a_websocket_waiting_for_its_session_gives_its_slot_back(api, waits):
    """/api/ws/updates takes the session in its first message and gives the client 3 s for it,
    in a slot of the pool. When the slot is wanted it gives way, and ends as with no message."""
    pool, wait = waits(2)
    route = api.app.view_functions['__flask_sock.ws_live_updates'].__wrapped__

    class _Silent:
        def __init__(self):
            self.sent = []

        def receive(self, timeout=None):
            gevent.sleep(timeout)

        def send(self, msg):
            self.sent.append(msg)
    ws, done = _Silent(), []

    def connect():
        import pegaprox.app as app_mod
        with api.app.test_request_context('/api/ws/updates', environ_base={'REMOTE_ADDR': '10.0.0.9'}):
            start = time.monotonic()
            route(ws)
            done.append(time.monotonic() - start)
        # and having given way, it does not get to wait again
        done.append(app_mod.waiting_for_the_client('10.0.0.9', lambda: gevent.sleep(3) or 'waited'))
    pool.spawn(connect)
    gevent.sleep(0.3)
    pool.spawn(wait, '10.0.0.1', 'user')       # the pool is full with this one
    gevent.sleep(0.2)
    assert done and done[0] < 1, f'the websocket held its slot for {done}'
    assert done[1:] == [None]
    assert pool.ended == [] and ws.sent == []


def test_a_wait_whose_client_has_sent_is_not_the_one_cut(waits):
    """Two waits of one address past the grace. The older one's client has sent what nobody
    has read yet, the younger one's nothing: the silent one gives way, and the other's clock
    starts again."""
    pool, wait = waits(3)
    sent, sent_client = socket.socketpair()
    silent, silent_client = socket.socketpair()
    try:
        sent_client.sendall(b'GET /ping HTTP/1.1\r\n')
        pool.spawn(wait, '10.0.0.9', 'sent', 3.0, sent)
        gevent.sleep(0.05)
        pool.spawn(wait, '10.0.0.9', 'silent', 3.0, silent)
        gevent.sleep(0.25)                          # both past the grace now
        pool.spawn(wait, '10.0.0.5', 'new')         # the pool is full with this one
        gevent.sleep(0.1)
        assert pool.ended == ['silent'], f'gave way: {pool.ended}'
        # and while its request waits unread, past its new grace too, a silent one goes
        pool.spawn(wait, '10.0.0.5', 'newer')       # full again
        gevent.sleep(0.35)
        assert pool.ended == ['silent', 'new'], f'gave way: {pool.ended}'
    finally:
        for s in (sent, sent_client, silent, silent_client):
            s.close()


def test_a_client_that_sends_a_byte_now_and_then_still_gives_way(waits):
    """A byte every 50 ms keeps the connection reading, and each is read as it comes: nothing
    waits unread when a slot is wanted, so past the grace it gives way."""
    pool, wait = waits(2)
    conn, client = socket.socketpair()

    def drip():
        while True:
            client.sendall(b'x')
            gevent.sleep(0.05)
    dripper = gevent.spawn(drip)
    try:
        pool.spawn(wait, '10.0.0.9', 'drip', 3.0, conn, True)
        gevent.sleep(0.275)                         # past the grace, between two bytes
        pool.spawn(wait, '10.0.0.5', 'new')         # the pool is full with this one
        end = time.monotonic() + 1.5
        while not pool.ended and time.monotonic() < end:
            gevent.sleep(0.02)
        assert pool.ended == ['drip'], f'gave way: {pool.ended}'
    finally:
        dripper.kill()
        conn.close()
        client.close()
