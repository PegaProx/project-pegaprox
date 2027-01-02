"""A node that lets its answer out a byte at a time holds no caller past connect plus read timeout.

requests counts the timeout of a call anew for each read from the socket. A managed node
that promised a long answer and let one byte of it out every few seconds stayed below that
for good: a background loop that walks every cluster (alerts, scheduled actions) waited for
as long as the node liked, for every tenant, and each Prometheus scrape of /api/metrics,
which read the APT updates of every node inside the request, kept a request slot until none
was left. The sessions of a cluster manager and of a PBS now give a call one deadline for
its complete answer, and the scrape answers the APT gauge from a read that runs beside it,
one per cluster.

Real requests against a node on loopback (HTTPS) that drips its answers; the process is
gevent patched as the server is (conftest).
"""
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import gevent
import pytest
import requests

import pegaprox.api.metrics_exporter as mx
import pegaprox.core.manager as mgrmod
from pegaprox.core.pbs import PBSManager
from pegaprox.models.tasks import PegaProxConfig

from test_cluster_clients_follow_no_redirects import tls  # noqa: F401 (a fixture)
from test_metrics_exporter_breadth import _Pve, _scrape

DRIP = '/api2/json/nodes/pve1/apt/update'


class _Node(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *a):
        pass

    def _any(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n:
            self.rfile.read(n)
        if not self.path.startswith('/api2/json/drip') and not self.path.endswith('/access/ticket') \
                and not self.path.endswith('/apt/update'):
            body = b'{"data": {"version": "8.3.0"}}'
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(200)
        self.send_header('Content-Length', '1000000')
        self.end_headers()
        try:
            while True:
                self.wfile.write(b' ')
                self.wfile.flush()
                time.sleep(0.2)          # shorter than any read timeout a test passes
        except OSError:
            self.close_connection = True

    do_GET = do_POST = do_PUT = do_DELETE = _any


@pytest.fixture(scope='module')
def node(tls):
    srv = ThreadingHTTPServer(('127.0.0.1', 0), _Node)
    srv.daemon_threads = True
    srv.socket = tls.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


def _mgr(port, **cfg):
    return mgrmod.PegaProxManager('c1', PegaProxConfig(dict(
        {'name': 'lab', 'host': '127.0.0.1', 'api_port': port, 'user': 'root@pam!pp', 'pass': 'tok'}, **cfg)))


def _timed(call, guard=8):
    """(what the call ended with, seconds). The guard only keeps a test from hanging."""
    began = time.monotonic()
    with gevent.Timeout(guard, False):
        try:
            call()
            return 'answered', time.monotonic() - began
        except requests.exceptions.ReadTimeout:
            return 'read timeout', time.monotonic() - began
        except requests.exceptions.RequestException as e:
            return type(e).__name__, time.monotonic() - began
    return 'still waiting', time.monotonic() - began


@pytest.mark.parametrize('method', ['get', 'post', 'delete'])
def test_a_dripped_answer_ends_as_a_read_timeout_after_connect_plus_read(node, method):
    s = _mgr(node)._create_session()
    url = f'https://127.0.0.1:{node}/api2/json/drip'
    kw = {'data': {'x': '1'}} if method == 'post' else {}
    how, took = _timed(lambda: getattr(s, method)(url, timeout=1, **kw))
    assert how == 'read timeout' and 1.5 < took < 4, (how, took)
    # and the session is fine for the next call
    assert s.get(f'https://127.0.0.1:{node}/api2/json/version', timeout=1).status_code == 200


def test_a_tuple_timeout_is_connect_plus_read(node):
    s = _mgr(node)._create_session()
    how, took = _timed(lambda: s.get(f'https://127.0.0.1:{node}/api2/json/drip', timeout=(1, 0.5)))
    assert how == 'read timeout' and 1.2 < took < 3.5, (how, took)


def test_the_api_get_of_a_dripping_node_is_a_slow_node_not_a_lost_one(node):
    m = _mgr(node)
    m.is_connected = True
    how, took = _timed(lambda: m._api_get(f'https://127.0.0.1:{node}{DRIP}', timeout=1))
    assert how == 'read timeout' and took < 4, (how, took)
    assert m.is_connected is True


def test_a_stream_is_left_to_its_reader(node):
    s = _mgr(node)._create_session()
    began = time.monotonic()
    r = s.get(f'https://127.0.0.1:{node}/api2/json/drip', timeout=1, stream=True)
    assert r.status_code == 200 and time.monotonic() - began < 1
    r.close()


def test_a_timer_of_the_caller_passes_through(node):
    s = _mgr(node)._create_session()
    mine = gevent.Timeout(0.5)
    mine.start()
    try:
        with pytest.raises(gevent.Timeout) as got:
            s.get(f'https://127.0.0.1:{node}/api2/json/drip', timeout=5)
        assert got.value is mine
    finally:
        mine.close()


def test_the_logins_have_the_deadline_too(node, monkeypatch):
    # the logins pass timeout=10: scaled down here, so the test need not wait 20 s
    from pegaprox.utils import concurrent

    def quick(session):
        bounded = concurrent.whole_answer_deadline(session.request)
        session.request = lambda method, url, *a, **kw: bounded(method, url, *a, **dict(kw, timeout=(0.5, 0.5)))
        return session
    monkeypatch.setattr(mgrmod, 'bound_whole_answers', quick, raising=False)
    m = _mgr(node, user='root@pam', **{'pass': 'pw'})
    how, took = _timed(m.connect_to_proxmox)
    assert how == 'answered' and took < 5, (how, took)
    assert m.is_connected is False
    how, took = _timed(lambda: mgrmod._password_login(m, 'root@pam', 'pw', 'a test'))
    assert how == 'read timeout' and took < 4, (how, took)


def test_a_pbs_that_drips_its_answer_holds_no_caller(node):
    pbs = PBSManager('p', {'name': 'p', 'host': '127.0.0.1', 'port': node,
                           'api_token_id': 'root@pam!pp', 'api_token_secret': 'tok'})
    how, took = _timed(lambda: pbs._session.get(f'https://127.0.0.1:{node}/api2/json/drip', timeout=1))
    assert how == 'read timeout' and took < 4, (how, took)


# --------------------------------------------------------------------------- the scrape

@pytest.fixture
def scrape(api, monkeypatch):
    monkeypatch.setattr(mx, '_auth_ok', lambda: True)
    monkeypatch.setattr(mx, '_reads_running', set())
    monkeypatch.setattr(mx, '_apt_update_cache', {})
    monkeypatch.setattr(mx, '_apt_update_due', {}, raising=False)
    held = gevent.event.Event()
    asked = []

    class Dripping(_Pve):
        def get_node_apt_updates(self, node):
            asked.append(node)
            held.wait(10)
            return [{'Package': 'pve-manager'}]
    api.set_manager('c1', Dripping('Testi'))
    yield types.SimpleNamespace(asked=asked, held=held, go=lambda: _scrape(api))
    held.set()


def _apt(body):
    return [line for line in body.splitlines() if line.startswith('pegaprox_node_apt_updates_available{')]


def test_scrapes_while_the_apt_read_hangs_answer_at_once_and_start_it_once(scrape):
    for _ in range(5):
        began = time.monotonic()
        body = scrape.go()
        assert time.monotonic() - began < 2
        # nothing read yet: no update known
        assert [line.rsplit(' ', 1)[1] for line in _apt(body)] == ['0']
    assert scrape.asked == ['pve1']
    scrape.held.set()
    deadline = time.monotonic() + 5
    while ('apt', 'c1') in mx._reads_running and time.monotonic() < deadline:
        gevent.sleep(0.02)
    assert [line.rsplit(' ', 1)[1] for line in _apt(scrape.go())] == ['1']
    assert scrape.asked == ['pve1']
