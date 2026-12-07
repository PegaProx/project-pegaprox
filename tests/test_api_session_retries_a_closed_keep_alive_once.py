"""The cached PVE API session tries a GET once more when its kept-alive connection was closed.

pveproxy closes an idle kept-alive connection. A request that went out on it just then came
back as RemoteDisconnected: the pool had max_retries=0, and a route answered 500 ("Could not
get cluster nodes: RemoteDisconnected", seen four times in two days of a lab run).

  * a GET or HEAD whose connection broke before an answer goes once more, on a new connection
  * a POST does not, it may have changed something
  * a read that timed out is not tried again, nor is a connect that failed
  * the session of every manager has it

MK Dec 2026
"""
import socket
import threading
import time
from types import SimpleNamespace

import pytest
import requests
from requests.adapters import HTTPAdapter

from pegaprox.core import manager as M

OK = b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok'


class _Server:
    """A plain HTTP server: each connection answers its first request and closes when the next
    one comes, without an answer (an idle close that crossed a request). mode 'mute' never
    answers at all."""

    def __init__(self, mode='close-second'):
        self.mode, self.conns, self.requests = mode, 0, []
        self.sock = socket.socket()
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.conns += 1
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _read_request(self, c):
        data = b''
        while b'\r\n\r\n' not in data:
            got = c.recv(4096)
            if not got:
                return None
            data += got
        head, _, rest = data.partition(b'\r\n\r\n')
        length = next((int(ln.split(b':')[1]) for ln in head.split(b'\r\n') if ln.lower().startswith(b'content-length:')), 0)
        while len(rest) < length:
            rest += c.recv(4096)
        self.requests.append(head.split(b' ')[0].decode())
        return head

    def _serve(self, c):
        try:
            if self.mode == 'mute':
                self._read_request(c)
                time.sleep(5)
                return
            if self._read_request(c) is None:
                return
            c.sendall(OK)
            self._read_request(c)
        finally:
            c.close()

    def url(self, path='/api2/json/nodes'):
        return f'http://127.0.0.1:{self.port}{path}'

    def close(self):
        self.sock.close()


def _session(retries):
    s = requests.Session()
    s.trust_env = False
    s.mount('http://', HTTPAdapter(pool_connections=2, pool_maxsize=4, max_retries=retries))
    return s


@pytest.fixture
def server():
    srv = _Server()
    yield srv
    srv.close()


def test_a_get_on_a_connection_the_node_closed_goes_once_more(server):
    s = _session(M._api_retries())
    assert s.get(server.url(), timeout=5).text == 'ok'
    # the second goes out on the kept-alive connection, which the node closes under it
    assert s.get(server.url(), timeout=5).text == 'ok'
    assert server.conns == 2 and server.requests == ['GET', 'GET', 'GET']
    assert s.head(server.url(), timeout=5).status_code == 200


def test_without_it_the_same_get_fails_as_it_did(server):
    s = _session(0)
    s.get(server.url(), timeout=5)
    with pytest.raises(requests.exceptions.ConnectionError, match='RemoteDisconnected|Connection aborted'):
        s.get(server.url(), timeout=5)


def test_a_post_is_not_sent_twice(server):
    s = _session(M._api_retries())
    s.get(server.url(), timeout=5)
    with pytest.raises(requests.exceptions.ConnectionError):
        s.post(server.url('/api2/json/nodes/n1/qemu'), data={'vmid': '100'}, timeout=5)
    assert server.requests == ['GET', 'POST']


def test_a_read_that_timed_out_is_not_tried_again():
    srv = _Server('mute')
    try:
        s = _session(M._api_retries())
        began = time.monotonic()
        with pytest.raises(requests.exceptions.ReadTimeout):
            s.get(srv.url(), timeout=0.5)
        assert time.monotonic() - began < 1.5 and srv.conns == 1
    finally:
        srv.close()


def test_a_connect_that_fails_is_not_tried_again(monkeypatch):
    import urllib3.connection
    s = _session(M._api_retries())
    tries = []
    real = urllib3.connection.HTTPConnection._new_conn

    def counting(self):
        tries.append(self.port)
        return real(self)
    monkeypatch.setattr(urllib3.connection.HTTPConnection, '_new_conn', counting)
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]
    sock.close()  # nothing listens there now
    with pytest.raises(requests.exceptions.ConnectionError):
        s.get(f'http://127.0.0.1:{port}/', timeout=2)
    assert tries == [port]


@pytest.mark.parametrize('retries', [0, 'ours'])
def test_the_errors_the_callers_catch_keep_their_type(retries):
    # a read timeout is a ReadTimeout (a Timeout), a refused connect a ConnectionError, as before
    r = M._api_retries() if retries == 'ours' else 0
    srv = _Server('mute')
    try:
        with pytest.raises(requests.exceptions.ReadTimeout):
            _session(r).get(srv.url(), timeout=0.3)
    finally:
        srv.close()


def test_the_session_of_a_manager_has_it():
    fake = SimpleNamespace(config=SimpleNamespace(paused=False, name='c'), _api_token=None, _ticket='t',
                           _csrf_token='x', _ssl_verify=False, id=None)
    s = M.PegaProxManager._create_session(fake)
    retries = s.get_adapter('https://pve.example:8006/').max_retries
    assert isinstance(retries, M._StaleKeepAliveRetry)
    assert (retries.total, retries.connect, retries.read, retries.other) == (1, 0, 1, 0)
    assert retries.allowed_methods == frozenset({'GET', 'HEAD'})
