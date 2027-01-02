"""An alert webhook, an ESXi host or an HA peer that drips its answer holds no loop past connect plus read timeout.

requests counts the timeout of a call anew for each read from the socket. The sessions of
the Proxmox VE and PBS clients got one deadline for the whole answer, but the other clients
that pass nothing but a timeout= went on without one: the two webhook posts of the alert
loop (one channel that let a byte out every few seconds stopped every rule of every tenant),
the REST calls of the ESXi client (the live VM lists of every ESXi server behind it, the
keepalive) and the calls to another member or the witness of an HA group (the watch loop of
each member). Each of them now ends such a call as a ReadTimeout once connect plus read
timeout have passed.

Real requests against an endpoint on loopback that drips; the process is gevent patched as
the server is (conftest). The deadlines are scaled down where a call passes a fixed timeout,
so a test need not wait a minute.
"""
import hashlib
import logging
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import gevent
import pytest

import pegaprox.core.vmware as esxi_rest
from pegaprox.core import ha
from pegaprox.utils import concurrent, webhooks

from test_cluster_clients_follow_no_redirects import tls  # noqa: F401 (a fixture)


class _Drip(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *a):
        pass

    def _any(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n:
            self.rfile.read(n)
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', '1000000')
        self.end_headers()
        try:
            while True:
                self.wfile.write(b' ')
                self.wfile.flush()
                time.sleep(0.2)          # shorter than any read timeout a call passes
        except OSError:
            self.close_connection = True

    do_GET = do_POST = do_PUT = do_DELETE = _any


def _serve(wrap=None):
    srv = ThreadingHTTPServer(('127.0.0.1', 0), _Drip)
    srv.daemon_threads = True
    if wrap is not None:
        srv.socket = wrap.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.fixture(scope='module')
def plain():
    srv = _serve()
    yield srv.server_address[1]
    srv.shutdown()


@pytest.fixture(scope='module')
def https(tls):
    srv = _serve(tls)
    yield srv.server_address[1]
    srv.shutdown()


def _timed(call, guard=8):
    """(what the call gave back or raised, seconds). The guard only keeps a test from hanging."""
    began = time.monotonic()
    with gevent.Timeout(guard, False):
        try:
            return call(), time.monotonic() - began
        except Exception as e:
            return e, time.monotonic() - began
    return 'still waiting', time.monotonic() - began


def _quick(url, **call):
    """whole_answer with a deadline of one second, whatever timeout the call passes"""
    return concurrent.whole_answer(url, **dict(call, timeout=(0.5, 0.5)))


# --------------------------------------------------------------------------- webhooks

@pytest.fixture
def hooks(monkeypatch):
    monkeypatch.setattr(webhooks, '_guard_url', lambda url: (True, '', url))
    monkeypatch.setattr(webhooks, '_SEND_TIMEOUT', 0.5, raising=False)


@pytest.mark.parametrize('kind', ['generic', 'slack', 'ntfy'])
def test_a_webhook_that_drips_its_answer_is_a_failed_send_after_connect_plus_read(plain, hooks, kind):
    channel = {'id': 'c1', 'type': kind, 'url': f'http://127.0.0.1:{plain}/hook', 'topic': 'ops'}
    got, took = _timed(lambda: webhooks.send_to_channel(channel, {'alert_name': 'node down', 'message': 'x'}))
    assert isinstance(got, tuple) and got[0] is False, got
    assert 'no complete answer within 1 s' in got[1]
    assert 0.8 < took < 4, took


# --------------------------------------------------------------------------- ESXi

@pytest.fixture
def esxi(https, monkeypatch):
    monkeypatch.setattr(esxi_rest, 'whole_answer', _quick, raising=False)
    m = esxi_rest.VMwareManager('e1', {'name': 'esx', 'host': '127.0.0.1', 'port': https,
                                    'username': 'root', 'password': 'pw', 'server_type': 'esxi'})
    m.session_id = 'sess'
    m.connected = True
    return m


@pytest.mark.parametrize('call', [
    lambda m: m.api_get('/api/vcenter/vm'),
    lambda m: m.api_post('/api/vcenter/vm/vm-1/power', {'action': 'start'}),
    lambda m: m.api_delete('/api/vcenter/vm/vm-1'),
], ids=['get', 'post', 'delete'])
def test_an_esxi_host_that_drips_its_answer_holds_no_rest_call(esxi, call):
    got, took = _timed(lambda: call(esxi))
    assert isinstance(got, dict) and 'no complete answer' in got.get('error', ''), got
    assert took < 4, took


def test_the_esxi_keepalive_of_a_dripping_host_ends_too(esxi, caplog):
    caplog.set_level(logging.INFO)
    got, took = _timed(esxi._ping_session)
    # a missed ping, which the manager lets pass once
    assert got is True and took < 4, (got, took)
    assert 'Session ping failed' in caplog.text and 'no complete answer' in caplog.text


# --------------------------------------------------------------------------- HA peers

def test_a_member_or_witness_that_drips_its_answer_is_one_that_sent_none(https, monkeypatch):
    monkeypatch.setattr(ha, '_peer_url_ok', lambda url, kept: (True, ''))
    pem = ssl.get_server_certificate(('127.0.0.1', https))
    fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    got, took = _timed(lambda: ha._peer_call('GET', f'https://127.0.0.1:{https}', fp, '/api/ha/peer/status',
                                             timeout=0.5))
    assert isinstance(got, ha.PeerNoAnswer), got
    assert 0.8 < took < 4, took
