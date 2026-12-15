"""The relay towards a site that is slow, hung, behind a proxy or behind two certificates.

- A site that takes the connection and never answers the list of its clusters opens the
  breaker: its calls are told at once that it does not answer, rather than each holding a
  slot until its own time runs out. A slow relayed read of one user still does not.
- A gateway error of a reverse proxy in front of a site (502, 503, 504 without a code of
  ours) is no answer of the site: unreachable, not "refused", and a write may have run.
- A list poll that gives its slot back wakes a call waiting for one.
- An answer too large to carry says, for a write, that it ran there.
- Two pins behind one address (an HA group) keep a session each, and the one that worked
  last is tried first: a call reuses its connection.
- Spooled uploads a killed process left behind are swept.

MK Dec 2026
"""
import datetime
import hashlib
import http.server
import io
import json
import os
import socketserver
import ssl
import threading
import time

import pytest

from pegaprox.core import federation as fed
from pegaprox.core import federation_relay as relay

IID = 'b' * 32
ME = 'a' * 32
REC = {'url': 'https://site-b.example:5000', 'fingerprints': [], 'public_key': ''}
WHO = {'user': 'alice', 'home': ME, 'sh': '', 'ip': ''}


@pytest.fixture
def site_b(monkeypatch):
    """A member b of this instance's view, its wire a stand-in the test sets."""
    relay.reset_for_tests()
    monkeypatch.setattr(fed, 'member_record', lambda iid: dict(REC) if iid == IID else None)
    monkeypatch.setattr(fed, 'instance_id', lambda: ME)
    monkeypatch.setattr(relay, 'signed_request', lambda *a, **k: ({}, 'nonce', 'r' * 32))
    wire = {}

    def call(url, fps, method, path, data, headers, read_timeout, cap, sent=None):
        return wire['fn'](sent)
    monkeypatch.setattr(fed, '_wire_call', call)
    yield wire
    relay.reset_for_tests()


# --- a hung site ------------------------------------------------------------------------------

def test_a_list_call_without_an_answer_opens_the_breaker(site_b, monkeypatch):
    asked = []
    # every call took as long as a read timeout: the connection stood, no answer came
    monkeypatch.setattr(fed, 'CONNECT_TIMEOUT', -10)
    site_b['fn'] = lambda sent: asked.append(1) or (0, None, {})
    first = relay.site_list(IID, REC, WHO)
    assert first['state'] == 'unreachable' and relay._broken(IID)
    # the next polls, of any account, do not dial it while the breaker holds
    for user in ('bob', 'carol'):
        assert relay.site_list(IID, REC, dict(WHO, user=user))['state'] == 'unreachable'
    assert len(asked) == 1


def test_a_slow_relayed_read_of_one_user_still_does_not(site_b, monkeypatch):
    monkeypatch.setattr(fed, 'CONNECT_TIMEOUT', -10)
    site_b['fn'] = lambda sent: (0, None, {})
    for _ in range(3):
        started = time.monotonic()
        kind = relay.relay_call(IID, 'GET', '/api/clusters/x/resources', principal=WHO)[0]
        relay.note_answer(IID, kind, started)
    assert kind == 'silent' and not relay._broken(IID)


# --- a reverse proxy in front of the site -----------------------------------------------------

@pytest.mark.parametrize('status', [502, 503, 504])
def test_a_proxys_gateway_error_is_no_answer(site_b, status):
    page = b'<html><body><h1>Bad Gateway</h1></body></html>'
    site_b['fn'] = lambda sent: (status, page, {'Content-Type': 'text/html'})
    kind, st, headers, body = relay.relay_call(IID, 'POST', '/api/clusters/x/vms/n/qemu/1/start',
                                               principal=WHO)
    assert kind == 'silent'
    code, _h, out = relay.browser_answer(kind, st, headers, body, True)
    assert code == 504 and json.loads(out)['code'] == 'FED_RELAY_NO_ANSWER'
    assert 'may have happened' in json.loads(out)['error']
    assert relay._list_state(kind, st, body, IID) == {'state': 'unreachable'}


def test_a_proxy_502_does_not_close_the_breaker_again(site_b):
    now = time.monotonic()
    site_b['fn'] = lambda sent: (502, b'<html>bad gateway</html>', {})
    relay.note_answer(IID, 'unsent', now)
    relay.note_answer(IID, 'unsent', now)
    started = time.monotonic()
    relay.note_answer(IID, relay.relay_call(IID, 'GET', '/api/clusters/x/status',
                                            principal=WHO)[0], started)
    assert relay._broken(IID)


def test_a_refusal_of_our_own_stays_one(site_b):
    standby = json.dumps({'code': 'FED_STANDBY', 'error': 'not the acting host'}).encode()
    site_b['fn'] = lambda sent: (503, standby, {})
    kind, st, _h, body = relay.relay_call(IID, 'GET', '/api/clusters/x/status', principal=WHO)
    assert kind == 'refused' and relay._list_state(kind, st, body, IID) == {'state': 'switching'}
    site_b['fn'] = lambda sent: (403, b'{"error": "Access denied"}', {})
    assert relay.relay_call(IID, 'GET', '/api/clusters/x/status', principal=WHO)[0] == 'refused'


# --- a slot a list poll gives back -------------------------------------------------------------

def test_a_list_poll_that_gives_its_slot_back_wakes_a_waiting_call(site_b):
    def slow(sent):
        time.sleep(0.3)
        return 0, None, {}
    site_b['fn'] = slow
    held = [f'user{i}' for i in range(relay._out.each - 1)]
    for user in held:
        assert relay.take_slot(IID, user, wait=0)
    poll = threading.Thread(target=relay.site_list, args=(IID, REC, dict(WHO, user='poller')))
    poll.start()
    time.sleep(0.05)
    try:
        started = time.monotonic()
        assert relay.take_slot(IID, 'waiter', wait=4)
        assert time.monotonic() - started < 1.5
    finally:
        poll.join()
        for user in held + ['waiter']:
            relay.give_slot(IID, user)


# --- an answer too large to carry -----------------------------------------------------------------

def _big_app(environ, start_response):
    start_response('200 OK', [('Content-Type', 'application/json')])
    return [b'x' * 64] * 4


@pytest.mark.parametrize('method,word', [('GET', 'The answer of the site'), ('POST', 'Done at the site')])
def test_an_answer_too_large_says_what_happened(monkeypatch, method, word):
    monkeypatch.setattr(relay, 'MAX_ANSWER', 100)
    status, headers, body = relay._dispatch(_big_app, {'REQUEST_METHOD': method})
    out = json.loads(body)
    assert status == 502 and out['code'] == 'FED_RELAY_TOO_LARGE'
    assert out['error'].startswith(word)
    # within the cap the answer passes
    monkeypatch.setattr(relay, 'MAX_ANSWER', 1000)
    assert relay._dispatch(_big_app, {'REQUEST_METHOD': method})[0] == 200


# --- two pins behind one address ----------------------------------------------------------------

def _self_signed(path_cert, path_key, name):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    path_cert.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    path_key.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    digest = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest().upper()
    return ':'.join(digest[i:i + 2] for i in range(0, 64, 2))


@pytest.fixture
def tls_site(tmp_path, monkeypatch):
    """A TLS server under one certificate, the fingerprint of another one at hand."""
    live = _self_signed(tmp_path / 'c.pem', tmp_path / 'k.pem', 'live')
    other = _self_signed(tmp_path / 'c2.pem', tmp_path / 'k2.pem', 'other')
    conns = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def setup(self):
            conns.append(1)
            super().setup()

        def do_POST(self):
            self.rfile.read(int(self.headers.get('Content-Length') or 0))
            self.send_response(200)
            self.send_header('Content-Length', '2')
            self.end_headers()
            self.wfile.write(b'{}')

        def log_message(self, *a):
            pass

    class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

    srv = Server(('127.0.0.1', 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(tmp_path / 'c.pem'), str(tmp_path / 'k.pem'))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setattr(fed, '_url_ok', lambda u: True)
    yield f'https://127.0.0.1:{srv.server_address[1]}', live, other, conns
    srv.shutdown()
    srv.server_close()


def test_the_pin_that_worked_last_keeps_its_connection(tls_site):
    url, live, other, conns = tls_site
    for _ in range(5):
        status, _raw, _h = fed._wire_call(url, [other, live], 'POST', '/x', b'{}', {}, 5, 1 << 20)
        assert status == 200
    # one failed handshake under the other pin, one connection under the live one, reused
    assert len(conns) <= 2, len(conns)
    assert {k[1] for k in fed._runtime['sessions'] if k[0] == url} == {live, other}


def test_a_pin_no_longer_held_lets_its_session_go(tls_site):
    url, live, other, conns = tls_site
    fed._wire_call(url, [other, live], 'POST', '/x', b'{}', {}, 5, 1 << 20)
    fed._wire_call(url, [live], 'POST', '/x', b'{}', {}, 5, 1 << 20)
    assert {k[1] for k in fed._runtime['sessions'] if k[0] == url} == {live}


# --- spooled uploads a stopped process left -----------------------------------------------------------

def test_a_spooled_upload_carries_the_prefix_the_sweep_looks_for(tmp_path):
    path, digest = relay._spool_into(str(tmp_path), io.BytesIO(b'x' * 10), 10)
    assert os.path.basename(path).startswith(relay.SPOOL_PREFIX)
    assert digest == hashlib.sha256(b'x' * 10).hexdigest()


def test_old_spooled_uploads_are_swept(tmp_path, monkeypatch):
    tmp_path = tmp_path / 'spool'
    tmp_path.mkdir()
    monkeypatch.setattr(relay, '_upload_path', lambda: str(tmp_path))
    old = time.time() - relay.SPOOL_MAX_AGE - 60
    for name in (relay.SPOOL_PREFIX + 'old', relay.SPOOL_PREFIX + 'new', 'someone-elses'):
        (tmp_path / name).write_bytes(b'x')
    for name in (relay.SPOOL_PREFIX + 'old', 'someone-elses'):
        os.utime(tmp_path / name, (old, old))
    assert relay.sweep_spooled() == 1
    assert sorted(os.listdir(tmp_path)) == sorted([relay.SPOOL_PREFIX + 'new', 'someone-elses'])


def test_the_sweep_leaves_a_missing_dir_alone(tmp_path, monkeypatch):
    monkeypatch.setattr(relay, '_upload_path', lambda: str(tmp_path / 'none'))
    assert relay.sweep_spooled() == 0
    assert not (tmp_path / 'none').exists()


def test_the_sync_tick_sweeps_once_an_hour(monkeypatch):
    swept = []
    monkeypatch.setattr(relay, 'sweep_spooled', lambda now=None: swept.append(1) or 0)
    monkeypatch.setitem(relay._spool_swept, 'at', None)
    monkeypatch.setattr(fed, 'take_end', lambda: True)       # the rest of the tick is not asked
    fed._sync_tick()
    fed._sync_tick()
    assert swept == [1]
