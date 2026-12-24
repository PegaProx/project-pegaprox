"""IncusClient.upload and the websocket openers (core/incus_client.py), phase 2.

An upload is a body of a size of its own (the ISO import): it goes out with its
Content-Length in pieces, on a socket of its own, under a total that grows with the length,
and never again. Through request() it would die at TOTAL_TIMEOUT: the 60 s of a normal call
are scaled down here (1 s, the upload's floor 5 s) and an upload that takes some 2.5 s
shows the difference. The websockets of an operation and of the event stream are upgraded
on open_tls_socket() and follow no redirect; their secret never shows in an error.

Real TLS against the protocol fake and its failure injection.

MK Dec 2026 (#542)
"""
import base64
import hashlib
import json

import gevent
import pytest

import pegaprox.core.incus_client as ic
from _incus_fake import IncusFake
from pegaprox.core import ha_transport
from pegaprox.core.incus_client import IncusClient, IncusError, IncusNameError, volume_path
from pegaprox.core.incus_identity import generate_identity

OP = '0b0c0d0e-0000-4000-8000-000000000001'
PATH = '/1.0/storage-pools/local/volumes/custom'
ACCEPTED = json.dumps({'type': 'async', 'status': 'Operation created', 'status_code': 100,
                       'operation': f'/1.0/operations/{OP}',
                       'metadata': {'id': OP, 'class': 'task', 'description': 'Creating storage volume',
                                    'status': 'Running', 'status_code': 103, 'metadata': None,
                                    'may_cancel': False, 'err': '', 'location': 'incus1'}}).encode()


@pytest.fixture(scope='module')
def ident():
    return generate_identity('pegaprox')


@pytest.fixture
def fake():
    f = IncusFake().start()
    yield f
    f.stop()


@pytest.fixture
def client(fake, ident):
    fake.trust(ident.cert_pem)
    c = IncusClient(fake.host, fake.port, ident.cert_pem, ident.key_pem, fake.cert_pem, cluster_id='c1',
                    timeout=(2, 2))
    yield c
    c.close()


def _accepts(fake, path=PATH, status=202, body=ACCEPTED):
    # the answer once the whole body is in, as Incus spools an ISO before its 202
    return fake.fail(path, kind='raw', method='POST', exact=True,
                     raw=(status, {'Content-Type': 'application/json'}, body), times=None)


class _Drip:
    """A stream that hands out `pieces` pieces of `size` bytes, one each `every` seconds."""

    def __init__(self, pieces, size, every=0.0, stop_after=None):
        self.pieces, self.size, self.every, self.stop_after = pieces, size, every, stop_after
        self.handed = 0
        self.asked = []

    def read(self, n):
        self.asked.append(n)
        if self.handed >= self.pieces or (self.stop_after is not None and self.handed >= self.stop_after):
            return b''
        if self.every:
            gevent.sleep(self.every)
        self.handed += 1
        return bytes([65 + self.handed % 26]) * min(n, self.size)

    @property
    def length(self):
        return self.pieces * self.size


def test_the_body_goes_out_with_its_length_in_pieces_and_the_202_comes_back(fake, client, monkeypatch):
    monkeypatch.setattr(ic, 'UPLOAD_PIECE', 64 << 10)
    _accepts(fake)
    src = _Drip(pieces=5, size=64 << 10)
    resp = client.upload(PATH, src, length=src.length, project='tenant-a', target='incus1',
                         headers={'X-Incus-type': 'iso', 'X-Incus-name': 'alpine-3.22'})
    assert resp.kind == 'async' and resp.operation == OP and resp.http_status == 202
    [call] = fake.calls_to(PATH, 'POST')
    assert call.headers['Content-Length'] == str(src.length) and 'Transfer-Encoding' not in call.headers
    assert call.headers['Content-Type'] == 'application/octet-stream'
    assert call.headers['X-Incus-type'] == 'iso' and call.headers['X-Incus-name'] == 'alpine-3.22'
    assert call.query == {'project': 'tenant-a', 'target': 'incus1'}
    assert len(call.body) == src.length and call.fingerprint == client.client_fingerprint
    # read in pieces of UPLOAD_PIECE, never the whole length at once
    assert max(src.asked) == 64 << 10 and len(src.asked) == 5


def test_an_upload_outlasts_the_total_of_a_normal_call(fake, client, monkeypatch):
    """The 60 s of request() scaled to 1 s, the floor of an upload's total (300 s) to 5 s:
    an upload of some 2.5 s goes through, the same body through request() dies."""
    monkeypatch.setattr(ic, 'TOTAL_TIMEOUT', 1.0)
    monkeypatch.setattr(ic, 'UPLOAD_TOTAL_MIN', 5.0)
    monkeypatch.setattr(ic, 'UPLOAD_PIECE', 16 << 10)
    _accepts(fake)
    src = _Drip(pieces=10, size=16 << 10, every=0.25)
    resp = client.upload(PATH, src, length=src.length, headers={'X-Incus-type': 'iso', 'X-Incus-name': 'a'})
    assert resp.operation == OP and src.handed == 10
    assert len(fake.calls_to(PATH, 'POST')[0].body) == src.length

    slow = _Drip(pieces=10, size=16 << 10, every=0.25)
    with pytest.raises(IncusError) as e:
        client.request('POST', PATH, data=slow, headers={'Content-Type': 'application/octet-stream',
                                                          'Content-Length': str(slow.length)})
    assert e.value.code == 'INCUS_TIMEOUT'


def test_the_total_grows_with_the_length_and_is_bounded():
    assert ic.upload_total(0) == ic.UPLOAD_TOTAL_MIN
    assert ic.upload_total(8 << 30) == (8 << 30) / ic.UPLOAD_RATE       # 8 GiB at 2 MiB/s: 4096 s
    assert ic.upload_total(1 << 50) == ic.UPLOAD_TOTAL_MAX


def test_an_upload_past_its_total_is_a_timeout(fake, client):
    _accepts(fake)
    src = _Drip(pieces=50, size=1024, every=0.1)
    with pytest.raises(IncusError) as e:
        client.upload(PATH, src, length=src.length, total=1.0)
    assert e.value.code == 'INCUS_TIMEOUT'
    assert src.handed < 50


def test_a_stream_that_ends_short_cuts_the_connection(fake, client):
    """Incus must never take a short body for the whole one: the connection is cut and no
    answer is read as the upload's."""
    _accepts(fake)
    src = _Drip(pieces=8, size=1024, stop_after=3)
    with pytest.raises(IncusError) as e:
        client.upload(PATH, src, length=src.length)
    assert e.value.code == 'INCUS_UPLOAD_SHORT'
    got = fake.calls_to(PATH, 'POST')
    assert all(len(c.body) < src.length for c in got)


def test_it_is_sent_once_and_what_incus_says_is_the_error(fake, client):
    fake.fail(PATH, kind='status', method='POST', exact=True, status=400, message='Missing volume name')
    src = _Drip(pieces=2, size=1024)
    with pytest.raises(IncusError) as e:
        client.upload(PATH, src, length=src.length)
    assert e.value.status == 400 and 'Missing volume name' in e.value.message
    assert len(fake.calls_to(PATH, 'POST')) == 1


def test_a_redirect_is_not_followed(fake, client):
    fake.fail(PATH, kind='redirect', method='POST', exact=True, status=307)
    with pytest.raises(IncusError) as e:
        client.upload(PATH, _Drip(1, 10), length=10)
    assert e.value.code == 'INCUS_REDIRECT'


@pytest.mark.parametrize('headers', [{'X-Incus-name': 'a\r\nX-Evil: 1'}, {'Content-Length': '1'},
                                     {'Transfer-Encoding': 'chunked'}, {'Bad Name': 'x'}])
def test_a_header_that_would_change_the_request_is_refused_before_anything_goes(fake, client, headers):
    with pytest.raises(IncusNameError):
        client.upload(PATH, _Drip(1, 10), length=10, headers=headers)
    assert fake.calls == []


@pytest.mark.parametrize('length', [-1, True, 1.5, '10'])
def test_a_length_that_is_none_is_refused(fake, client, length):
    with pytest.raises(IncusNameError):
        client.upload(PATH, _Drip(1, 10), length=length)
    assert fake.calls == []


def test_the_guard_is_asked_before_the_connect_and_again_once_it_is_up(fake, client, monkeypatch):
    asked = []

    def guard(method, url, cluster_id=None, again=False):
        asked.append((method, url.split('?')[0], cluster_id, again, len(fake.calls)))
    monkeypatch.setattr(ha_transport, 'guard_request', guard)
    _accepts(fake)
    client.upload(PATH, _Drip(1, 10), length=10)
    assert asked == [('POST', client.base_url + PATH, 'c1', False, 0), ('POST', client.base_url + PATH, 'c1', True, 0)]

    class Refused(Exception):
        pass

    def no(method, url, cluster_id=None, again=False):
        raise Refused()
    monkeypatch.setattr(ha_transport, 'guard_request', no)
    fake.clear_calls()
    with pytest.raises(Refused):
        client.upload(PATH, _Drip(1, 10), length=10)
    assert fake.calls == []


def test_the_path_helpers_check_what_goes_into_a_path():
    assert volume_path('local', 'custom', 'alpine-3.22.iso') == '/1.0/storage-pools/local/volumes/custom/alpine-3.22.iso'
    assert ic.network_path('incusbr0') == '/1.0/networks/incusbr0'
    assert ic.snapshot_path('web1', 'snap0') == '/1.0/instances/web1/snapshots/snap0'
    assert ic.image_path('a' * 64) == '/1.0/images/' + 'a' * 64
    for bad in (lambda: volume_path('local', 'block', 'x'), lambda: volume_path('lo/cal', 'custom', 'x'),
                lambda: volume_path('local', 'custom', '..'), lambda: ic.network_path('a' * 16),
                lambda: ic.network_path('-br'), lambda: ic.image_path('abc'), lambda: ic.pool_path('a?b'),
                lambda: ic.snapshot_path('web1', 'a/b'), lambda: ic.profile_path('')):
        with pytest.raises(IncusNameError):
            bad()
    assert ic.valid_network_name('a' * 15) and not ic.valid_network_name('a' * 16)
    assert ic.valid_alias('debian/13/cloud') and ic.valid_alias('alpine/3.22')
    for alias in ('../x', 'a/../b', 'a//b', 'a/', '/a', 'a b', 'a?b', 'a' * 129, '', None):
        assert not ic.valid_alias(alias), alias
    assert ic.valid_name('a' * 63) and not ic.valid_name('a' * 64) and not ic.valid_name('.hidden')


# -- websockets ----------------------------------------------------------------------------

SECRET = 'f00d' * 16


def _accept(key):
    return base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()


def test_the_operation_socket_is_upgraded_on_the_pinned_socket(fake, client, monkeypatch):
    import websocket._handshake as hs
    key = base64.b64encode(b'0123456789abcdef').decode()
    monkeypatch.setattr(hs, '_create_sec_websocket_key', lambda: key)
    path = f'/1.0/operations/{OP}/websocket'
    fake.fail(path, kind='raw', method='GET', exact=True,
              raw=(101, {'Upgrade': 'websocket', 'Connection': 'Upgrade', 'Sec-WebSocket-Accept': _accept(key)}, b''))
    opened = []
    real = client.open_tls_socket
    monkeypatch.setattr(client, 'open_tls_socket', lambda timeout=10.0: opened.append(timeout) or real(timeout))
    ws = client.open_operation_socket(OP, SECRET, timeout=3)
    try:
        assert ws.connected and ws.status == 101
    finally:
        ws.close()
    [call] = fake.calls_to(path, 'GET')
    assert call.query == {'secret': SECRET} and call.fingerprint == client.client_fingerprint
    assert 'Origin' not in call.headers and opened == [3.0]
    # the scrub of the client knows the secret from now on
    assert SECRET not in client.scrub(f'wss://x/1.0/operations/{OP}/websocket?secret={SECRET} {SECRET}')


def test_a_refused_upgrade_says_why_and_not_the_secret(fake, client):
    path = f'/1.0/operations/{OP}/websocket'
    fake.fail(path, kind='status', method='GET', exact=True, status=403, message='Requestor mismatch')
    with pytest.raises(IncusError) as e:
        client.open_operation_socket(OP, SECRET)
    assert e.value.status == 403 and 'Requestor mismatch' in e.value.message
    assert SECRET not in e.value.message and SECRET not in repr(e.value)


def test_an_upgrade_answered_with_a_redirect_is_no_socket(fake, client):
    fake.fail('/1.0/events', kind='redirect', method='GET', exact=True, status=302)
    with pytest.raises(IncusError) as e:
        client.open_events_socket({'type': 'lifecycle,operation', 'all-projects': True})
    assert e.value.code == 'INCUS_REDIRECT'
    [call] = fake.calls_to('/1.0/events', 'GET')
    assert call.query == {'type': 'lifecycle,operation', 'all-projects': 'true'}


def test_a_redirect_said_by_an_exception_is_a_redirect_too(fake, client, monkeypatch):
    """websocket-client 1.9.2 raises 'Redirect limit exhausted' on a 3xx with redirect_limit=0,
    where 1.9.0 handed the socket back with that status. Either way it is no socket and it is
    said as a redirect, not as Incus out of reach. The 1.9.2 way is played here on any version."""
    import websocket
    real = websocket.WebSocket.connect

    def connect(self, url, **options):
        real(self, url, **options)
        got = getattr(self.handshake_response, 'status', 101)
        if 300 <= got < 400:
            self.shutdown()
            raise websocket.WebSocketException('Redirect limit exhausted')
    monkeypatch.setattr(websocket.WebSocket, 'connect', connect)
    fake.fail('/1.0/events', kind='redirect', method='GET', exact=True, status=307)
    with pytest.raises(IncusError) as e:
        client.open_events_socket({'type': 'lifecycle'})
    assert e.value.code == 'INCUS_REDIRECT' and e.value.status == 307
    assert 'does not follow' in e.value.message
    assert len(fake.calls_to('/1.0/events', 'GET')) == 1


@pytest.mark.parametrize('params', [{'project': 'default', 'all-projects': 'true'}, {'type': 'lifecycle,secret'},
                                    {'type': 'operation', 'target': 'incus1'}, {'project': 'a/b'}])
def test_the_event_stream_takes_only_what_incus_takes(fake, client, params):
    with pytest.raises(IncusNameError):
        client.open_events_socket(params)
    assert fake.calls == []


@pytest.mark.parametrize('secret', ['', 'xyz', 'a' * 257, None, 'ab&cd=1'])
def test_an_odd_secret_is_refused_before_anything_goes(fake, client, secret):
    with pytest.raises(IncusNameError):
        client.open_operation_socket(OP, secret)
    with pytest.raises(IncusNameError):
        client.open_operation_socket('not-an-op', SECRET)
    assert fake.calls == []


def test_an_upgrade_that_does_not_come_is_a_timeout(fake, client):
    fake.fail('/1.0/events', kind='timeout', method='GET', exact=True, delay=3.0)
    with pytest.raises(IncusError) as e:
        client.open_events_socket({'type': 'lifecycle'}, timeout=0.5)
    assert e.value.code == 'INCUS_TIMEOUT'
