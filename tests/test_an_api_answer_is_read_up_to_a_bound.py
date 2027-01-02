"""What a Proxmox VE node, a PBS, an ESXi host, an HA peer, a webhook endpoint or a CA
answers is read into memory only up to a bound.

Before a caller gets to see a status, requests has read the body to its last byte and
decompressed it on the way: a megabyte of gzip on the wire becomes a gigabyte in memory,
and with brotli two kilobytes are enough for that. How long the answer is lies with the
node, the background poll asks for one every minute without anybody signed in, and the
unpacking happens on the single event loop all tenants share. The sessions of both
managers, the logins and the connection checks therefore give up at MAX_API_ANSWER_BYTES,
counted after decompression, and such a call fails the way any request without a usable
answer does. A call with stream=True is not touched: its caller reads the body in pieces.

The answers the polls ask for every minute (the node list, the version, a login) have a
lower bound of their own, the content of a storage (Proxmox VE lists every snapshot of a
PBS datastore there) the higher one of a PBS answer, the ESXi REST calls and the reads of
an HA peer one that fits their answers, a console ticket is read up to 64 KB, a CA answer
up to 64 KB, and what a webhook endpoint answers is dropped unread, as is what a node
answers the probe of site recovery and an ESXi host an upload into a guest.

Real requests: a loopback endpoint answers whatever it is asked with a compressed body of
the size the test names, over TLS wherever the code under test writes the URL itself.
NS Jan 2027
"""
import datetime
import gzip
import io
import ipaddress
import ssl
import threading
import tracemalloc
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

import pegaprox.core.manager as mgrmod
import pegaprox.utils.sanitization as sanitization
from pegaprox.core.pbs import PBSManager
from pegaprox.models.tasks import PegaProxConfig
from pegaprox.utils.sanitization import AnswerTooLarge, bound_answers

BOUND = 1024 * 1024
MIB = 1024 * 1024
# the bounds as they ship, before the fixture `node` narrows them
SHIPPED_MAX, SHIPPED_PBS = sanitization.MAX_API_ANSWER_BYTES, sanitization.PBS_ANSWER_BYTES
NODES = b'{"data": [{"node": "pve1", "status": "online"}]'
PASSWORD = 'pw-of-the-cluster'


def _unpacked(unpacked_bytes):
    """A node list padded with spaces in front of its closing brace: valid JSON of that size."""
    return NODES + b' ' * (unpacked_bytes - len(NODES) - 1) + b'}'


def _packed(unpacked_bytes):
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode='wb') as body:
        body.write(_unpacked(unpacked_bytes))
    return out.getvalue()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *a):
        pass

    def _any(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n:
            self.rfile.read(n)
        self.server.seen.append((self.command, self.path.split('?')[0]))
        body = self.server.body
        self.send_response(self.server.status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Encoding', self.server.encoding)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass    # the client refused the answer and closed the connection

    do_GET = do_POST = do_PUT = do_DELETE = _any


@pytest.fixture(scope='module')
def tls(tmp_path_factory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    d = tmp_path_factory.mktemp('tls')
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'endpoint.test')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(7)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    (d / 'c.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / 'k.pem').write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(d / 'c.pem'), str(d / 'k.pem'))
    return ctx


@pytest.fixture
def node(monkeypatch, tls):
    """node(n) starts an endpoint that answers every call with n bytes, unpacked. It has
    `.url` (its node list), `.port` and `.seen` (the calls that reached it). https=True is
    for code that builds the URL on its own."""
    monkeypatch.setattr(sanitization, 'MAX_API_ANSWER_BYTES', BOUND)
    monkeypatch.setattr(sanitization, 'PBS_ANSWER_BYTES', BOUND)
    servers = []

    def start(unpacked_bytes, https=False, body=None, encoding='gzip', status=200, ctx=None):
        srv = ThreadingHTTPServer(('127.0.0.1', 0), _Handler)
        srv.daemon_threads = True
        srv.body = _packed(unpacked_bytes) if body is None else body
        srv.encoding, srv.seen, srv.status = encoding, [], status
        if https or ctx is not None:
            srv.socket = (ctx or tls).wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True).start()
        servers.append(srv)
        srv.port = srv.server_address[1]
        srv.url = f"http{'s' if https else ''}://127.0.0.1:{srv.port}/api2/json/nodes"
        return srv

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


def _pve(port=8006, user='root@pam', pw=PASSWORD):
    m = mgrmod.PegaProxManager('c1', PegaProxConfig({
        'name': 'lab', 'host': '127.0.0.1', 'api_port': port, 'user': user, 'pass': pw}))
    m._ticket, m._csrf_token = 'PVE:root@pam:T', 'csrf'
    return m


def _pbs(port=8007, **extra):
    cfg = {'name': 'p', 'host': '127.0.0.1', 'port': port}
    cfg.update(extra or {'api_token_id': 'root@pam!pp', 'api_token_secret': 'tok-secret'})
    return PBSManager('p', cfg)


SESSIONS = {
    'bare': lambda: bound_answers(requests.Session()),
    'proxmox': lambda: _pve()._create_session(),
    'pbs': lambda: _pbs()._session,
}


# --- the bound itself -----------------------------------------------------------------------

@pytest.mark.parametrize('session', SESSIONS.values(), ids=SESSIONS.keys())
def test_an_answer_that_unpacks_past_the_bound_is_refused(node, db, session):
    url = node(64 * BOUND).url
    s = session()
    for call in (s.get, s.post, s.put, s.delete):
        with pytest.raises(AnswerTooLarge) as refused:
            call(url)
        # the callers catch request failures, and this is one of them
        assert isinstance(refused.value, requests.exceptions.RequestException)
        assert '127.0.0.1' in str(refused.value) and str(BOUND) in str(refused.value)


def test_the_counterproof_an_unbounded_session_unpacks_all_of_it(node):
    url = node(64 * BOUND).url
    assert len(requests.Session().get(url).content) == 64 * BOUND


def test_a_few_bytes_of_brotli_are_refused_as_well(node):
    brotli = pytest.importorskip('brotli')
    body = brotli.compress(_unpacked(64 * BOUND), quality=5)
    assert len(body) < 1024
    with pytest.raises(AnswerTooLarge):
        bound_answers(requests.Session()).get(node(0, body=body, encoding='br').url)


def test_an_answer_that_is_not_compressed_is_counted_the_same(node):
    url = node(0, body=_unpacked(2 * BOUND), encoding='identity').url
    with pytest.raises(AnswerTooLarge):
        bound_answers(requests.Session()).get(url)


@pytest.mark.parametrize('session', SESSIONS.values(), ids=SESSIONS.keys())
def test_an_answer_up_to_the_bound_is_read_as_before(node, db, session):
    url = node(BOUND).url
    s = session()
    r = s.get(url)
    assert r.status_code == 200 and len(r.content) == BOUND
    assert r.json() == {'data': [{'node': 'pve1', 'status': 'online'}]}
    # one byte more is refused, and the session still works after that
    with pytest.raises(AnswerTooLarge):
        s.get(node(BOUND + 1).url)
    assert s.get(url).json()['data'][0]['node'] == 'pve1'


@pytest.mark.parametrize('session', SESSIONS.values(), ids=SESSIONS.keys())
def test_a_streamed_answer_is_left_to_its_caller(node, db, session):
    url = node(4 * BOUND).url
    with session().get(url, stream=True) as r:
        assert r.status_code == 200
        assert sum(len(chunk) for chunk in r.iter_content(65536)) == 4 * BOUND


def test_the_bound_is_put_on_a_session_once_and_a_stand_in_is_left_alone():
    s = requests.Session()
    assert bound_answers(bound_answers(s)) is s
    assert len(s.hooks['response']) == 1
    stand_in = object()
    assert bound_answers(stand_in) is stand_in


# --- Proxmox VE -----------------------------------------------------------------------------

def test_the_node_list_of_the_background_poll_is_not_unpacked(node, db):
    """The call alert_check_loop and the broadcast loop send to every cluster unasked."""
    endpoint = node(64 * BOUND, https=True)
    m = _pve(endpoint.port)
    m.is_connected, m.session = True, True
    assert m.get_node_status() == {}
    assert endpoint.seen == [('GET', '/api2/json/nodes')]
    with pytest.raises(AnswerTooLarge):
        m._api_get(endpoint.url)


def test_a_proxmox_password_login_is_not_unpacked(node, db):
    endpoint = node(64 * BOUND, https=True)
    m = _pve(endpoint.port)
    assert m.connect_to_proxmox() is False
    assert str(BOUND) in m.connection_error
    assert endpoint.seen == [('POST', '/api2/json/access/ticket')]


def test_a_proxmox_token_check_is_not_unpacked(node, db):
    endpoint = node(64 * BOUND, https=True)
    m = _pve(endpoint.port, user='root@pam!pp', pw='tok-secret')
    assert m.connect_to_proxmox() is False
    assert str(BOUND) in m.connection_error
    assert endpoint.seen == [('GET', '/api2/json/version')]


def test_the_root_login_for_disk_operations_is_not_unpacked(node, db):
    endpoint = node(64 * BOUND, https=True)
    with pytest.raises(AnswerTooLarge):
        mgrmod._password_login(_pve(endpoint.port), 'root@pam', PASSWORD, 'disk operations')
    assert endpoint.seen == [('POST', '/api2/json/access/ticket')]


# --- PBS ------------------------------------------------------------------------------------

def test_a_pbs_login_is_not_unpacked(node):
    endpoint = node(64 * BOUND, https=True)
    m = _pbs(endpoint.port)
    assert m.connect() is False
    assert str(BOUND) in m.last_error


def test_pbs_calls_after_the_login_are_not_unpacked(node):
    endpoint = node(64 * BOUND, https=True)
    m = _pbs(endpoint.port)
    m.connected = True
    errors = [m.api_get('admin/datastore').get('error', ''),
              m.api_post('admin/datastore/s1/gc', {'x': 1}).get('error', ''),
              m.api_put('config/datastore/s1', {'comment': 'c'}).get('error', ''),
              m.api_delete('admin/datastore/s1/snapshots').get('error', '')]
    assert all(str(BOUND) in e for e in errors), errors
    # a download goes out streamed: its caller takes the body a piece at a time
    raw = m.api_get_raw('admin/datastore/s1/pxar-file-download')
    assert raw is not None and raw.status_code == 200
    raw.close()


# --- the clients next to the managers -------------------------------------------------------

def test_the_pbs_storage_preflight_does_not_unpack_its_login(node, api, seed):
    """The preflight builds a session of its own for the login."""
    endpoint = node(64 * BOUND, https=True)
    api.set_manager('c1', api.make_fake_manager('c1'))
    admin = api.as_user(seed.user('root_adm', role='admin'))
    r = admin.post('/api/clusters/c1/storage-preflight', json={
        'type': 'pbs', 'server': '127.0.0.1', 'port': endpoint.port, 'datastore': 'ds1',
        'username': 'root@pam', 'password': PASSWORD})
    body = r.get_json()
    assert body['ok'] is False and any(str(BOUND) in i for i in body['issues']), body
    assert endpoint.seen == [('POST', '/api2/json/access/ticket')]


@pytest.mark.parametrize('authed', [False, True])
def test_the_connection_check_does_not_unpack_the_version(node, db, authed):
    """For a cluster that is not connected the check uses a session of its own."""
    from pegaprox.core import conncheck
    endpoint = node(64 * BOUND, https=True)
    item = conncheck.probe_host(_pve(endpoint.port), '127.0.0.1', authed=authed)
    assert (item['status'], item['hint']) == ('fail', 'api_unreachable'), item
    assert str(BOUND) in item['detail']


# --- the polls that come unasked ------------------------------------------------------------

@pytest.mark.parametrize('path, refused', [('/api2/json/nodes', True), ('/api2/json/version', True),
                                           ('/api2/json/cluster/resources', False)])
def test_a_node_list_has_a_bound_of_its_own(node, db, monkeypatch, path, refused):
    """A node list of 200 nodes is about 100 KB; 31 MB of dense JSON in it held the loop for
    seconds at every poll, under the bound of the other answers."""
    monkeypatch.setattr(sanitization, 'MAX_API_ANSWER_BYTES', 32 * BOUND)
    monkeypatch.setattr(sanitization, 'SMALL_ANSWER_BYTES', 2 * BOUND)
    endpoint = node(3 * BOUND, https=True)
    s = _pve(endpoint.port)._create_session()
    url = f'https://127.0.0.1:{endpoint.port}{path}'
    if refused:
        with pytest.raises(AnswerTooLarge):
            s.get(url)
    else:
        assert len(s.get(url).content) == 3 * BOUND


# --- the content of a storage ---------------------------------------------------------------

def test_the_content_of_a_storage_is_read_up_to_the_bound_of_a_pbs_answer(node, db, monkeypatch):
    """Proxmox VE lists every snapshot of a PBS datastore once more as the content of its
    storage, and a datastore of 10,000 guests holds a few hundred thousand of them: that
    list has the bound of the PBS answers, every other path keeps its own."""
    monkeypatch.setattr(sanitization, 'PBS_ANSWER_BYTES', 4 * BOUND)
    endpoint = node(3 * BOUND, https=True)
    m = _pve(endpoint.port)
    storage = f'https://127.0.0.1:{endpoint.port}/api2/json/nodes/pve1/storage'
    s = m._create_session()
    for path in ('/pbs-main/content', '/pbs-main/content/', '/pbs%2Fmain/content'):
        r = s.get(storage + path, params={'content': 'backup'})
        assert r.status_code == 200 and len(r.content) == 3 * BOUND, path
    assert len(m._api_get(f'{storage}/pbs-main/content').content) == 3 * BOUND
    # one volume, another call on the storage, the cluster resources: the bound of any answer
    for url in (f'{storage}/pbs-main/content/pbs-main:backup%2Fvm%2F100', f'{storage}/pbs-main/status',
                f'{storage}/pbs-main/contents', f'https://127.0.0.1:{endpoint.port}/api2/json/cluster/resources'):
        with pytest.raises(AnswerTooLarge):
            s.get(url)
    # and the listing itself ends at its own bound
    past = node(4 * BOUND + 1, https=True)
    with pytest.raises(AnswerTooLarge):
        s.get(f'https://127.0.0.1:{past.port}/api2/json/nodes/pve1/storage/pbs-main/content')


def test_a_listing_past_the_bound_of_any_answer_is_read_with_the_bounds_as_shipped(node, db, monkeypatch):
    """Some 100,000 snapshots at 300 to 400 bytes each: past 32 MiB, within 128 MiB."""
    monkeypatch.setattr(sanitization, 'MAX_API_ANSWER_BYTES', SHIPPED_MAX)
    monkeypatch.setattr(sanitization, 'PBS_ANSWER_BYTES', SHIPPED_PBS)
    size = SHIPPED_MAX + 8 * MIB
    assert size < SHIPPED_PBS
    endpoint = node(size, https=True)
    s = _pve(endpoint.port)._create_session()
    api = f'https://127.0.0.1:{endpoint.port}/api2/json'
    r = s.get(f'{api}/nodes/pve1/storage/pbs-main/content', params={'content': 'backup'})
    assert len(r.content) == size and r.json()['data'][0]['node'] == 'pve1'
    with pytest.raises(AnswerTooLarge):
        s.get(f'{api}/cluster/resources')


# --- ESXi -------------------------------------------------------------------------------------

def _esxi(port):
    from pegaprox.core.vmware import VMwareManager
    m = VMwareManager('v1', {'host': '127.0.0.1', 'port': port, 'username': 'root', 'password': 'pw'})
    m._session_id = 'sid'
    return m


def test_an_esxi_answer_is_not_unpacked(node):
    endpoint = node(64 * 1024 * 1024, https=True)
    got = _esxi(endpoint.port).api_get('/api/esx/host')
    assert 'data' not in got and 'more than' in got.get('error', ''), str(got)[:200]
    assert endpoint.seen == [('GET', '/api/esx/host')]


def test_an_esxi_answer_of_a_real_size_is_read(node):
    endpoint = node(BOUND, https=True)
    assert _esxi(endpoint.port).api_get('/api/esx/host')['data'] == {'data': [{'node': 'pve1', 'status': 'online'}]}


# --- the calls that read no answer ---------------------------------------------------------

@pytest.fixture
def trusted(tmp_path, monkeypatch):
    """A server context with a certificate for 127.0.0.1 that requests trusts: a call with
    verify on gets through the handshake to the answer."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'pve1')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),
                           critical=False)
            .sign(key, hashes.SHA256()))
    (tmp_path / 'node.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / 'node.key').write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                          serialization.PrivateFormat.PKCS8,
                                                          serialization.NoEncryption()))
    monkeypatch.setenv('REQUESTS_CA_BUNDLE', str(tmp_path / 'node.pem'))
    for var in ('CURL_CA_BUNDLE', 'HTTPS_PROXY', 'https_proxy', 'ALL_PROXY', 'all_proxy'):
        monkeypatch.delenv(var, raising=False)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(tmp_path / 'node.pem'), str(tmp_path / 'node.key'))
    return ctx


def _peak_mib(call):
    """(what call returns, the most memory Python held meanwhile past the start, in MiB)"""
    tracemalloc.start()
    try:
        got = call()
        return got, tracemalloc.get_traced_memory()[1] / MIB
    finally:
        tracemalloc.stop()


def test_the_site_recovery_probe_leaves_what_a_node_answers_unread(node, trusted):
    """That a host answers is all the fence asks: 64 KB of gzip were 64 MiB read here."""
    from pegaprox.background import sr_fence
    endpoint = node(64 * MIB, ctx=trusted)
    mgr = types.SimpleNamespace(config=types.SimpleNamespace(host='127.0.0.1', fallback_hosts=[]),
                                api_port=endpoint.port, current_host=None)
    got, peak = _peak_mib(lambda: sr_fence.answers(mgr, timeout=5))
    # the certificate passed: the call reached the node, it is no failed handshake
    assert got is True and endpoint.seen == [('GET', '/api2/json/version')]
    assert peak < 16, f'{peak:.0f} MiB'


def test_what_an_esxi_host_answers_an_upload_into_the_guest_is_dropped_unread(node):
    from pegaprox.core import esxi_guestops as go
    endpoint = node(64 * MIB, https=True)
    s = go.GuestSession(types.SimpleNamespace(ssl_verify=False, host='127.0.0.1'), 'vm-42', 'Administrator', None)
    s.upload_ticket = lambda path, size: f'https://127.0.0.1:{endpoint.port}/guestFile?id=1&token=t'
    got, peak = _peak_mib(lambda: s.put('C:\\ProgramData\\go.flag', b'go'))
    assert got is None and endpoint.seen == [('PUT', '/guestFile')]
    assert peak < 16, f'{peak:.0f} MiB'
    # the status still counts
    refused = node(0, https=True, status=500)
    s.upload_ticket = lambda path, size: f'https://127.0.0.1:{refused.port}/guestFile?id=1&token=t'
    with pytest.raises(go.GuestOpsError) as e:
        s.put('C:\\x', b'1')
    assert '500' in e.value.msg


# --- the console tickets --------------------------------------------------------------------

def _opener_read(url, status=200):
    import urllib.request
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    opener = mgrmod.pve_opener(ctx)
    with opener.open(urllib.request.Request(url, data=b'username=u&password=p', method='POST'),
                     timeout=10) as r:
        return r.status, r.read()


def test_a_console_login_longer_than_a_ticket_is_not_read(node):
    import urllib.error
    endpoint = node(0, https=True, body=b'{"data": {"ticket": "' + b'a' * (200 * 1024) + b'"}}',
                    encoding='identity')
    with pytest.raises(urllib.error.URLError) as refused:
        _opener_read(f'https://127.0.0.1:{endpoint.port}/api2/json/access/ticket')
    assert 'more than a ticket' in str(refused.value)


def test_a_console_ticket_is_read_as_before(node):
    import json
    import urllib.error
    ticket = json.dumps({'data': {'ticket': 'PVE:root@pam:T', 'CSRFPreventionToken': 'c'}}).encode()
    endpoint = node(0, https=True, body=ticket, encoding='identity')
    assert _opener_read(f'https://127.0.0.1:{endpoint.port}/api2/json/access/ticket') == (200, ticket)
    refused = node(0, https=True, body=b'{"data": null}', encoding='identity', status=401)
    with pytest.raises(urllib.error.HTTPError) as e:
        _opener_read(f'https://127.0.0.1:{refused.port}/api2/json/access/ticket')
    assert e.value.code == 401 and e.value.read() == b'{"data": null}'


# --- an HA peer -----------------------------------------------------------------------------

def test_a_peer_answer_that_unpacks_past_its_bound_is_no_answer(node, monkeypatch, tmp_path):
    """58 KB of gzip from the witness were 20 million empty lists, at every look at it."""
    from pegaprox.core import ha
    from test_ha_lease_link import _cert
    cert, key, fp = _cert(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    monkeypatch.setattr(ha, '_ANSWER_MOST', BOUND)
    monkeypatch.setattr(ha, '_peer_answer_hooks', [])
    monkeypatch.setattr(ha, '_peer_url_ok', lambda url, keep_alive: (True, ''))
    for var in ('HTTPS_PROXY', 'https_proxy', 'ALL_PROXY', 'all_proxy'):
        monkeypatch.delenv(var, raising=False)

    def peer(unpacked_bytes):
        return f'https://127.0.0.1:{node(unpacked_bytes, ctx=ctx).port}'
    with pytest.raises(ha.PeerNoAnswer) as refused:
        ha._peer_call('GET', peer(64 * BOUND), fp, '/api/ha/peer/status', timeout=10)
    assert str(BOUND) in str(refused.value)
    r = ha._peer_call('GET', peer(BOUND // 2), fp, '/api/ha/peer/status', timeout=10)
    assert r.status_code == 200 and len(r.content) == BOUND // 2


# --- a webhook endpoint and a CA ------------------------------------------------------------

def test_what_a_webhook_endpoint_answers_is_dropped_unread(node, monkeypatch):
    from pegaprox.utils import webhooks
    monkeypatch.setattr(webhooks, '_guard_url', lambda url: (True, '', url))
    seen = []
    real = webhooks._delivered

    def delivered(r):
        seen.append(r._content)
        return real(r)
    monkeypatch.setattr(webhooks, '_delivered', delivered)
    endpoint = node(256 * BOUND)
    channel = {'enabled': True, 'url': f'http://127.0.0.1:{endpoint.port}/hook', 'type': 'generic'}
    assert webhooks.send_to_channel(channel, {'message': 'node down', 'severity': 'critical'}) == \
        (True, 'HTTP 200')
    assert webhooks.send_to_channel(dict(channel, type='ntfy'), {'message': 'node down'}) == (True, 'HTTP 200')
    assert seen == [b'', b'']


def test_a_ca_answer_is_read_up_to_64_kb(node, monkeypatch):
    from pegaprox.core import acme
    monkeypatch.setattr(acme, '_guard_acme_url', lambda url: url)
    monkeypatch.setattr(acme, '_AcmeTrustAdapter', requests.adapters.HTTPAdapter)
    big = node(1024 * 1024)
    with pytest.raises(AnswerTooLarge):
        acme._acme_request('GET', f'http://127.0.0.1:{big.port}/directory')
    small = node(32 * 1024)
    assert len(acme._acme_request('GET', f'http://127.0.0.1:{small.port}/directory').content) == 32 * 1024
    # the URLs of an order come from the CA's directory: a path of its choosing gets no more
    with pytest.raises(AnswerTooLarge):
        acme._acme_request('GET', f'http://127.0.0.1:{big.port}/api2/json/nodes/a/storage/b/content')
