"""A redirect of an XCP-ng pool does not take PegaProx out of that pool.

PegaProx calls three HTTP handlers of a pool next to XAPI: export_raw_vdi, import_raw_vdi
and the RRDs. requests goes after a 3xx by itself, to any host and to plain http, and a
migration writes what the export returns onto the disk of the new VM: a pool answering 302
with a loopback service or the cloud metadata as Location had PegaProx read that from its
own place in the network for the owner of the VM. A redirected upload went on as a GET, a
307 sent the file along, and a 200 from there passed for a stored upload.

XAPI's own redirect, a request sent on to the pool host that holds the disk's storage or
runs the VM, is taken once, to https at an address XAPI lists for a host of the pool and
never one infra_target_refusal turns down. The uploads take no redirect at all.

Where nothing may be fetched the requests are real: the pool is an HTTPS server on
loopback and the place it points at a plain HTTP server that has to stay without a single
request. MK Jan 2027
"""
import io
import logging
import ssl
import threading
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

import pegaprox.core.xcpng as xcpng
import pegaprox.core.xhm as xhm
from tests._pve_behind_a_proxy import cert_pair
from test_xhm_partial_volume_named import VOL, _Mgr, _Node

SECRET = b'answer-of-the-redirect-target'
SESSION = 'OpaqueRef:5b1d0c77-pool-login'
EXPORT = '/export_raw_vdi?vdi=u1&format=raw&session_id=' + SESSION


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _any(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n:
            self.rfile.read(n)
        self.server.seen.append((self.command, self.path))
        code, headers, out = self.server.answer(self.command, self.path)
        self.send_response(code)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header('Content-Length', str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_PUT = _any


def _serve(answer, ctx=None):
    srv = ThreadingHTTPServer(('127.0.0.1', 0), _Handler)
    srv.daemon_threads = True
    srv.seen, srv.answer = [], answer
    if ctx is not None:
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.port = srv.server_address[1]
    return srv


@pytest.fixture(scope='module')
def tls(tmp_path_factory):
    certfile, keyfile = cert_pair(tmp_path_factory.mktemp('tls'), names=('pool.test',))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)
    return ctx


@pytest.fixture
def net(tls):
    """net.pool(code): a pool answering everything with `code` and a Location at net.target,
    a loopback service that answers SECRET to whoever asks."""
    servers = [_serve(lambda m, p: (200, {}, SECRET))]

    def pool(code):
        servers.append(_serve(lambda m, p: (
            code, {'Location': f'http://127.0.0.1:{servers[0].port}/latest/meta-data{p}'}, b''), tls))
        return servers[-1]

    yield types.SimpleNamespace(pool=pool, target=servers[0])
    for s in servers:
        s.shutdown()
        s.server_close()


def _xapi(addresses):
    """What XAPI answers for a pool with one host per address given."""
    return types.SimpleNamespace(host=types.SimpleNamespace(
        get_all=lambda: [f'OpaqueRef:host-{i}' for i in range(len(addresses))],
        get_address=lambda ref: addresses[int(ref.rsplit('-', 1)[1])]))


def _source(addresses, host='127.0.0.1'):
    return types.SimpleNamespace(host=host, _api=lambda: _xapi(addresses))


# --------------------------------------------------------------------------- a host of the pool

@pytest.mark.parametrize('location, netloc', [
    ('https://10.0.0.12/export_raw_vdi?vdi=u1', '10.0.0.12'),
    ('https://10.0.0.12:443/export_raw_vdi?vdi=u1', '10.0.0.12'),
    ('https://[fd00:10::12]/export_raw_vdi?vdi=u1', '[fd00:10::12]'),
])
def test_a_redirect_to_a_host_of_the_pool_names_that_host(location, netloc):
    assert xcpng._pool_host_at(_xapi(['10.0.0.11', '10.0.0.12', 'fd00:10::12']), location) == netloc


@pytest.mark.parametrize('location', [
    'http://10.0.0.12/export_raw_vdi',                  # not https
    'https://10.0.0.12:8443/export_raw_vdi',            # something else on that host
    'https://10.0.0.99/export_raw_vdi',                 # an address the pool does not list
    'https://10.0.0.12@10.0.0.99/export_raw_vdi',
    'https://xcp2.example/export_raw_vdi',              # a name, looked up anew on connect
    'https://169.254.169.254/latest/meta-data/',        # each of these the pool lists as a host
    'https://[::ffff:169.254.169.254]/latest/',
    'https://127.0.0.1/export_raw_vdi',
    'https://[::1]/export_raw_vdi',
    'file:///etc/passwd', '//10.0.0.12/export_raw_vdi', '/export_raw_vdi', '', None,
])
def test_any_other_place_is_no_host_of_the_pool(location):
    hosts = ['10.0.0.12', 'xcp2.example', '169.254.169.254', '::ffff:169.254.169.254', '127.0.0.1', '::1']
    assert xcpng._pool_host_at(_xapi(hosts), location) == ''


# --------------------------------------------------------------------------- the GET

@pytest.mark.parametrize('code', [301, 302, 303, 307, 308])
def test_a_get_redirected_out_of_the_pool_is_refused_and_the_place_never_asked(net, code):
    pool = net.pool(code)
    with pytest.raises(xcpng.XapiRedirectRefused) as e:
        xcpng.xapi_get(_source(['127.0.0.1']), f'https://127.0.0.1:{pool.port}{EXPORT}',
                       stream=True, verify=False, timeout=10, headers=None)
    assert pool.seen == [('GET', EXPORT)]
    assert net.target.seen == []
    assert f'HTTP {code}' in str(e.value) and SESSION not in str(e.value) and 'meta-data' not in str(e.value)


def test_an_answer_that_is_no_redirect_comes_back_as_it_is(tls):
    pool = _serve(lambda m, p: (200, {}, b'disk of web'), tls)
    try:
        resp = xcpng.xapi_get(_source([]), f'https://127.0.0.1:{pool.port}{EXPORT}',
                              stream=True, verify=False, timeout=10, headers=None)
        assert resp.status_code == 200 and resp.content == b'disk of web'
    finally:
        pool.shutdown()
        pool.server_close()


class _Answer:
    def __init__(self, code, location=None):
        self.status_code, self.headers, self.closed = code, {}, False
        if location:
            self.headers['Location'] = location

    def close(self):
        self.closed = True


def _wire(monkeypatch, answers):
    sent = []

    def get(url, **kwargs):
        sent.append((url, kwargs))
        return answers[len(sent) - 1]
    monkeypatch.setattr(requests, 'get', get)
    return sent


def test_a_redirect_to_a_host_of_the_pool_is_the_same_call_there(monkeypatch):
    # XAPI's own: the second host has the disk on its local storage. Only the host comes
    # from the Location, its path and query do not
    first, second = _Answer(302, 'https://10.0.0.12/latest/meta-data?x=1'), _Answer(206)
    sent = _wire(monkeypatch, [first, second])
    kwargs = dict(stream=True, verify=False, timeout=(30, 300), headers={'Range': 'bytes=5-'})
    resp = xcpng.xapi_get(_source(['10.0.0.11', '10.0.0.12'], host='10.0.0.11'),
                          'https://10.0.0.11' + EXPORT, **kwargs)
    assert resp is second and first.closed
    assert [u for u, _ in sent] == ['https://10.0.0.11' + EXPORT, 'https://10.0.0.12' + EXPORT]
    assert all(kw == dict(kwargs, allow_redirects=False) for _, kw in sent)


def test_a_host_of_the_pool_that_redirects_again_is_refused(monkeypatch):
    answers = [_Answer(302, 'https://10.0.0.12/export_raw_vdi'), _Answer(302, 'https://10.0.0.11/')]
    sent = _wire(monkeypatch, answers)
    with pytest.raises(xcpng.XapiRedirectRefused):
        xcpng.xapi_get(_source(['10.0.0.11', '10.0.0.12']), 'https://10.0.0.11' + EXPORT, stream=True)
    assert len(sent) == 2 and answers[1].closed


def test_a_pool_that_is_gone_has_no_hosts(monkeypatch):
    sent = _wire(monkeypatch, [_Answer(302, 'https://10.0.0.12/export_raw_vdi')])
    with pytest.raises(xcpng.XapiRedirectRefused):
        xcpng.xapi_get(types.SimpleNamespace(_api=lambda: None), 'https://10.0.0.11' + EXPORT)
    assert len(sent) == 1


# --------------------------------------------------------------------------- the migration

def test_a_migration_whose_export_is_redirected_out_of_the_pool_fails_at_once(net, monkeypatch):
    # the pool's only host is its own address, and it answers the export with a redirect to
    # plain http somewhere else: one request at the pool and no second try, the volume gets
    # no byte and is freed at the end
    pool = net.pool(302)
    xapi = _xapi(['127.0.0.1'])
    xapi.VM = types.SimpleNamespace(
        get_power_state=lambda ref: 'Halted',
        get_record=lambda ref: {'name_label': 'web', 'VBDs': ['OpaqueRef:vbd']})
    xapi.VBD = types.SimpleNamespace(get_record=lambda ref: {
        'type': 'Disk', 'VDI': 'OpaqueRef:vdi', 'userdevice': '0', 'bootable': True})
    xapi.VDI = types.SimpleNamespace(get_record=lambda ref: {
        'uuid': 'u1', 'virtual_size': '1', 'name_label': 'disk'})
    node = _Node()
    monkeypatch.setitem(xhm.cluster_managers, 'xcp1', types.SimpleNamespace(
        is_connected=True, host=f'127.0.0.1:{pool.port}', _api=lambda: xapi,
        _resolve_vm=lambda vmid: 'OpaqueRef:vm', _session=types.SimpleNamespace(_session=SESSION),
        config=types.SimpleNamespace(ssl_verification=False)))
    monkeypatch.setitem(xhm.cluster_managers, 'pve1', _Mgr())
    monkeypatch.setattr(xhm, '_resolve_pve_node_ip', lambda mgr, n: '10.0.0.9')
    monkeypatch.setattr(xhm, '_next_pve_vmid', lambda mgr: 900)
    monkeypatch.setattr(xhm, '_connect_ssh', lambda *a, **kw: node)
    task = xhm.XHMigrationTask(
        mid='5e1ec7ed', direction='xcpng_to_pve', source_cluster='xcp1', source_node='',
        source_vmid='web-uuid', target_cluster='pve1', target_node='pve-a', target_storage='local-lvm')
    xhm._run_xcpng_to_pve(task)
    assert task.phase == 'failed', task.phase
    assert 'sent the request on (HTTP 302)' in task.error and 'after 1 attempt(s)' in task.error, task.error
    assert SESSION not in task.error
    assert pool.seen == [('GET', EXPORT)]
    assert net.target.seen == []
    assert not [c for c in node.calls if c.startswith(('dd ', 'qemu-img '))], node.calls
    assert node.calls[-1] == f'pvesm free {VOL}'


@pytest.mark.parametrize('run', ['_run_pve_to_xcpng', '_run_esxi_to_xcpng'])
def test_the_imports_into_a_pool_take_no_redirect(run):
    import ast
    import inspect
    import textwrap
    fn = ast.parse(textwrap.dedent(inspect.getsource(getattr(xhm, run))))
    puts = [c for c in ast.walk(fn) if isinstance(c, ast.Call) and ast.unparse(c.func) == 'ha_transport.http'
            and c.args and isinstance(c.args[0], ast.Constant) and c.args[0].value == 'PUT']
    assert puts, run
    for c in puts:
        kw = {k.arg: k.value for k in c.keywords}
        assert isinstance(kw.get('allow_redirects'), ast.Constant) and kw['allow_redirects'].value is False, \
            ast.unparse(c)


# --------------------------------------------------------------------------- the pool manager

@pytest.fixture
def manager():
    XenAPI = pytest.importorskip('XenAPI')
    destroyed = []
    answers = {
        'SR.get_by_name_label': lambda name: ['OpaqueRef:sr-iso'],
        'SR.get_type': lambda ref: 'iso',
        'VDI.create': lambda rec: 'OpaqueRef:vdi-new',
        'VDI.get_uuid': lambda ref: 'u1',
        'VDI.destroy': lambda ref: destroyed.append(ref),
        'host.get_all': lambda: ['OpaqueRef:host-0'],
        'host.get_address': lambda ref: '127.0.0.1',
    }

    def at(pool):
        host = f'127.0.0.1:{pool.port}'
        session = XenAPI.Session(f'https://{host}', ignore_ssl=True)
        session._session = SESSION
        session.xenapi_request = lambda method, params: answers[method](*params)
        # XcpngManager.host takes a colon for IPv6 and adds brackets; here the colon is a port
        here = type('_PoolOnAPort', (xcpng.XcpngManager,), {'host': property(lambda self: self.current_host)})
        x = here.__new__(here)
        x.id, x.cluster_type = 'cluster_1', 'xcpng'
        x.config = types.SimpleNamespace(name='pool', host=host, ssl_verification=False)
        x.current_host = host
        x.is_connected = True
        x.connection_error = None
        x._session_lock = threading.Lock()
        x._session = session
        x._api = lambda: session.xenapi
        x.logger = logging.getLogger('XCPng_no_redirect_test')
        x.logger.propagate = False
        x.destroyed = destroyed
        return x
    return at


@pytest.mark.parametrize('code', [302, 307])
def test_an_iso_upload_follows_no_redirect(net, manager, code):
    pool = net.pool(code)
    x = manager(pool)
    res = x.upload_to_storage('xcp1', 'iso-sr', 'debian.iso', io.BytesIO(b'iso bytes'), content_type='iso')
    assert res == {'success': False, 'error': f'Upload failed: HTTP {code}'}
    assert [m for m, _ in pool.seen] == ['PUT']
    assert net.target.seen == []
    assert x.destroyed == ['OpaqueRef:vdi-new']


@pytest.mark.parametrize('code', [302, 307])
def test_a_chart_read_follows_no_redirect_out_of_the_pool(net, manager, code):
    pool = net.pool(code)
    assert manager(pool)._rrd_fetch('rrd_updates', {'start': '0'}) == (None, None)
    assert [m for m, _ in pool.seen] == ['GET']
    assert net.target.seen == []
