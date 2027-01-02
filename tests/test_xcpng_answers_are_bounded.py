"""An XCP-ng pool master's answer is bounded: no gzip, no more than _XAPI_ANSWER_CAP, and the
hub gets its turns while it is read.

The XAPI session went through xmlrpc's default transport, which asks for gzip and unpacks a
gzip answer with GzipDecodedResponse (past the 20 MiB limit gzip_decode keeps), then parses
all of it on the hub in one go. The loop asks every pool for host.get_all() every 15 s, so a
pool master that answered with a few hundred KB of gzip holding white space stopped PegaProx
for all tenants, nobody signed in or not. The session's own transport now asks for no gzip
and refuses one, refuses an answer past the cap or with a DTD (whose entities unpack a small
answer as gzip does), and lets the hub in on every read; its TLS setting (ignore_ssl) stays
as the session made it.
"""
import gzip
import http.server
import logging
import ssl
import threading
import types

import pytest

import pegaprox.core.xcpng as xcpng_mod

XenAPI = pytest.importorskip('XenAPI')


def _rpc(value):
    return ('<?xml version="1.0"?><methodResponse><params><param><value><struct>'
            '<member><name>Status</name><value>Success</value></member>'
            f'<member><name>Value</name><value>{value}</value></member>'
            '</struct></value></param></params></methodResponse>').encode()


HOSTS = '<array><data>' + '<value>OpaqueRef:h</value>' * 20000 + '</data></array>'


@pytest.fixture
def master():
    """A stand-in pool master. `master.answer[method]` is (body, Content-Encoding) for that
    call; `master.seen` has the headers of each request."""

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_POST(self):
            request = self.rfile.read(int(self.headers.get('Content-Length') or 0)).decode()
            method = request.split('<methodName>', 1)[1].split('</methodName>', 1)[0]
            server.seen.append((method, dict(self.headers)))
            body, encoding = server.answer.get(method, (_rpc('OpaqueRef:sess'), None))
            self.send_response(200)
            self.send_header('Content-Type', 'text/xml')
            self.send_header('Content-Length', str(len(body)))
            if encoding:
                self.send_header('Content-Encoding', encoding)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.daemon_threads = True
    server.handle_error = lambda request, client: None
    server.seen, server.answer = [], {}
    threading.Thread(target=server.serve_forever, daemon=True).start()
    server.url = f'http://127.0.0.1:{server.server_address[1]}'
    yield server
    server.shutdown()
    server.server_close()


class _Api:
    """The session as XcpngManager.connect() opens it, asked as its _api() is."""

    def __init__(self, url):
        m = xcpng_mod.XcpngManager.__new__(xcpng_mod.XcpngManager)
        m.id, m.cluster_type = 'xcp1', 'xcpng'
        m.config = types.SimpleNamespace(name='pool', host=url, user='root', pass_='pw',
                                         ssl_verification=False)
        m.stop_event = threading.Event()
        m._session, m._session_lock = None, threading.Lock()
        m.is_connected, m.connection_error, m.current_host = False, None, None
        m._consecutive_failures, m._last_keepalive = 0, 0
        m.logger = logging.getLogger('test.xcpng.bounded')
        assert m.connect(), m.connection_error
        self.xenapi = m._session.xenapi


def _session(url):
    return _Api(url)


def test_an_honest_answer_is_read_and_no_gzip_is_asked_for(master):
    master.answer['host.get_all'] = (_rpc(HOSTS), None)
    s = _session(master.url)
    assert len(s.xenapi.host.get_all()) == 20000
    for method, headers in master.seen:
        assert 'gzip' not in headers.get('Accept-Encoding', ''), method


@pytest.mark.parametrize('encoding', ['gzip', 'deflate', 'GZIP'])
def test_a_compressed_answer_is_refused(master, encoding):
    s = _session(master.url)
    bomb = gzip.compress(_rpc('<string>' + ' ' * (16 << 20) + '</string>'))
    assert len(bomb) < 40000
    master.answer['host.get_all'] = (bomb, encoding)
    with pytest.raises(ValueError, match='Content-Encoding'):
        s.xenapi.host.get_all()
    # the connection it came on is gone, the session goes on
    del master.answer['host.get_all']
    assert s.xenapi.host.get_all() == 'OpaqueRef:sess'


def test_an_answer_past_the_cap_is_refused(master, monkeypatch):
    monkeypatch.setattr(xcpng_mod, '_XAPI_ANSWER_CAP', 1 << 20)
    s = _session(master.url)
    master.answer['host.get_all'] = (_rpc('<string>' + ' ' * (2 << 20) + '</string>'), None)
    with pytest.raises(ValueError, match='more than 1 MB'):
        s.xenapi.host.get_all()


def _with_dtd(value, dtd):
    return _rpc(value).replace(b'?>', b'?>' + dtd.encode(), 1)


def test_an_answer_with_entities_is_refused(master):
    """A DTD's entities unpack a small answer into a large one as gzip does, far under the cap:
    expat lets it be until 8 MB of text at a hundred times the input."""
    s = _session(master.url)
    bomb = _with_dtd('<string>' + '&a;' * 400 + '</string>',
                     '<!DOCTYPE methodResponse [<!ENTITY a "' + 'A' * 5000 + '">]>')
    assert len(bomb) < 10000
    master.answer['host.get_all'] = (bomb, None)
    with pytest.raises(ValueError, match='DTD'):
        s.xenapi.host.get_all()
    # the connection it came on is gone, the session goes on
    del master.answer['host.get_all']
    assert s.xenapi.host.get_all() == 'OpaqueRef:sess'


def test_an_answer_with_a_dtd_of_no_entities_is_refused_as_well(master):
    s = _session(master.url)
    master.answer['host.get_all'] = (_with_dtd('OpaqueRef:h', '<!DOCTYPE methodResponse>'), None)
    with pytest.raises(ValueError, match='DTD'):
        s.xenapi.host.get_all()


def test_the_hub_gets_a_turn_on_every_read(master, monkeypatch):
    import pegaprox.utils.concurrent as concurrent
    turns = []
    monkeypatch.setattr(concurrent, 'yield_to_hub', lambda: turns.append(1))

    class Always(concurrent.HubTurns):
        def __init__(self):
            super().__init__(every=0)
    monkeypatch.setattr(concurrent, 'HubTurns', Always)
    master.answer['host.get_all'] = (_rpc(HOSTS), None)
    s = _session(master.url)
    del turns[:]
    s.xenapi.host.get_all()
    size = len(_rpc(HOSTS))
    assert len(turns) >= size // 65536, (len(turns), size)


@pytest.mark.parametrize('ignore_ssl', [True, False])
def test_the_tls_setting_of_the_session_stays(ignore_ssl):
    s = xcpng_mod._bound_xapi(XenAPI.Session('https://xcp.example', ignore_ssl=ignore_ssl))
    transport = s('transport')
    if ignore_ssl:
        assert transport.context.verify_mode == ssl.CERT_NONE and not transport.context.check_hostname
    else:
        assert transport.context is None     # http.client's default context, which checks
    assert transport.accept_gzip_encoding is False
