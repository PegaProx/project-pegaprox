"""The SOAP session to an ESXi host bounds what the host may answer.

The session came from pyVim's SmartConnect: it offered gzip and handed each answer, of any
size, to pyvmomi's parser, which runs on the hub all requests share and adds every 8 KB of
text to all the text since the last opening tag. A host that sent 25 KB unpacking to 24 MB
of white space stopped PegaProx for all users of all tenants for seconds at every poll.

pegaprox.core.vmware.SmartConnect makes the session now. Its connections refuse an answer
that is compressed, one longer than SOAP_ANSWER_CAP, one with a DTD (its entities grow as
gzip does), one with more than SOAP_TEXT_CAP of text in one value and one whose opening tag
alone is that long. They give the hub its turns while they read, and they time out. The
three answers read before the login is done keep to the same rules.
"""
import gzip
import http.client
import http.server
import io
import re
import ssl
import threading

import pytest

import pegaprox.core.vmware as soap


class _Sock:
    def __init__(self, raw):
        self.raw = raw

    def makefile(self, *args, **kwargs):
        return io.BytesIO(self.raw)


def _answer(body, encoding=None):
    head = b'HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: %d\r\n' % len(body)
    if encoding:
        head += b'Content-Encoding: ' + encoding.encode() + b'\r\n'
    resp = soap._SoapResponse(_Sock(head + b'\r\n' + body))
    resp.begin()
    return resp


def _as_the_parser_reads(resp):
    """The way expat's ParseFile takes it: 2 KB per read until nothing is left."""
    return b''.join(iter(lambda: resp.read(2048), b''))


def _list(inner):
    return ('<?xml version="1.0" encoding="UTF-8"?><e><returnval>%s</returnval></e>' % inner).encode()


ITEM = '<ManagedObjectReference type="Network">network-1</ManagedObjectReference>'


def test_an_inventory_of_many_short_values_is_read_as_it_is():
    body = _list(ITEM * 50000)          # 3.5 MB in values of a few bytes each
    assert _as_the_parser_reads(_answer(body)) == body
    assert _answer(body).read() == body


@pytest.mark.parametrize('encoding', ['gzip', 'deflate', 'GZip', 'br'])
def test_a_compressed_answer_is_refused_before_a_byte_of_it_is_read(encoding):
    bomb = gzip.compress(_list(' ' * (16 << 20)))
    assert len(bomb) < 20000
    with pytest.raises(http.client.HTTPException, match='Content-Encoding'):
        _answer(bomb, encoding)


def test_an_answer_that_says_identity_is_not_compressed():
    body = _list(ITEM)
    assert _as_the_parser_reads(_answer(body, 'identity')) == body


def test_an_answer_above_the_cap_is_refused(monkeypatch):
    monkeypatch.setattr(soap, 'SOAP_ANSWER_CAP', 1 << 20)
    body = _list(ITEM * 20000)
    assert len(body) > 1 << 20
    with pytest.raises(http.client.HTTPException, match='more than 1 MB'):
        _as_the_parser_reads(_answer(body))
    with pytest.raises(http.client.HTTPException, match='more than 1 MB'):
        _answer(body).read()           # leaving the length out does not get past the cap


@pytest.mark.parametrize('inner', [
    ' ' * (2 << 20),                                        # the white space the hostile host sent
    '<a>' + 'x' * (2 << 20) + '</a>',
    '<a><![CDATA[' + '<b> ' * (1 << 19) + ']]></a>',        # inside CDATA a '<b>' is text, no tag
    '<a>' + '&#32;' * (2 << 20) + '</a>',
    # a closing tag does not make pyvmomi drop its text, so to it these 2 MB are one run
    '<a>' * 8 + ('</a>' + ' ' * (1 << 18)) * 8,
])
def test_more_text_in_one_value_than_the_cap_is_refused(inner):
    with pytest.raises(http.client.HTTPException, match='text in one value'):
        _as_the_parser_reads(_answer(_list(inner)))


def test_an_opening_tag_longer_than_the_cap_is_refused():
    # expat holds an open tag back and calls no handler: one of megabytes is parsed at its end
    with pytest.raises(http.client.HTTPException, match='too long a tag'):
        _as_the_parser_reads(_answer(_list('<a' + ''.join(f' x{i}="1"' for i in range(300000)) + '>')))


def test_text_just_below_the_cap_in_every_value_passes():
    body = _list(('<a>' + 'x' * (soap.SOAP_TEXT_CAP - 8) + '</a>') * 3)
    assert _as_the_parser_reads(_answer(body)) == body


def test_a_dtd_is_refused_before_its_entities_are_used():
    # 2000 uses of an entity of 8 KB: 200 KB on the wire become 16 MB of text for the
    # parser, and expat's own limit on what a DTD may amplify does not object to that
    body = _list('&a;' * 2000 + '<!--' + 'x' * 170000 + '-->').replace(
        b'?><e>', b'?><!DOCTYPE e [<!ENTITY a "' + b' ' * 8192 + b'">]><e>')
    with pytest.raises(http.client.HTTPException, match='DTD'):
        _as_the_parser_reads(_answer(body))


def test_the_hub_gets_its_turns_while_an_answer_is_read(monkeypatch):
    import pegaprox.utils.concurrent as concurrent
    turns = []
    monkeypatch.setattr(concurrent, 'yield_to_hub', lambda: turns.append(1))
    resp = _answer(_list(ITEM * 1000))
    assert isinstance(resp._turns, concurrent.HubTurns)
    resp._turns.every = 0               # so that each read finds a turn due
    body = _as_the_parser_reads(resp)
    assert len(turns) >= len(body) // 2048


# --- the whole session, with a stand-in host that answers the calls a login makes --------

VERSIONS = ('<namespaces version="1.0"><namespace><name>urn:vim25</name><version>8.0.2.0</version>'
            '<priorVersions><version>7.0.0.0</version></priorVersions></namespace></namespaces>')
CONTENT = ('<returnval><rootFolder type="Folder">ha-folder-root</rootFolder>'
           '<propertyCollector type="PropertyCollector">pc</propertyCollector>'
           '<about><name>ESXi</name><fullName>ESXi 8.0.2</fullName><vendor>ESXi</vendor>'
           '<version>8.0.2</version><build>1</build><osType>vmnix-x86</osType>'
           '<productLineId>embeddedEsx</productLineId><apiType>HostAgent</apiType>'
           '<apiVersion>8.0.2.0</apiVersion></about>'
           '<sessionManager type="SessionManager">sm</sessionManager></returnval>')
SESSION = ('<returnval><key>k</key><userName>root</userName><fullName>root</fullName>'
           '<loginTime>2026-01-01T00:00:00Z</loginTime><lastActiveTime>2026-01-01T00:00:00Z</lastActiveTime>'
           '<locale>en</locale><messageLocale>en</messageLocale></returnval>')


def _envelope(method, result):
    return ('<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope '
            'xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
            'xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            f'<soapenv:Body><{method}Response xmlns="urn:vim25">{result}</{method}Response>'
            '</soapenv:Body></soapenv:Envelope>').encode()


@pytest.fixture
def esxi(monkeypatch):
    """A stand-in host on loopback that the test reaches over plain HTTP. Put a call's
    name into `esxi.hostile` with a (body, Content-Encoding) pair and that call gets this
    answer. `esxi.seen` lists each call with its headers, and `esxi.contexts` the TLS
    context every connection would have been opened with."""
    pytest.importorskip('pyVmomi')

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def _send(self, name, body, encoding=None):
            server.seen.append((name, dict(self.headers)))
            body, encoding = server.hostile.get(name, (body, encoding))
            self.send_response(200)
            self.send_header('Content-Type', 'text/xml; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            if encoding:
                self.send_header('Content-Encoding', encoding)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._send('versions', VERSIONS.encode())

        def do_POST(self):
            request = self.rfile.read(int(self.headers.get('Content-Length') or 0)).decode()
            method = re.search(r'<soapenv:Body><(\w+)', request).group(1)
            self._send(method, _envelope(method, {'RetrieveServiceContent': CONTENT, 'Login': SESSION}.get(
                method, '<returnval>2026-01-01T00:00:00Z</returnval>')))

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.daemon_threads = True
    server.handle_error = lambda request, client: None      # PegaProx closes on an answer it turns down
    server.seen, server.hostile, server.contexts = [], {}, []
    threading.Thread(target=server.serve_forever, daemon=True).start()

    class Plain(http.client.HTTPConnection):
        response_class = soap._SoapResponse

        def __init__(self, *args, context=None, **kwargs):
            server.contexts.append(context)
            super().__init__(*args, **kwargs)
    monkeypatch.setattr(soap, '_SoapConnection', Plain)
    yield server
    server.shutdown()
    server.server_close()


def _connect(esxi):
    return soap.SmartConnect(host='127.0.0.1', user='root', pwd='x', port=esxi.server_address[1],
                               disableSslCertValidation=True)


def test_the_session_logs_in_and_asks_for_no_compression(esxi):
    si = _connect(esxi)
    assert [name for name, _h in esxi.seen] == ['versions', 'RetrieveServiceContent', 'Login']
    assert str(si.CurrentTime()).startswith('2026-01-01')
    for name, headers in esxi.seen:
        assert 'gzip' not in headers.get('Accept-Encoding', 'identity'), name
    stub = si._stub
    assert stub._acceptCompressedResponses is False
    assert stub.schemeArgs['timeout'] == soap._soap_call_timeout()
    # of the versions host and pyvmomi share, the newest: the choice pyVim makes too
    assert stub.versionId.strip('"') == 'urn:vim25/8.0.2.0'


@pytest.mark.parametrize('call', ['versions', 'RetrieveServiceContent', 'Login'])
def test_a_compressed_answer_on_the_way_to_the_login_is_refused(esxi, call):
    esxi.hostile[call] = (gzip.compress(_envelope(call, ' ' * (16 << 20))), 'gzip')
    with pytest.raises(http.client.HTTPException, match='Content-Encoding'):
        _connect(esxi)


def test_a_compressed_answer_to_a_later_call_is_refused_and_the_session_goes_on(esxi):
    si = _connect(esxi)
    esxi.hostile['CurrentTime'] = (gzip.compress(_envelope('CurrentTime', ' ' * (16 << 20))), 'gzip')
    with pytest.raises(http.client.HTTPException, match='Content-Encoding'):
        si.CurrentTime()
    esxi.hostile['CurrentTime'] = (_envelope('CurrentTime', ' ' * (2 << 20)), None)
    with pytest.raises(http.client.HTTPException, match='text in one value'):
        si.CurrentTime()
    del esxi.hostile['CurrentTime']
    assert str(si.CurrentTime()).startswith('2026-01-01')


def test_a_host_that_is_no_esxi_is_said_so(esxi):
    esxi.hostile['versions'] = (b'<html><body>hello<br></body></html>', None)
    with pytest.raises(Exception, match='is down or is not a VIM server'):
        _connect(esxi)
    assert [name for name, _h in esxi.seen] == ['versions']


def test_the_list_of_api_versions_is_a_few_kb_and_not_many_mb(esxi):
    # the file ends up as a tree, which takes many times the memory of the bytes it is made from
    esxi.hostile['versions'] = (b'<namespaces version="1.0">' + b'<namespace/>' * 100000 + b'</namespaces>', None)
    assert len(esxi.hostile['versions'][0]) > soap.SOAP_VERSIONS_CAP
    with pytest.raises(http.client.HTTPException, match='API versions'):
        _connect(esxi)
    assert [name for name, _h in esxi.seen] == ['versions']


def test_the_certificate_is_checked_unless_the_caller_turns_that_off(esxi):
    _connect(esxi)
    assert len(esxi.contexts) == 2      # one for the versions file, one for the session
    assert all(c.verify_mode == ssl.CERT_NONE and not c.check_hostname for c in esxi.contexts)
    del esxi.contexts[:]
    checked = ssl.create_default_context()
    soap.SmartConnect(host='127.0.0.1', user='root', pwd='x', port=esxi.server_address[1], sslContext=checked)
    assert esxi.contexts == [checked, checked]
    del esxi.contexts[:]
    # with no context and no opt-out, pyVim's own rule: a loopback host goes unchecked
    # (getSslContext), and http.client's default context checks any other
    soap.SmartConnect(host='127.0.0.1', user='root', pwd='x', port=esxi.server_address[1])
    assert len(esxi.contexts) == 2 and all(c.verify_mode == ssl.CERT_NONE for c in esxi.contexts)


def test_both_places_that_log_in_over_soap_use_the_bounded_session():
    import inspect
    import pegaprox.api.vmware as routes
    for where in (soap.VMwareManager._connect_soap, routes.diagnose_vmware_connection):
        src = inspect.getsource(where)
        assert 'SmartConnect(' in src and 'pyVim.connect import SmartConnect' not in src
