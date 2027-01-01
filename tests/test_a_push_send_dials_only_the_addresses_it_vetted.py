"""A Web Push send dials the addresses it vetted, and never the name once more.

_send_one asked whether the endpoint's name resolves to public addresses, kept the yes or
no, and urllib looked the name up again to connect. A name server answering with TTL 0
said public to the check and 127.0.0.1 to the connect, so a viewer with a subscription got
a TCP connection and a TLS ClientHello to any loopback or LAN port, and told open ports
from closed ones. The send now looks the name up once, refuses it unless every address of
that answer is public, and dials those addresses. SNI, the certificate check and the Host
header still use the name. Behind an https_proxy the proxy resolves the name, as before.
"""
import datetime
import ipaddress
import socket
import ssl
import threading

import pegaprox.api.push as push
import pegaprox.utils.url_security as url_security


def _subscription(db, endpoint):
    db.execute("INSERT INTO push_subscriptions (username, endpoint, p256dh, auth, created_at) "
               "VALUES ('mallory', ?, 'p', 'a', '2026-01-01T00:00:00')", (endpoint,))
    return db.query_one('SELECT id FROM push_subscriptions WHERE endpoint = ?', (endpoint,))['id']


def _failures(db, sub):
    return db.query_one('SELECT failures FROM push_subscriptions WHERE id = ?', (sub,))['failures']


def _no_proxy(monkeypatch):
    for name in ('https_proxy', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY'):
        monkeypatch.delenv(name, raising=False)


def _rebinding(monkeypatch, first='93.184.216.34', then='127.0.0.1'):
    """A name server with TTL 0: `first` to the first question for a name, `then` to any later."""
    asked = []

    def getaddrinfo(host, port, *a, **kw):
        asked.append(host)
        ip = first if asked.count(host) == 1 else then
        fam = socket.AF_INET6 if ':' in ip else socket.AF_INET
        return [(fam, socket.SOCK_STREAM, 6, '', (ip, port or 0))]
    monkeypatch.setattr(socket, 'getaddrinfo', getaddrinfo)
    return asked


def _dialled(monkeypatch):
    calls = []

    def dial(address, *a, **kw):
        calls.append(address)
        raise ConnectionRefusedError('no network in the test')
    monkeypatch.setattr(socket, 'create_connection', dial)
    return calls


def test_a_rebinding_name_is_dialled_at_the_address_that_was_vetted(db, monkeypatch):
    _no_proxy(monkeypatch)
    asked, dialled = _rebinding(monkeypatch), _dialled(monkeypatch)
    sub = _subscription(db, 'https://port-7001.attacker.example:7001/x')
    assert push._send_one('https://port-7001.attacker.example:7001/x', sub) is False
    # one question for the name, and the connection goes where its answer pointed
    assert asked == ['port-7001.attacker.example']
    assert dialled == [('93.184.216.34', 7001)]


def test_a_name_whose_one_answer_is_internal_is_not_dialled(db, monkeypatch):
    _no_proxy(monkeypatch)
    _rebinding(monkeypatch, first='127.0.0.1')
    dialled = _dialled(monkeypatch)
    sub = _subscription(db, 'https://port-7001.attacker.example:7001/x')
    assert push._send_one('https://port-7001.attacker.example:7001/x', sub) is False
    assert dialled == []
    # a refusal is no failed send: the counter tells the subscriber nothing about the port
    assert _failures(db, sub) in (0, None)


def test_public_addresses_are_all_or_none(monkeypatch):
    def answers(*ips):
        monkeypatch.setattr(url_security, '_resolve_all', lambda host: [ipaddress.ip_address(i) for i in ips])
    answers('93.184.216.34', '93.184.216.34', '2001:4860:4860::8888')
    assert push._public_addresses('push.example') == ['93.184.216.34', '2001:4860:4860::8888']
    answers('93.184.216.34', '10.0.0.5')
    assert push._public_addresses('push.example') == []
    answers('::ffff:127.0.0.1')
    assert push._public_addresses('push.example') == []
    answers()
    assert push._public_addresses('push.example') == []
    # the name alone may say no, before any lookup
    answers('93.184.216.34')
    assert push._public_addresses('metadata.google.internal') == []
    assert push._public_addresses('127.0.0.1') == [] and push._public_addresses('::1') == []
    monkeypatch.setattr(url_security, '_resolve_all',
                        lambda host: (_ for _ in ()).throw(socket.gaierror('unknown')))
    assert push._public_addresses('push.example') == []


def test_the_next_vetted_address_is_tried_when_one_refuses(db, monkeypatch):
    _no_proxy(monkeypatch)
    monkeypatch.setattr(url_security, '_resolve_all', lambda host: [
        ipaddress.ip_address('2001:4860:4860::8888'), ipaddress.ip_address('93.184.216.34')])
    dialled = _dialled(monkeypatch)
    sub = _subscription(db, 'https://push.example/x')
    assert push._send_one('https://push.example/x', sub) is False
    assert dialled == [('2001:4860:4860::8888', 443), ('93.184.216.34', 443)]
    # a send that reached no address is a failure as before
    assert _failures(db, sub) == 1


def _certificate(tmp_path, name):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    pem = tmp_path / 'push.pem'
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(pem)


def _push_service(pem, requests, names):
    """A stand-in push service on the test's loopback; it answers one POST with 201."""
    listener = socket.create_server(('127.0.0.1', 0))
    listener.settimeout(10)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)
    context.sni_callback = lambda sock, name, ctx: names.append(name)

    def serve():
        try:
            conn, _ = listener.accept()
            with context.wrap_socket(conn, server_side=True) as tls:
                tls.settimeout(10)
                data = b''
                while b'\r\n\r\n' not in data:
                    more = tls.recv(4096)
                    if not more:
                        break
                    data += more
                requests.append(data)
                tls.sendall(b'HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
        except OSError:
            pass
        finally:
            listener.close()
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return listener.getsockname()[1], thread


def _a_push_service_at(monkeypatch, tmp_path, certificate_name):
    """'push.example' passes as public with the test's service behind it, whose certificate
    is issued for `certificate_name` and trusted by the send."""
    pem = _certificate(tmp_path, certificate_name)
    requests, names = [], []
    port, thread = _push_service(pem, requests, names)
    monkeypatch.setattr(url_security, '_resolve_all', lambda host: [ipaddress.ip_address('127.0.0.1')])
    monkeypatch.setattr(push, '_is_internal_or_metadata_host', lambda host: False)
    monkeypatch.setattr(ssl, '_create_default_https_context',
                        lambda *a, **k: ssl.create_default_context(cafile=pem))
    _no_proxy(monkeypatch)
    return f'https://push.example:{port}/wake/abc', requests, names, thread


def test_a_send_arrives_with_the_name_in_sni_certificate_check_and_host(db, monkeypatch, tmp_path):
    endpoint, requests, names, thread = _a_push_service_at(monkeypatch, tmp_path, 'push.example')
    sub = _subscription(db, endpoint)
    assert push._send_one(endpoint, sub) is True
    thread.join(10)
    assert names == ['push.example']
    head = requests[0].decode('latin-1')
    assert head.startswith('POST /wake/abc HTTP/1.1\r\n')
    assert f'\r\nHost: {endpoint.split("/")[2]}\r\n' in head
    assert '\r\nAuthorization: vapid t=' in head


def test_the_certificate_is_still_checked_against_the_name(db, monkeypatch, tmp_path):
    endpoint, requests, names, thread = _a_push_service_at(monkeypatch, tmp_path, 'other.example')
    sub = _subscription(db, endpoint)
    assert push._send_one(endpoint, sub) is False
    thread.join(10)
    assert names == ['push.example'] and requests == []


def test_behind_a_proxy_the_send_goes_to_the_proxy_with_the_name(db, monkeypatch):
    monkeypatch.setattr(url_security, '_resolve_all', lambda host: [ipaddress.ip_address('93.184.216.34')])
    proxy = socket.create_server(('127.0.0.1', 0))
    proxy.settimeout(10)
    asked = []

    def serve():
        try:
            conn, _ = proxy.accept()
            with conn:
                conn.settimeout(10)
                asked.append(conn.recv(4096))
                conn.sendall(b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n')
        except OSError:
            pass
        finally:
            proxy.close()
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    _no_proxy(monkeypatch)
    monkeypatch.delenv('no_proxy', raising=False)
    monkeypatch.delenv('NO_PROXY', raising=False)
    monkeypatch.setenv('https_proxy', f'http://127.0.0.1:{proxy.getsockname()[1]}')
    sub = _subscription(db, 'https://push.example:7001/x')
    assert push._send_one('https://push.example:7001/x', sub) is False
    thread.join(10)
    assert asked and asked[0].startswith(b'CONNECT push.example:7001 HTTP/1.')
