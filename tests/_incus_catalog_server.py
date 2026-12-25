"""A small simplestreams server over https for the Incus catalogue tests.

    with CatalogServer(ca) as srv:                     # 127.0.0.1, ephemeral port
        srv.routes['/streams/v1/index.json'] = ('json', INDEX)
        srv.routes['/streams/v1/images.json'] = ('status', 500)
        srv.hits                                       # every path asked for, in order
        srv.accepts                                    # TCP connections, whether TLS followed or not

`ca` is a CatalogCA: a CA of its own and a server certificate it signed for 127.0.0.1,
localhost, catalog.test and other.test. Nothing on the machine trusts it: a test points
incus_catalog.CA_FILE at ca.ca_file (a fixture), so only that test does.

Answers a route can give: ('json', doc), ('raw', bytes), ('status', code), ('redirect',
location), ('chunked', bytes) without a Content-Length, ('drip', bytes, every_s) one byte at
a time, ('silent',) nothing at all until the client goes. MK Dec 2026
"""
import datetime
import ipaddress
import json
import os
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

NAMES = ('localhost', 'catalog.test', 'other.test')


class CatalogCA:
    def __init__(self, where):
        now = datetime.datetime.now(datetime.timezone.utc)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'PegaProx test catalogue CA')])
        ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
              .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                           content_commitment=False, key_encipherment=False,
                                           data_encipherment=False, key_agreement=False, encipher_only=False,
                                           decipher_only=False), critical=True)
              .sign(ca_key, hashes.SHA256()))
        key = ec.generate_private_key(ec.SECP256R1())
        sans = [x509.DNSName(n) for n in NAMES] + [x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'catalog.test')]))
                .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
                .add_extension(x509.SubjectAlternativeName(sans), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .sign(ca_key, hashes.SHA256()))
        self.ca_file = os.path.join(where, 'catalogue-ca.pem')
        self.cert_file = os.path.join(where, 'catalogue-server.pem')
        with open(self.ca_file, 'wb') as fh:
            fh.write(ca.public_bytes(serialization.Encoding.PEM))
        with open(self.cert_file, 'wb') as fh:
            fh.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
            fh.write(cert.public_bytes(serialization.Encoding.PEM))


class _Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'catalogue-test'
    sys_version = ''

    def log_message(self, *a):
        pass

    def setup(self):
        self.request.settimeout(10)
        self.request = self.server.tls.wrap_socket(self.request, server_side=True)
        super().setup()

    def do_GET(self):
        srv = self.server.owner
        path = self.path.split('?', 1)[0]
        with srv.lock:
            srv.hits.append(path)
            srv.headers.append(dict(self.headers.items()))
            answer = srv.routes.get(path, ('status', 404))
        kind = answer[0]
        if kind == 'json':
            return self._send(200, json.dumps(answer[1]).encode())
        if kind == 'raw':
            return self._send(200, answer[1])
        if kind == 'status':
            return self._send(answer[1], json.dumps({'error': 'nope'}).encode())
        if kind == 'redirect':
            self.send_response(302)
            self.send_header('Location', answer[1])
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        if kind == 'chunked':
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Transfer-Encoding', 'chunked')
            self.end_headers()
            body = answer[1]
            for i in range(0, len(body), 65536):
                piece = body[i:i + 65536]
                self.wfile.write(b'%x\r\n%s\r\n' % (len(piece), piece))
            self.wfile.write(b'0\r\n\r\n')
            return
        if kind == 'drip':
            body, every = answer[1], answer[2]
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            for b in body:
                if srv.stopped.is_set():
                    return
                self.wfile.write(bytes([b]))
                self.wfile.flush()
                time.sleep(every)
            return
        if kind == 'silent':
            srv.stopped.wait(30)
            return
        raise AssertionError(kind)

    def _send(self, status, body):
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def server_bind(self):
        import socketserver
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def get_request(self):
        got = super().get_request()
        with self.owner.lock:
            self.owner.accepts += 1
        return got

    def handle_error(self, request, client_address):
        # a client that hung up, or that our guard sent away before TLS
        pass


class CatalogServer:
    def __init__(self, ca):
        self.ca = ca
        self.routes = {}
        self.hits = []
        self.headers = []
        self.accepts = 0            # TCP connections taken, TLS or not
        self.lock = threading.Lock()
        self.stopped = threading.Event()
        self._server = None
        self.port = None

    def start(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.ca.cert_file)
        self._server = _Server(('127.0.0.1', 0), _Handler)
        self._server.tls = ctx
        self._server.owner = self
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True).start()
        return self

    def stop(self):
        self.stopped.set()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    def url(self, host='127.0.0.1'):
        return f'https://{host}:{self.port}'

    def serve_tree(self, index, products, path='streams/v1/images.json'):
        self.routes['/streams/v1/index.json'] = ('json', index)
        self.routes['/' + path] = ('json', products)


def _version(serial, meta=1000, squashfs=None, rootxz=None, kvm=None, extra=None):
    items = {'incus.tar.xz': {'ftype': 'incus.tar.xz', 'size': meta, 'sha256': 'a' * 64,
                              'path': f'images/x/{serial}/incus.tar.xz', 'combined_squashfs_sha256': 'b' * 64,
                              'combined_disk-kvm-img_sha256': 'c' * 64}}
    if squashfs is not None:
        items['root.squashfs'] = {'ftype': 'squashfs', 'size': squashfs, 'path': f'images/x/{serial}/rootfs.squashfs'}
    if rootxz is not None:
        items['root.tar.xz'] = {'ftype': 'root.tar.xz', 'size': rootxz, 'path': f'images/x/{serial}/rootfs.tar.xz'}
    if kvm is not None:
        items['disk.qcow2'] = {'ftype': 'disk-kvm.img', 'size': kvm, 'path': f'images/x/{serial}/disk.qcow2'}
    items.update(extra or {})
    return {'items': items}


INDEX = {'format': 'index:1.0', 'index': {
    'images': {'datatype': 'image-downloads', 'path': 'streams/v1/images.json', 'format': 'products:1.0',
               'products': ['debian:trixie:amd64:default']},
    # no image downloads: never read
    'other': {'datatype': 'content-download', 'path': 'streams/v1/other.json', 'products': ['x']},
}}

PRODUCTS = {'content_id': 'images', 'datatype': 'image-downloads', 'format': 'products:1.0', 'products': {
    'debian:trixie:amd64:default': {
        'aliases': 'debian/trixie/default,debian/13/default,debian/trixie,debian/13', 'arch': 'amd64',
        'os': 'Debian', 'release': 'trixie', 'release_title': 'trixie', 'variant': 'default',
        'versions': {'20261218_05:24': _version('20261218_05:24', squashfs=1, kvm=1),
                     '20261220_02:03': _version('20261220_02:03', meta=1224, squashfs=100000, rootxz=90000,
                                                kvm=300000)}},
    'debian:trixie:arm64:default': {
        'aliases': 'debian/trixie/default,debian/13/default,debian/trixie,debian/13', 'arch': 'arm64',
        'os': 'Debian', 'release': 'trixie', 'variant': 'default',
        'versions': {'20261220_02:05': _version('20261220_02:05', squashfs=200, kvm=400)}},
    # a container only, its root as a tarball
    'alpine:3.22:amd64:cloud': {
        'aliases': 'alpine/3.22/cloud', 'arch': 'amd64', 'os': 'Alpine', 'release': '3.22', 'variant': 'cloud',
        'versions': {'20261221_13:00': _version('20261221_13:00', meta=10, rootxz=20)}},
    # a 32-bit container: an x86_64 member runs it (personality), no VM of it
    'alpine:3.22:i386:default': {
        'aliases': 'alpine/3.22/i386only', 'arch': 'i386', 'os': 'Alpine', 'release': '3.22',
        'versions': {'20261221_13:00': _version('20261221_13:00', squashfs=5)}},
    # what is left out: an architecture Incus does not know, no alias, aliases that are none
    'pdp:1:pdp11:default': {'aliases': 'pdp/1', 'arch': 'pdp11', 'os': 'PDP',
                            'versions': {'20261221_13:00': _version('20261221_13:00', squashfs=5)}},
    'noalias:1:amd64:default': {'aliases': '', 'arch': 'amd64', 'os': 'None',
                                'versions': {'20261221_13:00': _version('20261221_13:00', squashfs=5)}},
    'badalias:1:amd64:default': {'aliases': '../etc/passwd,with space,ok/one,ok/one', 'arch': 'amd64', 'os': 'Bad',
                                 'versions': {'20261221_13:00': _version('20261221_13:00', squashfs=5)}},
    # the newest version lists a file type twice (upstream skips it): the one before counts
    'dup:1:amd64:default': {
        'aliases': 'dup/1', 'arch': 'amd64', 'os': 'Dup', 'release': '1',
        'versions': {'20261219_00:00': _version('20261219_00:00', squashfs=7),
                     '20261222_00:00': _version('20261222_00:00', squashfs=8,
                                                extra={'again.squashfs': {'ftype': 'squashfs', 'size': 9}})}},
    # a version that is not named by a date, and junk around it
    'junk:1:amd64:default': {
        'aliases': 'junk/1', 'arch': 'amd64', 'os': 'J\u0000unk\n' + 'x' * 500, 'release': ['no'],
        'versions': {'latest': _version('latest', squashfs=1), '20261201_00:00': _version('20261201_00:00', squashfs=-5)}},
    'novers:1:amd64:default': {
        'aliases': 'novers/1', 'arch': 'amd64', 'os': 'NoVers',
        'versions': {'latest': _version('latest', squashfs=1), '20261201_00:00': {'items': 'nope'}}},
    'notadict': 'x',
}}


def resolve_to_loopback(monkeypatch, *names):
    """Have the connections of the test resolve `names` to 127.0.0.1, as DNS would."""
    real = socket.getaddrinfo

    def fake(host, port, *a, **kw):
        if host in names:
            return real('127.0.0.1', port, *a, **kw)
        return real(host, port, *a, **kw)
    monkeypatch.setattr(socket, 'getaddrinfo', fake)
