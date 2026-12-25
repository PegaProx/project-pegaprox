"""A Proxmox VE cluster behind a reverse proxy that routes by name, on loopback.

The fake PVE is the repo's FakePVE (logins, tickets, API tokens) with the reads a connect
and a console make, and a vncwebsocket that greets with RFB 003.008 like QEMU's VNC
server. In front of it sits a TLS proxy that routes the way nginx does with one
server_name: the name in SNI and in the Host header must both be its site, anything else,
the bare IP included, gets 421 Misdirected Request. It takes one request per connection
and passes a websocket upgrade through both ways. Every request it saw is in `seen`.

Recorder listens on another loopback address and only counts who connects there: a
fallback host or an SSH port nothing may dial. It speaks nothing, so no login reaches it.

MK Dec 2026
"""
import base64
import datetime
import errno
import hashlib
import json
import socket
import ssl
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote

from tests.test_a_token_makes_no_migration_token_1389 import PASSWORD, FakePVE

NAME = 'localhost'
WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
RFB = b'RFB 003.008\n'


def cert_pair(directory, names=(NAME,), cn=NAME):
    """A self-signed certificate for `names` (DNS SANs) and its key, as two PEM files."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
            .sign(key, hashes.SHA256()))
    stem = uuid.uuid4().hex[:8]
    certfile, keyfile = directory / f'{stem}.crt', directory / f'{stem}.key'
    certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    return str(certfile), str(keyfile)


def ws_frame(payload, opcode=0x2):
    """One unmasked websocket frame, as a server sends it."""
    n = len(payload)
    head = bytes([0x80 | opcode])
    if n < 126:
        head += bytes([n])
    elif n < 65536:
        head += bytes([126]) + n.to_bytes(2, 'big')
    else:
        head += bytes([127]) + n.to_bytes(8, 'big')
    return head + payload


class ProxiedPVE(FakePVE):
    """FakePVE with two nodes, one guest and its VNC console.

    `ips` are the addresses /cluster/status gives pve1 (the node pveproxy answers on,
    local=1) and pve2."""

    def __init__(self, ips=('127.0.0.3', '127.0.0.2')):
        super().__init__({'root@pam': PASSWORD})
        self.ips = ips
        self.vnc_tickets = set()
        self.consoles = []

    def _seen(self, method, path, who):
        self.seen.append((method, unquote(path), who and who[0], {}))

    def answer(self, method, path, headers, body):
        p = path.split('?', 1)[0]
        who = self._who(headers)
        if who is not None and method == 'GET':
            got = self._read(p)
            if got is not None:
                self._seen(method, path, who)
                return 200, {'data': got}
        if who is not None and method == 'POST' and p == '/api2/json/nodes/pve1/qemu/100/vncproxy':
            self._seen(method, path, who)
            if who[0] == 'user' and headers.get('CSRFPreventionToken') != who[1][1]:
                return 401, {'data': None}
            ticket = f'PVEVNC:{uuid.uuid4().hex}'
            self.vnc_tickets.add(ticket)
            return 200, {'data': {'ticket': ticket, 'port': '5900', 'user': 'root@pam', 'cert': '',
                                  'upid': 'UPID:pve1:0:0:0:vncproxy:100:root@pam:'}}
        return super().answer(method, path, headers, body)

    def _read(self, p):
        pve1, pve2 = self.ips
        if p == '/api2/json/nodes':
            return [{'node': 'pve1', 'status': 'online', 'cpu': 0.1, 'maxcpu': 4, 'mem': 1, 'maxmem': 2},
                    {'node': 'pve2', 'status': 'online', 'cpu': 0.1, 'maxcpu': 4, 'mem': 1, 'maxmem': 2}]
        if p == '/api2/json/cluster/status':
            return [{'type': 'cluster', 'id': 'cluster', 'name': 'lab', 'nodes': 2, 'quorate': 1, 'version': 2},
                    {'type': 'node', 'id': 'node/pve1', 'name': 'pve1', 'nodeid': 1, 'online': 1, 'local': 1,
                     'ip': pve1},
                    {'type': 'node', 'id': 'node/pve2', 'name': 'pve2', 'nodeid': 2, 'online': 1, 'local': 0,
                     'ip': pve2}]
        if p == '/api2/json/cluster/resources':
            return [{'id': 'node/pve1', 'type': 'node', 'node': 'pve1', 'status': 'online'},
                    {'id': 'node/pve2', 'type': 'node', 'node': 'pve2', 'status': 'online'},
                    {'id': 'qemu/100', 'type': 'qemu', 'vmid': 100, 'node': 'pve1', 'name': 'web',
                     'status': 'running'}]
        if p in ('/api2/json/nodes/pve1/network', '/api2/json/nodes/pve2/network',
                 '/api2/json/cluster/config/nodes'):
            return []
        return None

    def upgrade(self, path, headers):
        """Whether the websocket upgrade of `path` may go on: a vncwebsocket of guest 100
        with a ticket this fake issued and the login it was issued to."""
        who = self._who(headers)
        p, _, query = path.partition('?')
        self._seen('UPGRADE', p, who)
        ticket = (parse_qs(query).get('vncticket') or [''])[0]
        ok = who is not None and p == '/api2/json/nodes/pve1/qemu/100/vncwebsocket' and ticket in self.vnc_tickets
        if ok:
            self.consoles.append(p)
        return ok


class _PveHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _any(self):
        fake = self.server.fake
        if (self.headers.get('Upgrade') or '').lower() == 'websocket':
            return self._upgrade(fake)
        n = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(n).decode('utf-8', 'replace') if n else ''
        code, value = fake.answer(self.command, self.path, self.headers, body)
        out = json.dumps(value).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def _upgrade(self, fake):
        if not fake.upgrade(self.path, self.headers):
            self.send_response(401)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        accept = base64.b64encode(hashlib.sha1(
            (self.headers['Sec-WebSocket-Key'] + WS_GUID).encode()).digest()).decode()
        self.wfile.write(('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n'
                          f'Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n').encode())
        self.wfile.write(ws_frame(RFB))
        self.wfile.flush()
        # until the client closes (or ten seconds), then the close frame
        self.connection.settimeout(10)
        try:
            self.connection.recv(4096)
        except OSError:
            pass
        try:
            self.wfile.write(ws_frame(b'', opcode=0x8))
            self.wfile.flush()
        except OSError:
            pass
        self.close_connection = True

    do_GET = do_POST = do_PUT = do_DELETE = _any


def serve_pve(fake, certfile, keyfile):
    """The fake on 127.0.0.1, over TLS, a thread per connection."""
    srv = ThreadingHTTPServer(('127.0.0.1', 0), _PveHandler)
    srv.daemon_threads = True
    srv.fake = fake
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.port = srv.server_address[1]
    return srv


def _host_name(value):
    """The name of a Host header, its port aside ([v6]:port included)."""
    value = (value or '').strip()
    if value.startswith('['):
        return value[1:].split(']', 1)[0]
    return value.rsplit(':', 1)[0] if value.count(':') == 1 else value


class NameProxy:
    """A TLS reverse proxy with one site, `name`, in front of 127.0.0.1:upstream_port."""

    def __init__(self, upstream_port, certfile, keyfile, name=NAME, bind='127.0.0.1', port=0):
        self.name, self.upstream = name, upstream_port
        self.seen = []
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(certfile, keyfile)
        self.ctx.sni_callback = self._sni
        self.up_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.up_ctx.check_hostname = False
        self.up_ctx.verify_mode = ssl.CERT_NONE
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((bind, port))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.on = True
        threading.Thread(target=self._accept, daemon=True).start()

    @staticmethod
    def _sni(sslsock, server_name, ctx):
        sslsock.pp_sni = server_name

    def stop(self):
        self.on = False
        try:
            self.sock.close()
        except OSError:
            pass

    def _accept(self):
        while self.on:
            try:
                raw, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(raw,), daemon=True).start()

    def _one(self, raw):
        try:
            conn = self.ctx.wrap_socket(raw, server_side=True)
        except (ssl.SSLError, OSError):
            raw.close()
            return
        up = None
        try:
            head = b''
            while b'\r\n\r\n' not in head:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                head += chunk
                if len(head) > 1 << 20:
                    return
            top, _, rest = head.partition(b'\r\n\r\n')
            lines = top.decode('latin-1').split('\r\n')
            method, path = (lines[0].split(' ') + ['', ''])[:2]
            headers = {}
            for line in lines[1:]:
                k, _, v = line.partition(':')
                headers.setdefault(k.strip().lower(), []).append(v.strip())
            host = (headers.get('host') or [''])[0]
            sni = getattr(conn, 'pp_sni', None)
            routed = sni == self.name and _host_name(host) == self.name and len(headers.get('host') or []) == 1
            self.seen.append({'sni': sni, 'host': host, 'method': method, 'path': path.split('?', 1)[0],
                              'routed': routed,
                              'upgrade': (headers.get('upgrade') or [''])[0].lower() == 'websocket'})
            if not routed:
                # the body is read first: a close with it unread is a reset, and the
                # client never sees the answer (nginx closes lingering for the same reason)
                left = int((headers.get('content-length') or ['0'])[0] or 0) - len(rest)
                conn.settimeout(5)
                while left > 0:
                    chunk = conn.recv(min(left, 65536))
                    if not chunk:
                        break
                    left -= len(chunk)
                page = b'<html><body><h1>421 Misdirected Request</h1></body></html>'
                conn.sendall(b'HTTP/1.1 421 Misdirected Request\r\nContent-Type: text/html\r\n'
                             b'Content-Length: %d\r\nConnection: close\r\n\r\n' % len(page) + page)
                return
            up = self.up_ctx.wrap_socket(socket.create_connection(('127.0.0.1', self.upstream), timeout=10))
            up.sendall(head)
            done = threading.Event()

            def pump(src, dst):
                try:
                    while True:
                        data = src.recv(65536)
                        if not data:
                            break
                        dst.sendall(data)
                except OSError:
                    pass
                finally:
                    done.set()
            up.settimeout(None)
            conn.settimeout(None)
            threading.Thread(target=pump, args=(conn, up), daemon=True).start()
            pump(up, conn)
            done.wait(1)
        except OSError:
            pass
        finally:
            for s in (conn, up):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass

    def answered(self, routed=None):
        return [s for s in self.seen if routed is None or s['routed'] is routed]


class Recorder:
    """A TCP listener on `ip`:`port` that counts the connections made to it. It takes the
    first bytes a client sends (a TLS ClientHello, an SSH banner: no credential comes
    before a handshake that never happens), answers a line that is neither TLS nor SSH
    and closes, so the client fails at once with a handshake error, not a reset."""

    def __init__(self, ip, port=0):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((ip, port))
        self.sock.listen(64)
        self.ip, self.port = ip, self.sock.getsockname()[1]
        self.hits = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                c, peer = self.sock.accept()
            except OSError:
                return
            self.hits.append(time.monotonic())
            threading.Thread(target=self._drop, args=(c,), daemon=True).start()

    @staticmethod
    def _drop(c):
        try:
            c.settimeout(1)
            try:
                c.recv(4096)
            except OSError:
                pass
            c.sendall(b'not a listener of the test\r\n')
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def stop(self):
        try:
            self.sock.close()
        except OSError:
            pass


NODE_NAMES = ('pve1', 'pve2')


def recorders_on_one_port(ips, first=0, tries=20):
    """Recorders on `ips` that share one port. The port the first address got may be taken
    on another loopback address (a socket of another test worker); then all of them are
    closed and another port is picked, rather than the rig failing with EADDRINUSE."""
    port = first
    for _ in range(tries):
        made = []
        try:
            for ip in ips:
                made.append(Recorder(ip, made[0].port if made else port))
            return made
        except OSError as e:
            for r in made:
                r.stop()
            if e.errno != errno.EADDRINUSE:
                raise
            port = 0
    raise OSError(errno.EADDRINUSE, 'no port free on all of ' + ', '.join(ips))


def no_dns_for_the_node_names(monkeypatch):
    """The names of the fake's nodes are looked up nowhere. The node lookup ends in a DNS
    step, and on a box where 'pve1' resolves (a mesh VPN, a search domain) it would dial
    a real host with the cluster's SSH login."""
    real = socket.getaddrinfo

    def guarded(host, *a, **k):
        if isinstance(host, str) and host.split('.')[0].lower() in NODE_NAMES:
            raise socket.gaierror(socket.EAI_NONAME, 'the names of the fake nodes are not looked up')
        return real(host, *a, **k)
    monkeypatch.setattr(socket, 'getaddrinfo', guarded)


def free_port(ip='127.0.0.1'):
    """A port nothing listens on at `ip` right now (connects there are refused)."""
    s = socket.socket()
    s.bind((ip, 0))
    port = s.getsockname()[1]
    s.close()
    return port
