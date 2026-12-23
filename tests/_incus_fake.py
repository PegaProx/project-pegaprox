"""A protocol fake of the Incus REST API for the Incus tests.

    from _incus_fake import IncusFake

    with IncusFake() as fake:                         # TLS on 127.0.0.1, ephemeral port
        fake.add_member('incus2')
        fake.add_project('tenant-a')
        web = fake.add_instance('web1', project='tenant-a')
        fp = fake.trust(identity.cert_pem)             # or: token = fake.issue_token('pegaprox')
        client = IncusClient(fake.host, fake.port, identity.cert_pem, identity.key_pem,
                             fake.cert_pem)
        fake.fail('/1.0/instances', status=500)         # the next matching call fails
        fake.calls                                     # every request, see Call

Seeding (all return the live dict, change it and the next answer shows it):
  add_member(name, status='Online', ...)       a cluster member; the first one is the member
                                               this server answers as (server_name)
  add_project(name, config=None)               'default' is there from the start
  add_instance(name, project, itype, status, location, config, devices, profiles, load)
                                               itype 'container' or 'virtual-machine';
                                               config['volatile.uuid'] is set when missing;
                                               load = per-second rates the counters of state
                                               and metrics grow with (cpu in cores, memory
                                               in bytes, rx, tx, read, write in bytes/s)
  rename_instance, move_instance, copy_instance, delete_instance
                                               what a CLI user does behind PegaProx's back
  add_pool, add_network, add_profile
  trust(cert_pem, name, restricted, projects)  a client certificate in the trust store
  issue_token(name, restricted, projects, expires_at=None, expired=False)
                                               a trust token as `incus config trust add`
                                               prints it (also a running token operation)
  seed_scale(members, instances, projects)     many members and instances, fast
  clock                                        callable for "now" in seconds (counters,
                                               operation durations, linger); default
                                               time.monotonic, tests may set their own

Operations: every async call makes one. plan_operation(outcome, err, duration, may_cancel,
hold, metadata) decides the next one(s) (FIFO), else it succeeds after `op_duration`.
hold=True keeps it running until finish_operation(id, ...) or a DELETE (may_cancel).
What the call does (a state change, a rename) happens when it succeeds; an effect that
fails (start of a running instance) makes the operation fail with Incus' text. A finished
operation is listed for `op_linger` seconds, then it is gone (404), as in Incus.

Failure injection: fail(path, kind=..., method=None, times=1, project=None, exact=False):
  'status'    error envelope with `status` (401, 403, 500, ...) and `message`
  'reset'     the TCP connection is reset instead of an answer
  'timeout'   no answer for `delay` seconds, then the connection closes
  'slow'      the body comes in `chunk` bytes every `interval` seconds
  'cut'       half the body, then the connection closes
  'redirect'  HTTP `status` (302 default) with a Location to `location`
  'huge'      a sync answer of `size` bytes, `chunked=True` leaves Content-Length out
  'garbage'   HTTP 200 with a body that is no JSON
  'raw'       (status, headers, body) exactly
deny_project(project, fingerprint=None): 403 for every project-scoped call of that project.

What it speaks, checked against lxc/incus main and stable-6.0 (MK Dec 2026):
  * envelope: sync {type, status, status_code, operation, error_code, error, metadata},
    async 202 with Location and the operation as metadata, error {type:'error',
    error_code, error}; ETag quoted on GET of an instance, If-Match on PUT/PATCH (412)
  * GET /1.0 untrusted: auth 'untrusted' and nothing about the server; trusted: auth,
    api_extensions, environment (server_name, server_version, server_clustered, ...)
  * POST /1.0/certificates with trust_token: the whole token, the client certificate
    from TLS (main also takes `certificate` from the body, stable-6.0 does not:
    ignore_body_certificate=True), name/restricted/projects from the token, 201;
    unknown or used token 403 "No matching certificate add operation found", expired
    500 "...Token has expired". A holder may PATCH its own certificate; an unrestricted one
    may DELETE it, a restricted one gets 403 "Certificate is restricted" (Incus 7.0.2 in the
    lab, 23.12.2026: the source read before suggested it may).
  * restricted certificates: all-projects 403 "Certificate is restricted", another
    project 403 'User does not have permission for project "x"'
  * instances: recursion 0 (URLs, ?project= for non-default), 1 (objects), 2 (+ state,
    snapshots, backups); all-projects; location "none" on a standalone server; one
    instance with recursion=1 carries its state; an instance on an offline member is
    listed as status Error without config (instances_get.go resultErrListAppend)
  * PUT /instances/{n}/state is async, a wrong state fails the operation
  * operations: list grouped by lower-case status, /wait?timeout= answers the state at
    the timeout, DELETE cancels when may_cancel
  * /1.0/metrics: Prometheus text of the running instances of one member (?target=),
    labels name, project, type
  * cluster member state: sysinfo (uptime, load_averages, total_ram, free_ram,
    shared_ram, buffered_ram, total_swap, free_swap, processes) and storage_pools
Not verified against Incus, so kept as knobs: the answer of /1.0/cluster/members on a
standalone server (standalone_members_error) and the error of an offline member's state.
"""
import base64
import datetime
import hashlib
import io
import json
import re
import secrets as _secrets
import socket
import struct
import threading
import time
import uuid
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional
from urllib.parse import parse_qs, quote, unquote, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from OpenSSL import SSL

API_EXTENSIONS = [
    'storage_zfs_remove_snapshots', 'container_host_shutdown_timeout', 'certificate_update',
    'clustering', 'clustering_roles', 'clustering_evacuation', 'metrics', 'instances',
    'instance_all_projects', 'console_vga_type', 'migration_stateful', 'warnings',
    'instance_pool_move', 'projects_restricted_cluster_target', 'certificate_token',
]
STATUS_CODES = {'Running': 103, 'Stopped': 102, 'Frozen': 110, 'Error': 112, 'Ready': 113}
BODY_MAX = 8 << 20
GIB = 1 << 30


def make_server_cert(name='incus1', hosts=('127.0.0.1', 'localhost'), days=3650, expired=False):
    """(cert_pem, key_pem) shaped like the certificate Incus makes for itself:
    EC P-384, self-signed, CA:FALSE, digitalSignature|keyEncipherment, serverAuth."""
    key = ec.generate_private_key(ec.SECP384R1())
    subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Linux Containers'),
                         x509.NameAttribute(NameOID.COMMON_NAME, f'root@{name}')])
    now = datetime.datetime.now(datetime.timezone.utc)
    if expired:
        start, end = now - datetime.timedelta(days=20), now - datetime.timedelta(days=10)
    else:
        start, end = now - datetime.timedelta(minutes=5), now + datetime.timedelta(days=days)
    alt = []
    for h in hosts:
        try:
            import ipaddress
            alt.append(x509.IPAddress(ipaddress.ip_address(h)))
        except ValueError:
            alt.append(x509.DNSName(h))
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(start).not_valid_after(end)
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=True,
                                         content_commitment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=False, crl_sign=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(alt), critical=False)
            .sign(key, hashes.SHA384()))
    return (cert.public_bytes(serialization.Encoding.PEM).decode(),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                              serialization.NoEncryption()).decode())


def fingerprint_of(cert_pem):
    return hashlib.sha256(x509.load_pem_x509_certificate(cert_pem.encode()).public_bytes(
        serialization.Encoding.DER)).hexdigest()


def _rfc3339(ts=None):
    dt = datetime.datetime.now(datetime.timezone.utc) if ts is None else ts
    return dt.strftime('%Y-%m-%dT%H:%M:%S.%fZ')


# ---------------------------------------------------------------------------
# TLS through pyOpenSSL memory BIOs: Python's ssl cannot ask for a client certificate
# without checking it against a CA, Incus asks for any (tls.RequestClientCert) and looks
# at it per request. All socket I/O stays plain Python, so gevent and timeouts work.
# ---------------------------------------------------------------------------

class _Closed(Exception):
    pass


class _TLSStream:
    def __init__(self, sock, ctx):
        self.sock = sock
        self.conn = SSL.Connection(ctx, None)
        self.conn.set_accept_state()

    def _flush(self):
        while True:
            try:
                chunk = self.conn.bio_read(65536)
            except SSL.WantReadError:
                return
            if not chunk:
                return
            self.sock.sendall(chunk)

    def _fill(self):
        data = self.sock.recv(65536)
        if not data:
            self.conn.bio_shutdown()
            raise _Closed()
        self.conn.bio_write(data)

    def handshake(self):
        while True:
            try:
                self.conn.do_handshake()
                break
            except SSL.WantReadError:
                self._flush()
                self._fill()
        self._flush()

    def peer_cert(self):
        return self.conn.get_peer_certificate(as_cryptography=True)

    def recv_into(self, buf):
        while True:
            try:
                data = self.conn.recv(len(buf))
                buf[:len(data)] = data
                return len(data)
            except SSL.WantReadError:
                self._flush()
                try:
                    self._fill()
                except (_Closed, OSError):
                    return 0
            except (SSL.ZeroReturnError, SSL.SysCallError):
                return 0

    def sendall(self, data):
        view = memoryview(bytes(data))
        while view:
            n = self.conn.send(bytes(view[:16384]))
            view = view[n:]
            self._flush()


class _RawTLS(io.RawIOBase):
    def __init__(self, stream):
        self.stream = stream

    def readable(self):
        return True

    def readinto(self, buf):
        return self.stream.recv_into(buf)


class _TLSWriter:
    closed = False

    def __init__(self, stream):
        self.stream = stream

    def write(self, data):
        self.stream.sendall(data)
        return len(data)

    def flush(self):
        pass


# ---------------------------------------------------------------------------
# records
# ---------------------------------------------------------------------------

@dataclass
class Call:
    method: str
    path: str                    # decoded
    raw_path: str
    query: dict                  # first value of each parameter
    body: bytes
    json: Any
    fingerprint: Optional[str]   # the client certificate, None without one
    headers: dict
    peer_pem: Optional[str] = None


@dataclass
class Fault:
    path: Any
    kind: str = 'status'
    method: Optional[str] = None
    times: Optional[int] = 1
    project: Optional[str] = None
    exact: bool = False
    status: int = 500
    message: str = 'Internal server error'
    delay: float = 3.0
    chunk: int = 1
    interval: float = 0.2
    location: str = 'http://127.0.0.1:9/elsewhere'
    size: int = 1 << 20
    chunked: bool = False
    raw: Any = None
    hits: int = 0

    def matches(self, call):
        if self.method and self.method.upper() != call.method:
            return False
        if self.project is not None and (call.query.get('project') or 'default') != self.project:
            return False
        if isinstance(self.path, re.Pattern):
            return bool(self.path.search(call.path))
        p = str(self.path)
        if self.exact:
            return call.path == p
        return call.path == p or call.path.startswith(p.rstrip('/') + '/')


@dataclass
class OpPlan:
    outcome: str = 'success'      # success, failure, cancelled
    err: str = ''
    duration: Optional[float] = None
    may_cancel: bool = False
    hold: bool = False
    metadata: Optional[dict] = None


class _Op:
    def __init__(self, fake, project, description, resources, location, plan, effect, cls='task',
                 metadata=None):
        self.id = str(uuid.uuid4())
        self.fake = fake
        self.project = project
        self.cls = cls
        self.description = description
        self.resources = resources or {}
        self.location = location or 'none'
        self.plan = plan
        self.effect = effect
        self.metadata = dict(metadata or plan.metadata or {})
        self.may_cancel = plan.may_cancel
        self.created = _rfc3339()
        self.updated = self.created
        self.status = 'Running'
        self.status_code = 103
        self.err = ''
        self.due = None if plan.hold else fake.now() + (fake.op_duration if plan.duration is None
                                                         else plan.duration)
        self.ended = None

    def finish(self, outcome, err=''):
        if self.status_code >= 200:
            return
        if outcome == 'success' and self.effect is not None:
            try:
                self.effect()
            except Exception as e:  # what Incus answers in err
                outcome, err = 'failure', str(e)
        if outcome == 'success':
            self.status, self.status_code = 'Success', 200
        elif outcome == 'cancelled':
            self.status, self.status_code = 'Cancelled', 401
            self.err = err
        else:
            self.status, self.status_code = 'Failure', 400
            self.err = err or 'Operation failed'
        self.updated = _rfc3339()
        self.ended = self.fake.now()

    def render(self):
        return {'id': self.id, 'class': self.cls, 'description': self.description,
                'created_at': self.created, 'updated_at': self.updated, 'status': self.status,
                'status_code': self.status_code, 'resources': self.resources,
                'metadata': dict(self.metadata) if self.metadata else None,
                'may_cancel': self.may_cancel, 'err': self.err, 'location': self.location}


class _Reply(Exception):
    """Raised by a route to answer with an error envelope."""

    def __init__(self, status, message):
        self.status = status
        self.message = message
        super().__init__(message)


# ---------------------------------------------------------------------------
# HTTP side
# ---------------------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'incus-fake'
    sys_version = ''

    def log_message(self, *a):
        pass

    def setup(self):
        self.connection = self.request
        fake = self.server.fake
        fake._track(self.connection, True)
        self.connection.settimeout(fake.idle_timeout)
        self.tls = _TLSStream(self.connection, fake._tls_ctx)
        self.peer_fp = self.peer_pem = None
        try:
            self.tls.handshake()
            cert = self.tls.peer_cert()
            if cert is not None:
                self.peer_fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
                self.peer_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        except Exception:
            self.tls = None
        self.rfile = io.BufferedReader(_RawTLS(self.tls), 65536) if self.tls else io.BytesIO()
        self.wfile = _TLSWriter(self.tls)

    def handle(self):
        if self.tls is None:
            return
        try:
            super().handle()
        except (OSError, SSL.Error, _Closed, ValueError):
            pass

    def finish(self):
        self.server.fake._track(self.connection, False)
        try:
            self.connection.close()
        except OSError:
            pass

    def _serve(self):
        fake = self.server.fake
        url = urlsplit(self.path)
        n = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(min(n, BODY_MAX)) if n else b''
        try:
            doc = json.loads(body) if body else None
        except ValueError:
            doc = None
        call = Call(self.command, unquote(url.path), url.path,
                    {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()},
                    body, doc, self.peer_fp, dict(self.headers.items()), self.peer_pem)
        fake._log(call)
        fault = fake._fault_for(call)
        if fault is not None:
            return fake._apply_fault(self, fault)
        status, headers, out = fake._answer(call)
        self._write(status, headers, out)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _serve

    def _write(self, status, headers, out):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header('Content-Length', str(len(out)))
        self.end_headers()
        if out:
            self.wfile.write(out)

    def _reset(self):
        try:
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            self.connection.close()
        except OSError:
            pass
        self.close_connection = True


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def server_bind(self):
        # HTTPServer.server_bind asks DNS for the name of 127.0.0.1, which nobody needs
        import socketserver
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


# ---------------------------------------------------------------------------
# the fake
# ---------------------------------------------------------------------------

class IncusFake:
    def __init__(self, server_name='incus1', clustered=True, version='7.0.1', cert=None,
                 api_extensions=None, expired_cert=False):
        self.server_name = server_name
        self.clustered = clustered
        self.version = version
        self.api_extensions = list(API_EXTENSIONS if api_extensions is None else api_extensions)
        self.cert_pem, self.key_pem = cert or make_server_cert(server_name, expired=expired_cert)
        self.fingerprint = fingerprint_of(self.cert_pem)
        self.host = '127.0.0.1'
        self.port = None
        self.clock = time.monotonic
        self.op_duration = 0.05
        self.op_linger = 5.0
        self.idle_timeout = 30.0
        self.ignore_body_certificate = False
        self.standalone_members_error = (500, 'Node is not clustered')
        self.lock = threading.RLock()
        self.calls = []
        self.faults = []
        self.denied = {}            # project -> set of fingerprints (None = everybody)
        self.trusted = {}           # fp -> entry
        self.tokens = {}            # secret -> (op, request, expires_at)
        self.members = {}
        self.projects = {}
        self.profiles = {}          # (project, name) -> profile
        self.instances = {}         # (project, name) -> instance dict
        self.pools = {}
        self.networks = {}
        self.operations = {}
        self.op_plans = []
        self._t0 = self.clock()
        self._stop = threading.Event()
        self._conns = set()
        self._server = None
        self._thread = None
        self._tls_ctx = self._make_tls_ctx()
        self.add_project('default')
        self.add_pool('local')
        self.add_network('incusbr0')
        self.add_network('eth0', type='physical', managed=False)
        if clustered:
            self.add_member(server_name)

    # -- lifecycle -----------------------------------------------------------

    def _make_tls_ctx(self):
        ctx = SSL.Context(SSL.TLS_SERVER_METHOD)
        ctx.set_min_proto_version(SSL.TLS1_2_VERSION)
        ctx.use_certificate(x509.load_pem_x509_certificate(self.cert_pem.encode()))
        ctx.use_privatekey(serialization.load_pem_private_key(self.key_pem.encode(), None))
        ctx.set_verify(SSL.VERIFY_PEER, lambda *a: True)
        ctx.set_session_id(b'incus-fake')
        return ctx

    def start(self):
        self._server = _Server((self.host, 0), _Handler)
        self._server.fake = self
        self.port = self._server.server_address[1]
        for m in self.members.values():
            if not m.get('_url_set'):
                m['url'] = f'https://{self.host}:{self.port}'
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={'poll_interval': 0.05},
                                        daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        with self.lock:
            conns = list(self._conns)
        for c in conns:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                c.close()
            except OSError:
                pass

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    @property
    def url(self):
        return f'https://{self.host}:{self.port}'

    def now(self):
        return self.clock()

    def replace_server_cert(self, cert=None):
        """A new server certificate from the next connection on (ACME, `incus cluster
        update-certificate`). Returns the new fingerprint."""
        self.cert_pem, self.key_pem = cert or make_server_cert(self.server_name)
        self.fingerprint = fingerprint_of(self.cert_pem)
        self._tls_ctx = self._make_tls_ctx()
        return self.fingerprint

    def _track(self, conn, add):
        with self.lock:
            (self._conns.add if add else self._conns.discard)(conn)

    # -- call log and faults -------------------------------------------------

    def _log(self, call):
        with self.lock:
            self.calls.append(call)

    def calls_to(self, path=None, method=None):
        with self.lock:
            return [c for c in self.calls if (path is None or c.path == path)
                    and (method is None or c.method == method.upper())]

    def clear_calls(self):
        with self.lock:
            self.calls.clear()

    def fail(self, path, kind='status', **kw):
        f = Fault(path=path, kind=kind, **kw)
        if kind == 'redirect' and 'status' not in kw:
            f.status = 302
        with self.lock:
            self.faults.append(f)
        return f

    def clear_faults(self):
        with self.lock:
            self.faults.clear()

    def deny_project(self, project, fingerprint=None):
        with self.lock:
            self.denied.setdefault(project, set()).add(fingerprint)

    def _fault_for(self, call):
        with self.lock:
            for f in self.faults:
                if f.matches(call) and (f.times is None or f.hits < f.times):
                    f.hits += 1
                    return f
        return None

    def _apply_fault(self, h, f):
        if f.kind == 'reset':
            return h._reset()
        if f.kind == 'timeout':
            self._stop.wait(f.delay)
            return h._reset()
        if f.kind == 'redirect':
            return h._write(f.status, {'Location': f.location, 'Content-Type': 'text/html'}, b'')
        if f.kind == 'garbage':
            return h._write(200, {'Content-Type': 'text/html'}, b'<html><body>gateway</body></html>')
        if f.kind == 'raw':
            status, headers, out = f.raw
            return h._write(status, headers, out)
        if f.kind == 'status':
            status, headers, out = _error(f.status, f.message)
            return h._write(status, headers, out)
        if f.kind == 'huge':
            head = b'{"type":"sync","status":"Success","status_code":200,"metadata":"'
            tail = b'"}'
            fill = max(0, f.size - len(head) - len(tail))
            h.send_response(200)
            h.send_header('Content-Type', 'application/json')
            if f.chunked:
                h.send_header('Transfer-Encoding', 'chunked')
            else:
                h.send_header('Content-Length', str(len(head) + fill + len(tail)))
            h.end_headers()
            try:
                parts = [head] + [b'x' * min(65536, fill - i) for i in range(0, fill, 65536)] + [tail]
                for p in parts:
                    if self._stop.is_set():
                        break
                    if f.chunked:
                        h.wfile.write(b'%x\r\n%s\r\n' % (len(p), p))
                    else:
                        h.wfile.write(p)
                if f.chunked:
                    h.wfile.write(b'0\r\n\r\n')
            except (OSError, SSL.Error):
                h.close_connection = True
            return
        if f.kind in ('slow', 'cut'):
            status, headers, out = _sync({'slow': 'y' * 64})
            h.send_response(status)
            for k, v in headers.items():
                h.send_header(k, v)
            h.send_header('Content-Length', str(len(out)))
            h.end_headers()
            if f.kind == 'cut':
                # a FIN, not a reset: a reset would drop what the client has not read yet
                h.wfile.write(out[:len(out) // 2])
                try:
                    h.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                h.close_connection = True
                return
            try:
                for i in range(0, len(out), max(1, f.chunk)):
                    if self._stop.wait(f.interval):
                        break
                    h.wfile.write(out[i:i + max(1, f.chunk)])
            except (OSError, SSL.Error):
                h.close_connection = True
            return
        raise ValueError(f'unknown fault kind {f.kind}')

    # -- seeding -------------------------------------------------------------

    def add_member(self, name, status='Online', message=None, url=None, roles=None, database=True,
                   architecture='x86_64', cpus=8, memory=32 * GIB, uptime=86400, load=(0.1, 0.2, 0.3),
                   failure_domain='default', groups=('default',), pools=None):
        m = {'server_name': name, 'url': url or (f'https://{self.host}:{self.port}' if self.port else ''),
             'database': database, 'status': status,
             'message': message or ('Fully operational' if status == 'Online' else 'No heartbeat'),
             'roles': list(roles if roles is not None else (['database-leader', 'database'] if not self.members
                                                           else ['database'])),
             'architecture': architecture, 'failure_domain': failure_domain, 'description': '',
             'config': {}, 'groups': list(groups), '_url_set': bool(url),
             '_cpus': cpus, '_memory': memory, '_uptime': uptime, '_load': list(load),
             '_pools': pools or {'local': (20 * GIB, 100 * GIB)}}
        with self.lock:
            self.members[name] = m
        return m

    def set_member(self, name, **fields):
        with self.lock:
            self.members[name].update(fields)
            return self.members[name]

    def add_project(self, name, config=None, description=''):
        p = {'name': name, 'description': description,
             'config': dict(config if config is not None else {
                 'features.images': 'true', 'features.profiles': 'true',
                 'features.storage.volumes': 'true', 'features.storage.buckets': 'true',
                 'features.networks': 'false', 'features.networks.zones': 'false'})}
        with self.lock:
            self.projects[name] = p
            self.add_profile('default', project=name)
        return p

    def add_profile(self, name, project='default', config=None, devices=None, description=''):
        prof = {'name': name, 'project': project, 'description': description or 'Default Incus profile',
                'config': dict(config or {}),
                'devices': dict(devices if devices is not None else {
                    'root': {'path': '/', 'pool': 'local', 'type': 'disk'},
                    'eth0': {'name': 'eth0', 'network': 'incusbr0', 'type': 'nic'}})}
        with self.lock:
            self.profiles[(project, name)] = prof
        return prof

    def add_pool(self, name, driver='btrfs', status='Created', config=None):
        pool = {'name': name, 'driver': driver, 'description': '', 'status': status,
                'config': dict(config or {'source': '/var/lib/incus/disks/' + name + '.img'}),
                'used_by': []}
        with self.lock:
            self.pools[name] = pool
        return pool

    def add_network(self, name, type='bridge', managed=True, config=None, status='Created'):
        net = {'name': name, 'type': type, 'managed': managed, 'description': '',
               'status': status if managed else '',
               'config': dict(config if config is not None else (
                   {'ipv4.address': '10.10.10.1/24', 'ipv4.nat': 'true'} if managed else {})),
               'used_by': []}
        with self.lock:
            self.networks[name] = net
        return net

    def add_instance(self, name, project='default', itype='container', status='Running', location=None,
                     config=None, devices=None, profiles=('default',), description='', load=None,
                     uuid_=None, os_info=True):
        if project not in self.projects:
            self.add_project(project)
        cfg = {'image.os': 'Debian', 'image.release': 'trixie', 'image.architecture': 'amd64',
               'volatile.base_image': hashlib.sha256(name.encode()).hexdigest(),
               'volatile.uuid': uuid_ or str(uuid.uuid4()),
               'volatile.last_state.power': 'RUNNING' if status == 'Running' else 'STOPPED'}
        cfg['volatile.uuid.generation'] = cfg['volatile.uuid']
        cfg.update(config or {})
        if location is None:
            location = next(iter(self.members), 'none') if self.clustered else 'none'
        n = len(self.instances)
        inst = {'name': name, 'project': project, 'type': itype, 'status': status,
                'status_code': STATUS_CODES.get(status, 0), 'location': location,
                'architecture': 'x86_64', 'ephemeral': False, 'stateful': False,
                'profiles': list(profiles), 'config': cfg, 'devices': dict(devices or {}),
                'description': description, 'created_at': _rfc3339(), 'last_used_at': _rfc3339(),
                '_load': dict({'cpu': 0.25, 'memory': 256 << 20, 'rx': 1000.0, 'tx': 500.0,
                               'read': 2000.0, 'write': 1000.0, 'disk': 2 * GIB}, **(load or {})),
                '_t0': self.now(), '_ip': f'10.10.{(n // 250) % 250}.{n % 250 + 2}',
                '_os_info': os_info, '_actions': []}
        with self.lock:
            self.instances[(project, name)] = inst
        return inst

    def instance(self, name, project='default'):
        return self.instances[(project, name)]

    def rename_instance(self, name, new, project='default'):
        with self.lock:
            inst = self.instances.pop((project, name))
            inst['name'] = new
            self.instances[(project, new)] = inst
        return inst

    def move_instance(self, name, new_project, project='default'):
        with self.lock:
            inst = self.instances.pop((project, name))
            inst['project'] = new_project
            self.instances[(new_project, name)] = inst
        return inst

    def copy_instance(self, name, new, project='default', new_project=None):
        src = self.instance(name, project)
        cfg = {k: v for k, v in src['config'].items() if not k.startswith('volatile.')}
        return self.add_instance(new, project=new_project or project, itype=src['type'], status='Stopped',
                                 location=src['location'], config=cfg, devices=src['devices'],
                                 profiles=src['profiles'])

    def delete_instance(self, name, project='default'):
        with self.lock:
            return self.instances.pop((project, name))

    def seed_scale(self, members=200, instances=10000, projects=('default', 'tenant-a'), dup_every=10):
        """`members` members and `instances` instances spread over them and `projects`;
        every dup_every-th name exists in the second project as well."""
        for p in projects:
            if p not in self.projects:
                self.add_project(p)
        names = [self.server_name] + [f'node{i:03d}' for i in range(1, members)]
        for n in names:
            if n not in self.members:
                self.add_member(n)
        i = 0
        k = 0
        while i < instances:
            name = f'ct{k:05d}'
            loc = names[k % len(names)]
            self.add_instance(name, project=projects[0], itype='container' if k % 3 else 'virtual-machine',
                              status='Running' if k % 4 else 'Stopped', location=loc)
            i += 1
            if len(projects) > 1 and dup_every and k % dup_every == 0 and i < instances:
                self.add_instance(name, project=projects[1], location=names[(k + 1) % len(names)])
                i += 1
            k += 1

    # -- trust ---------------------------------------------------------------

    def trust(self, cert_pem, name='pegaprox', restricted=False, projects=(), type='client'):
        cert_pem = _norm_pem(cert_pem)
        fp = fingerprint_of(cert_pem)
        with self.lock:
            self.trusted[fp] = {'name': name, 'type': type, 'restricted': bool(restricted),
                                'projects': list(projects), 'certificate': cert_pem,
                                'fingerprint': fp, 'description': ''}
        return fp

    def untrust(self, fp):
        with self.lock:
            self.trusted.pop(fp, None)

    def issue_token(self, name='pegaprox', restricted=False, projects=(), expires_at=None, expired=False,
                    addresses=None):
        secret = _secrets.token_hex(32)
        if expired:
            expires_at = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=1)
        request = {'name': name, 'type': 'client', 'restricted': bool(restricted), 'projects': list(projects),
                   'certificate': '', 'description': '', 'trust_token': '', 'token': True}
        addrs = list(addresses or [f'{self.host}:{self.port}'])
        meta = {'secret': secret, 'fingerprint': self.fingerprint, 'addresses': addrs, 'request': request}
        if expires_at is not None:
            meta['expiresAt'] = _rfc3339(expires_at)
        op = _Op(self, 'default', 'Generating a certificate add token', {}, self.server_name,
                 OpPlan(hold=True, may_cancel=True), None, cls='token', metadata=meta)
        with self.lock:
            self.operations[op.id] = op
            self.tokens[secret] = (op, request, expires_at)
        token = {'client_name': name, 'fingerprint': self.fingerprint, 'addresses': addrs, 'secret': secret,
                 'expires_at': _rfc3339(expires_at) if expires_at else '0001-01-01T00:00:00Z'}
        return base64.b64encode(json.dumps(token).encode()).decode()

    # -- operations ----------------------------------------------------------

    def plan_operation(self, outcome='success', err='', duration=None, may_cancel=False, hold=False,
                       metadata=None):
        plan = OpPlan(outcome, err, duration, may_cancel, hold, metadata)
        with self.lock:
            self.op_plans.append(plan)
        return plan

    def _new_op(self, project, description, resources, location, effect, may_cancel=False):
        with self.lock:
            plan = self.op_plans.pop(0) if self.op_plans else OpPlan(may_cancel=may_cancel)
            op = _Op(self, project, description, resources, location, plan, effect)
            self.operations[op.id] = op
        self._tick()
        return op

    def finish_operation(self, op_id, outcome='success', err=''):
        with self.lock:
            self.operations[op_id].finish(outcome, err)

    def settle(self, timeout=5.0):
        """Wait until no operation that is not held runs any more."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            self._tick()
            with self.lock:
                busy = [o for o in self.operations.values() if o.status_code < 200 and o.due is not None]
            if not busy:
                return True
            time.sleep(0.01)
        return False

    def _tick(self):
        now = self.now()
        with self.lock:
            for op in list(self.operations.values()):
                if op.status_code < 200 and op.due is not None and now >= op.due:
                    op.finish(op.plan.outcome, op.plan.err)
                if op.ended is not None and now - op.ended > self.op_linger:
                    self.operations.pop(op.id, None)

    # -- answers -------------------------------------------------------------

    def _answer(self, call):
        self._tick()
        try:
            return self._route(call)
        except _Reply as r:
            return _error(r.status, r.message)

    def _caller(self, call):
        with self.lock:
            return self.trusted.get(call.fingerprint) if call.fingerprint else None

    def _need_trust(self, call):
        c = self._caller(call)
        if c is None:
            raise _Reply(403, 'not authorized')
        return c

    def _project(self, call, caller):
        if call.query.get('all-projects') in ('true', '1'):
            if caller['restricted']:
                raise _Reply(403, 'Certificate is restricted')
            return None
        p = call.query.get('project') or 'default'
        self._check_project(p, caller)
        return p

    def _check_project(self, p, caller):
        if p not in self.projects:
            raise _Reply(404, 'Project not found')
        denied = self.denied.get(p, set())
        if None in denied or caller['fingerprint'] in denied or (caller['restricted']
                                                                  and p not in caller['projects']):
            raise _Reply(403, f'User does not have permission for project "{p}"')

    def _visible(self, caller, project):
        """The projects a call covers: one, or all for all-projects."""
        if project is not None:
            return [project]
        return [p for p in self.projects if not caller['restricted'] or p in caller['projects']]

    def _route(self, call):
        m, path = call.method, call.raw_path
        segs = [unquote(s) for s in path.split('/')[1:]] if path != '/' else []
        if path == '/':
            if m != 'GET':
                raise _Reply(405, 'method not allowed')
            return _sync(['/1.0'])
        if not segs or segs[0] != '1.0':
            raise _Reply(404, 'not found')
        rest = segs[1:]
        if not rest:
            if m != 'GET':
                raise _Reply(405, 'method not allowed')
            return self._server_info(call)
        head = rest[0]
        if head == 'certificates':
            return self._certificates(call, rest[1:])
        caller = self._need_trust(call)
        handler = {'projects': self._projects, 'cluster': self._cluster, 'instances': self._instances,
                   'operations': self._operations, 'metrics': self._metrics, 'resources': self._resources,
                   'storage-pools': self._pools, 'networks': self._networks,
                   'profiles': self._profiles}.get(head)
        if handler is None:
            raise _Reply(404, 'not found')
        return handler(call, caller, rest[1:])

    def _server_info(self, call):
        caller = self._caller(call)
        if caller is None:
            return _sync({'api_extensions': None, 'api_status': 'stable', 'api_version': '1.0',
                          'auth': 'untrusted', 'public': False, 'auth_methods': ['tls'], 'config': {}})
        return _sync({
            'api_extensions': list(self.api_extensions), 'api_status': 'stable', 'api_version': '1.0',
            'auth': 'trusted', 'public': False, 'auth_methods': ['tls'],
            'auth_user_name': call.fingerprint, 'auth_user_method': 'tls',
            'config': {'core.https_address': f'{self.host}:{self.port}'},
            'environment': {
                'addresses': [f'{self.host}:{self.port}'], 'architectures': ['x86_64', 'i686'],
                'certificate': self.cert_pem, 'certificate_fingerprint': self.fingerprint,
                'driver': 'lxc | qemu', 'driver_version': '6.0.5 | 10.0.2', 'firewall': 'nftables',
                'kernel': 'Linux', 'kernel_architecture': 'x86_64', 'kernel_version': '6.12.41',
                'os_name': 'Debian GNU/Linux', 'os_version': '13', 'project': 'default',
                'server': 'incus', 'server_clustered': self.clustered, 'server_event_mode': 'full-mesh',
                'server_name': self.server_name, 'server_pid': 4242, 'server_version': self.version,
                'server_lts': True, 'storage': 'btrfs', 'storage_version': '6.14',
                'storage_supported_drivers': [{'Name': 'btrfs', 'Version': '6.14', 'Remote': False},
                                              {'Name': 'dir', 'Version': '1', 'Remote': False}]}})

    # certificates ------------------------------------------------------------

    def _certificates(self, call, rest):
        caller = self._caller(call)
        if not rest:
            if call.method == 'GET':
                self._need_trust(call)
                with self.lock:
                    entries = [dict(e) for e in self.trusted.values()]
                if _recursion(call) == 0:
                    return _sync([f'/1.0/certificates/{e["fingerprint"]}' for e in entries])
                return _sync(entries)
            if call.method == 'POST':
                return self._cert_add(call, caller)
            raise _Reply(405, 'method not allowed')
        fp = self._cert_lookup(rest[0], caller)
        if call.method == 'GET':
            self._need_trust(call)
            with self.lock:
                return _sync(dict(self.trusted[fp]))
        if call.method in ('PUT', 'PATCH'):
            self._need_trust(call)
            return self._cert_update(call, caller, fp)
        if call.method == 'DELETE':
            self._need_trust(call)
            if caller['restricted']:
                raise _Reply(403, 'Certificate is restricted')
            self.untrust(fp)
            return _sync(None)
        raise _Reply(405, 'method not allowed')

    def _cert_lookup(self, prefix, caller):
        if caller is None:
            raise _Reply(403, 'not authorized')
        with self.lock:
            hits = [fp for fp in self.trusted if fp.startswith(prefix.lower())]
        if not hits or not prefix:
            raise _Reply(404, 'Certificate not found')
        if len(hits) > 1:
            raise _Reply(400, 'More than one certificate matches')
        return hits[0]

    def _cert_from(self, text):
        text = str(text or '')
        try:
            if '-----BEGIN CERTIFICATE-----' in text:
                cert = x509.load_pem_x509_certificate(text.encode())
            else:
                cert = x509.load_der_x509_certificate(base64.b64decode(text))
        except Exception as e:
            raise _Reply(400, f'Invalid certificate material: {e}')
        now = datetime.datetime.now(datetime.timezone.utc)
        start = getattr(cert, 'not_valid_before_utc', None) or cert.not_valid_before.replace(
            tzinfo=datetime.timezone.utc)
        end = getattr(cert, 'not_valid_after_utc', None) or cert.not_valid_after.replace(
            tzinfo=datetime.timezone.utc)
        if now < start:
            raise _Reply(400, "The provided certificate isn't valid yet")
        if now > end:
            raise _Reply(400, 'The provided certificate is expired')
        return cert.public_bytes(serialization.Encoding.PEM).decode()

    def _cert_add(self, call, caller):
        body = call.json if isinstance(call.json, dict) else {}
        if caller is not None and not caller['restricted']:
            if body.get('token'):
                token = self.issue_token(body.get('name') or 'client', bool(body.get('restricted')),
                                         body.get('projects') or ())
                secret = json.loads(base64.b64decode(token))['secret']
                return _async(self.tokens[secret][0])
            pem = self._cert_from(body['certificate']) if body.get('certificate') else call.peer_pem
            if not pem:
                raise _Reply(400, 'No client certificate provided')
            return self._cert_store(pem, body.get('name'), bool(body.get('restricted')),
                                    body.get('projects') or [])
        if body.get('token'):
            raise _Reply(403, 'not authorized')
        raw = body.get('trust_token') or ''
        if not raw:
            raise _Reply(403, 'not authorized')
        try:
            tok = json.loads(base64.b64decode(raw))
            secret = tok['secret']
        except Exception:
            raise _Reply(403, 'not authorized')
        with self.lock:
            found = self.tokens.get(secret)
            if found is None or found[0].status_code != 103:
                raise _Reply(403, 'No matching certificate add operation found')
            op, request, expires_at = found
            op.finish('cancelled')
        if expires_at is not None and datetime.datetime.now(datetime.timezone.utc) >= expires_at:
            raise _Reply(500, 'Failed during search for certificate add token operation: Token has expired')
        if body.get('certificate') and not self.ignore_body_certificate:
            pem = self._cert_from(body['certificate'])
        else:
            pem = call.peer_pem
        if not pem:
            raise _Reply(400, 'No client certificate provided')
        return self._cert_store(pem, request['name'], request['restricted'], request['projects'])

    def _cert_store(self, pem, name, restricted, projects):
        self._cert_from(pem)
        fp = fingerprint_of(pem)
        with self.lock:
            if fp in self.trusted:
                raise _Reply(409, 'Certificate already in trust store')
        if not name:
            cn = x509.load_pem_x509_certificate(pem.encode()).subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            name = cn[0].value if cn else '127.0.0.1'
        self.trust(pem, name=name, restricted=restricted, projects=projects)
        return _sync(None, status=201, headers={'Location': f'/1.0/certificates/{fp}'})

    def _cert_update(self, call, caller, fp):
        body = call.json if isinstance(call.json, dict) else {}
        with self.lock:
            cur = dict(self.trusted[fp])
        new = dict(cur) if call.method == 'PATCH' else {'name': '', 'type': 'client', 'restricted': False,
                                                         'projects': [], 'certificate': '',
                                                         'description': ''}
        new.update({k: v for k, v in body.items() if k in ('name', 'type', 'restricted', 'projects',
                                                           'certificate', 'description')})
        if caller['restricted']:
            if call.fingerprint != fp:
                raise _Reply(403, 'Certificate cannot be changed')
            if (new['name'] != cur['name'] or bool(new['restricted']) != cur['restricted']
                    or list(new['projects'] or []) != cur['projects']):
                raise _Reply(403, 'Only the certificate can be changed')
        pem = cur['certificate']
        if new.get('certificate') and _norm_pem(new['certificate']) != cur['certificate']:
            if '-----BEGIN CERTIFICATE-----' not in str(new['certificate']):
                raise _Reply(400, 'Invalid PEM encoded certificate')
            pem = self._cert_from(new['certificate'])
        with self.lock:
            self.trusted.pop(fp, None)
        self.trust(pem, name=new['name'], restricted=new['restricted'], projects=new['projects'] or [],
                   type=new.get('type') or 'client')
        return _sync(None)

    # projects, cluster ---------------------------------------------------------

    def _projects(self, call, caller, rest):
        if call.method != 'GET':
            raise _Reply(405, 'method not allowed')
        with self.lock:
            names = [p for p in self.projects if not caller['restricted'] or p in caller['projects']]
            if rest:
                if rest[0] not in names:
                    raise _Reply(404 if rest[0] not in self.projects else 403,
                                 'Project not found' if rest[0] not in self.projects
                                 else f'User does not have permission for project "{rest[0]}"')
                return _sync(self._project_json(rest[0]))
            if _recursion(call) == 0:
                return _sync([f'/1.0/projects/{quote(p, safe="")}' for p in names])
            return _sync([self._project_json(p) for p in names])

    def _project_json(self, name):
        p = dict(self.projects[name])
        p['used_by'] = [_inst_url(i) for i in self.instances.values() if i['project'] == name]
        return p

    def _cluster(self, call, caller, rest):
        if call.method != 'GET':
            raise _Reply(405, 'method not allowed')
        if not rest:
            return _sync({'server_name': self.server_name if self.clustered else '',
                          'enabled': self.clustered, 'member_config': []})
        if rest[0] != 'members':
            raise _Reply(404, 'not found')
        if not self.clustered and not (len(rest) == 3 and rest[2] == 'state' and rest[1] == 'none'):
            raise _Reply(*self.standalone_members_error)
        with self.lock:
            if len(rest) == 1:
                if _recursion(call) == 0:
                    return _sync([f'/1.0/cluster/members/{quote(n, safe="")}' for n in self.members])
                return _sync([_public(m) for m in self.members.values()])
            if not self.clustered:
                return _sync(self._member_state(None))
            m = self.members.get(rest[1])
            if m is None:
                raise _Reply(404, 'Cluster member not found')
            if len(rest) == 2:
                return _sync(_public(m))
            if rest[2] == 'state' and len(rest) == 3:
                if m['status'] == 'Offline':
                    raise _Reply(500, f'Failed to connect to cluster member "{m["server_name"]}"')
                return _sync(self._member_state(m))
        raise _Reply(404, 'not found')

    def _member_state(self, m):
        m = m or {'_cpus': 8, '_memory': 32 * GIB, '_uptime': 86400, '_load': [0.1, 0.2, 0.3],
                  '_pools': {'local': (20 * GIB, 100 * GIB)}}
        name = m.get('server_name', 'none')
        used = sum(i['_load']['memory'] for i in self.instances.values()
                   if i['status'] == 'Running' and i['location'] in (name, 'none'))
        total = m['_memory']
        return {'sysinfo': {'uptime': m['_uptime'], 'load_averages': list(m['_load']), 'total_ram': total,
                            'free_ram': max(0, total - used - GIB), 'shared_ram': 64 << 20,
                            'buffered_ram': 256 << 20, 'total_swap': 2 * GIB, 'free_swap': 2 * GIB,
                            'processes': 300 + len(self.instances)},
                'storage_pools': {p: {'space': {'used': u, 'total': t}, 'inodes': {'used': 1000, 'total': 0}}
                                  for p, (u, t) in m['_pools'].items()}}

    # instances -----------------------------------------------------------------

    def _instances(self, call, caller, rest):
        if not rest:
            if call.method != 'GET':
                raise _Reply(405, 'method not allowed')
            project = self._project(call, caller)
            with self.lock:
                rows = [i for i in self.instances.values() if i['project'] in self._visible(caller, project)]
                rec = _recursion(call)
                if rec == 0:
                    return _sync([_inst_url(i) for i in rows])
                return _sync([self._inst_json(i, rec) if not self._on_offline_member(i) else _unavailable(i)
                              for i in rows])
        project = self._project(call, caller)
        if project is None:
            raise _Reply(400, 'all-projects is only for listing')
        name = rest[0]
        with self.lock:
            inst = self.instances.get((project, name))
        if inst is None:
            raise _Reply(404, 'Instance not found')
        sub = rest[1:]
        if not sub:
            return self._instance(call, inst)
        if sub == ['state']:
            if call.method == 'GET':
                with self.lock:
                    return _sync(self._state(inst))
            if call.method == 'PUT':
                return self._state_put(call, inst)
        raise _Reply(404, 'not found')

    def _on_offline_member(self, inst):
        m = self.members.get(inst['location'])
        return self.clustered and m is not None and m['status'] == 'Offline'

    def _instance(self, call, inst):
        if call.method == 'GET':
            # recursion=1 is the instance with its state (RenderFull in Incus)
            with self.lock:
                return _sync(self._inst_json(inst, 2 if _recursion(call) else 1),
                             headers={'ETag': f'"{_etag(inst)}"'})
        body = call.json if isinstance(call.json, dict) else {}
        if call.method in ('PUT', 'PATCH'):
            match = (call.headers.get('If-Match') or '').strip('"')
            if match and match != _etag(inst):
                raise _Reply(412, f'ETag doesn\'t match: {match} vs {_etag(inst)}')
            if call.method == 'PATCH':
                with self.lock:
                    _patch(inst, body)
                return _sync(None)

            def put():
                with self.lock:
                    _put(inst, body)
            return _async(self._new_op(inst['project'], 'Updating instance', _resources(inst),
                                       inst['location'], put))
        if call.method == 'DELETE':
            if inst['status'] != 'Stopped':
                raise _Reply(400, 'Instance is running')

            def gone():
                with self.lock:
                    self.instances.pop((inst['project'], inst['name']), None)
            return _async(self._new_op(inst['project'], 'Deleting instance', _resources(inst),
                                       inst['location'], gone))
        if call.method == 'POST':
            new = body.get('name')
            if body.get('migration') or not new:
                raise _Reply(400, 'Only a rename is supported by the fake')
            if inst['status'] != 'Stopped':
                raise _Reply(400, 'Renaming of running instance not allowed')
            if (inst['project'], new) in self.instances:
                raise _Reply(409, f'Name "{new}" already in use')

            def rename():
                self.rename_instance(inst['name'], new, project=inst['project'])
            return _async(self._new_op(inst['project'], 'Renaming instance', _resources(inst),
                                       inst['location'], rename))
        raise _Reply(405, 'method not allowed')

    _ACTIONS = {'start': 'Starting instance', 'stop': 'Stopping instance', 'restart': 'Restarting instance',
                'freeze': 'Freezing instance', 'unfreeze': 'Unfreezing instance'}

    def _state_put(self, call, inst):
        body = call.json if isinstance(call.json, dict) else {}
        action = body.get('action')
        if action not in self._ACTIONS:
            raise _Reply(400, f"Unknown action: '{action}'")
        inst['_actions'].append(dict(body))

        def effect():
            with self.lock:
                st = inst['status']
                if action == 'start':
                    if st in ('Running', 'Frozen'):
                        raise ValueError('The instance is already running')
                    _set_status(inst, 'Running', self.now())
                elif action == 'stop':
                    if st == 'Stopped':
                        raise ValueError('The instance is already stopped')
                    _set_status(inst, 'Stopped', self.now())
                elif action == 'restart':
                    if st != 'Running':
                        raise ValueError("The instance isn't running")
                    _set_status(inst, 'Running', self.now())
                elif action == 'freeze':
                    if st != 'Running':
                        raise ValueError("The instance isn't running")
                    _set_status(inst, 'Frozen', self.now())
                elif action == 'unfreeze':
                    if st != 'Frozen':
                        raise ValueError('The instance is not frozen')
                    _set_status(inst, 'Running', self.now())
        return _async(self._new_op(inst['project'], self._ACTIONS[action], _resources(inst),
                                   inst['location'], effect))

    def _expanded(self, inst):
        cfg, devs = {}, {}
        for pname in inst['profiles']:
            prof = self.profiles.get((inst['project'], pname)) or self.profiles.get(('default', pname))
            if prof:
                cfg.update(prof['config'])
                devs.update(prof['devices'])
        cfg.update(inst['config'])
        devs.update(inst['devices'])
        return cfg, devs

    def _inst_json(self, inst, rec):
        d = _public(inst)
        d['config'] = dict(inst['config'])
        d['devices'] = {k: dict(v) for k, v in inst['devices'].items()}
        d['expanded_config'], d['expanded_devices'] = self._expanded(inst)
        if rec >= 2:
            d['state'] = self._state(inst)
            d['snapshots'] = []
            d['backups'] = []
        return d

    def _elapsed(self, inst):
        return max(0.0, self.now() - inst['_t0'])

    def _state(self, inst):
        load = inst['_load']
        running = inst['status'] in ('Running', 'Frozen')
        t = self._elapsed(inst)
        cfg, _ = self._expanded(inst)
        mem_total = _bytes(cfg.get('limits.memory')) or GIB
        st = {'status': inst['status'], 'status_code': inst['status_code'],
              'disk': {'root': {'usage': int(load['disk']), 'total': 10 * GIB}},
              'memory': {'usage': int(load['memory']) if running else 0,
                         'usage_peak': int(load['memory'] * 1.2) if running else 0,
                         'total': mem_total, 'swap_usage': 0, 'swap_usage_peak': 0},
              'network': None, 'pid': 1000 + (abs(hash(inst['name'])) % 30000) if running else 0,
              'processes': 25 if running else 0,
              'cpu': {'usage': int(load['cpu'] * t * 1e9) if running else 0,
                      'allocated_time': int(_int(cfg.get('limits.cpu'), 1) * t * 1e9)},
              'started_at': _rfc3339() if running else '0001-01-01T00:00:00Z', 'os_info': None}
        if running and (inst['type'] == 'container' or inst['_os_info']):
            st['network'] = {
                'eth0': {'addresses': [{'family': 'inet', 'address': inst['_ip'], 'netmask': '24',
                                        'scope': 'global'}],
                         'counters': {'bytes_received': int(load['rx'] * t), 'bytes_sent': int(load['tx'] * t),
                                      'packets_received': int(load['rx'] * t / 1000),
                                      'packets_sent': int(load['tx'] * t / 1000), 'errors_received': 0,
                                      'errors_sent': 0, 'packets_dropped_outbound': 0,
                                      'packets_dropped_inbound': 0},
                         'hwaddr': '10:66:6a:' + hashlib.md5(inst['name'].encode()).hexdigest()[:6],
                         'host_name': 'veth' + hashlib.md5(inst['name'].encode()).hexdigest()[:8], 'mtu': 1500,
                         'state': 'up', 'type': 'broadcast'}}
            st['os_info'] = {'os': 'Debian GNU/Linux', 'os_version': '13', 'kernel_version': '6.12.41',
                             'hostname': inst['name'], 'fqdn': inst['name']}
        return st

    # operations ----------------------------------------------------------------

    def _operations(self, call, caller, rest):
        if not rest:
            if call.method != 'GET':
                raise _Reply(405, 'method not allowed')
            project = self._project(call, caller)
            with self.lock:
                ops = [o for o in self.operations.values() if o.project in self._visible(caller, project)]
                out = {}
                for o in ops:
                    out.setdefault(o.status.lower(), []).append(
                        f'/1.0/operations/{o.id}' if _recursion(call) == 0 else o.render())
            return _sync(out)
        with self.lock:
            op = self.operations.get(rest[0])
        if op is None:
            raise _Reply(404, 'Operation not found')
        self._check_project(op.project, caller)
        if len(rest) == 1:
            if call.method == 'GET':
                return _sync(op.render())
            if call.method == 'DELETE':
                with self.lock:
                    if op.status_code >= 200:
                        raise _Reply(400, 'Only running operations can be cancelled')
                    if not op.may_cancel:
                        raise _Reply(400, "This operation can't be cancelled")
                    op.finish('cancelled')
                return _sync(None)
            raise _Reply(405, 'method not allowed')
        if rest[1:] == ['wait'] and call.method == 'GET':
            try:
                timeout = float(call.query.get('timeout', '-1'))
            except ValueError:
                raise _Reply(400, 'Invalid timeout')
            end = time.monotonic() + (timeout if timeout >= 0 else 3600)
            while op.status_code < 200 and time.monotonic() < end and not self._stop.is_set():
                self._tick()
                time.sleep(0.005)
            with self.lock:
                return _sync(op.render())
        raise _Reply(404, 'not found')

    # metrics, resources, pools, networks, profiles --------------------------------

    def _metrics(self, call, caller, rest):
        if rest or call.method != 'GET':
            raise _Reply(404, 'not found')
        project = call.query.get('project') or None
        if project:
            self._check_project(project, caller)
        target = call.query.get('target') or (self.server_name if self.clustered else 'none')
        if self.clustered:
            m = self.members.get(target)
            if m is None:
                raise _Reply(404, 'Cluster member not found')
            if m['status'] == 'Offline':
                raise _Reply(500, f'Failed to connect to cluster member "{target}"')
        with self.lock:
            rows = [i for i in self.instances.values()
                    if i['status'] == 'Running' and (i['location'] == target or not self.clustered)
                    and (project is None or i['project'] == project)
                    and (not caller['restricted'] or i['project'] in caller['projects'])]
            text = self._metrics_text(rows)
        return 200, {'Content-Type': 'text/plain; version=0.0.4'}, text.encode()

    def _metrics_text(self, rows):
        out = {}

        def add(metric, labels, value):
            out.setdefault(metric, []).append((labels, value))
        for i in rows:
            cfg, _ = self._expanded(i)
            base = {'name': i['name'], 'project': i['project'], 'type': i['type']}
            t = self._elapsed(i)
            ld = i['_load']
            cpus = _int(cfg.get('limits.cpu'), 1)
            for c in range(cpus):
                add('incus_cpu_seconds_total', dict(base, cpu=str(c), mode='user'), ld['cpu'] * t * 0.7 / cpus)
                add('incus_cpu_seconds_total', dict(base, cpu=str(c), mode='system'), ld['cpu'] * t * 0.3 / cpus)
            add('incus_cpu_effective_total', base, cpus)
            total = _bytes(cfg.get('limits.memory')) or GIB
            add('incus_memory_MemTotal_bytes', base, total)
            add('incus_memory_MemFree_bytes', base, max(0, total - ld['memory'] - (32 << 20)))
            add('incus_memory_MemAvailable_bytes', base, max(0, total - ld['memory']))
            add('incus_memory_RSS_bytes', base, ld['memory'])
            dev = 'root' if i['type'] == 'container' else 'sda'
            add('incus_disk_read_bytes_total', dict(base, device=dev), ld['read'] * t)
            add('incus_disk_written_bytes_total', dict(base, device=dev), ld['write'] * t)
            add('incus_network_receive_bytes_total', dict(base, device='eth0'), ld['rx'] * t)
            add('incus_network_transmit_bytes_total', dict(base, device='eth0'), ld['tx'] * t)
            if i['type'] == 'container':
                add('incus_procs_total', base, 25)
        lines = []
        help_ = {'incus_cpu_seconds_total': ('The total number of CPU time used in seconds.', 'counter'),
                 'incus_cpu_effective_total': ('The total number of effective CPUs.', 'gauge'),
                 'incus_procs_total': ('The number of running processes.', 'gauge')}
        for metric in sorted(out):
            text, kind = help_.get(metric, (metric.replace('_', ' '), 'counter' if metric.endswith('_total')
                                            else 'gauge'))
            lines.append(f'# HELP {metric} {text}')
            lines.append(f'# TYPE {metric} {kind}')
            for labels, value in out[metric]:
                lab = ','.join(f'{k}="{_esc(v)}"' for k, v in sorted(labels.items()))
                lines.append(f'{metric}{{{lab}}} {_num(value)}')
        lines += ['# HELP incus_go_goroutines Number of goroutines that currently exist.',
                  '# TYPE incus_go_goroutines gauge', 'incus_go_goroutines 137',
                  '# HELP incus_warnings_total The number of active warnings.',
                  '# TYPE incus_warnings_total counter', 'incus_warnings_total 0']
        return '\n'.join(lines) + '\n'

    def _resources(self, call, caller, rest):
        if rest or call.method != 'GET':
            raise _Reply(404, 'not found')
        target = call.query.get('target') or (self.server_name if self.clustered else None)
        m = self.members.get(target) if target else None
        if self.clustered and m is None:
            raise _Reply(404, 'Cluster member not found')
        cpus = m['_cpus'] if m else 8
        mem = m['_memory'] if m else 32 * GIB
        return _sync({'cpu': {'architecture': 'x86_64', 'total': cpus, 'sockets': [{
            'socket': 0, 'name': 'Fake CPU', 'vendor': 'GenuineIntel',
            'cores': [{'core': c, 'threads': [{'id': c, 'thread': 0, 'online': True}]} for c in range(cpus)]}]},
            'memory': {'total': mem, 'used': mem // 4, 'free': mem - mem // 4}})

    def _pools(self, call, caller, rest):
        if call.method != 'GET':
            raise _Reply(405, 'method not allowed')
        with self.lock:
            if not rest:
                if _recursion(call) == 0:
                    return _sync([f'/1.0/storage-pools/{quote(p, safe="")}' for p in self.pools])
                return _sync([dict(p, locations=list(self.members) or ['none']) for p in self.pools.values()])
            pool = self.pools.get(rest[0])
            if pool is None:
                raise _Reply(404, 'Storage pool not found')
            if len(rest) == 1:
                return _sync(dict(pool, locations=list(self.members) or ['none']))
            if rest[1:] == ['resources']:
                target = call.query.get('target') or self.server_name
                m = self.members.get(target)
                used, total = (m['_pools'].get(rest[0], (0, 0)) if m else (20 * GIB, 100 * GIB))
                return _sync({'space': {'used': used, 'total': total}, 'inodes': {'used': 1000, 'total': 0}})
        raise _Reply(404, 'not found')

    def _networks(self, call, caller, rest):
        if call.method != 'GET':
            raise _Reply(405, 'method not allowed')
        with self.lock:
            if not rest:
                if _recursion(call) == 0:
                    return _sync([f'/1.0/networks/{quote(n, safe="")}' for n in self.networks])
                return _sync([dict(n, locations=list(self.members) or ['none']) for n in self.networks.values()])
            net = self.networks.get(rest[0])
            if net is None or len(rest) > 1:
                raise _Reply(404, 'Network not found')
            return _sync(dict(net, locations=list(self.members) or ['none']))

    def _profiles(self, call, caller, rest):
        if call.method != 'GET':
            raise _Reply(405, 'method not allowed')
        project = self._project(call, caller) or 'default'
        with self.lock:
            rows = [p for (pr, _), p in self.profiles.items() if pr == project]
            if not rest:
                if _recursion(call) == 0:
                    return _sync([f'/1.0/profiles/{quote(p["name"], safe="")}' for p in rows])
                return _sync([dict(p) for p in rows])
            for p in rows:
                if p['name'] == rest[0] and len(rest) == 1:
                    return _sync(dict(p))
        raise _Reply(404, 'Profile not found')


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _envelope(doc, status, headers=None):
    h = {'Content-Type': 'application/json'}
    h.update(headers or {})
    return status, h, json.dumps(doc).encode()


def _sync(metadata, status=200, headers=None):
    return _envelope({'type': 'sync', 'status': 'Success', 'status_code': 200, 'operation': '',
                      'error_code': 0, 'error': '', 'metadata': metadata}, status, headers)


def _async(op):
    return _envelope({'type': 'async', 'status': 'Operation created', 'status_code': 100,
                      'operation': f'/1.0/operations/{op.id}', 'error_code': 0, 'error': '',
                      'metadata': op.render()}, 202, {'Location': f'/1.0/operations/{op.id}'})


def _error(status, message):
    return _envelope({'type': 'error', 'status': '', 'status_code': 0, 'operation': '',
                      'error_code': status, 'error': message, 'metadata': None}, status)


def _recursion(call):
    try:
        return int(call.query.get('recursion') or 0)
    except ValueError:
        return 0


def _public(d):
    return {k: v for k, v in d.items() if not k.startswith('_')}


def _unavailable(inst):
    # how Incus lists an instance whose member does not answer: no config, status Error
    return {'name': inst['name'], 'status': 'Error', 'status_code': 112, 'location': inst['location'],
            'project': inst['project'], 'type': inst['type']}


def _inst_url(inst):
    url = f'/1.0/instances/{quote(inst["name"], safe="")}'
    return url + (f'?project={quote(inst["project"], safe="")}' if inst['project'] != 'default' else '')


def _resources(inst):
    return {'instances': [_inst_url(inst)]}


def _etag(inst):
    doc = [inst['architecture'], inst['config'], inst['devices'], inst['ephemeral'], inst['profiles'],
           inst['description']]
    return hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()


def _set_status(inst, status, now):
    if status == 'Running' and inst['status'] == 'Stopped':
        inst['_t0'] = now
    inst['status'] = status
    inst['status_code'] = STATUS_CODES.get(status, 0)
    inst['config']['volatile.last_state.power'] = 'STOPPED' if status == 'Stopped' else 'RUNNING'


def _patch(inst, body):
    for k, v in (body.get('config') or {}).items():
        if v in ('', None):
            inst['config'].pop(k, None)
        else:
            inst['config'][k] = str(v)
    for k, v in (body.get('devices') or {}).items():
        if v is None:
            inst['devices'].pop(k, None)
        else:
            inst['devices'][k] = dict(v)
    for k in ('description', 'profiles', 'ephemeral'):
        if k in body:
            inst[k] = body[k]


def _put(inst, body):
    volatile = {k: v for k, v in inst['config'].items() if k.startswith('volatile.')}
    cfg = {k: str(v) for k, v in (body.get('config') or {}).items() if not k.startswith('volatile.')}
    cfg.update(volatile)
    inst['config'] = cfg
    inst['devices'] = {k: dict(v) for k, v in (body.get('devices') or {}).items()}
    for k in ('description', 'profiles', 'ephemeral', 'architecture'):
        if k in body:
            inst[k] = body[k]


def _norm_pem(pem):
    return x509.load_pem_x509_certificate(str(pem).encode()).public_bytes(serialization.Encoding.PEM).decode()


def _bytes(text):
    m = re.match(r'^\s*(\d+(?:\.\d+)?)\s*([KMGT]i?B|B)?\s*$', str(text or ''))
    if not m:
        return 0
    n = float(m.group(1))
    unit = (m.group(2) or 'B').upper()
    mult = {'B': 1, 'KB': 1000, 'MB': 1000 ** 2, 'GB': 1000 ** 3, 'TB': 1000 ** 4,
            'KIB': 1 << 10, 'MIB': 1 << 20, 'GIB': 1 << 30, 'TIB': 1 << 40}[unit]
    return int(n * mult)


def _int(text, default=0):
    try:
        return int(str(text))
    except (TypeError, ValueError):
        return default


def _esc(v):
    return str(v).replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n')


def _num(v):
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return repr(float(v)) if isinstance(v, float) else str(v)
