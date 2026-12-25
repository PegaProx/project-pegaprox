# -*- coding: utf-8 -*-
"""
Incus REST client - Layer 5
mTLS to one Incus server or cluster, pinned to the server certificate.

MK Dec 2026 - Incus support, phase 1 (#542). What the rest of the Incus code relies on:

  * The client certificate is the credential. Python's ssl cannot load a key from memory,
    so the pair goes through a file in a 0700 directory that is unlinked right after
    load_cert_chain(). The SSLContext keeps it from then on.
  * The pinned server certificate is the only trust anchor (check_hostname off, the names
    in an Incus certificate are whatever the host was called at install time). urllib3
    compares the SHA-256 fingerprint as well. If OpenSSL ever refuses the self-signed
    certificate as an anchor, the client falls back to the fingerprint check alone, but
    only after a probe showed the server still presents exactly the pinned certificate.
    There is no way to switch verification off.
  * Redirects are refused, every body read is capped, names and projects go into the
    path quoted and checked, nothing secret ends up in an error text (scrub()). The one
    body that is not read whole is the one stream() hands out piece by piece, with its
    own deadlines (MK Dec 2026, phase 3a: the export of a backup).
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import tempfile
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, Optional
from urllib.parse import quote

import requests
import urllib3
from requests.adapters import HTTPAdapter

from pegaprox.core import ha_transport

logger = logging.getLogger(__name__)

API = '/1.0'
DEFAULT_PORT = 8443


def _env_mb(name, default):
    try:
        return max(1, int(os.environ.get(name, default))) << 20
    except ValueError:
        return default << 20


# body caps: a normal answer, and the fleet lists (10k instances at recursion=1 are some
# 40 MB of JSON). Callers pass max_bytes for anything else.
BODY_CAP = _env_mb('PEGAPROX_INCUS_BODY_MB', 16)
LIST_CAP = _env_mb('PEGAPROX_INCUS_LIST_MB', 128)
OP_SECRETS_KEPT = 256           # websocket secrets of operations a client keeps for its scrub
# MK Dec 2026 - and their size: a websocket or token secret of Incus is 64 hex characters. A
# server that answered with long strings there filled the process with them otherwise
OP_SECRET_LEN_MAX = 256
OP_SECRETS_BYTES = 32 * 1024
ERROR_TEXT_MAX = 500

CONNECT_TIMEOUT = 5.0
READ_TIMEOUT = 15.0
TOTAL_TIMEOUT = 60.0
# /1.0/operations/<id>/wait is asked for at most this long per round (#1347)
WAIT_STEP = 30
WAIT_MAX = 3600.0

# status codes of api.StatusCode
OP_RUNNING = 103
OP_PENDING = 105
OP_SUCCESS = 200
OP_FAILURE = 400
OP_CANCELLED = 401

# MK Dec 2026 - phase 2: a body that goes out in pieces (the ISO import). Incus reads the
# whole of it before it answers, so the exchange takes as long as the transfer: its total is
# what the length takes at UPLOAD_RATE, never less than UPLOAD_TOTAL_MIN nor more than
# UPLOAD_TOTAL_MAX. UPLOAD_IDLE bounds one piece on the wire
UPLOAD_PIECE = 1 << 20
UPLOAD_RATE = 2 << 20
UPLOAD_TOTAL_MIN = 300.0
UPLOAD_TOTAL_MAX = 6 * 3600.0
UPLOAD_IDLE = 60.0
# MK Dec 2026 - phase 3a: a body that comes in pieces (the export of a backup, stream()).
# STREAM_IDLE bounds one read of the socket; the whole takes what upload_total() gives its
# length, UPLOAD_TOTAL_MAX when Incus says none. A piece is at most one read (STREAM_PIECE)
STREAM_IDLE = 60.0
STREAM_PIECE = 1 << 20
# the upgrade of a websocket (console, exec, events): connect, TLS and the 101 in this long
WS_OPEN_TIMEOUT = 5.0
_EVENT_TYPES = frozenset(('lifecycle', 'operation', 'logging', 'network-acl'))

# \Z, not $: $ also matches before a trailing newline (utils/sanitization.py)
PROJECT_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\Z')
# MK Dec 2026 - pools, volumes, profiles and snapshots; a network names a host interface as
# well, and Linux allows 15 characters there. Image aliases hold '/', they go in bodies only
NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\Z')
NETWORK_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}\Z')
ALIAS_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}\Z')
_FINGERPRINT_RE = re.compile(r'^[0-9a-f]{64}\Z')
_HEADER_RE = re.compile(r'^[A-Za-z0-9-]{1,64}\Z')
VOLUME_TYPES = ('custom', 'container', 'virtual-machine', 'image')
# shared/validate.IsHostname: 1-63 of letters, digits and '-', no '-' at either end, not a number
_HOSTNAME_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z')
_MEMBER_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z')
_UUID_RE = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
_HOST_RE = re.compile(r'^[A-Za-z0-9.:-]{1,253}\Z')
# a path the client sends: /1.0 and segments that quote() produced
_PATH_RE = re.compile(r'^/1\.0(?:/[A-Za-z0-9._~%-]+)*\Z')
_BAD_IN_SEGMENT = re.compile(r'[/?#%\\\x00-\x1f\x7f]')


# ---------------------------------------------------------------------------
# errors and scrubbing
# ---------------------------------------------------------------------------

_PEM_KEY_RE = re.compile(r'-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----.*?'
                         r'(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----|\Z)', re.S)
_SECRET_QS_RE = re.compile(r'((?:secret|token|trust_token)=)[^&\s"\'<>]+', re.I)
_SECRET_JSON_RE = re.compile(r'("(?:secret|trust_token|token|password|key)"\s*:\s*")[^"]*(")', re.I)
_B64_RUN_RE = re.compile(r'[A-Za-z0-9+/]{100,}={0,2}')
_HEX_ONLY_RE = re.compile(r'^[0-9A-Fa-f]+$')
HIDDEN = '***'


def scrub(text, secrets=()):
    """`text` without the given secrets, private keys, secret= query values, secret fields
    of a JSON body and long base64 runs (a trust token is one). Hex stays: fingerprints
    and operation ids are what a reader of the error needs."""
    text = str(text if text is not None else '')
    for s in sorted({str(s) for s in secrets if s}, key=len, reverse=True):
        if len(s) >= 6:
            text = text.replace(s, HIDDEN)
    text = _PEM_KEY_RE.sub('[private key]', text)
    text = _SECRET_QS_RE.sub(r'\1' + HIDDEN, text)
    text = _SECRET_JSON_RE.sub(r'\1' + HIDDEN + r'\2', text)
    return _B64_RUN_RE.sub(lambda m: m.group(0) if _HEX_ONLY_RE.match(m.group(0)) else '[blob]', text)


def _sockets_yield():
    """True where the sockets are gevent's: a timer of the hub stops a read that blocks."""
    try:
        from gevent import monkey
        return bool(monkey.is_module_patched('socket'))
    except Exception:
        return False


def _as_it_comes(resp):
    """The body of a streamed answer in the pieces it comes in, each at most one read of the
    socket (read1): a piece of 64 KiB waited for its last byte, a drip of a few bytes took
    that long between two looks at the clock."""
    raw = resp.raw
    while True:
        piece = raw.read1(65536, decode_content=True)
        if not piece:
            return
        yield piece


def _short(text, limit=ERROR_TEXT_MAX):
    text = ' '.join(str(text or '').split())
    return text if len(text) <= limit else text[:limit - 3] + '...'


class IncusError(Exception):
    """A call to Incus that did not work.

    status:  the Incus error_code (400, 403, 404, 409, 412, 500) or the HTTP status, None
             when no answer came at all
    message: the text, already scrubbed
    code:    what kind of failure for the API layer (INCUS_API_ERROR, INCUS_CERT_CHANGED,
             INCUS_TLS, INCUS_UNREACHABLE, INCUS_TIMEOUT, INCUS_REDIRECT, INCUS_TOO_LARGE,
             INCUS_BAD_RESPONSE, INCUS_BAD_NAME, INCUS_OP_FAILED, INCUS_OP_CANCELLED,
             INCUS_OP_TIMEOUT, ...)
    """

    def __init__(self, message, status=None, code='INCUS_API_ERROR', operation=None):
        self.message = _short(scrub(message))
        self.status = status
        self.code = code
        self.operation = operation
        super().__init__(self.message)

    def __repr__(self):
        return f'{type(self).__name__}({self.message!r}, status={self.status!r}, code={self.code!r})'


class IncusNameError(IncusError, ValueError):
    """A name, project or id that does not go into an Incus path. Nothing was sent."""

    def __init__(self, message):
        super().__init__(message, status=400, code='INCUS_BAD_NAME')


class IncusCertChanged(IncusError):
    """The server no longer presents the pinned certificate. Never accepted on its own:
    an admin re-pins (plan 1.4, point 7)."""

    def __init__(self, message, pinned='', seen=''):
        self.pinned = pinned
        self.seen = seen
        super().__init__(message, status=None, code='INCUS_CERT_CHANGED')


# ---------------------------------------------------------------------------
# names, hosts, fingerprints
# ---------------------------------------------------------------------------

def valid_instance_name(name):
    """An Incus instance (or member) name: what shared/validate.IsHostname accepts."""
    return (isinstance(name, str) and bool(_HOSTNAME_RE.match(name))
            and not name.isdigit())


def valid_project(name):
    return isinstance(name, str) and bool(PROJECT_RE.match(name)) and name not in ('.', '..')


def valid_member(name):
    """A cluster member name. 'none' is the member of a standalone server."""
    return (isinstance(name, str) and bool(_MEMBER_RE.match(name)) and '..' not in name
            and not name.isdigit())


def valid_operation_id(op_id):
    return isinstance(op_id, str) and bool(_UUID_RE.match(op_id))


def check_project(project):
    if not valid_project(project):
        raise IncusNameError('Invalid Incus project name')
    return project


def segment(value):
    """One path segment, checked and quoted. Refuses '/', '?', '#', '%', '\\', control
    characters, '.' and '..' instead of quoting them: no name of Incus holds any of these,
    and a value that does came from somewhere it should not."""
    if not isinstance(value, str) or not value or len(value) > 255:
        raise IncusNameError('Invalid name for an Incus path')
    if value in ('.', '..') or _BAD_IN_SEGMENT.search(value) or value != value.strip():
        raise IncusNameError('Invalid name for an Incus path')
    return quote(value, safe='')


def api_path(*segments):
    """'/1.0/<seg>/<seg>...' with every segment checked and quoted."""
    return API + ''.join('/' + segment(s) for s in segments)


def instance_path(name, *rest):
    if not valid_instance_name(name):
        raise IncusNameError('Invalid Incus instance name')
    return api_path('instances', name, *rest)


def member_path(name, *rest):
    if not valid_member(name):
        raise IncusNameError('Invalid Incus cluster member name')
    return api_path('cluster', 'members', name, *rest)


def operation_path(op_id, *rest):
    if not valid_operation_id(op_id):
        raise IncusNameError('Invalid Incus operation id')
    return api_path('operations', op_id, *rest)


def valid_name(name):
    """A pool, volume, profile or snapshot name PegaProx sends: stricter than Incus, which
    takes more, never a name that changes the path."""
    return isinstance(name, str) and bool(NAME_RE.match(name))


def valid_network_name(name):
    return isinstance(name, str) and bool(NETWORK_RE.match(name))


def valid_alias(alias):
    """An image alias ('debian/13/cloud'). It holds '/', so it never goes into a path:
    a body only (POST /1.0/images, the source of POST /1.0/instances)."""
    return isinstance(alias, str) and bool(ALIAS_RE.match(alias)) and '..' not in alias \
        and '//' not in alias and not alias.endswith('/')


def valid_fingerprint(fp):
    return isinstance(fp, str) and bool(_FINGERPRINT_RE.match(fp))


def _named(check, what, value):
    if not check(value):
        raise IncusNameError(f'Invalid Incus {what} name')
    return value


def snapshot_path(instance, snap, *rest):
    return instance_path(instance, 'snapshots', _named(valid_name, 'snapshot', snap), *rest)


def pool_path(pool, *rest):
    return api_path('storage-pools', _named(valid_name, 'storage pool', pool), *rest)


def volume_path(pool, vtype, name, *rest):
    """/1.0/storage-pools/<pool>/volumes/<type>/<name>."""
    if vtype not in VOLUME_TYPES:
        raise IncusNameError('Invalid Incus volume type')
    return pool_path(pool, 'volumes', vtype, _named(valid_name, 'volume', name), *rest)


def network_path(name, *rest):
    return api_path('networks', _named(valid_network_name, 'network', name), *rest)


def profile_path(name, *rest):
    return api_path('profiles', _named(valid_name, 'profile', name), *rest)


def image_path(fingerprint, *rest):
    """By the full fingerprint only: a prefix matches whatever image starts so."""
    if not valid_fingerprint(fingerprint):
        raise IncusNameError('Invalid Incus image fingerprint')
    return api_path('images', fingerprint, *rest)


def upload_total(length):
    """Seconds an upload of `length` bytes may take as a whole (see UPLOAD_RATE)."""
    return min(UPLOAD_TOTAL_MAX, max(UPLOAD_TOTAL_MIN, float(length) / UPLOAD_RATE))


def cert_der(cert):
    """DER bytes of a certificate given as PEM (str or bytes) or DER."""
    if isinstance(cert, str):
        cert = cert.encode('ascii', 'ignore')
    if b'-----BEGIN CERTIFICATE-----' in cert:
        m = re.search(rb'-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----', cert, re.S)
        if not m:
            raise ValueError('Invalid certificate PEM')
        return base64.b64decode(b''.join(m.group(1).split()), validate=True)
    return bytes(cert)


def cert_fingerprint(cert):
    """Lowercase hex SHA-256 of the DER, the way Incus (and `incus config trust list`)
    writes a fingerprint."""
    return hashlib.sha256(cert_der(cert)).hexdigest()


def first_cert_pem(cert):
    """The first certificate of a PEM text, alone and normalised."""
    return ssl.DER_cert_to_PEM_cert(cert_der(cert))


def bare_host(host):
    host = str(host or '').strip()
    if host.startswith('[') and host.endswith(']'):
        host = host[1:-1]
    return host


def url_host(host):
    host = bare_host(host)
    try:
        if ipaddress.ip_address(host).version == 6:
            return f'[{host}]'
    except ValueError:
        pass
    return host


def valid_host(host):
    host = bare_host(host)
    if not host or not _HOST_RE.match(host) or host.startswith(('-', '.')):
        return False
    if ':' in host:
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return False
    return True


def parse_address(text, default_port=DEFAULT_PORT):
    """(host, port) of 'host', 'host:port', '[v6]:port' or a bare IPv6 address, None for
    anything else. The host comes back bare."""
    text = str(text or '').strip()
    if not text or len(text) > 300 or '/' in text or '@' in text:
        return None
    port = default_port
    m = re.match(r'^\[([0-9A-Fa-f:.%]+)\](?::(\d{1,5}))?$', text)
    if m:
        host = m.group(1)
        if m.group(2):
            port = int(m.group(2))
    elif text.count(':') == 1:
        host, _, p = text.partition(':')
        if not p.isdigit():
            return None
        port = int(p)
    else:
        host = text
    if '%' in host or not valid_host(host) or not (1 <= port <= 65535):
        return None
    return host, port


def target_refusal(host, allow_loopback=True):
    """Why PegaProx will not dial this Incus host, or '' when it may. The same address
    rule as the PBS and ESXi hosts: no link-local, no metadata service, loopback only when
    the caller allows it."""
    from pegaprox.utils.url_security import infra_target_refusal
    if not valid_host(host):
        return 'Invalid Incus host'
    return infra_target_refusal(bare_host(host), allow_loopback=allow_loopback, label='Incus host')


# ---------------------------------------------------------------------------
# TLS
# ---------------------------------------------------------------------------

def _key_dir():
    # a tmpfs where there is one, so the key never reaches a disk
    shm = '/dev/shm'
    if os.path.isdir(shm) and os.access(shm, os.W_OK | os.X_OK):
        return shm
    return None


def load_client_pair(ctx, cert_pem, key_pem):
    """Load the client certificate and key into `ctx`. The pair is written to a file in a
    fresh 0700 directory and both are gone again once OpenSSL has read it."""
    if not cert_pem or not key_pem:
        raise IncusError('No Incus client certificate', code='INCUS_NO_IDENTITY')
    where = tempfile.mkdtemp(prefix='.pp-incus-', dir=_key_dir())
    try:
        fd, path = tempfile.mkstemp(dir=where, suffix='.pem')
        try:
            with os.fdopen(fd, 'w') as fh:
                fh.write(str(key_pem).strip() + '\n' + str(cert_pem).strip() + '\n')
            ctx.load_cert_chain(path)
        except ssl.SSLError as e:
            raise IncusError(f'The Incus client certificate could not be loaded: {e.reason or e}',
                             code='INCUS_NO_IDENTITY') from None
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
    finally:
        try:
            os.rmdir(where)
        except OSError:
            pass


def build_ssl_context(client_cert_pem, client_key_pem, server_cert_pem, anchor=True):
    """The SSLContext of one Incus identity. anchor=True: the pinned certificate is the
    only trust anchor and OpenSSL checks it before a byte goes out. anchor=False: no chain
    check, the caller compares the fingerprint (urllib3 assert_fingerprint, open_tls_socket)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    if anchor:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cadata=first_cert_pem(server_cert_pem))
    else:
        ctx.verify_mode = ssl.CERT_NONE
    if client_cert_pem or client_key_pem:
        load_client_pair(ctx, client_cert_pem, client_key_pem)
    return ctx


def probe_certificate(host, port=DEFAULT_PORT, timeout=8.0):
    """The certificate a server presents, without trusting it and without a client
    certificate: {'certificate': PEM, 'fingerprint': hex, 'subject': CN, 'not_after': ISO}.
    For the token check and the TOFU confirmation, like the PBS fingerprint probe."""
    if not valid_host(host):
        raise IncusNameError('Invalid Incus host')
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise IncusNameError('Invalid Incus port') from None
    if not 1 <= port <= 65535:
        raise IncusNameError('Invalid Incus port')
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    where = f'{url_host(host)}:{port}'
    try:
        with socket.create_connection((bare_host(host), port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=None) as tls:
                der = tls.getpeercert(binary_form=True)
    except socket.timeout:
        raise IncusError(f'Incus at {where} did not answer in time', code='INCUS_TIMEOUT') from None
    except ssl.SSLError as e:
        raise IncusError(f'TLS with Incus at {where} failed: {e.reason or e}', code='INCUS_TLS') from None
    except OSError as e:
        raise IncusError(f'Could not connect to Incus at {where}: {e.strerror or e}',
                         code='INCUS_UNREACHABLE') from None
    if not der:
        raise IncusError(f'Incus at {where} presented no certificate', code='INCUS_TLS')
    out = {'certificate': ssl.DER_cert_to_PEM_cert(der), 'fingerprint': hashlib.sha256(der).hexdigest(),
           'subject': '', 'not_after': ''}
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        cert = x509.load_der_x509_certificate(der)
        cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        out['subject'] = _short(cns[0].value, 200) if cns else ''
        end = getattr(cert, 'not_valid_after_utc', None) or cert.not_valid_after
        out['not_after'] = end.isoformat()
    except Exception:
        pass
    return out


class _StaleKeepAliveRetry(urllib3.util.Retry):
    """A GET whose kept-alive connection broke before the answer goes once more on a new
    one (as the PVE client does). A read timeout is not a broken connection, nothing that
    changes state is sent twice."""

    def increment(self, method=None, url=None, response=None, error=None, _pool=None, _stacktrace=None):
        if isinstance(error, urllib3.exceptions.ReadTimeoutError):
            raise error
        return super().increment(method=method, url=url, response=response, error=error, _pool=_pool,
                                 _stacktrace=_stacktrace)


def _retries():
    return _StaleKeepAliveRetry(total=1, connect=0, read=1, status=0, other=0, redirect=0,
                                allowed_methods=frozenset({'GET', 'HEAD'}), raise_on_status=False)


class _PinnedTLSAdapter(HTTPAdapter):
    """Every connection uses our SSLContext and asserts the pinned fingerprint. What
    requests would do with `verify` (CA bundles, CERT_NONE for verify=False) never reaches
    the pool: cert_verify() and the pool key are ours."""

    def __init__(self, ctx, fingerprint, anchor, **kwargs):
        self._ctx = ctx
        self._fp = fingerprint
        self._cert_reqs = 'CERT_REQUIRED' if anchor else 'CERT_NONE'
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs['ssl_context'] = self._ctx
        pool_kwargs['assert_hostname'] = False
        pool_kwargs['assert_fingerprint'] = self._fp
        pool_kwargs['cert_reqs'] = self._cert_reqs
        return super().init_poolmanager(connections, maxsize, block, **pool_kwargs)

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        raise IncusError('Incus calls do not go through a proxy', code='INCUS_TLS')

    def build_connection_pool_key_attributes(self, request, verify, cert=None):
        host_params, _ = super().build_connection_pool_key_attributes(request, True, None)
        return host_params, {'cert_reqs': self._cert_reqs}

    def cert_verify(self, conn, url, verify, cert):
        conn.cert_reqs = self._cert_reqs
        conn.ca_certs = None
        conn.ca_cert_dir = None
        conn.cert_file = None
        conn.key_file = None


def _cause_chain(exc):
    seen = []
    while exc is not None and len(seen) < 12:
        seen.append(exc)
        nxt = getattr(exc, 'reason', None)
        if not isinstance(nxt, BaseException) or nxt in seen:
            nxt = exc.__cause__ or exc.__context__
        if not nxt and exc.args and isinstance(exc.args[0], BaseException):
            nxt = exc.args[0]
        exc = nxt
    return seen


def _is_verify_failure(exc):
    return any(isinstance(e, ssl.SSLCertVerificationError) for e in _cause_chain(exc))


def _is_fingerprint_mismatch(exc):
    return any('Fingerprints did not match' in str(e) for e in _cause_chain(exc))


def _plain_reason(exc):
    for e in reversed(_cause_chain(exc)):
        if isinstance(e, OSError) and getattr(e, 'strerror', None):
            return e.strerror
    return _short(str(exc), 200)


# ---------------------------------------------------------------------------
# the client
# ---------------------------------------------------------------------------

@dataclass
class IncusResponse:
    """One answer of Incus. kind 'sync' or 'async'; for async, `operation` is the operation
    id and `metadata` the operation object."""
    kind: str
    http_status: int
    status_code: int
    metadata: Any = None
    etag: Optional[str] = None
    operation: Optional[str] = None
    location: Optional[str] = None
    headers: Dict[str, str] = field(default_factory=dict, repr=False)


class IncusClient:
    """A requests session to one Incus server (any member of a cluster).

    client_cert_pem / client_key_pem: the PegaProx identity, the key already decrypted
    server_cert_pem: the pinned certificate (a cluster shares one, so it pins every member)
    cluster_id:      for the HA and federation guard of every write
    secrets:         more texts that must never show in an error (a trust token)

    Thread- and greenlet-safe for requests; set_host() moves it to another member.
    """

    def __init__(self, host, port=DEFAULT_PORT, client_cert_pem=None, client_key_pem=None,
                 server_cert_pem=None, cluster_id=None, timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
                 secrets=(), pool_maxsize=16):
        if not server_cert_pem:
            raise IncusError('No pinned Incus server certificate', code='INCUS_NO_PIN')
        if not valid_host(host):
            raise IncusNameError('Invalid Incus host')
        self._host = bare_host(host)
        self._port = int(port or DEFAULT_PORT)
        if not 1 <= self._port <= 65535:
            raise IncusNameError('Invalid Incus port')
        self.cluster_id = cluster_id
        self.timeout = timeout
        self.server_cert_pem = first_cert_pem(server_cert_pem)
        self.fingerprint = cert_fingerprint(self.server_cert_pem)
        self.client_cert_pem = client_cert_pem
        self.client_fingerprint = cert_fingerprint(client_cert_pem) if client_cert_pem else ''
        self._client_key_pem = client_key_pem
        self._secrets = {s for s in secrets if s}
        if client_key_pem:
            self._secrets.add(str(client_key_pem).strip())
        # the websocket secrets of the operations this client started, the newest OP_SECRETS_KEPT
        self._op_secrets = OrderedDict()
        self._op_secrets_bytes = 0
        self._pool_maxsize = pool_maxsize
        self._lock = threading.Lock()
        self._session = None
        self._ctx = None
        self.pin_mode = 'anchor'
        self._build('anchor')

    # -- plumbing ------------------------------------------------------------

    def _build(self, mode):
        ctx = build_ssl_context(self.client_cert_pem, self._client_key_pem, self.server_cert_pem,
                                anchor=(mode == 'anchor'))
        s = requests.Session()
        s.trust_env = False
        s.verify = True
        adapter = _PinnedTLSAdapter(ctx, self.fingerprint, mode == 'anchor', pool_connections=4,
                                    pool_maxsize=self._pool_maxsize, pool_block=False,
                                    max_retries=_retries())
        s.mount('https://', adapter)
        s.mount('http://', _RefuseAdapter())
        s.headers['User-Agent'] = 'PegaProx'
        from pegaprox.utils.sanitization import refuse_climbing_paths
        refuse_climbing_paths(s)
        ha_transport.guard_session(s, cluster_id=self.cluster_id)
        old = self._session
        self._session, self._ctx, self.pin_mode = s, ctx, mode
        if old is not None:
            try:
                old.close()
            except Exception:
                pass

    @property
    def host(self):
        return self._host

    @property
    def port(self):
        return self._port

    @property
    def base_url(self):
        return f'https://{url_host(self._host)}:{self._port}'

    def set_host(self, host, port=None):
        """Talk to another member from now on. The pin stays: members share the cluster
        certificate."""
        if not valid_host(host):
            raise IncusNameError('Invalid Incus host')
        self._host = bare_host(host)
        if port:
            self._port = int(port)

    def add_secret(self, secret):
        """A text that must never show in an error of this client from now on."""
        if secret:
            self._secrets.add(str(secret))

    def _all_secrets(self):
        return tuple(self._secrets) + tuple(self._op_secrets)

    def scrub(self, text):
        return _short(scrub(text, self._all_secrets()))

    def close(self):
        s, self._session = self._session, None
        if s is not None:
            try:
                s.close()
            except Exception:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def __repr__(self):
        return f'IncusClient({self.base_url}, pin={self.fingerprint[:12]}, mode={self.pin_mode})'

    def _error(self, message, **kw):
        return IncusError(scrub(message, self._all_secrets()), **kw)

    # -- websocket support for the console stages ---------------------------

    @property
    def ssl_context(self):
        """The SSLContext in use (client certificate loaded, pin as in pin_mode). In
        fingerprint mode it does no chain check of its own: use open_tls_socket()."""
        return self._ctx

    def ws_sslopt(self):
        """sslopt for websocket-client. Only safe while pin_mode is 'anchor'; the console
        relay should prefer open_tls_socket() and pass socket= instead."""
        if self.pin_mode != 'anchor':
            raise IncusError('The pinned anchor is not in use, open the socket with open_tls_socket()',
                             code='INCUS_TLS')
        return {'context': self._ctx, 'check_hostname': False}

    def websocket_url(self, path, **params):
        """wss:// URL of a path of this server. Holds a secret when params carry one: never
        log it."""
        from urllib.parse import urlencode
        if not _PATH_RE.match(path):
            raise IncusNameError('Invalid Incus API path')
        qs = ('?' + urlencode(params)) if params else ''
        return f'wss://{url_host(self._host)}:{self._port}{path}{qs}'

    def open_tls_socket(self, timeout=10.0):
        """A connected TLS socket to the current host with the client certificate, checked
        against the pin in both modes. For websocket.create_connection(url, socket=...)."""
        for attempt in (1, 2):
            try:
                raw = socket.create_connection((self._host, self._port), timeout=timeout)
            except OSError as e:
                raise self._error(f'Could not reach Incus at {self.base_url}: {_plain_reason(e)}',
                                  code='INCUS_UNREACHABLE') from None
            try:
                tls = self._ctx.wrap_socket(raw, server_hostname=None)
                break
            except ssl.SSLCertVerificationError:
                raw.close()
                problem = self._cert_problem() if attempt == 1 else None
                if problem is None and attempt == 1:
                    continue  # fingerprint mode now
                raise (problem or self._error('The Incus server certificate was refused',
                                              code='INCUS_TLS')) from None
            except (ssl.SSLError, OSError) as e:
                raw.close()
                raise self._error(f'TLS with Incus at {self.base_url} failed: {_plain_reason(e)}',
                                  code='INCUS_TLS') from None
        seen = hashlib.sha256(tls.getpeercert(binary_form=True) or b'').hexdigest()
        if not hmac.compare_digest(seen, self.fingerprint):
            tls.close()
            raise IncusCertChanged('The Incus server certificate changed', self.fingerprint, seen)
        return tls

    def open_operation_socket(self, op_id, secret, timeout=WS_OPEN_TIMEOUT):
        """The websocket of one fd of a console or exec operation (GET
        /1.0/operations/<id>/websocket?secret=<secret>), a websocket-client WebSocket on a
        socket of open_tls_socket(). The secret is the operation's: never log it, nor the
        URL, nor the socket's repr."""
        if not isinstance(secret, str) or not secret or len(secret) > OP_SECRET_LEN_MAX \
                or not _HEX_ONLY_RE.match(secret):
            raise IncusNameError('Invalid Incus operation secret')
        # the scrub of this client knows it from now on, whoever started the operation
        self._remember_op_secrets({'metadata': {'secret': secret}})
        return self._open_ws(operation_path(op_id, 'websocket'), {'secret': secret}, timeout,
                             f'the websocket of operation {op_id}')

    def open_events_socket(self, params=None, timeout=WS_OPEN_TIMEOUT):
        """The event stream (GET /1.0/events). params: type (a comma list of lifecycle,
        operation, logging, network-acl), and project or all-projects, not both (Incus
        refuses that with a 400)."""
        params = dict(params or {})
        unknown = set(params) - {'type', 'project', 'all-projects'}
        if unknown:
            raise IncusNameError('Invalid parameter of the Incus event stream')
        kinds = str(params.get('type') or '').split(',') if params.get('type') else []
        if any(k not in _EVENT_TYPES for k in kinds):
            raise IncusNameError('Invalid Incus event type')
        out = {}
        if kinds:
            out['type'] = ','.join(kinds)
        everywhere = params.get('all-projects') in (True, 'true', '1')
        if params.get('project') is not None:
            if everywhere:
                raise IncusNameError('project and all-projects together')
            out['project'] = check_project(params['project'])
        elif everywhere:
            out['all-projects'] = 'true'
        return self._open_ws(api_path('events'), out, timeout, 'the event stream')

    def _open_ws(self, path, params, timeout, what):
        """Upgrade a socket of open_tls_socket() to a websocket of `path`: no redirect is
        followed (a 3xx would come back as a socket that looks connected), and connect, TLS
        and the upgrade are one deadline."""
        import websocket
        url = self.websocket_url(path, **params)
        try:
            timeout = max(0.1, float(timeout))
        except (TypeError, ValueError):
            timeout = WS_OPEN_TIMEOUT
        timer = None
        if _sockets_yield():
            import gevent
            timer = gevent.Timeout(timeout)
            timer.start()
        tls = ws = None
        try:
            tls = self.open_tls_socket(timeout=timeout)
            # built here, not by create_connection(): on a 3xx websocket-client 1.9.0 hands the
            # socket back with that status and 1.9.2 raises 'Redirect limit exhausted' without
            # one, and the handshake it read is what still says which status it was
            ws = websocket.WebSocket(enable_multithread=True)
            ws.settimeout(timeout)
            try:
                ws.connect(url, socket=tls, redirect_limit=0, suppress_origin=True)
            except websocket.WebSocketException:
                if not 300 <= _ws_answer(ws) < 400:
                    raise
            status = _ws_answer(ws)
            if status != 101:
                raise self._error(f'Incus answered the upgrade of {what} with HTTP {status}, '
                                  f'which PegaProx does not follow', status=status, code='INCUS_REDIRECT')
            tls = None
            return ws
        except IncusError:
            raise
        except BaseException as e:
            if timer is not None and e is timer:
                raise self._error(f'Incus did not open {what} in time', code='INCUS_TIMEOUT') from None
            if not isinstance(e, Exception):
                raise
            status = getattr(e, 'status_code', None)
            text = _plain_reason(e)
            if status:
                # the body of a refused upgrade is Incus' error envelope
                body = getattr(e, 'resp_body', None)
                doc = _json_or_none(body) if isinstance(body, (bytes, bytearray)) else None
                if isinstance(doc, dict) and doc.get('error'):
                    text = str(doc['error'])
                raise self._error(f'Incus refused {what}: {text}', status=_int(status) or None) from None
            if 'timed out' in str(e).lower():
                raise self._error(f'Incus did not open {what} in time', code='INCUS_TIMEOUT') from None
            raise self._error(f'Could not open {what}: {text}', code='INCUS_UNREACHABLE') from None
        finally:
            if timer is not None:
                timer.close()
            if ws is not None and tls is not None:
                # not handed out: no close frame to a peer that never became a websocket
                try:
                    ws.shutdown()
                except Exception:
                    pass
            if tls is not None:
                try:
                    tls.close()
                except OSError:
                    pass

    # -- requests ------------------------------------------------------------

    def _cert_problem(self):
        """After a failed chain check: is it still our certificate? Then OpenSSL refused it
        as an anchor and the fingerprint check takes over. Otherwise the certificate
        changed."""
        try:
            seen = probe_certificate(self._host, self._port, timeout=CONNECT_TIMEOUT)['fingerprint']
        except IncusError as e:
            return e
        if hmac.compare_digest(seen, self.fingerprint):
            with self._lock:
                if self.pin_mode == 'anchor':
                    logger.warning('[INCUS] %s: OpenSSL refused the pinned certificate as a trust '
                                   'anchor, checking its fingerprint instead', self.base_url)
                    self._build('fingerprint')
            return None
        return IncusCertChanged(f'The Incus server certificate changed (pinned {self.fingerprint[:16]}..., '
                                f'now {seen[:16]}...)', self.fingerprint, seen)

    def _timeouts(self, timeout):
        t = self.timeout if timeout is None else timeout
        if isinstance(t, (int, float)):
            return (min(CONNECT_TIMEOUT, float(t)), float(t))
        return (float(t[0]), float(t[1]))

    def _params(self, params, project, all_projects, target, recursion):
        out = {}
        for k, v in (params or {}).items():
            if v is None:
                continue
            out[str(k)] = v
        if project is not None:
            out['project'] = check_project(project)
        elif 'project' in out:
            check_project(out['project'])
        if all_projects:
            out['all-projects'] = 'true'
        if target is not None:
            if not valid_member(target):
                raise IncusNameError('Invalid Incus cluster member name')
            out['target'] = target
        elif 'target' in out and not valid_member(out['target']):
            raise IncusNameError('Invalid Incus cluster member name')
        if recursion is not None:
            if recursion not in (0, 1, 2):
                raise IncusNameError('Invalid recursion')
            out['recursion'] = recursion
        return out

    def _send(self, method, url, kwargs):
        session = self._session
        if session is None:
            raise self._error('The Incus client is closed', code='INCUS_UNREACHABLE')
        return session.request(method, url, **kwargs)

    def request(self, method, path, *, body=None, data=None, params=None, project=None,
                all_projects=False, target=None, recursion=None, etag=None, headers=None,
                timeout=None, total=None, max_bytes=None, text=False):
        """One call. Returns an IncusResponse, or the text for text=True (the metrics).

        path: built with api_path()/instance_path() - it is checked again here
        etag: sent as If-Match (a 412 comes back as IncusError status 412)
        max_bytes: the body cap, BODY_CAP by default
        total: the whole exchange, the body read included, may take this long (TOTAL_TIMEOUT
               by default). Not for a body of a size of its own: upload() is
        """
        method = str(method).upper()
        total = TOTAL_TIMEOUT if total is None else total
        if not isinstance(path, str) or not _PATH_RE.match(path):
            raise IncusNameError('Invalid Incus API path')
        cap = BODY_CAP if max_bytes is None else int(max_bytes)
        hdrs = {'Accept': 'text/plain' if text else 'application/json'}
        if headers:
            hdrs.update(headers)
        if etag:
            hdrs['If-Match'] = str(etag)
        kwargs = {'params': self._params(params, project, all_projects, target, recursion),
                  'headers': hdrs, 'timeout': self._timeouts(timeout), 'stream': True,
                  'allow_redirects': False}
        if body is not None:
            kwargs['data'] = json.dumps(body).encode()
            hdrs['Content-Type'] = 'application/json'
        elif data is not None:
            kwargs['data'] = data
        url = self.base_url + path
        deadline = time.monotonic() + float(total)
        where = f'{method} {path}'
        # MK Dec 2026 - the read timeout is per socket read: a body that drips a few bytes at
        # a time never runs into it, and the check after each chunk comes only once a chunk is
        # whole. The whole exchange, connect and body read included, runs under a gevent
        # timer of the total (the app runs under gevent, a blocked read yields to the hub)
        if not _sockets_yield():
            # PEGAPROX_NO_GEVENT: no timer stops a blocked read. The body is read as it comes
            # and the clock looked at between two pieces (_read_capped), so a drip ends with
            # the piece past the deadline; the connect and the head have the socket timeouts
            return self._exchange(method, url, kwargs, cap, deadline, where, text)
        import gevent
        timer = gevent.Timeout(max(0.001, float(total)))
        timer.start()
        try:
            return self._exchange(method, url, kwargs, cap, deadline, where, text)
        except gevent.Timeout as t:
            if t is not timer:
                raise
            raise self._error(f'Incus answer to {where} took too long', code='INCUS_TIMEOUT') from None
        finally:
            timer.close()

    def _exchange(self, method, url, kwargs, cap, deadline, where, text):
        resp = self._open(method, url, kwargs, where)
        try:
            status = resp.status_code
            if 300 <= status < 400:
                raise self._error(f'Incus answered {where} with a redirect (HTTP {status}), which '
                                  f'PegaProx does not follow', status=status, code='INCUS_REDIRECT')
            raw = self._read_capped(resp, cap, deadline, where)
        finally:
            resp.close()
        if text:
            if status >= 400:
                self._raise_for(status, raw, where)
            return raw.decode('utf-8', errors='replace')
        return self._envelope(resp, status, raw, where)

    def _open(self, method, url, kwargs, where):
        """The response of one request with its head read, the body not yet (stream=True);
        a refused pin, TLS and the connection as IncusError."""
        resp = None
        for attempt in (1, 2):
            try:
                resp = self._send(method, url, kwargs)
                break
            except requests.exceptions.SSLError as e:
                if attempt == 1 and self.pin_mode == 'anchor' and _is_verify_failure(e):
                    problem = self._cert_problem()
                    if problem is None:
                        continue  # fingerprint mode now; nothing went out, so once more
                    raise problem from None
                if _is_fingerprint_mismatch(e):
                    problem = self._cert_problem()
                    raise (problem or self._error('The Incus server certificate changed',
                                                  code='INCUS_CERT_CHANGED')) from None
                raise self._error(f'TLS with Incus at {self.base_url} failed: {_plain_reason(e)}',
                                  code='INCUS_TLS') from None
            except (requests.exceptions.ConnectTimeout, requests.exceptions.ReadTimeout):
                raise self._error(f'Incus at {self.base_url} did not answer in time ({where})',
                                  code='INCUS_TIMEOUT') from None
            except requests.exceptions.ConnectionError as e:
                raise self._error(f'Could not reach Incus at {self.base_url}: {_plain_reason(e)}',
                                  code='INCUS_UNREACHABLE') from None
            except IncusError:
                raise
            except ValueError as e:
                raise IncusNameError(str(e)) from None
            except requests.exceptions.RequestException as e:
                raise self._error(f'Incus call failed: {_plain_reason(e)}',
                                  code='INCUS_UNREACHABLE') from None
        return resp

    def _read_capped(self, resp, cap, deadline, where):
        length = resp.headers.get('Content-Length')
        if length and length.isdigit() and int(length) > cap:
            raise self._error(f'Incus answer to {where} is too large ({int(length)} bytes, cap {cap})',
                              status=resp.status_code, code='INCUS_TOO_LARGE')
        chunks, got = [], 0
        try:
            for chunk in (resp.iter_content(65536) if _sockets_yield() else _as_it_comes(resp)):
                got += len(chunk)
                if got > cap:
                    raise self._error(f'Incus answer to {where} is larger than {cap} bytes',
                                      status=resp.status_code, code='INCUS_TOO_LARGE')
                chunks.append(chunk)
                if time.monotonic() > deadline:
                    raise self._error(f'Incus answer to {where} took too long', code='INCUS_TIMEOUT')
        except IncusError:
            raise
        except (requests.exceptions.ConnectionError, requests.exceptions.ChunkedEncodingError,
                urllib3.exceptions.HTTPError, OSError) as e:
            if 'timed out' in str(e).lower():
                raise self._error(f'Incus answer to {where} took too long', code='INCUS_TIMEOUT') from None
            raise self._error(f'The connection to Incus broke while reading {where}: {_plain_reason(e)}',
                              code='INCUS_UNREACHABLE') from None
        return b''.join(chunks)

    def _raise_for(self, status, raw, where):
        doc = _json_or_none(raw)
        if isinstance(doc, dict) and doc.get('type') == 'error':
            code = _int(doc.get('error_code')) or status
            raise self._error(str(doc.get('error') or f'HTTP {status}'), status=code)
        raise self._error(f'Incus answered {where} with HTTP {status}', status=status)

    def _envelope(self, resp, status, raw, where):
        doc = _json_or_none(raw)
        if status >= 400 or (isinstance(doc, dict) and doc.get('type') == 'error'):
            self._raise_for(status, raw, where)
        if not isinstance(doc, dict) or doc.get('type') not in ('sync', 'async'):
            raise self._error(f'Incus answered {where} with something that is not an API response',
                              status=status, code='INCUS_BAD_RESPONSE')
        hdrs = {k: v for k, v in resp.headers.items()}
        etag = resp.headers.get('ETag')
        if doc['type'] == 'sync':
            return IncusResponse('sync', status, _int(doc.get('status_code')) or OP_SUCCESS,
                                 doc.get('metadata'), etag, None, resp.headers.get('Location'), hdrs)
        meta = doc.get('metadata') if isinstance(doc.get('metadata'), dict) else {}
        op_id = meta.get('id') or str(doc.get('operation') or '').rsplit('/', 1)[-1]
        if not valid_operation_id(op_id):
            raise self._error(f'Incus answered {where} with an operation without a valid id',
                              status=status, code='INCUS_BAD_RESPONSE')
        self._remember_op_secrets(meta)
        return IncusResponse('async', status, _int(doc.get('status_code')) or 100, meta, etag,
                             op_id, resp.headers.get('Location'), hdrs)

    def _remember_op_secrets(self, op):
        # the websocket secrets of a console or exec operation (fds), and a token's secret.
        # A few hundred kept: a client lives as long as its manager, and the secret= of a
        # URL is scrubbed by its form anyway
        md = op.get('metadata') if isinstance(op, dict) else None
        if not isinstance(md, dict):
            return
        fds = md.get('fds')
        found = [v for v in fds.values() if isinstance(v, str)] if isinstance(fds, dict) else []
        if isinstance(md.get('secret'), str):
            found.append(md['secret'])
        kept = self._op_secrets
        for v in filter(None, found):
            # longer than any secret Incus makes: not one, and never kept
            if len(v) > OP_SECRET_LEN_MAX:
                continue
            if v not in kept:
                self._op_secrets_bytes += len(v)
            kept[v] = None
            kept.move_to_end(v)
        while kept and (len(kept) > OP_SECRETS_KEPT or self._op_secrets_bytes > OP_SECRETS_BYTES):
            old, _ = kept.popitem(last=False)
            self._op_secrets_bytes -= len(old)

    # -- verbs ---------------------------------------------------------------

    def get(self, path, **kw):
        """The metadata of a sync GET."""
        return self.request('GET', path, **kw).metadata

    def get_etag(self, path, **kw):
        """(metadata, etag) of a sync GET, for a PUT or PATCH with If-Match."""
        r = self.request('GET', path, **kw)
        return r.metadata, r.etag

    def post(self, path, body=None, **kw):
        return self.request('POST', path, body=body, **kw)

    def put(self, path, body=None, **kw):
        return self.request('PUT', path, body=body, **kw)

    def patch(self, path, body=None, **kw):
        return self.request('PATCH', path, body=body, **kw)

    def delete(self, path, **kw):
        return self.request('DELETE', path, **kw)

    def text(self, path, **kw):
        """A text answer (GET /1.0/metrics)."""
        return self.request('GET', path, text=True, **kw)

    def upload(self, path, stream, *, length, headers=None, project=None, target=None, idle=UPLOAD_IDLE,
               total=None):
        """POST `length` bytes of `stream` (anything with read(n)) to `path` as the body, in
        pieces of UPLOAD_PIECE, and the answer as an IncusResponse (the 202 of an ISO
        import). MK Dec 2026 - phase 2.

        Not through request(): its total of TOTAL_TIMEOUT would end any upload of some
        size, and the pool of its session sends a body with the connect timeout on the
        socket. Here the socket is our own: Content-Length, never chunked; `idle` seconds
        for one piece on the wire; `total` for the whole exchange, upload_total(length)
        when not given. Sent once, never again: a body read from the page cannot be read
        twice. A stream that ends before `length` is an error and the connection is cut,
        so Incus never takes a short body for the whole one."""
        if isinstance(length, bool) or not isinstance(length, int) or length < 0:
            raise IncusNameError('Invalid upload length')
        if not isinstance(path, str) or not _PATH_RE.match(path):
            raise IncusNameError('Invalid Incus API path')
        if not callable(getattr(stream, 'read', None)):
            raise IncusNameError('Invalid upload stream')
        hdrs = {'Content-Type': 'application/octet-stream'}
        for k, v in (headers or {}).items():
            if not _HEADER_RE.match(str(k)) or str(k).lower() in ('content-length', 'transfer-encoding',
                                                                    'host', 'connection', 'expect'):
                raise IncusNameError('Invalid upload header')
            v = str(v)
            if any(c in v for c in '\r\n\x00') or len(v) > 1024:
                raise IncusNameError('Invalid upload header')
            hdrs[str(k)] = v
        from urllib.parse import urlencode
        qs = urlencode(self._params(None, project, False, target, None))
        target_url = path + ('?' + qs if qs else '')
        url = self.base_url + target_url
        try:
            idle = max(1.0, float(idle))
        except (TypeError, ValueError):
            idle = UPLOAD_IDLE
        total = upload_total(length) if total is None else max(1.0, min(float(total), UPLOAD_TOTAL_MAX))
        where = f'POST {path}'
        # the HA and federation guards of the session ask before a write goes out, and again
        # once its connection is up: the same for this socket
        ha_transport.guard_request('POST', url, cluster_id=self.cluster_id)
        deadline = time.monotonic() + total
        timer = None
        if _sockets_yield():
            import gevent
            timer = gevent.Timeout(total)
            timer.start()
        tls = None
        try:
            tls = self.open_tls_socket(timeout=CONNECT_TIMEOUT)
            ha_transport.guard_request('POST', url, cluster_id=self.cluster_id, again=True)
            tls.settimeout(idle)
            head = [f'POST {target_url} HTTP/1.1', f'Host: {url_host(self._host)}:{self._port}',
                    'User-Agent: PegaProx', 'Accept: application/json', f'Content-Length: {length}',
                    'Connection: close']
            head += [f'{k}: {v}' for k, v in hdrs.items()]
            sent_error = None
            try:
                tls.sendall(('\r\n'.join(head) + '\r\n\r\n').encode('latin-1'))
                sent = 0
                while sent < length:
                    piece = stream.read(min(UPLOAD_PIECE, length - sent))
                    if not piece:
                        raise self._error(f'The upload to {where} ended after {sent} of {length} bytes',
                                          code='INCUS_UPLOAD_SHORT')
                    if isinstance(piece, str):
                        piece = piece.encode('utf-8')
                    if sent + len(piece) > length:
                        piece = piece[:length - sent]
                    tls.sendall(piece)
                    sent += len(piece)
                    if time.monotonic() > deadline:
                        raise self._error(f'The upload to {where} took too long', code='INCUS_TIMEOUT')
            except (OSError, ssl.SSLError) as e:
                # Incus may answer and close before it read the body (a name it refuses):
                # what it said is worth more than the broken pipe
                sent_error = e
            if sent_error is not None and not isinstance(sent_error, socket.timeout):
                tls.settimeout(min(idle, 5.0))
            elif sent_error is not None:
                raise self._error(f'Incus took no more of the upload to {where} for {idle:.0f} s',
                                  code='INCUS_TIMEOUT')
            try:
                status, resp_headers, raw = self._read_upload_answer(tls, where, deadline)
            except IncusError:
                if sent_error is not None:
                    raise self._error(f'The connection to Incus broke during the upload to {where}: '
                                      f'{_plain_reason(sent_error)}', code='INCUS_UNREACHABLE') from None
                raise
            if 300 <= status < 400:
                raise self._error(f'Incus answered {where} with a redirect (HTTP {status}), which '
                                  f'PegaProx does not follow', status=status, code='INCUS_REDIRECT')
            return self._envelope(_Answer(resp_headers), status, raw, where)
        except IncusError:
            raise
        except BaseException as e:
            if timer is not None and e is timer:
                raise self._error(f'The upload to {where} took too long', code='INCUS_TIMEOUT') from None
            raise
        finally:
            if timer is not None:
                timer.close()
            if tls is not None:
                try:
                    tls.close()
                except OSError:
                    pass

    def _read_upload_answer(self, tls, where, deadline):
        """(status, headers, body) of the answer on the socket of an upload, the body capped."""
        import http.client
        resp = http.client.HTTPResponse(tls, method='POST')
        try:
            resp.begin()
            length = resp.getheader('Content-Length')
            if length and length.isdigit() and int(length) > BODY_CAP:
                raise self._error(f'Incus answer to {where} is too large', status=resp.status,
                                  code='INCUS_TOO_LARGE')
            chunks, got = [], 0
            while True:
                piece = resp.read1(65536) if hasattr(resp, 'read1') else resp.read(65536)
                if not piece:
                    break
                got += len(piece)
                if got > BODY_CAP:
                    raise self._error(f'Incus answer to {where} is larger than {BODY_CAP} bytes',
                                      status=resp.status, code='INCUS_TOO_LARGE')
                chunks.append(piece)
                if time.monotonic() > deadline:
                    raise self._error(f'Incus answer to {where} took too long', code='INCUS_TIMEOUT')
            return resp.status, resp.headers, b''.join(chunks)
        except IncusError:
            raise
        except socket.timeout:
            raise self._error(f'Incus did not answer {where} in time', code='INCUS_TIMEOUT') from None
        except (http.client.HTTPException, OSError, ValueError) as e:
            raise self._error(f'The connection to Incus broke while reading the answer to {where}: '
                              f'{_plain_reason(e)}', code='INCUS_UNREACHABLE') from None
        finally:
            resp.close()

    def stream(self, path, *, project=None, target=None, idle=None, total=None, limit=None):
        """GET `path` for a body of a size of its own (the tarball of a backup export) and
        hand it out as it comes: an IncusStream, the head read, the body not. MK Dec 2026 -
        phase 3a.

        Not through request(), which reads a body whole and caps it at BODY_CAP. Here no
        piece is kept: `idle` seconds for one read of the socket (STREAM_IDLE), `total` for
        the whole exchange from now (upload_total() of the length Incus says,
        UPLOAD_TOTAL_MAX without one), and a body that ends before its Content-Length is an
        error, never the whole of it. The bytes go as Incus sent them (Accept-Encoding
        identity). An answer of 400 and up raises its Incus error, read capped as any other.
        `limit`: the bytes taken of a body Incus says no length of (INCUS_TOO_LARGE past it, and
        its total is that of `limit`); a body with a Content-Length is never taken past that."""
        if not isinstance(path, str) or not _PATH_RE.match(path):
            raise IncusNameError('Invalid Incus API path')
        try:
            idle = max(0.1, float(STREAM_IDLE if idle is None else idle))
        except (TypeError, ValueError):
            idle = STREAM_IDLE
        began = time.monotonic()
        head_deadline = began + CONNECT_TIMEOUT + idle
        if total is not None:
            # MK Dec 2026 - a total asked for bounds the head as well
            head_deadline = min(head_deadline, began + max(0.1, float(total)))
        kwargs = {'params': self._params(None, project, False, target, None),
                  'headers': {'Accept': 'application/octet-stream', 'Accept-Encoding': 'identity'},
                  'timeout': (CONNECT_TIMEOUT, idle), 'stream': True, 'allow_redirects': False}
        url = self.base_url + path
        where = f'GET {path}'
        timer = None
        if _sockets_yield():
            # connect, TLS and the head: one deadline, as a request has its total, timed from
            # now and not from when the loop last read its clock
            import gevent
            from pegaprox.utils.concurrent import clock_now
            clock_now()
            timer = gevent.Timeout(head_deadline - began)
            timer.start()
        resp = None
        try:
            resp = self._open('GET', url, kwargs, where)
            status = resp.status_code
            if 300 <= status < 400:
                raise self._error(f'Incus answered {where} with a redirect (HTTP {status}), which '
                                  f'PegaProx does not follow', status=status, code='INCUS_REDIRECT')
            if status >= 400:
                self._raise_for(status, self._read_capped(resp, BODY_CAP, head_deadline, where), where)
            length = resp.headers.get('Content-Length')
            length = int(length) if length and length.isdigit() else None
            if total is None:
                total = upload_total(length or limit) if (length or limit) else UPLOAD_TOTAL_MAX
            out = IncusStream(self, resp, where, began + max(0.1, float(total)), length, limit)
            resp = None
            return out
        except BaseException as e:
            if timer is not None and e is timer:
                raise self._error(f'Incus did not answer {where} in time', code='INCUS_TIMEOUT') from None
            raise
        finally:
            if timer is not None:
                timer.close()
            if resp is not None:
                resp.close()

    def server(self, **kw):
        """GET /1.0: auth ('trusted' or 'untrusted'), api_extensions, environment."""
        info = self.get(API, **kw)
        if not isinstance(info, dict):
            raise self._error('Incus answered GET /1.0 without server info', code='INCUS_BAD_RESPONSE')
        return info

    def operation(self, op):
        """The current state of an operation, without waiting."""
        return self.get(operation_path(_op_id(op)))

    def cancel(self, op):
        """DELETE /1.0/operations/<id>. Incus refuses it for an operation that may not be
        cancelled (may_cancel false)."""
        return self.request('DELETE', operation_path(_op_id(op)))

    def wait(self, op, timeout=60.0, check=True):
        """Wait for an operation to end, at most `timeout` seconds, asking /wait for at most
        WAIT_STEP seconds per round. Returns the final operation object.

        check=True raises IncusError INCUS_OP_FAILED or INCUS_OP_CANCELLED for an operation
        that did not succeed. Still running at the deadline: INCUS_OP_TIMEOUT (the operation
        goes on in Incus)."""
        op_id = _op_id(op)
        timeout = max(0.0, min(float(timeout), WAIT_MAX))
        deadline = time.monotonic() + timeout
        path = operation_path(op_id, 'wait')
        cur = op.metadata if isinstance(op, IncusResponse) else (op if isinstance(op, dict) else None)
        while True:
            if isinstance(cur, dict) and _int(cur.get('status_code')) >= OP_SUCCESS:
                break
            left = deadline - time.monotonic()
            if left <= 0:
                raise self._error(f'Incus operation {op_id} still runs after {timeout:.0f} s',
                                  code='INCUS_OP_TIMEOUT', operation=op_id)
            step = max(1, min(WAIT_STEP, int(left + 0.999)))
            cur = self.get(path, params={'timeout': step},
                           timeout=(self._timeouts(None)[0], step + 10.0), total=step + 30.0)
            if not isinstance(cur, dict):
                raise self._error(f'Incus answered the wait for {op_id} without an operation',
                                  code='INCUS_BAD_RESPONSE', operation=op_id)
        code = _int(cur.get('status_code'))
        if check and code == OP_CANCELLED:
            raise self._error(cur.get('err') or 'The Incus operation was cancelled', status=code,
                              code='INCUS_OP_CANCELLED', operation=op_id)
        if check and code != OP_SUCCESS:
            raise self._error(cur.get('err') or f'The Incus operation failed ({cur.get("status")})',
                              status=code, code='INCUS_OP_FAILED', operation=op_id)
        return cur


class _Answer:
    """The headers of an answer read off a socket of our own, as _envelope reads them."""

    def __init__(self, headers):
        self.headers = headers


class IncusStream:
    """The body of IncusClient.stream as it comes: iterate it once for its pieces (bytes,
    each at most one read of the socket, STREAM_PIECE). status, headers and length
    (Content-Length, None without one) are those of the answer; got counts what came.

    A piece raises IncusError when the body breaks off or ends short of its length
    (INCUS_STREAM_SHORT), when the socket was quiet for `idle` or the total ran out, also
    while the piece was read (INCUS_TIMEOUT), and when more came than its length, or than
    `limit` without one (INCUS_TOO_LARGE). Nothing is kept. close() ends it at any point and lets the connection
    go: the rest is not read, a 32 GB tarball is not drained to reuse a socket. MK Dec 2026"""

    def __init__(self, client, resp, where, deadline, length, limit=None):
        self._client, self._resp, self._where = client, resp, where
        self._deadline = deadline
        self._cap = length if length is not None else limit
        self.status = resp.status_code
        self.headers = {k: v for k, v in resp.headers.items()}
        self.length = length
        self.got = 0
        self.closed = False

    def __iter__(self):
        return self

    def __next__(self):
        if self.closed:
            raise StopIteration
        if time.monotonic() > self._deadline:
            self.close()
            raise self._client._error(f'The body of {self._where} took too long ({self.got} bytes came)',
                                      code='INCUS_TIMEOUT')
        timer = None
        if _sockets_yield():
            # MK Dec 2026 - a read waits up to `idle`: what is left of the total cuts it, under gevent
            import gevent
            from pegaprox.utils.concurrent import clock_now
            clock_now()
            timer = gevent.Timeout(max(0.01, self._deadline - time.monotonic()))
            timer.start()
        try:
            piece = self._resp.raw.read1(STREAM_PIECE, decode_content=False)
        except BaseException as e:
            if timer is not None and e is timer:
                self.close()
                raise self._client._error(f'The body of {self._where} took too long ({self.got} bytes came)',
                                          code='INCUS_TIMEOUT') from None
            if not isinstance(e, Exception):
                raise
            self.close()
            if 'timed out' in str(e).lower() or isinstance(e, (socket.timeout, urllib3.exceptions.ReadTimeoutError)):
                raise self._client._error(f'Incus sent nothing of {self._where} for a while ({self.got} bytes '
                                          f'came)', code='INCUS_TIMEOUT') from None
            # urllib3 tells a body that ends short of its Content-Length this way too
            raise self._client._error(f'The connection to Incus broke while reading {self._where} after '
                                      f'{self.got} bytes: {_plain_reason(e)}',
                                      code='INCUS_STREAM_SHORT' if self.length else 'INCUS_UNREACHABLE') from None
        finally:
            if timer is not None:
                timer.close()
        if not piece:
            self.close()
            if self.length is not None and self.got < self.length:
                raise self._client._error(f'The body of {self._where} ended after {self.got} of {self.length} bytes',
                                          code='INCUS_STREAM_SHORT')
            raise StopIteration
        self.got += len(piece)
        if self._cap is not None and self.got > self._cap:
            self.close()
            raise self._client._error(f'Incus sent more of {self._where} than {self._cap} bytes', code='INCUS_TOO_LARGE')
        if time.monotonic() > self._deadline:
            # MK Dec 2026 - read past the total (a read waits up to `idle`): not handed on
            self.close()
            raise self._client._error(f'The body of {self._where} took too long ({self.got} bytes came)',
                                      code='INCUS_TIMEOUT')
        return piece

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            self._resp.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class _RefuseAdapter(HTTPAdapter):
    def send(self, request, **kwargs):
        raise IncusError('Incus is only spoken to over https', code='INCUS_TLS')


def _op_id(op):
    if isinstance(op, IncusResponse):
        op = op.operation
    elif isinstance(op, dict):
        op = op.get('id')
    op = str(op or '')
    if op.startswith(API + '/operations/'):
        op = op.rsplit('/', 1)[-1]
    if not valid_operation_id(op):
        raise IncusNameError('Invalid Incus operation id')
    return op


def _ws_answer(ws):
    """The HTTP status of the upgrade answer websocket-client read, 0 when it read none."""
    got = getattr(ws, 'handshake_response', None)
    try:
        return int(getattr(got, 'status', 0) or 0)
    except (TypeError, ValueError):
        return 0


def _json_or_none(raw):
    try:
        return json.loads(raw.decode('utf-8')) if raw else None
    except (ValueError, UnicodeDecodeError):
        return None


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0
