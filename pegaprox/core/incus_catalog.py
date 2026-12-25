# -*- coding: utf-8 -*-
"""
Incus image catalogue - Layer 5
What the image remotes of the Incus clusters offer, as PegaProx reads it itself, and the
pull of one of those images into a cluster.

MK Dec 2026 - Incus support, phase 2 (#542). Mixed into IncusManager.

The remotes are a server setting (incus_image_remotes, a list of {name, url, allow_private}),
https only and set by an administrator whom no tenant or cluster list limits
(api/incus_catalog_api.py). No caller ever names a URL of its own.

The catalogue of a remote is its simplestreams tree, as the Incus client reads it
(lxc/incus shared/simplestreams): streams/v1/index.json names the products files of the
datatype image-downloads, each of them lists products with their versions and files. The
Incus client checks no signature on these files: it relies on TLS, and on the sha256 of
every file, which the Incus server checks when it downloads the image. PegaProx does the
same and invents no GPG step. What is kept of a product: its aliases, os, release, variant,
arch, the newest version, and per type (container, virtual-machine) the size.

The fetch is bounded everywhere: https with the system CA store and the host name checked,
no proxy of the environment, no redirect to another host, a connect, read and total
deadline, a cap on each file read as it streams in. Before a connection the host is
resolved and refused when any address is loopback, private, link-local or otherwise not
public, unless the admin marked the remote allow_private (a mirror on the LAN); link-local
and metadata addresses stay refused even then. The address the socket connected to is
checked again, so a DNS answer that changed in between gets nowhere.

A catalogue is kept per remote for CACHE_TTL. A refresh that fails keeps the last good one
and says so (stale, its age and why); a remote that was never read is an unread answer, not
an empty list. One fetch per remote at a time, the others wait for it.

The pull goes through the Incus server, never through PegaProx: POST /1.0/images with a
source of type image, mode pull, protocol simplestreams and the configured URL, as an
operation that is followed as a task. One pull per alias at a time. A guest is then created
from the local image (core/incus_lifecycle.py).

MK Dec 2026 - phase 3b: the pull goes into the project the create of the guest takes, and
only into one that create could use (core/incus_projects.py project_for); one pull per
alias and project at a time.
"""

import ipaddress
import json
import logging
import re
import socket
import ssl
import threading
import time
from collections import OrderedDict
from urllib.parse import urljoin, urlsplit

import requests
import urllib3
from requests.adapters import HTTPAdapter

from pegaprox.core.incus_client import (
    IncusError, _as_it_comes, _sockets_yield, api_path, bare_host, parse_address, scrub, url_host, valid_member,
)
from pegaprox.core.incus_policy import Refusal, caller_refusal

logger = logging.getLogger(__name__)

REMOTES_SETTING = 'incus_image_remotes'
DEFAULT_REMOTES = ({'name': 'images', 'url': 'https://images.linuxcontainers.org', 'allow_private': False},)
REMOTES_MAX = 16
URL_MAX = 256

IMAGE_TYPES = ('container', 'virtual-machine')

# the fetch
CA_FILE = None                  # None: the system CA store; the tests point it at their own CA
CONNECT_TIMEOUT = 5.0
READ_TIMEOUT = 15.0
INDEX_TOTAL = 20.0
PRODUCTS_TOTAL = 90.0
FETCH_TOTAL = 120.0             # the index and every products file of one read together
INDEX_CAP = 1 << 20
PRODUCTS_CAP = 64 << 20
REDIRECTS_MAX = 3
PRODUCT_FILES_MAX = 4           # products files of one index that are read

# what is kept
CACHE_TTL = 6 * 3600.0
RETRY_AFTER_FAILURE = 60.0      # a refresh that failed is not tried again before this
PRODUCTS_MAX = 10000            # products taken from a remote
ALIASES_MAX = 16
ROWS_OUT_MAX = 2000             # rows one answer of the catalogue carries
QUERY_MAX = 64

# the pulls
PULLS_MAX = 16                  # pulls of one cluster in flight
PULL_LOST_HOLD = 300.0          # a POST that got no answer holds its alias this long
PULLS_KEPT = 50
PULL_KEPT_S = 3600.0
PULL_ACTION = 'image_download'

_REMOTE_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}\Z')
_URL_PATH_RE = re.compile(r'^(?:/[A-Za-z0-9._~-]+)*/?\Z')
# an image alias of a remote: what incus_client.valid_alias takes, checked here on our own,
# for the aliases a remote lists as well
_ALIAS_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}\Z')
_PRODUCTS_PATH_RE = re.compile(r'^streams/v1/[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.json\Z')
# a version is named by its date first (shared/simplestreams/products.go: name[0:8] is the date)
_SERIAL_RE = re.compile(r'^\d{8}[0-9A-Za-z_:.-]{0,23}\Z')
_FINGERPRINT_RE = re.compile(r'^[0-9a-f]{64}\Z')
_TEXT_RE = re.compile(r'[^\x20-\x7e]')

# shared/osarch/architectures.go: the Incus name of an architecture and what else it is called,
# and the ones a container of another architecture may run on (personalities)
_ARCH_ALIASES = {
    'i686': ('i386', 'i586', '386', 'x86', 'generic_32'),
    'x86_64': ('amd64', 'generic_64', 'x86_64_v1', 'x86_64_v2', 'x86_64_v3', 'x86_64_v4'),
    'armv6l': ('armel', 'arm'),
    'armv7l': ('armhf', 'armhfp', 'armv7a_hardfp', 'armv7', 'armv7a_vfpv3_hardfp'),
    'armv8l': (),
    'aarch64': ('arm64', 'arm64_generic'),
    'ppc': ('powerpc',),
    'ppc64': ('powerpc64',),
    'ppc64le': ('ppc64el',),
    's390x': (),
    'mips': ('mipsel', 'mipsle'),
    'mips64': ('mips64el', 'mips64le'),
    'riscv32': (),
    'riscv64': (),
    'loongarch64': ('loong64',),
}
_ARCH = {a: name for name, aliases in _ARCH_ALIASES.items() for a in (name,) + aliases}
_PERSONALITIES = {'x86_64': ('i686',), 'armv7l': ('armv6l',), 'armv8l': ('armv6l', 'armv7l'),
                  'aarch64': ('armv6l', 'armv7l', 'armv8l'), 'ppc64': ('ppc',), 'mips64': ('mips',)}

# the files of a version (shared/simplestreams/products.go ToAPI): the metadata, and the root
# of a container or a VM, in the order upstream prefers them
_META = 'incus.tar.xz'
_COMBINED = 'incus_combined.tar.gz'
_ROOTS = {'container': ('squashfs', 'root.tar.xz'), 'virtual-machine': ('disk-kvm.img', 'uefi1.img', 'disk1.img')}
_IMAGE_FILES = (_META, _COMBINED) + _ROOTS['container'] + _ROOTS['virtual-machine']

_clock = time.monotonic
_wall = time.time


def arch_name(arch):
    """The Incus name of an architecture (x86_64 for amd64), None for one Incus does not know."""
    return _ARCH.get(arch) if isinstance(arch, str) else None


class CatalogRefused(Exception):
    """A query of the catalogue that is answered with a 4xx: an unknown remote, a bad type."""

    def __init__(self, message, code, http=400):
        self.message, self.code, self.http = message, code, http
        super().__init__(message)


class CatalogUnread(Exception):
    """The catalogue of a remote was never read; `reason` says why."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


class _FetchFailed(Exception):
    pass


# ---------------------------------------------------------------------------
# the remotes
# ---------------------------------------------------------------------------

def clean_remote_url(url):
    """(the URL as stored, None) for an https base URL of a simplestreams server, else
    (None, why). No user, query or fragment, a path of plain segments only."""
    if not isinstance(url, str):
        return None, 'The URL is text'
    url = url.strip()
    if not url or len(url) > URL_MAX:
        return None, f'The URL is 1 to {URL_MAX} characters long'
    if any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7f for c in url) or '\\' in url:
        return None, 'The URL holds spaces or control characters'
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None, 'The URL cannot be read'
    if parts.scheme.lower() != 'https':
        return None, 'Image remotes are read over https only'
    if '@' in parts.netloc or parts.query or parts.fragment or url.endswith(('?', '#')):
        return None, 'The URL may not carry a user, a query or a fragment'
    host = parts.hostname or ''
    if parse_address(host if ':' not in host else f'[{host}]') is None:
        return None, 'The URL names no valid host'
    path = parts.path or ''
    if not _URL_PATH_RE.match(path) or any(seg in ('.', '..') for seg in path.split('/')):
        return None, 'The path of the URL may hold plain segments only'
    out = f'https://{url_host(host.lower())}' + (f':{port}' if port and port != 443 else '') + path.rstrip('/')
    return out, None


def clean_remotes(value):
    """(the list as stored, None) for what an admin saves as the image remotes, else
    (None, {'error', 'field'?}). Names are unique, at most REMOTES_MAX entries, allow_private
    is a true or false."""
    if not isinstance(value, list):
        return None, {'error': 'remotes is a list'}
    if len(value) > REMOTES_MAX:
        return None, {'error': f'At most {REMOTES_MAX} image remotes'}
    out, names = [], set()
    for i, item in enumerate(value):
        if not isinstance(item, dict):
            return None, {'error': f'Remote {i + 1} is no object', 'index': i}
        unknown = set(item) - {'name', 'url', 'allow_private'}
        if unknown:
            return None, {'error': f'Remote {i + 1} has fields that are not known: {", ".join(sorted(unknown))}',
                          'index': i}
        name = item.get('name')
        if not isinstance(name, str) or not _REMOTE_NAME_RE.match(name):
            return None, {'error': f'Remote {i + 1}: a name of 1 to 32 letters, digits, ".", "_" or "-"',
                          'index': i, 'field': 'name'}
        if name.lower() in names:
            return None, {'error': f'The name {name} is there twice', 'index': i, 'field': 'name'}
        names.add(name.lower())
        url, why = clean_remote_url(item.get('url'))
        if url is None:
            return None, {'error': f'Remote {name}: {why}', 'index': i, 'field': 'url'}
        private = item.get('allow_private', False)
        if not isinstance(private, bool):
            return None, {'error': f'Remote {name}: allow_private is true or false', 'index': i,
                          'field': 'allow_private'}
        out.append({'name': name, 'url': url, 'allow_private': private})
    return out, None


def image_remotes(settings=None):
    """The image remotes as stored, DEFAULT_REMOTES while none were saved. A stored value
    that does not read as remotes is no remote at all (and logged), never the default."""
    if settings is None:
        from pegaprox.api.helpers import load_server_settings
        settings = load_server_settings()
    if not isinstance(settings, dict) or REMOTES_SETTING not in settings:
        return [dict(r) for r in DEFAULT_REMOTES]
    got, problem = clean_remotes(settings.get(REMOTES_SETTING))
    if problem:
        logger.warning(f"[INCUS] The stored image remotes do not read: {problem['error']}")
        return []
    return got


def _remote_named(remotes, name):
    if name is None:
        return remotes[0] if remotes else None
    if not isinstance(name, str):
        return None
    return next((r for r in remotes if r['name'] == name), None)


# ---------------------------------------------------------------------------
# addresses
# ---------------------------------------------------------------------------

def address_refusal(address, allow_private=False, lan_only=False):
    """Why the catalogue is not read from `address` (an IP as text), '' when it may be.
    Link-local and metadata addresses are always refused, anything not public unless the
    remote is allow_private. lan_only (air-gap mode): a public address is refused as well,
    the mark allow_private says a mirror on the LAN, and in air-gap mode it has to be one."""
    from pegaprox.utils import url_security as us
    try:
        ip = ipaddress.ip_address(str(address).split('%', 1)[0])
    except ValueError:
        return f'{address} is no IP address'
    inner = [ip, us._embedded_ipv4(ip)]
    if us._in_nat64_local_use(ip):
        inner += us._nat64_local_use_readings(ip)
    for a in inner:
        if a is None:
            continue
        if a.is_link_local or str(a) in us._METADATA_HOSTS or a.is_multicast or a.is_unspecified:
            return f'{ip} is a link-local, metadata or multicast address'
    if not allow_private and us._is_private_or_special(ip):
        return f'{ip} is a loopback, private or reserved address (the remote is not marked allow_private)'
    if lan_only and not us._is_private_or_special(ip):
        return f'{ip} is a public address: in air-gap mode a remote is read on the LAN only'
    return ''


def _resolve(host, port):
    """Every address `host` resolves to, as text."""
    out = []
    for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        addr = str(info[4][0]).split('%', 1)[0]
        if addr not in out:
            out.append(addr)
    return out


def host_refusal(host, port, allow_private=False, lan_only=False):
    """Why `host` is not dialled, '' when every address it resolves to may be."""
    host = bare_host(host)
    try:
        addrs = [host] if _is_ip(host) else _resolve(host, port)
    except (OSError, UnicodeError):
        return f'{host} does not resolve'
    if not addrs:
        return f'{host} resolves to no address'
    for a in addrs:
        why = address_refusal(a, allow_private, lan_only)
        if why:
            return f'{host}: {why}'
    return ''


def _public_from_here(url):
    """Why an Incus member is not sent to `url` in air-gap mode: an address its host resolves
    to from here is public. A name this host cannot resolve is left to the members, which
    pull with their own resolver (a LAN mirror known to their DNS only)."""
    _, host, port = _origin(url)
    host = bare_host(host)
    try:
        addrs = [host] if _is_ip(host) else _resolve(host, port)
    except (OSError, UnicodeError):
        return ''
    for a in addrs:
        why = address_refusal(a, True, lan_only=True)
        if why:
            return f'{host}: {why}'
    return ''


def _is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# the fetch
# ---------------------------------------------------------------------------

class _CheckedConnection(urllib3.connection.HTTPSConnection):
    """A connection that refuses the address it reached before a byte of TLS goes out."""
    _pp_allow_private = False
    _pp_lan_only = False
    _pp_refused = None

    def _new_conn(self):
        sock = super()._new_conn()
        try:
            peer = sock.getpeername()[0]
        except OSError:
            sock.close()
            raise
        why = address_refusal(peer, self._pp_allow_private, self._pp_lan_only)
        if why:
            sock.close()
            self._pp_refused.append(why)
            raise urllib3.exceptions.NewConnectionError(self, f'Refused: {why}')
        return sock


class _CatalogAdapter(HTTPAdapter):
    """Our SSLContext (the system store, the host name checked) and our connection class on
    every pool; what requests would do with `verify` (its own CA bundle) never reaches it."""

    def __init__(self, ctx, pool_cls, **kwargs):
        self._ctx, self._pool_cls = ctx, pool_cls
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs['ssl_context'] = self._ctx
        super().init_poolmanager(connections, maxsize, block, **pool_kwargs)
        self.poolmanager.pool_classes_by_scheme = {'https': self._pool_cls}

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        raise _FetchFailed('The image catalogue is not read through a proxy')

    def build_connection_pool_key_attributes(self, request, verify, cert=None):
        host_params, _ = super().build_connection_pool_key_attributes(request, True, None)
        return host_params, {'cert_reqs': 'CERT_REQUIRED'}

    def cert_verify(self, conn, url, verify, cert):
        conn.cert_reqs = 'CERT_REQUIRED'
        conn.ca_certs = None
        conn.ca_cert_dir = None
        conn.cert_file = None
        conn.key_file = None


class _RefusePlain(HTTPAdapter):
    def send(self, request, **kwargs):
        raise _FetchFailed('Image remotes are read over https only')


def _tls_context():
    ctx = ssl.create_default_context(cafile=CA_FILE) if CA_FILE else ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _session(allow_private, lan_only=False):
    refused = []
    conn_cls = type('_CatalogConnection', (_CheckedConnection,),
                    {'_pp_allow_private': bool(allow_private), '_pp_lan_only': bool(lan_only),
                     '_pp_refused': refused})
    pool_cls = type('_CatalogPool', (urllib3.HTTPSConnectionPool,), {'ConnectionCls': conn_cls})
    s = requests.Session()
    s.trust_env = False
    s.mount('https://', _CatalogAdapter(_tls_context(), pool_cls, max_retries=0))
    s.mount('http://', _RefusePlain())
    s.headers['User-Agent'] = 'PegaProx'
    s._pp_lan_only = bool(lan_only)
    return s, refused


def _origin(url):
    p = urlsplit(url)
    return p.scheme.lower(), (p.hostname or '').lower(), p.port or 443


def _get(session, refused, url, cap, total, allow_private):
    """The body of a GET of `url`, at most `cap` bytes, the whole exchange (redirects to the
    same origin included) within `total` seconds."""
    if not _sockets_yield():
        # PEGAPROX_NO_GEVENT: no timer stops a blocked read. Each hop gets the socket timeouts
        # of what is left, and the body is read as it comes (_read_capped): a drip ends with
        # the piece past the deadline
        return _get_in_time(session, refused, url, cap, _clock() + total, allow_private)
    import gevent
    timer = gevent.Timeout(max(0.001, float(total)))
    timer.start()
    try:
        return _get_in_time(session, refused, url, cap, _clock() + total, allow_private)
    except gevent.Timeout as t:
        if t is not timer:
            raise
        raise _FetchFailed(f'{_where(url)} took longer than {total:.0f} s') from None
    finally:
        timer.close()


def _get_in_time(session, refused, url, cap, deadline, allow_private):
    origin = _origin(url)
    for _hop in range(REDIRECTS_MAX + 1):
        _, host, port = _origin(url)
        why = host_refusal(host, port, allow_private, getattr(session, '_pp_lan_only', False))
        if why:
            raise _FetchFailed(f'Not read from {why}')
        left = deadline - _clock()
        if left <= 0:
            raise _FetchFailed(f'{_where(url)} took too long')
        try:
            resp = session.get(url, stream=True, allow_redirects=False,
                               timeout=(min(CONNECT_TIMEOUT, left), min(READ_TIMEOUT, left)),
                               headers={'Accept': 'application/json'})
        except _FetchFailed:
            raise
        except requests.exceptions.SSLError as e:
            raise _FetchFailed(f'TLS with {_where(url)} failed: {_reason(e)}') from None
        except (requests.exceptions.ConnectTimeout, requests.exceptions.ReadTimeout):
            raise _FetchFailed(f'{_where(url)} did not answer in time') from None
        except requests.exceptions.RequestException as e:
            if refused:
                raise _FetchFailed(f'Not read from {host}: {refused[-1]}') from None
            raise _FetchFailed(f'Could not reach {_where(url)}: {_reason(e)}') from None
        try:
            status = resp.status_code
            if 300 <= status < 400:
                nxt = urljoin(url, resp.headers.get('Location') or '')
                if _origin(nxt) != origin:
                    raise _FetchFailed(f'{_where(url)} redirects to another host ({_where(nxt)}), '
                                       'which is not followed')
                url = nxt
                continue
            if status != 200:
                raise _FetchFailed(f'{_where(url)} answered HTTP {status}')
            return _read_capped(resp, cap, deadline, url)
        finally:
            resp.close()
    raise _FetchFailed(f'{_where(url)} redirects more than {REDIRECTS_MAX} times')


def _read_capped(resp, cap, deadline, url):
    length = resp.headers.get('Content-Length')
    if length and length.isdigit() and int(length) > cap:
        raise _FetchFailed(f'{_where(url)} is larger than {cap} bytes')
    chunks, got = [], 0
    try:
        for chunk in (resp.iter_content(65536) if _sockets_yield() else _as_it_comes(resp)):
            got += len(chunk)
            if got > cap:
                raise _FetchFailed(f'{_where(url)} is larger than {cap} bytes')
            chunks.append(chunk)
            if _clock() > deadline:
                raise _FetchFailed(f'{_where(url)} took too long')
    except _FetchFailed:
        raise
    except (requests.exceptions.RequestException, urllib3.exceptions.HTTPError, OSError) as e:
        raise _FetchFailed(f'The connection to {_where(url)} broke: {_reason(e)}') from None
    return b''.join(chunks)


def _where(url):
    p = urlsplit(url)
    return f'{p.hostname or "?"}{p.path or "/"}'


def _reason(e):
    text = str(e)
    m = re.search(r'\[SSL: ([A-Z_]+)\][^)\'"]*', text)
    if m:
        return m.group(0).strip()
    for cause in (getattr(e, 'args', None) or ())[:1]:
        inner = getattr(cause, 'reason', None)
        if inner is not None:
            return scrub(str(inner))[:200]
    return scrub(text)[:200]


def _json(raw, what):
    try:
        doc = json.loads(raw.decode('utf-8'))
    except (ValueError, UnicodeDecodeError):
        raise _FetchFailed(f'{what} is no JSON') from None
    if not isinstance(doc, dict):
        raise _FetchFailed(f'{what} is no JSON object')
    return doc


def fetch_catalogue(remote, lan_only=False):
    """The rows of a remote's catalogue, read now; lan_only (air-gap mode) from a LAN address
    only. Raises _FetchFailed."""
    base = remote['url'].rstrip('/')
    private = remote.get('allow_private') is True
    session, refused = _session(private, lan_only)
    deadline = _clock() + FETCH_TOTAL

    def within(total):
        left = deadline - _clock()
        if left <= 0:
            raise _FetchFailed(f'The catalogue took longer than {FETCH_TOTAL:.0f} s')
        return min(total, left)
    try:
        index = _json(_get(session, refused, base + '/streams/v1/index.json', INDEX_CAP, within(INDEX_TOTAL),
                           private), 'The index of the remote')
        paths = parse_index(index)
        if not paths:
            raise _FetchFailed('The index of the remote names no image products')
        rows = []
        for path in paths:
            doc = _json(_get(session, refused, f'{base}/{path}', PRODUCTS_CAP, within(PRODUCTS_TOTAL), private),
                        f'{path} of the remote')
            rows.extend(parse_products(doc))
    finally:
        session.close()
    rows.sort(key=lambda r: (r['os'].lower(), r['release'], r['variant'], r['arch'], r['type']))
    return rows


# ---------------------------------------------------------------------------
# parsing (shared/simplestreams index.go, products.go)
# ---------------------------------------------------------------------------

def _text(value, limit=64):
    if not isinstance(value, str):
        return ''
    return _TEXT_RE.sub('', value).strip()[:limit]


def parse_index(doc):
    """The products files an index names for image downloads, at most PRODUCT_FILES_MAX."""
    index = doc.get('index') if isinstance(doc, dict) else None
    out = []
    if not isinstance(index, dict):
        return out
    for entry in list(index.values())[:64]:
        if not isinstance(entry, dict) or entry.get('datatype') != 'image-downloads':
            continue
        path, products = entry.get('path'), entry.get('products')
        if not isinstance(products, list) or not products:
            continue
        if isinstance(path, str) and _PRODUCTS_PATH_RE.match(path) and path not in out:
            out.append(path)
        if len(out) >= PRODUCT_FILES_MAX:
            break
    return out


def _size(item):
    v = item.get('size')
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 1 << 50 else None


def _version_rows(items):
    """{type: size or None} of the images one version holds, None for a version upstream
    skips (a file type listed twice)."""
    if not isinstance(items, dict):
        return None
    by_type = {}
    for item in list(items.values())[:64]:
        if not isinstance(item, dict) or not isinstance(item.get('ftype'), str):
            continue
        ftype = item['ftype']
        if ftype in _IMAGE_FILES:
            if ftype in by_type:
                return None
            by_type[ftype] = item
    out = {}
    meta = by_type.get(_META)
    if meta is not None:
        for itype, roots in _ROOTS.items():
            root = next((by_type[r] for r in roots if r in by_type), None)
            if root is not None:
                a, b = _size(meta), _size(root)
                out[itype] = a + b if a is not None and b is not None else None
    combined = by_type.get(_COMBINED)
    if combined is not None:
        itype = 'virtual-machine' if combined.get('combined_type') == 'virtual-machine' else 'container'
        out.setdefault(itype, _size(combined))
    return out


def parse_products(doc, limit=PRODUCTS_MAX):
    """The catalogue rows of a products file: one per product and type, of its newest
    version that holds an image. Anything that does not read is left out."""
    products = doc.get('products') if isinstance(doc, dict) else None
    rows = []
    if not isinstance(products, dict):
        return rows
    for n, product in enumerate(products.values()):
        if n >= limit:
            break
        if not isinstance(product, dict):
            continue
        arch = _text(product.get('arch'), 32)
        architecture = arch_name(arch)
        if architecture is None:
            continue
        aliases = []
        for a in str(product.get('aliases') or '').split(',') if isinstance(product.get('aliases'), str) else ():
            a = a.strip()
            if _ALIAS_RE.match(a) and '..' not in a and a not in aliases:
                aliases.append(a)
            if len(aliases) >= ALIASES_MAX:
                break
        if not aliases:
            continue
        versions = product.get('versions')
        if not isinstance(versions, dict):
            continue
        for serial in sorted((v for v in versions if isinstance(v, str) and _SERIAL_RE.match(v)), reverse=True)[:16]:
            got = _version_rows((versions[serial] or {}).get('items') if isinstance(versions[serial], dict) else None)
            if got:
                break
        else:
            continue
        # the alias shown and pulled by default: the shortest one, debian/13 rather than
        # debian/trixie/default (the server picks its own architecture for it)
        base = {'alias': min(aliases, key=lambda a: (a.count('/'), len(a), a)), 'aliases': aliases,
                'os': _text(product.get('os')),
                'release': _text(product.get('release')), 'variant': _text(product.get('variant')) or 'default',
                'arch': arch, 'architecture': architecture, 'version': serial}
        for itype in IMAGE_TYPES:
            if itype in got:
                rows.append(dict(base, type=itype, size=got[itype]))
    return rows


# ---------------------------------------------------------------------------
# the cache
# ---------------------------------------------------------------------------

class _Entry:
    __slots__ = ('lock', 'rows', 'fetched_at', 'fetched_mono', 'error', 'failed_mono')

    def __init__(self):
        self.lock = threading.Lock()
        self.rows = None
        self.fetched_at = None
        self.fetched_mono = None
        self.error = None
        self.failed_mono = None


_CACHE = {}
_CACHE_LOCK = threading.Lock()


def _key(remote):
    return remote['name'], remote['url'], remote.get('allow_private') is True


def _entry(remote, remotes=None):
    """The cache entry of a remote. Entries of remotes no longer configured go."""
    key = _key(remote)
    with _CACHE_LOCK:
        if remotes is not None:
            keep = {_key(r) for r in remotes} | {key}
            for gone in [k for k in _CACHE if k not in keep]:
                del _CACHE[gone]
        ent = _CACHE.get(key)
        if ent is None:
            ent = _CACHE[key] = _Entry()
        return ent


def forget_catalogues():
    """Drop every catalogue kept (the tests)."""
    with _CACHE_LOCK:
        _CACHE.clear()


def prune_catalogues(remotes):
    """Drop what is kept of remotes that are not in `remotes` any more (or changed their URL)."""
    keep = {_key(r) for r in remotes}
    with _CACHE_LOCK:
        for gone in [k for k in _CACHE if k not in keep]:
            del _CACHE[gone]


def _snapshot(ent, now):
    stale = ent.error is not None or now - ent.fetched_mono >= CACHE_TTL
    return {'rows': ent.rows, 'fetched_at': int(ent.fetched_at), 'age': max(0, int(now - ent.fetched_mono)),
            'stale': stale, 'stale_reason': ent.error if stale else None}


def read_catalogue(remote, remotes=None, air_gap=False):
    """{rows, fetched_at, age, stale, stale_reason} of a remote, fetched when the one kept is
    older than CACHE_TTL. Raises CatalogUnread when it was never read. Air gap: nothing is
    fetched from a remote that is not marked allow_private (a mirror on the LAN). While one
    request reads it anew, every other one gets the rows kept at once (stale once due); only
    a remote never read yet makes them wait for that read."""
    ent = _entry(remote, remotes)
    if ent.rows is not None:
        if not ent.lock.acquire(blocking=False):
            return _snapshot(ent, _clock())
    elif not ent.lock.acquire(timeout=FETCH_TOTAL + 5):
        if ent.rows is not None:
            return _snapshot(ent, _clock())
        raise CatalogUnread('The catalogue of this remote is still being read')
    try:
        now = _clock()
        fresh = ent.rows is not None and now - ent.fetched_mono < CACHE_TTL
        failed_lately = ent.failed_mono is not None and now - ent.failed_mono < RETRY_AFTER_FAILURE
        if not fresh and not failed_lately:
            if air_gap and remote.get('allow_private') is not True:
                ent.error, ent.failed_mono = 'Air-gap mode is on: PegaProx reads no image remote on the internet', now
            else:
                try:
                    # air gap: a mirror on the LAN is read while it resolves to the LAN only
                    rows = fetch_catalogue(remote, lan_only=True) if air_gap else fetch_catalogue(remote)
                except _FetchFailed as e:
                    ent.error, ent.failed_mono = scrub(str(e))[:300], _clock()
                    logger.warning(f"[INCUS] The image catalogue of {remote['name']} was not read: {ent.error}")
                except Exception as e:
                    ent.error, ent.failed_mono = f'Reading the catalogue failed ({type(e).__name__})', _clock()
                    logger.warning(f"[INCUS] The image catalogue of {remote['name']} was not read: "
                                   f"{scrub(f'{type(e).__name__}: {e}')[:300]}")
                else:
                    # the times before the rows: a reader that sees rows takes their age
                    ent.fetched_at, ent.fetched_mono = _wall(), _clock()
                    ent.error, ent.failed_mono = None, None
                    ent.rows = rows
        if ent.rows is None:
            raise CatalogUnread(ent.error or 'The catalogue of this remote was not read yet')
        return _snapshot(ent, _clock())
    finally:
        ent.lock.release()


def peek_catalogue(remote):
    """The rows kept for a remote, None when there are none. Reads nothing."""
    with _CACHE_LOCK:
        ent = _CACHE.get(_key(remote))
    return ent.rows if ent is not None else None


def remote_state(remote):
    """{fetched_at, age, stale, error} of what is kept for a remote, without reading it."""
    with _CACHE_LOCK:
        ent = _CACHE.get(_key(remote))
    now = _clock()
    if ent is None or ent.rows is None:
        return {'fetched_at': None, 'age': None, 'stale': None, 'error': ent.error if ent is not None else None}
    snap = _snapshot(ent, now)
    return {'fetched_at': snap['fetched_at'], 'age': snap['age'], 'stale': snap['stale'], 'error': ent.error}


def _listed(rows, alias, itype):
    """Whether `alias` (or '<alias>/<arch>', which upstream lists too) names an image of `itype`."""
    for r in rows:
        if r['type'] != itype:
            continue
        if alias in r['aliases'] or any(alias == f"{a}/{r['arch']}" for a in r['aliases']):
            return True
    return False


# ---------------------------------------------------------------------------
# the manager side
# ---------------------------------------------------------------------------

class _PullBook:
    """The pulls of one manager: in flight by (remote, alias, type), the recent ones in the
    order they started, and those Incus took by their operation id."""

    def __init__(self):
        self.lock = threading.Lock()
        self.inflight = {}
        self.recent = OrderedDict()
        self.by_upid = {}
        self.seq = 0
        self.hooked = False


_BOOK_LOCK = threading.Lock()


def _public_pull(rec):
    return {k: rec.get(k) for k in ('upid', 'remote', 'alias', 'type', 'node', 'project', 'user', 'state',
                                    'fingerprint', 'size', 'error', 'started', 'ended')}


def _refused(message, code, http):
    return Refusal(message, code, http).result()


class IncusCatalogMixin:
    """The image catalogue of the configured remotes, and the pull of an image (module text)."""

    # -- the catalogue -----------------------------------------------------------------

    def catalog_remotes(self):
        """The configured remotes and what is kept of each, read from nothing:
        [{name, url, allow_private, fetched_at, age, stale, error}]."""
        return [dict(r, **remote_state(r)) for r in image_remotes()]

    def _catalog_arches(self):
        """The Incus names of the architectures the members run, None while they were not read."""
        if 'members' not in self._step_ok:
            return None
        out = []
        for m in self._cache.get('members') or ():
            a = arch_name(m.get('architecture'))
            if a and a not in out:
                out.append(a)
        return out

    def catalog_images(self, remote=None, q='', itype=None, arch=None):
        """The catalogue of `remote` (a name, None for the first remote) as the cluster can
        run it: {remote, url, fetched_at, age, stale, stale_reason, arches, total, truncated,
        images}. An UnreadDict (offline, the reason as text) when it was never read. Raises
        CatalogRefused for a query that is not one."""
        from pegaprox.api.helpers import load_server_settings
        from pegaprox.core.manager import UnreadDict
        settings = load_server_settings()
        remotes = image_remotes(settings)
        rem = _remote_named(remotes, remote)
        if rem is None:
            raise CatalogRefused('No image remote of that name is configured', 'INCUS_CATALOG_NO_REMOTE', 404)
        if itype not in (None, '') and itype not in IMAGE_TYPES:
            raise CatalogRefused('type is container or virtual-machine', 'INCUS_BAD_TYPE')
        want_arch = None
        if arch not in (None, ''):
            want_arch = arch_name(arch)
            if want_arch is None:
                raise CatalogRefused('Unknown architecture', 'INCUS_BAD_ARCH')
        q = q or ''
        if not isinstance(q, str) or len(q) > QUERY_MAX or _TEXT_RE.search(q):
            raise CatalogRefused(f'q is at most {QUERY_MAX} plain characters', 'INCUS_BAD_QUERY')
        try:
            snap = read_catalogue(rem, remotes, air_gap=settings.get('air_gap_mode') is True)
        except CatalogUnread as e:
            return UnreadDict(text=e.reason, offline=True)
        arches = self._catalog_arches()
        words = q.lower().split()
        out = []
        for r in snap['rows']:
            if itype and r['type'] != itype:
                continue
            if want_arch is not None:
                if r['architecture'] != want_arch:
                    continue
            elif arches is not None and not _runs_on(r, arches):
                continue
            if words:
                said = ' '.join([r['os'], r['release'], r['variant'], r['arch']] + r['aliases']).lower()
                if not all(w in said for w in words):
                    continue
            out.append(r)
        return {'remote': rem['name'], 'url': rem['url'], 'fetched_at': snap['fetched_at'], 'age': snap['age'],
                'stale': snap['stale'], 'stale_reason': snap['stale_reason'], 'arches': arches,
                'total': len(out), 'truncated': len(out) > ROWS_OUT_MAX,
                'images': [dict(r, aliases=list(r['aliases'])) for r in out[:ROWS_OUT_MAX]]}

    # -- the pulls ---------------------------------------------------------------------

    def _catalog_book(self):
        book = self.__dict__.get('_catalog_pull_book')
        if book is None:
            with _BOOK_LOCK:
                book = self.__dict__.get('_catalog_pull_book')
                if book is None:
                    book = self._catalog_pull_book = _PullBook()
        return book

    def _catalog_member_here(self):
        """The member the cluster client talks to, for the node of a pull without a target."""
        if not self._clustered():
            return self.standalone_name()
        members = self._cache.get('members') or []
        for m in members:
            if self.member_node_ip(m['name']) == self.current_host:
                return m['name']
        return members[0]['name'] if members else self.standalone_name()

    def _catalog_target(self, target):
        """(member, (host, port) or None, refusal or None) for a pull on `target`."""
        if not isinstance(target, str) or not valid_member(target):
            return None, None, _refused('Invalid cluster member name', 'INCUS_BAD_MEMBER', 400)
        member = next((m for m in self._cache.get('members') or () if m['name'] == target), None)
        if member is None:
            return None, None, _refused(f'{target} is no member of this cluster', 'INCUS_BAD_MEMBER', 400)
        if member['status'] == 'Offline':
            return None, None, _refused(f'Member {target} is offline', 'INCUS_MEMBER_OFFLINE', 409)
        if not self._clustered():
            return target, None, None
        host = self.member_node_ip(target)
        url = member.get('url') or ''
        hp = parse_address(url[len('https://'):].split('/', 1)[0], default_port=self._port()) \
            if url.startswith('https://') else None
        if not host or hp is None or hp[0] != host:
            return None, None, _refused(f'Member {target} has no address PegaProx may dial', 'INCUS_BAD_MEMBER', 409)
        if host == self.current_host and hp[1] == self._port():
            return target, None, None
        return target, hp, None

    def _catalog_busy(self, book, rec, now):
        """Under book.lock: whether the pull `rec` still holds its alias."""
        if rec['state'] == 'sending':
            return True
        if rec['state'] == 'unknown':
            return now < rec['_hold_until']
        if rec['state'] != 'running':
            return False
        if not rec['_tracked']:
            # answered, and its task is being made right now
            return True
        # the task as the tasks keep it: one that ended, or that the manager gave up on
        # (it stopped meanwhile), frees the alias even when no hook said so
        with self._task_lock:
            ent = self._ops.get(rec['upid'])
            status, error = (ent['status'], ent.get('error')) if ent is not None else (None, None)
        if status == 'running':
            return True
        rec['state'] = 'OK' if status == 'OK' else ('failed' if status else 'unknown')
        if rec['state'] == 'unknown':
            # MK Dec 2026 - a task the list let go of without an end holds the alias no longer:
            # an unknown pull holds it only until its _hold_until, which was never set here
            rec['_hold_until'] = now
        rec['error'] = rec['error'] or error
        rec['ended'] = rec['ended'] or int(_wall())
        return False

    def _catalog_keep(self, book, now_wall):
        """Under book.lock: the recent pulls that ended, at most PULLS_KEPT of them and none
        older than PULL_KEPT_S. One in flight stays."""
        done = [i for i, r in book.recent.items() if r['ended'] is not None]
        old = [i for i in done if now_wall - book.recent[i]['ended'] > PULL_KEPT_S]
        old += [i for i in done if i not in old][:max(0, len(book.recent) - len(old) - PULLS_KEPT)]
        for i in old:
            rec = book.recent.pop(i)
            if rec.get('upid') and book.by_upid.get(rec['upid']) is rec:
                del book.by_upid[rec['upid']]

    def _catalog_pull_ended(self, task, op):
        """The done-hook of an image pull (incus_tasks.on_op_done): how it ended, the
        fingerprint of the local image, and the alias is free again."""
        book = self._catalog_book()
        md = op.get('metadata') if isinstance(op, dict) and isinstance(op.get('metadata'), dict) else {}
        fp = md.get('fingerprint') if isinstance(md.get('fingerprint'), str) else None
        size = md.get('size')
        try:
            size = int(size) if size is not None and not isinstance(size, bool) else None
        except (TypeError, ValueError):
            size = None
        with book.lock:
            rec = book.by_upid.get(task.get('upid'))
            if rec is None:
                return
            rec['state'] = 'OK' if task.get('status') == 'OK' else 'failed'
            rec['error'] = None if rec['state'] == 'OK' else (task.get('error') or 'Failed')
            rec['ended'] = int(_wall())
            if fp and _FINGERPRINT_RE.match(fp):
                rec['fingerprint'] = fp
            if size is not None and 0 <= size < 1 << 50:
                rec['size'] = size
            if book.inflight.get(rec['_key']) is rec:
                del book.inflight[rec['_key']]

    def _catalog_hook(self):
        book = self._catalog_book()
        if book.hooked:
            return
        self.on_op_done(PULL_ACTION, self._catalog_pull_ended)
        book.hooked = True

    def pull_image(self, remote, alias, itype, target=None, *, caller=None, user=None, ip=None, project=None):
        """Pull the image `alias` of type `itype` from the configured remote `remote` (a name,
        None for the first) into the cluster, through the Incus server, on the member
        `target` or the one the cluster client talks to. caller: incus_policy.caller_of().

        MK Dec 2026 - phase 3b: into `project`, the one the create of the guest takes, checked
        as that create checks it before anything is asked of Incus (incus_projects.project_for:
        a confined caller one of its grants with vm.create or pool.admin, any other what the
        certificate allows, default_project() when none is named). A confined caller pulls
        only into a project with images of its own (features.images): into another the image
        would land in those of default, which the whole cluster shares (403
        INCUS_PROJECT_SHARED_IMAGES).

        {'success': True, 'task': upid, 'node', 'data': {upid, node, remote, alias, type,
        project}}, else {'success': False, 'error', 'code', 'http_status'} (and 'task' of the
        pull of that alias in flight for INCUS_PULL_RUNNING). A pull Incus answered at once
        has task None and data.fingerprint, the local image it names (None when it names none)."""
        refused = caller_refusal(caller, self.id)
        if refused:
            return refused.result()
        if caller.confined and not caller.projects:
            return _refused('An image lands in the image store of the whole cluster: not for a caller '
                            'limited to some guests here', 'INCUS_CONFINED', 403)
        if itype not in IMAGE_TYPES:
            return _refused('type is container or virtual-machine', 'INCUS_BAD_TYPE', 400)
        if not isinstance(alias, str) or not _ALIAS_RE.match(alias) or '..' in alias:
            return _refused('Invalid image alias', 'INCUS_BAD_ALIAS', 400)
        if project is not None and not isinstance(project, str):
            return _refused('project is the name of a project', 'INCUS_BAD_REQUEST', 400)
        # where the create could not use it, nothing is pulled (and nothing asked of Incus)
        project, refusal = self.project_for(caller, project)
        if refusal:
            return refusal
        from pegaprox.api.helpers import load_server_settings
        settings = load_server_settings()
        rem = _remote_named(image_remotes(settings), remote)
        if rem is None:
            return _refused('No image remote of that name is configured', 'INCUS_CATALOG_NO_REMOTE', 404)
        if settings.get('air_gap_mode') is True:
            # as the catalogue read: in air-gap mode no Incus member is sent to the internet either,
            # and a remote marked as a mirror on the LAN has to resolve to the LAN (as seen from here)
            why = 'not marked as a mirror on the LAN' if rem.get('allow_private') is not True else \
                _public_from_here(rem['url'])
            if why:
                return _refused(f'Air-gap mode is on: no image is pulled from {rem["name"]} ({why})',
                                'INCUS_AIR_GAP', 409)
        rows = peek_catalogue(rem)
        if rows is not None and not _listed(rows, alias, itype):
            return _refused(f'{rem["name"]} lists no {itype} image {alias}', 'INCUS_CATALOG_NO_ALIAS', 404)
        client = self._client
        if client is None or not self.is_connected:
            return _refused('The Incus cluster is not connected', 'INCUS_OFFLINE', 503)
        if caller.confined:
            try:
                lands = self.images_project(client, project)
            except IncusError as e:
                return _refused(f'Where an image of project {project} lands could not be read: {e.message}',
                                'INCUS_API_ERROR', 403 if e.status == 403 else 502)
            if lands != project:
                return _refused(f'Project {project} takes the images of project {lands}, which the whole cluster '
                                f'shares: an image is pulled there by an administrator', 'INCUS_PROJECT_SHARED_IMAGES',
                                403)
        if target not in (None, ''):
            node, where, refusal = self._catalog_target(target)
            if refusal:
                return refusal
        else:
            node, where = self._catalog_member_here(), None
        key = (rem['name'], alias, itype, project)
        book = self._catalog_book()
        now, now_wall = _clock(), _wall()
        # claimed and looked up in one locked step: a second request for the alias waits for no
        # answer of Incus, it is refused
        with book.lock:
            held = book.inflight.get(key)
            if held is not None and self._catalog_busy(book, held, now):
                out = _refused(f'{alias} is being pulled already', 'INCUS_PULL_RUNNING', 409)
                if held.get('upid'):
                    out['task'] = held['upid']
                return out
            if held is not None:
                del book.inflight[key]
            for k, r in list(book.inflight.items()):
                if not self._catalog_busy(book, r, now):
                    del book.inflight[k]
            if len(book.inflight) >= PULLS_MAX:
                return _refused(f'{PULLS_MAX} image pulls of this cluster run already', 'INCUS_PULLS_BUSY', 429)
            rec = {'upid': None, 'remote': rem['name'], 'alias': alias, 'type': itype, 'node': node,
                   'project': project, 'user': user or None, 'state': 'sending', 'fingerprint': None,
                   'size': None, 'error': None, 'started': int(now_wall), 'ended': None, '_key': key,
                   '_hold_until': None, '_tracked': False}
            book.seq += 1
            book.inflight[key] = book.recent[book.seq] = rec
            self._catalog_keep(book, now_wall)
        try:
            self._catalog_hook()
        except Exception as e:
            with book.lock:
                book.inflight.pop(key, None)
            self.logger.error(f'Image pulls cannot be followed: {scrub(f"{type(e).__name__}: {e}")[:200]}')
            return _refused('Image pulls cannot be followed on this cluster', 'INCUS_PULL_UNTRACKED', 500)
        body = {'source': {'type': 'image', 'mode': 'pull', 'server': rem['url'], 'protocol': 'simplestreams',
                           'alias': alias, 'image_type': itype},
                'auto_update': False}
        other = None
        try:
            if where is not None:
                other = self._client_for(self._identity, where[0], where[1])
            resp = (other or client).post(api_path('images'), body, project=project)
        except IncusError as e:
            # no answer at all: the request may have reached Incus and the image is coming
            lost = e.status is None and e.code in ('INCUS_TIMEOUT', 'INCUS_UNREACHABLE')
            with book.lock:
                rec['error'] = e.message
                rec['ended'] = int(_wall())
                if lost:
                    rec['state'], rec['_hold_until'] = 'unknown', _clock() + PULL_LOST_HOLD
                else:
                    rec['state'] = 'failed'
                    if book.inflight.get(key) is rec:
                        del book.inflight[key]
            self.logger.warning(f"Pull of image {alias} from {rem['name']} on {node} "
                                f"{'got no answer' if lost else 'was refused'}: {e.message}")
            from pegaprox.api.helpers import upstream_status
            out = _refused(f'The pull of {alias} {"got no answer, it may still run" if lost else "failed"}: '
                           f'{e.message}', e.code, 504 if lost else upstream_status(e.status or 502, 502))
            return out
        except Exception as e:
            from pegaprox.core.federation import LeaseRefused
            from pegaprox.core.ha import NoLease
            with book.lock:
                rec['state'], rec['ended'] = 'failed', int(_wall())
                rec['error'] = f'{type(e).__name__}'
                if book.inflight.get(key) is rec:
                    del book.inflight[key]
            if isinstance(e, (NoLease, LeaseRefused)):
                # refused at the exit (no HA or federation lease): nothing went out, and the
                # app answers it as it answers every write refused there
                raise
            self.logger.error(f'Pull of image {alias} failed: {scrub(f"{type(e).__name__}: {e}")[:300]}')
            return _refused(f'The pull of {alias} failed', 'INCUS_API_ERROR', 502)
        finally:
            if other is not None:
                other.close()
        upid = resp.operation if resp.kind == 'async' else None
        # MK Dec 2026 - a pull that came back at once names its image there or nowhere: no task
        # leads the caller to it, so the answer carries it (None: Incus did not say)
        md = resp.metadata if not upid and isinstance(resp.metadata, dict) else {}
        fp = md.get('fingerprint')
        fp = fp if isinstance(fp, str) and _FINGERPRINT_RE.match(fp) else None
        with book.lock:
            rec['upid'] = upid
            if upid:
                rec['state'] = 'running'
                book.by_upid[upid] = rec
            else:
                # Incus answers a pull with an operation; one that came back at once is done
                rec['state'], rec['ended'], rec['fingerprint'] = 'OK', int(_wall()), fp
                if book.inflight.get(key) is rec:
                    del book.inflight[key]
        if upid:
            try:
                self._track_new_op(resp, PULL_ACTION, project, alias, None, node, user, ip,
                                   extra={'remote': rem['name'], 'type': itype})
            except Exception as e:
                # nobody follows it: the alias stays held for a while, as for a lost answer
                self.logger.error(f'The pull {upid} is not followed: {scrub(f"{type(e).__name__}: {e}")[:200]}')
                with book.lock:
                    rec['state'], rec['_hold_until'] = 'unknown', _clock() + PULL_LOST_HOLD
            else:
                with book.lock:
                    rec['_tracked'] = True
        else:
            self.invalidate('images')
        self.logger.info(f"Pull of image {alias} ({itype}) from {rem['name']} on {node} started"
                         + (f' as operation {upid}' if upid else ''))
        out = {'success': True, 'task': upid, 'node': node,
               'data': {'upid': upid, 'node': node, 'remote': rem['name'], 'alias': alias, 'type': itype,
                        'project': project}}
        if not upid:
            out['data']['fingerprint'] = fp
        return out

    def catalog_pulls(self, projects=None):
        """The pulls of this cluster in flight and of the last hour, newest first (module text);
        those into one of `projects` only when given (MK Dec 2026 - phase 3b: what a caller
        confined to its projects is shown)."""
        book = self._catalog_book()
        now, now_wall = _clock(), _wall()
        with book.lock:
            for rec in list(book.inflight.values()):
                self._catalog_busy(book, rec, now)
            self._catalog_keep(book, now_wall)
            out = [_public_pull(r) for r in reversed(book.recent.values())
                   if projects is None or r.get('project') in projects]
        return out

    def catalog_pull(self, upid):
        """One pull by its operation id, None when it is not one of ours."""
        if not isinstance(upid, str):
            return None
        book = self._catalog_book()
        with book.lock:
            rec = book.by_upid.get(upid)
            if rec is not None:
                self._catalog_busy(book, rec, _clock())
            return _public_pull(rec) if rec is not None else None


def _runs_on(row, arches):
    """Whether a member of these architectures runs the image of `row`."""
    a = row['architecture']
    if a in arches:
        return True
    return row['type'] == 'container' and any(a in _PERSONALITIES.get(m, ()) for m in arches)
