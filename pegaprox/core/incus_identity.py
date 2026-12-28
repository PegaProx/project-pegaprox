# -*- coding: utf-8 -*-
"""
Incus identity - Layer 5
The client certificate PegaProx holds for an Incus cluster, the trust token that
enrols it, and the rotation of the pair.

MK Dec 2026 - Incus support, phase 1 (#542). Checked against lxc/incus:
  * a trust token (`incus config trust add <name>`) is base64 (std, padded) of the JSON
    of api.CertificateAddToken: client_name, fingerprint (SHA-256 of the server's
    network certificate), addresses ("host:port", IPv6 in brackets), secret, expires_at
    (Go's zero time "0001-01-01T00:00:00Z" when core.remote_token_expiry is unset)
  * the client sends the whole token as `trust_token` in POST /1.0/certificates and
    presents its certificate over TLS. 6.0 LTS ignores a `certificate` in that body, so
    we never send one. Name, restriction and projects come from the token on the server.
  * a used or unknown token is 403 "No matching certificate add operation found"; an
    expired one comes back as a 500 that says "Token has expired"
  * the holder of a trusted certificate may replace it (PATCH certificates/<own fp>), a
    restricted one too; only an unrestricted one may delete it (Incus 7.0.2 answers a
    restricted one 403 "Certificate is restricted") or add another.
"""

import base64
import binascii
import datetime
import hmac
import json
import logging
import re
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

from pegaprox.core.incus_client import (
    DEFAULT_PORT, IncusClient, IncusError, api_path, cert_fingerprint, first_cert_pem,
    parse_address, probe_certificate, target_refusal,
)

logger = logging.getLogger(__name__)

CERT_DAYS = 3650          # what `incus remote` gives its own client certificate
TOKEN_MAX = 16 << 10
VERSION_FLOOR = (6, 0)
DEFAULT_NAME = 'pegaprox'

_FP_RE = re.compile(r'^[0-9a-f]{64}$')
_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,62}$')
_RFC3339_RE = re.compile(r'^(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?'
                         r'([Zz]|[+-]\d{2}:\d{2})$')
_VERSION_RE = re.compile(r'^(\d{1,4})\.(\d{1,4})(?:\.(\d{1,4}))?')


class IncusEnrolError(IncusError):
    """An enrolment that did not go through. code is one of INCUS_TOKEN_INVALID,
    INCUS_TOKEN_REFUSED, INCUS_FINGERPRINT_MISMATCH, INCUS_UNTRUSTED,
    INCUS_VERSION_TOO_OLD, INCUS_UNSUPPORTED_SERVER, INCUS_BAD_HOST, or the code of the
    client error behind it."""

    def __init__(self, message, code, status=400):
        super().__init__(message, status=status, code=code)


class RotationRefused(IncusEnrolError):
    """A rotation refused before anything was sent to Incus (409): INCUS_ROTATION_NOT_STORED,
    INCUS_OLD_CERTIFICATES_FULL, INCUS_RESTRICTION_CHANGED."""

    def __init__(self, message, code):
        super().__init__(message, code, status=409)


# ---------------------------------------------------------------------------
# fingerprints
# ---------------------------------------------------------------------------

def fingerprint(cert):
    """SHA-256 of a certificate (PEM or DER) as lowercase hex."""
    return cert_fingerprint(cert)


def normalize_fingerprint(value):
    """A fingerprint as Incus writes it, from 'AA:BB:..', 'aa bb ..' or plain hex.
    '' for anything that is not 32 bytes of hex."""
    text = re.sub(r'[\s:]', '', str(value or '')).lower()
    return text if _FP_RE.match(text) else ''


def same_fingerprint(a, b):
    a, b = normalize_fingerprint(a), normalize_fingerprint(b)
    return bool(a) and hmac.compare_digest(a, b)


# ---------------------------------------------------------------------------
# key and certificate
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ClientIdentity:
    cert_pem: str
    key_pem: str = field(repr=False)
    fingerprint: str = ''
    name: str = DEFAULT_NAME
    not_after: Optional[datetime.datetime] = None


def _clean_name(name):
    name = ' '.join(str(name or '').split())[:63]
    return name if _NAME_RE.match(name) else DEFAULT_NAME


def generate_identity(name=DEFAULT_NAME, days=CERT_DAYS):
    """A new EC P-384 key and a self-signed client certificate for it (clientAuth, not a
    CA), like the pair `incus remote` makes for itself."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    name = _clean_name(name)
    key = ec.generate_private_key(ec.SECP384R1())
    subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'PegaProx'),
                         x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    not_after = now + datetime.timedelta(days=int(days))
    cert = (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            # a few minutes back for a member whose clock runs behind
            .not_valid_before(now - datetime.timedelta(minutes=10))
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=True,
                                         content_commitment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=False, crl_sign=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(key, hashes.SHA384()))
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()
    return ClientIdentity(cert_pem, key_pem, fingerprint(cert_pem), name, not_after)


def cert_not_after(cert_pem):
    from cryptography import x509
    cert = x509.load_pem_x509_certificate(first_cert_pem(cert_pem).encode())
    return getattr(cert, 'not_valid_after_utc', None) or cert.not_valid_after.replace(
        tzinfo=datetime.timezone.utc)


# ---------------------------------------------------------------------------
# trust token
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TrustToken:
    client_name: str
    fingerprint: str
    addresses: Tuple[Tuple[str, int], ...]
    expires_at: Optional[datetime.datetime]
    secret: str = field(repr=False)
    raw: str = field(repr=False)

    def expired(self, now=None):
        if self.expires_at is None:
            return False
        now = now or datetime.datetime.now(datetime.timezone.utc)
        return now >= self.expires_at


def _parse_time(value):
    """RFC 3339 as Go marshals a time.Time, None for Go's zero time (no expiry)."""
    if value in (None, ''):
        return None
    m = _RFC3339_RE.match(str(value).strip())
    if not m:
        raise ValueError('bad time')
    y, mo, d, h, mi, s = (int(x) for x in m.groups()[:6])
    if y <= 1:
        return None
    frac = (m.group(7) or '').ljust(6, '0')[:6]
    tz = m.group(8)
    if tz in ('Z', 'z'):
        off = datetime.timezone.utc
    else:
        sign = 1 if tz[0] == '+' else -1
        off = datetime.timezone(sign * datetime.timedelta(hours=int(tz[1:3]), minutes=int(tz[4:6])))
    return datetime.datetime(y, mo, d, h, mi, s, int(frac), tzinfo=off).astimezone(datetime.timezone.utc)


def _invalid(why):
    return IncusEnrolError(f'This is not an Incus trust token ({why})', 'INCUS_TOKEN_INVALID')


def decode_trust_token(token, now=None, check_expiry=True):
    """The fields of a trust token, checked the way incus does (client name, at least one
    address, secret, fingerprint) plus the fingerprint format and the expiry. Raises
    IncusEnrolError INCUS_TOKEN_INVALID, or INCUS_TOKEN_REFUSED once it expired."""
    if not isinstance(token, str) or not token.strip():
        raise _invalid('empty')
    text = ''.join(token.split())
    if len(text) > TOKEN_MAX:
        raise _invalid('too long')
    text += '=' * (-len(text) % 4)
    try:
        doc = json.loads(base64.b64decode(text, validate=True).decode('utf-8'))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        raise _invalid('not base64 JSON') from None
    if not isinstance(doc, dict):
        raise _invalid('not an object')
    name = doc.get('client_name')
    secret = doc.get('secret')
    addrs = doc.get('addresses')
    fp = normalize_fingerprint(doc.get('fingerprint'))
    if not isinstance(name, str) or not name.strip() or len(name) > 255:
        raise _invalid('no client name')
    if not isinstance(secret, str) or not secret or len(secret) > 1024:
        raise _invalid('no secret')
    if not fp:
        raise _invalid('no certificate fingerprint')
    if not isinstance(addrs, list) or not addrs:
        raise _invalid('no server addresses')
    parsed = []
    for a in addrs[:64]:
        hp = parse_address(a) if isinstance(a, str) else None
        if hp and hp not in parsed:
            parsed.append(hp)
    if not parsed:
        raise _invalid('no usable server address')
    try:
        expires = _parse_time(doc.get('expires_at'))
    except ValueError:
        raise _invalid('bad expiry') from None
    # raw is what goes to Incus: Go decodes it with padded standard base64
    tok = TrustToken(name.strip(), fp, tuple(parsed), expires, secret, text)
    if check_expiry and tok.expired(now):
        raise IncusEnrolError('The Incus trust token has expired, create a new one with '
                              '`incus config trust add`', 'INCUS_TOKEN_REFUSED')
    return tok


# ---------------------------------------------------------------------------
# server version
# ---------------------------------------------------------------------------

def server_version(info):
    """(major, minor, patch) of environment.server_version, None when unreadable."""
    env = (info or {}).get('environment') or {}
    m = _VERSION_RE.match(str(env.get('server_version') or '').strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)


def version_refusal(info, floor=VERSION_FLOOR):
    """(code, text) when PegaProx does not manage this server, None when it does."""
    env = (info or {}).get('environment') or {}
    kind = str(env.get('server') or '')
    if kind and kind != 'incus':
        return 'INCUS_UNSUPPORTED_SERVER', f'The server is not Incus ({kind[:40]})'
    ver = server_version(info)
    if ver is None:
        return 'INCUS_VERSION_TOO_OLD', 'The Incus version could not be read'
    if ver[:len(floor)] < tuple(floor):
        want = '.'.join(str(x) for x in floor)
        have = '.'.join(str(x) for x in ver)
        return 'INCUS_VERSION_TOO_OLD', f'Incus {have} is older than {want}, which PegaProx needs'
    return None


# ---------------------------------------------------------------------------
# enrolment
# ---------------------------------------------------------------------------

@dataclass
class EnrolResult:
    identity: ClientIdentity
    server_cert_pem: str
    server_fingerprint: str
    server: dict
    version: Optional[tuple]
    restricted: Optional[bool]
    projects: List[str]
    cert_name: str
    token_addresses: List[Tuple[str, int]]
    old_removed: Optional[bool] = None


_TOKEN_REFUSALS = ('no matching certificate add operation', 'token has expired',
                   'certificate add token')


def _token_refused(err):
    msg = (err.message or '').lower()
    return err.status == 403 or any(k in msg for k in _TOKEN_REFUSALS)


def own_entry(client):
    """Our own trust store entry (name, restricted, projects), None when Incus does not
    show it."""
    try:
        entry = client.get(api_path('certificates', client.client_fingerprint))
    except IncusError:
        return None
    return entry if isinstance(entry, dict) else None


def forget(client, fp=None):
    """Best effort: take a certificate out of the Incus trust store, our own by default
    (cluster delete, an enrolment that is refused afterwards). True when Incus confirmed it."""
    fp = fp or (client.client_fingerprint if client is not None else '')
    if client is None or not fp:
        return False
    try:
        client.delete(api_path('certificates', fp))
        return True
    except IncusError as e:
        logger.info('[INCUS] could not remove the certificate %s...: %s', fp[:12], e.message)
        return False


def enrol(host, port, token, *, cluster_id=None, name=None, timeout=10.0,
          floor=VERSION_FLOOR, allow_loopback=True, now=None):
    """Enrol a new PegaProx identity with a trust token at host:port.

    Only host:port is dialled, the one the admin typed; the token addresses come back in
    token_addresses for the fallback hosts. The certificate the server presents must have
    the fingerprint the token names, that certificate becomes the pin. Raises
    IncusEnrolError (see its codes) or IncusError of the client."""
    tok = decode_trust_token(token, now=now)
    why = target_refusal(host, allow_loopback=allow_loopback)
    if why:
        raise IncusEnrolError(why, 'INCUS_BAD_HOST')
    port = int(port or DEFAULT_PORT)
    probe = probe_certificate(host, port, timeout=timeout)
    if not same_fingerprint(probe['fingerprint'], tok.fingerprint):
        raise IncusEnrolError('The certificate of this Incus server is not the one the token names '
                              f'(server {probe["fingerprint"][:16]}..., token {tok.fingerprint[:16]}...)',
                              'INCUS_FINGERPRINT_MISMATCH')
    identity = generate_identity(name or tok.client_name)
    client = IncusClient(host, port, identity.cert_pem, identity.key_pem, probe['certificate'],
                         cluster_id=cluster_id, timeout=(min(5.0, timeout), timeout),
                         secrets=(tok.raw, tok.secret))
    # MK Dec 2026 - sent, not answered: a POST whose answer was lost may have stored the
    # certificate, so whatever fails after it was sent is taken back. Only a refusal of the
    # token itself says Incus kept nothing
    sent = False
    try:
        try:
            sent = True
            client.post(api_path('certificates'), {'type': 'client', 'trust_token': tok.raw})
        except IncusError as e:
            if e.code == 'INCUS_API_ERROR' and _token_refused(e):
                sent = False
                raise IncusEnrolError('Incus refused the trust token: it was used already, expired '
                                      'or was revoked', 'INCUS_TOKEN_REFUSED') from None
            raise
        info = client.server()
        if info.get('auth') != 'trusted':
            raise IncusEnrolError('Incus did not accept the PegaProx certificate', 'INCUS_UNTRUSTED')
        refused = version_refusal(info, floor)
        if refused:
            raise IncusEnrolError(refused[1], refused[0])
        entry = own_entry(client) or {}
        return EnrolResult(
            identity=identity, server_cert_pem=client.server_cert_pem,
            server_fingerprint=client.fingerprint, server=info, version=server_version(info),
            restricted=entry.get('restricted') if 'restricted' in entry else None,
            projects=[p for p in (entry.get('projects') or []) if isinstance(p, str)],
            cert_name=str(entry.get('name') or tok.client_name),
            token_addresses=list(tok.addresses))
    except Exception as e:
        if sent:
            # Incus took the certificate (or may have) and the enrolment fails after all: its
            # key goes with this call, so the trust store entry would be one nobody can use or
            # explain. One that cannot remove itself (a restricted one) is named for the admin
            note = _take_back(client, identity)
            if note and isinstance(e, IncusError):
                e.message = f'{e.message} - {note}'
                e.args = (e.message,)
        raise
    finally:
        client.close()


def _take_back(client, identity):
    """The certificate of an enrolment that failed out of the trust store again. None when
    it is out or was never in, else what the admin has to remove, with its fingerprint."""
    if forget(client):
        logger.info('[INCUS] enrolment failed after the certificate was sent, it was removed again')
        return None
    try:
        left = client.server().get('auth') == 'trusted'
    except IncusError:
        left = None             # cannot tell
    if left is False:
        return None
    note = (f"the PegaProx certificate {identity.fingerprint} {'is' if left else 'may be'} left in the "
            f"trust store of Incus: remove it there (incus config trust remove {identity.fingerprint})")
    logger.warning('[INCUS] enrolment failed after the certificate was sent: %s', note)
    return note


def check_addresses(addresses, server_fingerprint, timeout=3.0, allow_loopback=True):
    """Which of the token addresses answer with the pinned certificate:
    [{'host', 'port', 'ok', 'reason'}]. For the fallback hosts the admin is shown."""
    out = []
    for item in addresses or ():
        if isinstance(item, (tuple, list)) and len(item) == 2:
            hp = parse_address(f'[{item[0]}]:{item[1]}' if ':' in str(item[0]) else f'{item[0]}:{item[1]}')
        else:
            hp = parse_address(item)
        if not hp:
            continue
        host, port = hp
        row = {'host': host, 'port': port, 'ok': False, 'reason': ''}
        why = target_refusal(host, allow_loopback=allow_loopback)
        if why:
            row['reason'] = why
        else:
            try:
                seen = probe_certificate(host, port, timeout=timeout)['fingerprint']
                row['ok'] = same_fingerprint(seen, server_fingerprint)
                if not row['ok']:
                    row['reason'] = 'presents another certificate'
            except IncusError as e:
                row['reason'] = e.message
        out.append(row)
    return out


# ---------------------------------------------------------------------------
# rotation
# ---------------------------------------------------------------------------

@dataclass
class RotationResult:
    identity: ClientIdentity
    old_fingerprint: str
    method: str              # 'add' (added, then the old one removed) or 'replace'
    old_removed: bool


def _twin(client, identity):
    return IncusClient(client.host, client.port, identity.cert_pem, identity.key_pem,
                       client.server_cert_pem, cluster_id=client.cluster_id, timeout=client.timeout)


def _trusted(client):
    try:
        return client.server().get('auth') == 'trusted'
    except IncusError:
        return False


def rotation_entry(client, restricted: Optional[bool] = None):
    """Our own trust store entry as a rotation reads it. Raises IncusEnrolError
    INCUS_UNTRUSTED when Incus does not show it, and RotationRefused INCUS_RESTRICTION_CHANGED
    when it shows the entry restricted or unrestricted otherwise than restricted, what the
    caller stored of it: the caller would track and recover the other kind of rotation."""
    entry = own_entry(client)
    if entry is None:
        raise IncusEnrolError('Incus does not show the PegaProx certificate, enrol again with a token',
                              'INCUS_UNTRUSTED')
    if restricted is not None and bool(entry.get('restricted')) != bool(restricted):
        # MK Dec 2026 - Incus picks add or replace by the entry as it is, the caller what to list
        # and what to take back on a restart by what it stored: a stop half way would leave a
        # second certificate trusted that it never lists
        now = 'restricted to projects' if entry.get('restricted') else 'unrestricted'
        raise RotationRefused(f'Incus shows the PegaProx certificate {now} now, which is not what PegaProx '
                              'stored for it, so nothing was rotated: re-configure the cluster with a new trust '
                              'token', 'INCUS_RESTRICTION_CHANGED')
    return entry


def rotate(client, persist: Optional[Callable[[ClientIdentity], None]] = None, name=None,
           stage: Optional[Callable[[ClientIdentity], None]] = None, restricted: Optional[bool] = None):
    """A new key and certificate for the identity of `client`.

    Unrestricted: the new certificate is added with the old entry's name, checked, handed
    to persist(), and only then is the old one removed; whenever this raises, the old
    identity still works. Restricted (Incus lets it add nothing): the holder replaces its
    own entry, the new one is checked and persisted, and anything that fails from the swap
    on, a PATCH whose answer was lost included, puts the old certificate back (logged as an
    error should Incus refuse that too). persist() only ever gets an identity Incus accepted.
    stage() gets the new pair before anything is written to Incus: a stop of PegaProx between
    the swap and persist() leaves it stored (IncusCore.connect takes it then).
    restricted: what the caller stored of the entry (rotation_entry)."""
    old_fp = client.client_fingerprint
    entry = rotation_entry(client, restricted)
    new = generate_identity(name or entry.get('name') or DEFAULT_NAME)
    # MK Dec 2026 - the client of the new pair before anything changes in Incus: one that
    # cannot be built leaves the trust store as it was. And the call that changes it is
    # covered too, a POST or PATCH whose answer was lost may have gone through
    twin = _twin(client, new)
    try:
        if stage:
            stage(new)
        if not entry.get('restricted'):
            try:
                client.post(api_path('certificates'), {
                    'type': 'client', 'name': entry.get('name') or new.name, 'certificate': new.cert_pem,
                    'restricted': False, 'projects': []})
                if not _trusted(twin):
                    raise IncusEnrolError('Incus did not accept the new PegaProx certificate', 'INCUS_UNTRUSTED')
                if persist:
                    persist(new)
            except Exception:
                forget(client, new.fingerprint)
                raise
            gone = forget(client)
            return RotationResult(new, old_fp, 'add', gone)

        try:
            client.patch(api_path('certificates', old_fp), {'certificate': new.cert_pem})
            if not _trusted(twin):
                raise IncusEnrolError('Incus did not accept the new PegaProx certificate', 'INCUS_UNTRUSTED')
            if persist:
                persist(new)
        except Exception:
            # the swap may be done in Incus: put the old certificate back with the new one,
            # unless the old one still gets in (the PATCH did not go through)
            if not _trusted(client):
                try:
                    twin.patch(api_path('certificates', new.fingerprint), {'certificate': client.client_cert_pem})
                except IncusError as e:
                    logger.error('[INCUS] rotation: the old certificate could not be put back, the '
                                 'cluster needs a new token: %s', e.message)
            raise
    finally:
        twin.close()
    return RotationResult(new, old_fp, 'replace', True)


def reenrol(old_client, host, port, token, persist: Optional[Callable[[EnrolResult], None]] = None, **kw):
    """Enrol a new identity with a new token, hand it to persist(), then remove the old
    certificate (best effort, with the old identity: a holder may always delete its own).
    old_client may be None when the old identity no longer works."""
    result = enrol(host, port, token, **kw)
    if persist:
        try:
            persist(result)
        except Exception:
            # not stored, so not kept in the trust store either
            with IncusClient(host, port, result.identity.cert_pem, result.identity.key_pem,
                             result.server_cert_pem, cluster_id=kw.get('cluster_id')) as fresh:
                forget(fresh)
            raise
    result.old_removed = forget(old_client) if old_client is not None else False
    return result
