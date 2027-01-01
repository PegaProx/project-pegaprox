# -*- coding: utf-8 -*-
"""
Web Push (browser notifications) — MK May 2026.

Implements VAPID auth manually using `cryptography` so we don't pull in
pywebpush as a dep. We use the "wake-up" pattern:

  push provider --[empty body]--> service worker
  service worker --GET /api/push/inbox--> server
  service worker --showNotification--> user

This means the push provider never sees alert payloads, and the SW always
fetches the freshest data — old wake-ups can't show stale alerts.

VAPID key is generated once and stashed in server_settings.

Endpoints:
  GET    /api/push/vapid-key       -> public key (b64url)
  POST   /api/push/subscribe       -> save subscription
  POST   /api/push/unsubscribe     -> drop subscription
  POST   /api/push/test            -> send wake-up to caller's subs
  GET    /api/push/inbox           -> recent items for caller (since=<ts>)
  POST   /api/push/inbox/clear     -> mark all read

Notification handler is registered into alerts._notification_handlers via
register_alert_handler() (called from app.py).
"""
import os
import json
import time
import base64
import logging
import socket
import http.client
import urllib.parse
import urllib.request  # NS Jul 2026 — module-level `class _NoRedirect(urllib.request...)` needs
                       # this explicitly; `import urllib.parse` alone doesn't load urllib.request,
                       # so a fresh import order (CI) hit AttributeError before something else did.
from datetime import datetime, timedelta
from flask import Blueprint, jsonify, request
from concurrent.futures import ThreadPoolExecutor

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.backends import default_backend

from pegaprox.utils.auth import require_auth
from pegaprox.core.db import get_db
from pegaprox.api.helpers import safe_error

bp = Blueprint('push', __name__)

_VAPID_KEY_NAME = 'webpush_vapid_keypair'
_VAPID_SUBJECT = 'mailto:admin@pegaprox.local'

# Push send pool — non-blocking, alerts thread shouldn't wait on HTTPS round-trips
_send_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix='push-send')


# ──────────────────────────────────────────────────────────────────────────
# VAPID key management
# ──────────────────────────────────────────────────────────────────────────

def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode('ascii').rstrip('=')


def _b64url_decode(s: str) -> bytes:
    pad = '=' * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)

def _current_user():
    """Return the logged-in username string. PegaProx stores user in
    request.session (populated by @require_auth), NOT Flask's flask.session."""
    try:
        u = request.session.get('user') if hasattr(request, 'session') else ''
        if isinstance(u, dict):
            return u.get('username', '') or ''
        return u or ''
    except Exception:
        return ''



def _generate_vapid_keypair():
    priv = ec.generate_private_key(ec.SECP256R1(), default_backend())
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode('ascii')
    pub_numbers = priv.public_key().public_numbers()
    # uncompressed point: 0x04 || X(32) || Y(32)
    pub_raw = b'\x04' + pub_numbers.x.to_bytes(32, 'big') + pub_numbers.y.to_bytes(32, 'big')
    pub_b64 = _b64url(pub_raw)
    return {'private_pem': priv_pem, 'public_b64': pub_b64}


def _load_vapid():
    """Get VAPID keys; generate + persist on first call.

    MK May 2026 (audit fix M-1) — private key is now stored encrypted at rest
    using db._encrypt(), matching the pattern used by smtp_password,
    ldap_bind_password and oidc_client_secret. Old plaintext entries are
    re-encrypted in-place on first load.
    """
    db = get_db()
    c = db.conn.cursor()
    try:
        c.execute('SELECT value FROM server_settings WHERE key = ?', (_VAPID_KEY_NAME,))
        r = c.fetchone()
        if r and r['value']:
            try:
                stored = json.loads(r['value'])
                priv_pem_field = stored.get('private_pem', '')
                # detect already-encrypted vs legacy plaintext PEM
                if priv_pem_field.startswith(('aes256:', 'enc:')):
                    decrypted = db._decrypt(priv_pem_field)
                    if decrypted:
                        return {'private_pem': decrypted, 'public_b64': stored['public_b64']}
                    # fall through and regen if decrypt failed
                    logging.warning("[push] VAPID decrypt failed, regenerating keypair")
                else:
                    # Legacy plaintext — usable as-is, but rewrite encrypted
                    if '-----BEGIN' in priv_pem_field:
                        try:
                            enc = db._encrypt(priv_pem_field)
                            c.execute(
                                'INSERT OR REPLACE INTO server_settings (key, value) VALUES (?, ?)',
                                (_VAPID_KEY_NAME, json.dumps({
                                    'private_pem': enc,
                                    'public_b64': stored['public_b64'],
                                }))
                            )
                            db.conn.commit()
                            logging.info("[push] migrated VAPID private key to encrypted storage")
                        except Exception as e:
                            logging.warning(f"[push] VAPID re-encrypt failed (continuing with plaintext): {e}")
                        return stored
            except Exception:
                pass
    except Exception as e:
        logging.warning(f"[push] vapid load failed: {e}")

    kp = _generate_vapid_keypair()
    try:
        enc = db._encrypt(kp['private_pem'])
        c.execute(
            'INSERT OR REPLACE INTO server_settings (key, value) VALUES (?, ?)',
            (_VAPID_KEY_NAME, json.dumps({
                'private_pem': enc,
                'public_b64': kp['public_b64'],
            }))
        )
        db.conn.commit()
        logging.info("[push] generated new VAPID keypair (encrypted at rest)")
    except Exception as e:
        logging.error(f"[push] vapid persist failed: {e}")
    return kp


def _synced_vapid_public():
    """The public key as the active stored it, or None. Reads only: no keypair is
    made, migrated or re-encrypted, and the private half is not even decrypted."""
    try:
        c = get_db().conn.cursor()
        c.execute('SELECT value FROM server_settings WHERE key = ?', (_VAPID_KEY_NAME,))
        r = c.fetchone()
        stored = json.loads(r['value']) if r and r['value'] else {}
    except Exception as e:
        logging.warning(f"[push] vapid read failed: {e}")
        return None
    pub = stored.get('public_b64') if isinstance(stored, dict) else None
    return pub if isinstance(pub, str) and pub else None


def _vapid_jwt(audience: str) -> str:
    """Sign a VAPID JWT for one push-service origin. ES256."""
    kp = _load_vapid()
    priv = serialization.load_pem_private_key(
        kp['private_pem'].encode('ascii'), password=None, backend=default_backend()
    )
    header = {'typ': 'JWT', 'alg': 'ES256'}
    claims = {
        'aud': audience,
        'exp': int(time.time()) + 12 * 3600,
        'sub': _VAPID_SUBJECT,
    }
    h = _b64url(json.dumps(header, separators=(',', ':')).encode('ascii'))
    p = _b64url(json.dumps(claims, separators=(',', ':')).encode('ascii'))
    signing_input = f"{h}.{p}".encode('ascii')
    der_sig = priv.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, 'big') + s.to_bytes(32, 'big')
    return f"{h}.{p}.{_b64url(raw_sig)}"


# ──────────────────────────────────────────────────────────────────────────
# Inbox (push_inbox in-memory queue + DB-backed for resilience after restart)
# Kept tiny — drops anything older than 24h.
# ──────────────────────────────────────────────────────────────────────────

def _ensure_inbox_table():
    try:
        c = get_db().conn.cursor()
        c.execute('''
            CREATE TABLE IF NOT EXISTS push_inbox (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                title TEXT NOT NULL,
                body TEXT DEFAULT '',
                severity TEXT DEFAULT 'info',
                url TEXT DEFAULT '',
                tag TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                read_at TEXT
            )
        ''')
        c.execute('CREATE INDEX IF NOT EXISTS idx_push_inbox_user ON push_inbox(username, created_at DESC)')
        get_db().conn.commit()
    except Exception as e:
        logging.warning(f"[push] inbox table ensure failed: {e}")


_ensure_inbox_table()


def _push_to_inbox(username, title, body='', severity='info', url='', tag=''):
    try:
        c = get_db().conn.cursor()
        c.execute('''
            INSERT INTO push_inbox (username, title, body, severity, url, tag, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (username, title, body, severity, url, tag, datetime.now().isoformat()))
        get_db().conn.commit()
    except Exception as e:
        logging.warning(f"[push] inbox insert failed: {e}")


def _trim_inbox():
    """Drop entries older than 24h. Cheap, called from inbox endpoint."""
    try:
        cutoff = (datetime.now() - timedelta(hours=24)).isoformat()
        c = get_db().conn.cursor()
        c.execute('DELETE FROM push_inbox WHERE created_at < ?', (cutoff,))
        get_db().conn.commit()
    except Exception:
        pass


# ──────────────────────────────────────────────────────────────────────────
# Wake-up push send
# ──────────────────────────────────────────────────────────────────────────

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # H-4 (security audit): a push provider that 30x-redirects could bounce us
    # to an internal URL (SSRF). Wake-up pushes never legitimately redirect, so
    # don't follow — return the response as-is and treat it as a non-2xx.
    def redirect_request(self, *a, **k):
        return None


# MK Jan 2027 - the send checked the endpoint's name (a yes or a no) and urllib looked the
# name up again to connect. A name server answering with TTL 0 said public to the check and
# 127.0.0.1 to the connect: a TCP connection and a TLS ClientHello to any loopback or LAN
# port the subscriber picked, a port scan, the certificate check fails only after both. The
# send looks the name up once now, and dials the addresses of that answer and no others.
def _public_addresses(host):
    """The addresses one lookup of `host` returned, provided every one of them is public;
    [] when any is not, when the name itself is refused, or when the lookup fails."""
    from pegaprox.utils.url_security import is_safe_outbound_url, _resolve_all
    _h = f'[{host}]' if (':' in host and not host.startswith('[')) else host
    # what the name alone says (a metadata name, an address literal), without a lookup
    safe, _reason = is_safe_outbound_url(f'https://{_h}/', allow_private=False, require_resolution=False)
    if not safe:
        return []
    try:
        found = list(dict.fromkeys(str(ip) for ip in _resolve_all(host)))
    except (OSError, UnicodeError):
        return []
    return [] if any(_is_internal_or_metadata_host(a) for a in found) else found


class _VettedHTTPSConnection(http.client.HTTPSConnection):
    """An HTTPS connection that dials the addresses _public_addresses let through and never
    resolves the name itself. The TCP connect is all that differs: the name still goes into
    SNI, the certificate check and the Host header, so a push service sees no change."""
    addresses = ()

    def connect(self):
        # with an https_proxy from the environment the proxy is dialled, and it resolves the name
        if not self._tunnel_host:
            self._create_connection = self._connect_vetted
        super().connect()

    def _connect_vetted(self, address, *args):
        err = OSError(f'no vetted address for {address[0]}')
        for ip in self.addresses:
            try:
                return socket.create_connection((ip, address[1]), *args)
            except OSError as e:
                err = e
        raise err


class _VettedHTTPSHandler(urllib.request.HTTPSHandler):
    """The https handler of one send: each connection it opens dials `addresses`."""

    def __init__(self, addresses):
        super().__init__()
        self._addresses = list(addresses)

    def https_open(self, req):
        def _conn(host, **kwargs):
            conn = _VettedHTTPSConnection(host, **kwargs)
            conn.addresses = self._addresses
            return conn
        return self.do_open(_conn, req, context=self._context)


def _send_one(endpoint: str, sub_id: int):
    """Fire one wake-up push (no payload) to the given subscription."""
    try:
        import urllib.request
        parsed = urllib.parse.urlparse(endpoint)
        # H-4: re-validate the stored endpoint at SEND time, not just at subscribe.
        # The endpoint row could predate the M-12 validation. Fail closed on anything
        # that isn't an external https host, and dial only what that check saw
        addresses = _public_addresses(parsed.hostname) if parsed.scheme == 'https' and parsed.hostname else []
        if not addresses:
            logging.warning(f"[push] sub {sub_id} blocked — endpoint host not allowed: {parsed.hostname}")
            return False
        audience = f"{parsed.scheme}://{parsed.netloc}"
        jwt = _vapid_jwt(audience)
        kp = _load_vapid()

        req = urllib.request.Request(
            endpoint,
            data=b'',
            method='POST',
            headers={
                'Authorization': f"vapid t={jwt}, k={kp['public_b64']}",
                'TTL': '60',
                'Urgency': 'normal',
                'Content-Length': '0',
            }
        )
        _opener = urllib.request.build_opener(_NoRedirect, _VettedHTTPSHandler(addresses))
        with _opener.open(req, timeout=10) as resp:
            code = resp.getcode()
            if 200 <= code < 300:
                # success — reset failure counter
                try:
                    c = get_db().conn.cursor()
                    c.execute('UPDATE push_subscriptions SET failures = 0, last_used_at = ? WHERE id = ?',
                              (datetime.now().isoformat(), sub_id))
                    get_db().conn.commit()
                except Exception: pass
                return True
            logging.warning(f"[push] sub {sub_id} got {code}")
            return False
    except Exception as e:
        msg = str(e)
        logging.info(f"[push] sub {sub_id} send failed: {msg[:200]}")
        # 410 Gone → push provider says subscription is dead, drop it
        try:
            if '410' in msg or '404' in msg:
                c = get_db().conn.cursor()
                c.execute('DELETE FROM push_subscriptions WHERE id = ?', (sub_id,))
                get_db().conn.commit()
                logging.info(f"[push] dropped stale sub {sub_id}")
            else:
                c = get_db().conn.cursor()
                c.execute('UPDATE push_subscriptions SET failures = COALESCE(failures,0)+1 WHERE id = ?', (sub_id,))
                # auto-prune after 5 consecutive failures
                c.execute('DELETE FROM push_subscriptions WHERE id = ? AND failures >= 5', (sub_id,))
                get_db().conn.commit()
        except Exception: pass
        return False


def _wake_user(username: str):
    """Fan out wake-up pushes to all subs of a user."""
    try:
        c = get_db().conn.cursor()
        c.execute('SELECT id, endpoint FROM push_subscriptions WHERE username = ?', (username,))
        rows = list(c.fetchall())
    except Exception as e:
        logging.warning(f"[push] sub lookup failed: {e}")
        return
    for r in rows:
        _send_pool.submit(_send_one, r['endpoint'], r['id'])


def _wake_all():
    """Wake every subscriber (used for global cluster alerts)."""
    try:
        c = get_db().conn.cursor()
        c.execute('SELECT id, endpoint, username FROM push_subscriptions')
        rows = list(c.fetchall())
    except Exception as e:
        logging.warning(f"[push] sub-all lookup failed: {e}")
        return
    for r in rows:
        _send_pool.submit(_send_one, r['endpoint'], r['id'])


# ──────────────────────────────────────────────────────────────────────────
# Alert handler hook — registered into background.alerts._notification_handlers
# ──────────────────────────────────────────────────────────────────────────

def _alert_handler(alert_data: dict):
    """Receives every alert from background/alerts.py. Stores it in the inbox of
    each subscriber who may read it and sends their subscriptions a wake-up push."""
    try:
        title = alert_data.get('alert_name') or 'PegaProx Alert'
        body = alert_data.get('message') or ''
        sev = alert_data.get('severity', 'info')
        cid = alert_data.get('cluster_id', '')
        url = f"/?cluster={cid}#alerts" if cid else '/'
        tag = f"alert-{alert_data.get('alert_name','')}"

        # fan out to any user that has a subscription
        try:
            c = get_db().conn.cursor()
            c.execute('SELECT DISTINCT username FROM push_subscriptions')
            users = [r['username'] for r in c.fetchall()]
        except Exception:
            users = []

        # NS Jul 2026 (CodeAnt exploitation — cross-tenant alert leak) — a cluster-scoped alert
        # must only reach subscribers who can actually reach that cluster. The old unconditional
        # fan-out wrote tenant-B alert content (cluster/node/VM names, live metric %) into EVERY
        # subscriber's inbox, and _wake_all() pushed it to every browser. Tenant is the isolation
        # boundary and is always present in the reconstructed user, so cross-tenant is closed;
        # admins / default-tenant users (get_user_clusters -> None) still receive everything;
        # cluster-less system alerts (no cid) go to all. Fail CLOSED on a lookup error.
        from pegaprox.utils.rbac import get_user_clusters
        from pegaprox.utils.auth import load_users
        from pegaprox.api.helpers import alert_scope
        _all_users = load_users()
        targets = [(alert_data.get('target_type') or 'cluster', alert_data.get('target_id'))]
        # the summary of an event rule names the alerts it stands for: each has to be readable
        targets += [tuple(t) for t in (alert_data.get('targets') or ())
                    if isinstance(t, (list, tuple)) and len(t) == 2]
        for u in users:
            if cid:
                # NS Jul 2026 (CodeAnt re-scan — fail-open fix) — a subscriber whose user record
                # is MISSING/DELETED (still has a push_subscription row) previously reconstructed
                # to {} -> get_user_clusters({}) -> None -> treated as all-cluster admin -> received
                # EVERY tenant's alerts. Fail CLOSED: an unknown/deleted/tenant-less subscriber gets
                # no cluster-scoped alert. (get_user_clusters returns None only for a *real* admin/
                # default-tenant record, not for a missing one.)
                urec = _all_users.get(u)
                if not urec:
                    continue
                try:
                    udict = dict(urec)
                    udict['username'] = u
                    allowed = get_user_clusters(udict)   # None => all clusters (real admin/default-tenant)
                except Exception:
                    continue                              # fail closed — never leak on error
                if allowed is not None and cid not in allowed:
                    continue
                # reaching the cluster is not seeing all of it: a subscriber confined to a
                # pool or to some guests, or without node.view, gets what the active-alerts
                # list shows them. Asked of everyone, a default-tenant account (allowed is
                # None) can hold a pool grant here too.
                try:
                    sees = alert_scope(udict, cid)
                    if sees is not None and not all(sees(*t) for t in targets):
                        continue
                except Exception:
                    continue
            elif alert_data.get('target_type') == 'instance' and not _sees_every_cluster(_all_users.get(u), u):
                # the HA group's own alerts: a missed schedule names actions of every cluster
                continue
            _push_to_inbox(u, title, body, sev, url, tag)
            _wake_user(u)
    except Exception as e:
        logging.debug(f"[push] alert_handler swallowed: {e}")


def _sees_every_cluster(urec, username):
    """Whether a subscriber sees every cluster whole: no tenant limits it, and no pool
    grant or guest ACL confines it in any of them. An alert about this instance and its
    HA group goes to these subscribers only. Fails closed."""
    if not urec:
        return False
    try:
        from pegaprox.globals import cluster_managers
        from pegaprox.utils.rbac import acts_as_admin, get_user_clusters
        from pegaprox.api.helpers import caller_is_scoped
        udict = dict(urec, username=username)
        if acts_as_admin(udict):
            return True
        if get_user_clusters(udict, include_pools=False) is not None:
            return False
        return not any(caller_is_scoped(udict, cid) for cid in list(cluster_managers))
    except Exception:
        return False


def register_alert_handler():
    """Attaches _alert_handler to alerts._notification_handlers if not already."""
    try:
        from pegaprox.background import alerts as alerts_mod
        if _alert_handler not in alerts_mod._notification_handlers:
            alerts_mod._notification_handlers.append(_alert_handler)
            logging.info("[push] alert handler registered")
    except Exception as e:
        logging.warning(f"[push] could not register alert handler: {e}")


# ──────────────────────────────────────────────────────────────────────────
# Endpoints
# ──────────────────────────────────────────────────────────────────────────

@bp.route('/api/push/vapid-key', methods=['GET'])
@require_auth()
def vapid_key():
    # MK Sep 2026 (#625) - the keypair is shared configuration in server_settings. A
    # standby that generated or rewrote one here would hand out its own public key, and
    # keep that row apart from the active's until the active changed something itself.
    from pegaprox.core import ha
    if ha.is_standby():
        pub = _synced_vapid_public()
        if not pub:
            return jsonify({'error': 'Push notifications are not available on a standby until '
                                     'the active instance has set them up',
                            'code': 'HA_STANDBY'}), 409
        return jsonify({'public_key': pub})
    kp = _load_vapid()
    return jsonify({'public_key': kp['public_b64']})


def _is_internal_or_metadata_host(host):
    """Block RFC1918 / loopback / link-local / cloud metadata endpoints.
    MK May 2026 (audit fix M-12) — even though wake-up pushes carry no body,
    a malicious subscriber could turn the SIEM-style queue into a port-scan
    or metadata-fetch oracle by registering an internal endpoint and watching
    /api/siem/targets-style status fields. Blocking at subscribe time makes
    the attack surface basically nil."""
    if not host:
        return True
    # sec (private disclosure Sep 2026 — audit): delegate to the central SSRF guard. The old inline
    # check FAILED OPEN when DNS didn't resolve ("can't resolve — let it through") and used an
    # IPv4-only socket.gethostbyname, so an IPv6-only or 6to4/NAT64/Teredo-encoded internal target
    # slipped past. is_safe_outbound_url resolves + fails CLOSED and classifies transition addresses.
    # It pins nothing: a send dials the addresses _public_addresses vetted. public/safe => not
    # internal; anything it rejects => block.
    try:
        from pegaprox.utils.url_security import is_safe_outbound_url
        # parsed.hostname is bracket-free, so re-bracket a bare IPv6 literal or the URL is malformed
        _h = f'[{host}]' if (':' in host and not host.startswith('[')) else host
        safe, _reason = is_safe_outbound_url(f'https://{_h}/', allow_private=False)
        return not safe   # guard says safe(public) => not internal; anything it rejects => block
    except Exception:
        return True   # fail closed


def _reject_api_token(what):
    """Refuse an API-token session on the routes that carry alert CONTENT.

    MK Sep 2026 - a Web Push subscription is registered under the caller's username,
    and _alert_handler decides what to deliver from that account's stored record. An
    API token presents its owner's name, so a token deliberately capped at viewer could
    register an https endpoint of its choosing and have every cluster the OWNER can see
    delivered to it - cluster, node and guest names plus live metrics, none of which the
    token itself may read. The inbox is the same content through a different door.

    A push subscription comes out of a service worker in a browser. A token has no
    browser, so there is nothing legitimate to break here. Returns an error response,
    or None.
    """
    if not (getattr(request, 'session', None) or {}).get('api_token'):
        return None
    return jsonify({'error': f'{what} is not available to API tokens - '
                             'use an interactive session'}), 403


@bp.route('/api/push/subscribe', methods=['POST'])
@require_auth()
def subscribe():
    _terr = _reject_api_token('Push subscription')
    if _terr:
        return _terr
    body = request.get_json(silent=True) or {}
    endpoint = body.get('endpoint')
    keys = body.get('keys') or {}
    p256dh = keys.get('p256dh')
    auth = keys.get('auth')
    ua = (request.headers.get('User-Agent') or '')[:200]
    if not endpoint or not p256dh or not auth:
        return jsonify({'error': 'endpoint, keys.p256dh, keys.auth required'}), 400

    # MK May 2026 (audit fix M-12) — endpoint URL validation. Must be HTTPS,
    # must point at a reachable public host (or, for self-hosted push services,
    # at least not a local/RFC1918/metadata address).
    try:
        u = urllib.parse.urlparse(endpoint)
    except Exception:
        u = None
    if (not u or u.scheme != 'https' or not u.hostname):
        return jsonify({'error': 'endpoint must be a valid https URL'}), 400
    if _is_internal_or_metadata_host(u.hostname):
        logging.warning(f"[push] subscribe rejected — internal/metadata host: {u.hostname}")
        return jsonify({'error': 'endpoint host is not allowed'}), 400

    user = _current_user()
    if not user:
        return jsonify({'error': 'session missing', 'code': 'AUTH_REQUIRED'}), 401

    try:
        # sec (audit): the upsert used to overwrite `username` too, so anyone who knew a victim's
        # endpoint could re-point it at their own account — the victim then received the
        # attacker's alerts and stopped receiving their own. Only the owner may refresh a row.
        c = get_db().conn.cursor()
        c.execute('''
            INSERT INTO push_subscriptions (username, endpoint, p256dh, auth, user_agent, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(endpoint) DO UPDATE SET
                p256dh=excluded.p256dh,
                auth=excluded.auth,
                user_agent=excluded.user_agent,
                failures=0
            WHERE push_subscriptions.username = excluded.username
        ''', (user, endpoint, p256dh, auth, ua, datetime.now().isoformat()))
        get_db().conn.commit()
        return jsonify({'ok': True})
    except Exception as e:
        return jsonify({'error': safe_error(e)}), 500


@bp.route('/api/push/unsubscribe', methods=['POST'])
@require_auth()
def unsubscribe():
    body = request.get_json(silent=True) or {}
    endpoint = body.get('endpoint')
    if not endpoint:
        return jsonify({'error': 'endpoint required'}), 400
    try:
        # sec (audit): scoped to the caller — an endpoint alone used to be enough to delete
        # someone else's subscription.
        c = get_db().conn.cursor()
        c.execute('DELETE FROM push_subscriptions WHERE endpoint = ? AND username = ?',
                  (endpoint, request.session.get('user', '')))
        get_db().conn.commit()
        return jsonify({'ok': True})
    except Exception as e:
        return jsonify({'error': safe_error(e)}), 500


@bp.route('/api/push/subscriptions', methods=['GET'])
@require_auth()
def list_subs():
    # MK Jan 2027 - the list carries each endpoint of the owner, and unsubscribe wants no more
    # than one: a viewer token read them and removed the owner's subscriptions, which stopped
    # the owner's push alerts
    _terr = _reject_api_token('The list of push subscriptions')
    if _terr:
        return _terr
    user = _current_user()
    try:
        c = get_db().conn.cursor()
        c.execute('''SELECT id, endpoint, user_agent, created_at, last_used_at, failures
                     FROM push_subscriptions WHERE username = ? ORDER BY created_at DESC''', (user,))
        out = []
        for r in c.fetchall():
            d = dict(r)
            # truncate endpoint URL for display privacy
            ep = d.get('endpoint', '')
            d['endpoint_short'] = (ep[:32] + '…' + ep[-12:]) if len(ep) > 50 else ep
            out.append(d)
        return jsonify({'subscriptions': out})
    except Exception as e:
        return jsonify({'error': safe_error(e)}), 500


@bp.route('/api/push/test', methods=['POST'])
@require_auth()
def send_test():
    # MK Jan 2027 - each test push goes to every endpoint of the owner, and _send_one drops one
    # after a few failed deliveries: a token calling it in a loop removed them. The page sends
    # it from a signed-in session
    _terr = _reject_api_token('The test push')
    if _terr:
        return _terr
    user = _current_user()
    if not user:
        return jsonify({'error': 'session missing', 'code': 'AUTH_REQUIRED'}), 401
    _push_to_inbox(user,
                   'PegaProx — Test Push',
                   'If you see this, browser notifications are working.',
                   'info', '/', 'test-push')
    _wake_user(user)
    return jsonify({'ok': True})


@bp.route('/api/push/inbox', methods=['GET'])
@require_auth()
def inbox():
    _terr = _reject_api_token('The notification inbox')
    if _terr:
        return _terr
    user = _current_user()
    if not user:
        return jsonify({'items': []})
    _trim_inbox()
    since = request.args.get('since', '')  # iso timestamp
    only_unread = request.args.get('unread', '').lower() in ('1', 'true', 'yes')
    try:
        c = get_db().conn.cursor()
        q = 'SELECT * FROM push_inbox WHERE username = ?'
        params = [user]
        if since:
            q += ' AND created_at > ?'
            params.append(since)
        if only_unread:
            q += ' AND read_at IS NULL'
        q += ' ORDER BY created_at DESC LIMIT 50'
        c.execute(q, params)
        rows = [dict(r) for r in c.fetchall()]
        return jsonify({'items': rows})
    except Exception as e:
        return jsonify({'error': safe_error(e)}), 500


@bp.route('/api/push/inbox/clear', methods=['POST'])
@require_auth()
def inbox_clear():
    _terr = _reject_api_token('The notification inbox')
    if _terr:
        return _terr
    user = _current_user()
    try:
        c = get_db().conn.cursor()
        c.execute('UPDATE push_inbox SET read_at = ? WHERE username = ? AND read_at IS NULL',
                  (datetime.now().isoformat(), user))
        get_db().conn.commit()
        return jsonify({'ok': True})
    except Exception as e:
        return jsonify({'error': safe_error(e)}), 500
