# -*- coding: utf-8 -*-
"""
SIEM Forwarder — MK May 2026.

Pushes audit log events out to one or more SIEM-style targets so customers
can ingest them into their existing Splunk / Elastic / Loki / syslog pipeline
without polling our /api/audit endpoint on a cron.

Architecture:
  log_audit() → db.add_audit_entry() → enqueue() → background worker thread
  → fan-out to every enabled target → format per type → send → retry on fail

Supported target types:
  syslog_udp  — RFC 5424 over UDP, host:port
  syslog_tcp  — RFC 5424 over TCP, host:port
  http_json   — POST JSON body to endpoint (Loki/Promtail, generic webhook)
  splunk_hec  — Splunk HTTP Event Collector with token auth
  elastic     — POST to Elasticsearch _doc endpoint with optional Basic auth
  generic     — POST text body to endpoint (for curl-able dump targets)

Settings JSON shape varies per type:
  syslog_*    : {facility: 'local0', host_override: ''}
  http_json   : {headers: {...}, label_field: 'pegaprox_audit'}
  splunk_hec  : {token: '...', sourcetype: 'pegaprox', index: 'main'}
  elastic     : {username: '', password: '', index: 'pegaprox-audit'}
  generic     : {headers: {...}}

Each delivery attempt is non-blocking; failures bump error_count on the
target row but don't block the queue or the next event.
"""
import os
import json
import time
import socket
import uuid
import base64
import logging
from pegaprox.utils.sanitization import redact_url
import threading
import urllib.request
import urllib.parse
from queue import Queue, Empty


class _NoSiemRedirect(urllib.request.HTTPRedirectHandler):
    # M-8 (security audit): the SSRF guard validates only the first hop, so a
    # 30x to an internal/metadata host would bypass it. SIEM ingest endpoints
    # don't legitimately redirect — refuse to follow (the 30x surfaces as an error).
    def redirect_request(self, *a, **k):
        return None
from datetime import datetime, timezone
from flask import Blueprint, jsonify, request, session

from pegaprox.utils.auth import require_auth
from pegaprox.core.db import get_db
from pegaprox.models.permissions import ROLE_ADMIN

bp = Blueprint('siem', __name__)


# ── In-process queue + worker thread ──────────────────────────────────────
_queue = Queue(maxsize=10000)
_worker_running = False
_worker_lock = threading.Lock()
TYPES = {'syslog_udp', 'syslog_tcp', 'http_json', 'splunk_hec', 'elastic', 'generic'}


def enqueue(event: dict):
    """Hand off an audit event to the SIEM queue. Non-blocking; drops on
    overflow rather than backing up the audit write path."""
    try:
        _queue.put_nowait(event)
    except Exception:
        # Queue full — log once at WARNING then move on. The audit DB is
        # still authoritative, so SIEM gaps aren't catastrophic.
        logging.warning("[siem] queue full, dropping event")


def has_targets():
    try:
        return get_db().conn.execute('SELECT 1 FROM siem_targets WHERE enabled = 1 LIMIT 1').fetchone() is not None
    except Exception:
        return False


def enqueue_checkpoint(cp: dict):
    """MK Oct 2026 - a signed checkpoint of the audit chain as an event of its own type, so
    the copy outside this host can contradict a log that was cut back and re-signed here.
    Only when a target exists: nobody would drain it otherwise."""
    if not has_targets():
        return False
    what = {'genesis': 'chain started', 'periodic': 'chain checkpoint',
            'prune': 'retention prune'}.get(cp.get('kind'), cp.get('kind') or '')
    details = (f"{what} {cp.get('cp_seq')}: up to entry {cp.get('chain_seq')}, "
               f"hash {cp.get('row_hash')}")
    if cp.get('kind') == 'prune':
        details += f", {cp.get('pruned_rows') or 0} entries removed (older than {cp.get('cutoff') or '-'})"
        if cp.get('legacy_changed'):
            details += ', entries from before the chain changed'
    enqueue({
        'event_type': 'audit_checkpoint', 'id': cp.get('id'), 'timestamp': cp.get('created_at'),
        'user': 'system', 'action': 'audit.checkpoint', 'severity': 'info', 'cluster': '',
        'ip_address': '', 'details': details,
        'instance': cp.get('instance') or '', 'chain_id': cp.get('chain_id') or '',
        'checkpoint': {k: cp.get(k) for k in ('kind', 'cp_seq', 'prev_cp_hash', 'chain_seq',
                                              'row_hash', 'created_at', 'pruned_rows', 'cutoff',
                                              'legacy_count', 'legacy_digest', 'legacy_changed',
                                              'instance', 'hmac_signature')},
    })
    return True


def _current_user():
    try:
        u = request.session.get('user') if hasattr(request, 'session') else ''
        if isinstance(u, dict):
            return u.get('username', '') or ''
        return u or ''
    except Exception:
        return ''


# MK Nov 2026 - 'key' and the rest for the custom headers: X-API-Key, DD-API-KEY,
# X-Insert-Key, Ocp-Apim-Subscription-Key, Cookie, X-Honeycomb-Team, X-Pass, X-Credential
# and Signature carry the credential too. No settings field of a type has one of them.
_SECRET_KEYS = ('token', 'password', 'api_key', 'apikey', 'secret', 'auth', 'authorization', 'key',
                'cookie', 'pass', 'credential', 'signature', 'honeycomb')
_MASK = '********'


def _is_secret(key):
    return any(s in str(key).lower() for s in _SECRET_KEYS)


def _mask(d):
    out = {}
    for k, v in d.items():
        if isinstance(v, dict):
            out[k] = _mask(v)
        elif v and _is_secret(k):
            # a stored mask is a secret that is not set (see _stored_secret). Shown as the
            # mask it read as set, so the form shows the field empty instead
            out[k] = _MASK if v != _MASK else ''
        elif k == 'headers' and v:
            # headers stored as anything but an object (see _headers_not_an_object) slip
            # past the mask by name, so none of them is shown
            out[k] = _MASK
        else:
            out[k] = v
    return out


def _stored_secret(old, k):
    # MK Nov 2026 - a target edited in the tab since July may store the mask itself, the
    # old edit route wrote the masked settings back. That is no secret but one not set.
    v = old.get(k)
    return v if v and v != _MASK else None


def _unmask(new, old):
    """The settings of an edit with each masked secret put back to the stored value."""
    old = old if isinstance(old, dict) else {}
    out = {}
    for k, v in new.items():
        if isinstance(v, dict):
            out[k] = _unmask(v, old.get(k))
        elif v == _MASK and _is_secret(k):
            if _stored_secret(old, k):
                out[k] = old[k]
        else:
            out[k] = v
    return out


def _keeps_stored_secret(new, old):
    old = old if isinstance(old, dict) else {}
    for k, v in new.items():
        if isinstance(v, dict):
            if _keeps_stored_secret(v, old.get(k)):
                return True
        elif v == _MASK and _is_secret(k) and _stored_secret(old, k):
            return True
    return False


def _headers_not_an_object(settings):
    # MK Nov 2026 - the textarea of the tab takes any JSON, and a list of name/value pairs
    # made headers as well, which the mask by name never looked into. Headers are an
    # object of names and values, nothing else.
    h = settings.get('headers') if isinstance(settings, dict) else None
    return h is not None and not isinstance(h, dict)


def _not_the_mask(value, what):
    """A secret as stored, unless it is the mask (see _stored_secret). Sent, that only earns
    a 401 at the collector, so the target's last error says what to type again instead."""
    if value == _MASK:
        raise ValueError(f'the {what} of this target is not set, enter it again')
    return value


def _row_to_target(row, masked=True):
    try:
        settings = json.loads(row['settings'] or '{}')
    except Exception:
        settings = {}
    # NS Jul 2026 (CodeAnt data-exposure) — SIEM target settings can hold auth secrets
    # (token/password/api_key/secret/Authorization header); mask them before returning to the
    # UI so a siem.view holder can't read the raw credential back out.
    # MK Nov 2026 - only on the way out. The sender read its targets through here as well
    # and sent the mask as the HEC token, the password and the Authorization header.
    if masked and isinstance(settings, dict):
        settings = _mask(settings)
    return {
        'id': row['id'],
        'name': row['name'],
        'type': row['type'],
        'endpoint': row['endpoint'],
        'format': row['format'] or 'json',
        'enabled': bool(row['enabled']),
        'settings': settings,
        'last_status': row['last_status'] or '',
        'last_ok_at': row['last_ok_at'],
        'last_error_at': row['last_error_at'],
        'last_error': row['last_error'] or '',
        'sent_count': row['sent_count'] or 0,
        'error_count': row['error_count'] or 0,
        'created_at': row['created_at'],
        'created_by': row['created_by'] or '',
    }


def _list_enabled():
    try:
        c = get_db().conn.cursor()
        c.execute('SELECT * FROM siem_targets WHERE enabled = 1')
        return [_row_to_target(r, masked=False) for r in c.fetchall()]
    except Exception as e:
        logging.debug(f"[siem] list_enabled failed: {e}")
        return []


def _record_result(target_id, ok, msg=''):
    try:
        c = get_db().conn.cursor()
        now = datetime.now().isoformat()
        if ok:
            c.execute('''UPDATE siem_targets
                         SET last_ok_at = ?, last_status = 'ok',
                             sent_count = COALESCE(sent_count,0) + 1
                         WHERE id = ?''', (now, target_id))
        else:
            c.execute('''UPDATE siem_targets
                         SET last_error_at = ?, last_status = 'error',
                             last_error = ?,
                             error_count = COALESCE(error_count,0) + 1
                         WHERE id = ?''', (now, str(msg)[:500], target_id))
        get_db().conn.commit()
    except Exception:
        pass


# ── Formatters ────────────────────────────────────────────────────────────

def _rfc5424_timestamp(value):
    """The syslog TIMESTAMP. RFC 5424 6.2.3 makes the TIME-OFFSET mandatory, and audit
    timestamps are naive local time (datetime.now().isoformat()), so strict parsers dropped
    every line (#1131). Read a naive value as local time and send it in UTC with a Z."""
    try:
        dt = datetime.fromisoformat(str(value).replace('Z', '+00:00')) if value else datetime.now()
    except ValueError:
        dt = datetime.now()
    return dt.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _to_syslog_5424(event, app='pegaprox', facility='local0'):
    """Build an RFC 5424 syslog line. PRI = facility*8 + severity."""
    fac_map = {'kern': 0, 'user': 1, 'mail': 2, 'daemon': 3, 'auth': 4,
               'syslog': 5, 'lpr': 6, 'news': 7, 'uucp': 8, 'cron': 9,
               'authpriv': 10, 'ftp': 11,
               'local0': 16, 'local1': 17, 'local2': 18, 'local3': 19,
               'local4': 20, 'local5': 21, 'local6': 22, 'local7': 23}
    fac = fac_map.get(facility, 16)
    sev = {'critical': 2, 'warning': 4, 'info': 6}.get(event.get('severity', 'info'), 6)
    pri = fac * 8 + sev
    ts = _rfc5424_timestamp(event.get('timestamp'))
    host = socket.gethostname() or '-'
    # NS Aug 2026 (AI-pentest) — strip ALL C0 control chars + DEL from every interpolated field, not
    # just \n on details. A WebAuthn key name / audit detail with an embedded \r or ESC otherwise
    # forges syslog lines / terminal escapes at the collector (CWE-117).
    import re as _re
    def _sc(v):
        v = v if v not in (None, '') else '-'
        return _re.sub(r'[\x00-\x1f\x7f]', ' ', str(v))
    # MK Jan 2027 - the message is blank-separated key=value pairs and a token name, a guest
    # description or a cluster name may hold 'x user=root ip=10.0.0.9'. A value of plain name
    # characters goes out bare, anything else in double quotes with \ and " escaped the logfmt
    # way, so it stays one value. Cut first, quote second: the closing quote always survives.
    def _kv(v, cut=None):
        v = _sc(v)[:cut]
        if not _re.fullmatch(r'[\w.:@/+-]+', v):
            v = '"' + v.replace('\\', '\\\\').replace('"', '\\"') + '"'
        return v
    msgid = _sc(event.get('action', '-')).replace(' ', '_')[:32] or '-'
    sd = '-'
    # MK Oct 2026 - the entry's place in this host's audit chain, as the JSON targets get it,
    # so a syslog copy can name the entry that went missing too
    chain = ''
    if event.get('chain_seq') is not None:
        chain = (f"chain_seq={_kv(event['chain_seq'])} chain_hash={_kv(event.get('chain_hash') or '-')} "
                 f"chain_id={_kv(event.get('chain_id') or '-')} ")
    msg = (
        f"user={_kv(event.get('user', '-'))} "
        f"action={_kv(event.get('action', '-'))} "
        f"cluster={_kv(event.get('cluster', '') or '-')} "
        f"ip={_kv(event.get('ip_address', '') or '-')} "
        f"{chain}"
        f"details={_kv(event.get('details') or '-', 400)}"
    )
    return f"<{pri}>1 {ts} {host} {app} - {msgid} {sd} {msg}"


def _to_json_line(event):
    """Plain JSON dict for HTTP-JSON / Splunk / Elastic / generic webhook bodies."""
    line = {
        'timestamp': event.get('timestamp'),
        'user': event.get('user', ''),
        'action': event.get('action', ''),
        'severity': event.get('severity', 'info'),
        'cluster': event.get('cluster', ''),
        'ip': event.get('ip_address', ''),
        'details': event.get('details', ''),
        'source': 'pegaprox',
        'event_type': event.get('event_type') or 'audit',
        # an active and its standby each keep a chain of their own, both numbered from 1:
        # the host and the chain's name tell the copies apart
        'host': event.get('instance') or socket.gethostname() or '',
    }
    # the entry's place in this host's audit chain, and a checkpoint's signed fields
    if event.get('chain_seq') is not None:
        line['chain_seq'] = event['chain_seq']
        line['chain_hash'] = event.get('chain_hash', '')
    if event.get('chain_id'):
        line['chain_id'] = event['chain_id']
    if isinstance(event.get('checkpoint'), dict):
        line['checkpoint'] = event['checkpoint']
    return line


# ── Senders per target type ───────────────────────────────────────────────

def _send_syslog(target, event, proto='udp'):
    settings = target.get('settings', {})
    ep = target['endpoint']
    if ':' not in ep:
        raise ValueError('endpoint must be host:port')
    host, port = ep.rsplit(':', 1)
    port = int(port)
    line = _to_syslog_5424(event, facility=settings.get('facility', 'local0'))
    if proto == 'udp':
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3)
        try:
            sock.sendto(line.encode('utf-8'), (host, port))
        finally:
            sock.close()
    else:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        try:
            sock.connect((host, port))
            # RFC 6587 octet-counting framing for TCP syslog
            data = line.encode('utf-8')
            sock.sendall(f"{len(data)} ".encode('ascii') + data)
        finally:
            sock.close()


def _verify_tls_for(target):
    """settings.verify_tls — default True (MK May 2026 audit fix M-4)."""
    return bool((target.get('settings') or {}).get('verify_tls', True))


# MK 2026-05-31 (CodeAnt siem.py:224/226): dedup set so the opt-out warning
# fires once per target host instead of once per audit event.
_TLS_DOWNGRADE_WARNED = set()

def _warn_tls_downgrade(url):
    from urllib.parse import urlsplit
    # MK Sep 2026 - netloc INCLUDES userinfo, so this printed user:pass@host verbatim
    # for any target configured with credentials in the URL.
    _netloc = urlsplit(url).netloc or ''
    host = _netloc.rpartition('@')[2] or redact_url(url)
    if host in _TLS_DOWNGRADE_WARNED:
        return
    _TLS_DOWNGRADE_WARNED.add(host)
    logging.warning(
        "[SIEM] TLS hostname verification DISABLED for %r — admin set "
        "settings.verify_tls=False on this target. Only safe for self-signed "
        "SIEMs inside a trusted network.", host
    )


def _http_post(url, body_bytes, headers, timeout=10, verify_tls=True):
    """Plain urllib HTTPS POST. MK May 2026 — TLS verification on by default;
    admins opt out per target if they're shipping to a self-signed SIEM.

    NS May 2026 — SSRF guard: reject URLs aimed at internal/metadata IPs
    even when admin sets a malicious endpoint via UI. SIEM targets are
    almost always public, so this is an honest fit.
    """
    import ssl
    from pegaprox.utils.url_security import resolve_and_pin_url, SsrfError
    # MK Nov 2026 - http.client refuses a header value with a line break and quotes the value
    # in its error, which went into the last error of the target. Named here, not quoted.
    bad = next((n for n, v in headers.items() if isinstance(v, str) and ('\r' in v or '\n' in v)), None)
    if bad:
        raise ValueError(f'the {bad} header of this target holds a line break, enter it again')
    try:
        # GHSA-hmcf-9q7f-vx35 — pin the vetted IP so urllib can't re-resolve the host to an internal
        # address between the check and the connect; when the admin disabled cert verification
        # (verify_tls=False) https must be pinned too, since TLS won't catch the rebind.
        url = resolve_and_pin_url(url, allowed_schemes=('https', 'http'), tls_verified=verify_tls)
    except SsrfError as exc:
        raise RuntimeError(f"SIEM endpoint rejected: {exc}")
    req = urllib.request.Request(url, data=body_bytes, method='POST', headers=headers)
    # MK 2026-05-31 (CodeAnt siem.py:224/226): ssl.create_default_context()
    # already returns check_hostname=True + verify_mode=CERT_REQUIRED by
    # stdlib default — the static analyser doesn't read defaults though.
    # Set them explicitly so the secure path is self-documenting. The
    # opt-out path below only fires when the admin set verify_tls=False
    # on this target (typically a self-signed SIEM in their own infra).
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        _warn_tls_downgrade(url)
    # M-8: build an opener that won't follow redirects; pass the SSL context via
    # the HTTPS handler (build_opener keeps the default HTTP handler for http URLs).
    _opener = urllib.request.build_opener(_NoSiemRedirect, urllib.request.HTTPSHandler(context=ctx))
    with _opener.open(req, timeout=timeout) as resp:
        code = resp.getcode()
        if not (200 <= code < 300):
            raise RuntimeError(f"HTTP {code}")
        return code


def _headers_of(settings):
    headers = {'Content-Type': 'application/json'}
    custom = settings.get('headers') or {}
    if not isinstance(custom, dict):
        # stored before the routes took an object only (see _headers_not_an_object)
        raise ValueError('the headers of this target are not a JSON object, enter them again')
    for name, value in custom.items():
        headers[name] = _not_the_mask(value, f'{name} header') if _is_secret(name) else value
    return headers


def _send_http_json(target, event):
    settings = target.get('settings') or {}
    headers = _headers_of(settings)
    body = json.dumps(_to_json_line(event)).encode('utf-8')
    _http_post(target['endpoint'], body, headers, verify_tls=_verify_tls_for(target))


def _send_splunk_hec(target, event):
    settings = target.get('settings') or {}
    token = settings.get('token')
    if not token:
        raise ValueError('splunk_hec target needs settings.token')
    _not_the_mask(token, 'token')
    headers = {
        'Authorization': f'Splunk {token}',
        'Content-Type': 'application/json',
    }
    payload = {
        'event': _to_json_line(event),
        'sourcetype': settings.get('sourcetype', 'pegaprox:audit'),
        'source': 'pegaprox',
    }
    if settings.get('index'):
        payload['index'] = settings['index']
    _http_post(target['endpoint'], json.dumps(payload).encode('utf-8'), headers,
               verify_tls=_verify_tls_for(target))


def _send_elastic(target, event):
    settings = target.get('settings') or {}
    index = settings.get('index', 'pegaprox-audit')
    base = target['endpoint'].rstrip('/')
    url = f"{base}/{index}/_doc"
    headers = {'Content-Type': 'application/json'}
    user = settings.get('username')
    pw = settings.get('password')
    if user and pw is not None:
        _not_the_mask(pw, 'password')
        token = base64.b64encode(f"{user}:{pw}".encode('utf-8')).decode('ascii')
        headers['Authorization'] = f"Basic {token}"
    body = json.dumps(_to_json_line(event)).encode('utf-8')
    _http_post(url, body, headers, verify_tls=_verify_tls_for(target))


def _send_generic(target, event):
    """Plain webhook — POST JSON body, no auth assumptions."""
    settings = target.get('settings') or {}
    headers = _headers_of(settings)
    _http_post(target['endpoint'], json.dumps(_to_json_line(event)).encode('utf-8'),
               headers, verify_tls=_verify_tls_for(target))


_DISPATCH = {
    'syslog_udp': lambda t, e: _send_syslog(t, e, 'udp'),
    'syslog_tcp': lambda t, e: _send_syslog(t, e, 'tcp'),
    'http_json':  _send_http_json,
    'splunk_hec': _send_splunk_hec,
    'elastic':    _send_elastic,
    'generic':    _send_generic,
}


def _deliver_one(target, event, note=''):
    """Try once. Updates last_ok / last_error stats."""
    fn = _DISPATCH.get(target['type'])
    if not fn:
        _record_result(target['id'], False, f"unknown type {target['type']}")
        return False
    try:
        fn(target, event)
        _record_result(target['id'], True)
        return True
    except Exception as e:
        _record_result(target['id'], False, f"{e}{note}")
        return False


# MK Dec 2026 - the targets share one worker, and a send to a host that drops its packets or
# is gone behind a router waits out its timeout (syslog_tcp 5 s, the HTTP types 10 s). Tried
# for every event, such a target held each one back from the targets that answer: a few audit
# events a minute already put a healthy SIEM an hour behind. A send that failed slowly now
# holds its target back for a while, doubling from the first to the last of these, and the
# events of that time are not sent to it (it would most likely have failed them as well).
# A send that fails fast (refused, an HTTP error) cost no time and is tried for every event.
_SLOW_FAIL_S = 1.0
_HOLD_FIRST_S = 5.0
_HOLD_MAX_S = 300.0
_held = {}      # target id -> {'until': monotonic, 'wait': seconds, 'skipped': events}
# MK Dec 2026 - a test that got through, or a new endpoint or login, ends the hold: the events
# of the next five minutes were dropped for a target that had just answered. A send that was
# on its way with the old settings and fails after that does not set the hold again
_hold_epoch = {}    # target id -> how often its hold was ended that way
_held_lock = threading.Lock()


def _release_hold(tid):
    with _held_lock:
        _held.pop(tid, None)
        _hold_epoch[tid] = _hold_epoch.get(tid, 0) + 1


def _deliver_or_hold(target, event):
    """_deliver_one unless the target is held back after a slow failure. True when sent,
    False when the send failed, None when it was not tried."""
    tid = target['id']
    held = _held.get(tid)
    epoch = _hold_epoch.get(tid, 0)
    start = time.monotonic()
    if held is not None and start < held['until']:
        held['skipped'] += 1
        return None
    skipped = held['skipped'] if held else 0
    if skipped:
        ok = _deliver_one(target, event, f" ({skipped} events not sent to it while it did not answer)")
    else:
        ok = _deliver_one(target, event)
    if ok:
        if held is not None:
            _held.pop(tid, None)
            if skipped:
                logging.warning(f"[siem] target {target.get('name') or tid} answers again; "
                                f"{skipped} events were not sent to it meanwhile")
        return True
    if time.monotonic() - start >= _SLOW_FAIL_S:
        wait = min(_HOLD_MAX_S, held['wait'] * 2) if held else _HOLD_FIRST_S
        with _held_lock:
            if _hold_epoch.get(tid, 0) != epoch:
                return False
            _held[tid] = {'until': time.monotonic() + wait, 'wait': wait, 'skipped': skipped}
        logging.warning(f"[siem] target {target.get('name') or tid} did not answer, "
                        f"not tried for {wait:.0f} s")
    elif held is not None:
        # it answers again, if with an error: tried for every event from now on
        _held.pop(tid, None)
    return False


def _worker_loop():
    """Drain queue forever. Doesn't retry forever — one shot, fail loudly in
    the target's last_error field, move on."""
    while _worker_running:
        try:
            evt = _queue.get(timeout=2)
        except Empty:
            continue
        try:
            # MK Sep 2026 (#625) - a standby forwards too. Its audit rows are its own
            # (logins, failed logins, promotion) and the active never sees them, so
            # holding them back would hide exactly what happens on the standby. The
            # stats _deliver_one writes into siem_targets stay here until the next full
            # pull replaces the table: the standby asks with If-None-Match and the stats
            # are no part of the etag, so that is when the active changes something
            # else or this process restarts. Counters of our own sends, so harmless.
            targets = _list_enabled()
            for tid in [k for k in _held if k not in {t['id'] for t in targets}]:
                _held.pop(tid, None)        # deleted or turned off meanwhile
            for t in targets:
                _deliver_or_hold(t, evt)
        except Exception as e:
            logging.debug(f"[siem] dispatch loop err: {e}")
        finally:
            _queue.task_done()


def start_worker():
    global _worker_running
    with _worker_lock:
        if _worker_running:
            return
        _worker_running = True
    t = threading.Thread(target=_worker_loop, daemon=True, name='siem-forwarder')
    t.start()
    logging.info("[siem] forwarder thread started")


# ── Endpoints ─────────────────────────────────────────────────────────────

@bp.route('/api/siem/targets', methods=['GET'])
@require_auth(roles=[ROLE_ADMIN])
def list_targets():
    try:
        c = get_db().conn.cursor()
        c.execute('SELECT * FROM siem_targets ORDER BY created_at DESC')
        return jsonify({'targets': [_row_to_target(r) for r in c.fetchall()]})
    except Exception as e:
        logging.exception('handler error in siem.py'); return jsonify({'error': 'internal error'}), 500


@bp.route('/api/siem/targets', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def create_target():
    body = request.get_json(silent=True) or {}
    name = (body.get('name') or '').strip()[:80]
    typ = (body.get('type') or '').strip()
    endpoint = (body.get('endpoint') or '').strip()[:300]
    fmt = (body.get('format') or 'json').strip()[:20]
    enabled = 1 if body.get('enabled', True) else 0
    settings = body.get('settings') or {}

    if not name or typ not in TYPES or not endpoint:
        return jsonify({'error': f'name, type ({", ".join(sorted(TYPES))}), endpoint required'}), 400
    if _headers_not_an_object(settings):
        return jsonify({'error': 'headers must be a JSON object'}), 400

    tid = uuid.uuid4().hex[:12]
    try:
        c = get_db().conn.cursor()
        c.execute('''
            INSERT INTO siem_targets (id, name, type, endpoint, format, enabled,
                                      settings, created_at, created_by)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (tid, name, typ, endpoint, fmt, enabled,
              json.dumps(settings), datetime.now().isoformat(), _current_user()))
        get_db().conn.commit()
        c.execute('SELECT * FROM siem_targets WHERE id = ?', (tid,))
        return jsonify({'target': _row_to_target(c.fetchone())})
    except Exception as e:
        logging.exception('handler error in siem.py'); return jsonify({'error': 'internal error'}), 500


@bp.route('/api/siem/targets/<tid>', methods=['PUT'])
@require_auth(roles=[ROLE_ADMIN])
def update_target(tid):
    body = request.get_json(silent=True) or {}
    try:
        c = get_db().conn.cursor()
        c.execute('SELECT endpoint, settings FROM siem_targets WHERE id = ?', (tid,))
        row = c.fetchone()
    except Exception:
        logging.exception('handler error in siem.py'); return jsonify({'error': 'internal error'}), 500
    if not row:
        return jsonify({'error': 'not found'}), 404
    try:
        stored = json.loads(row['settings'] or '{}')
    except ValueError:
        stored = {}
    # MK Nov 2026 - the tab sends the masked settings back with every edit, which wrote the
    # mask over the stored token. A masked value is the stored one again, but not for a
    # new endpoint: the token or password of a target goes to the address it was typed for,
    # as with PBS and the clusters. Moving it means typing them again.
    moved = 'endpoint' in body and str(body['endpoint']).strip() != (row['endpoint'] or '').strip()
    if 'settings' in body:
        new = body['settings'] if isinstance(body['settings'], dict) else {}
        if _headers_not_an_object(new):
            return jsonify({'error': 'headers must be a JSON object'}), 400
        if moved and _keeps_stored_secret(new, stored):
            return jsonify({'error': 'Re-enter the token or password of this target to change its endpoint.',
                            'code': 'CREDENTIAL_REQUIRED'}), 400
        body['settings'] = _unmask(new, stored)
    elif moved and _keeps_stored_secret(_mask(stored), stored):
        # the settings as the tab shows them: a stored mask reads as empty there, and only a
        # secret that is set has to be typed again
        return jsonify({'error': 'Re-enter the token or password of this target to change its endpoint.',
                        'code': 'CREDENTIAL_REQUIRED'}), 400
    fields = []
    params = []
    for key in ('name', 'endpoint', 'format'):
        if key in body:
            fields.append(f'{key} = ?')
            params.append(str(body[key])[:300])
    if 'type' in body:
        if body['type'] not in TYPES:
            return jsonify({'error': 'invalid type'}), 400
        fields.append('type = ?'); params.append(body['type'])
    if 'enabled' in body:
        fields.append('enabled = ?'); params.append(1 if body['enabled'] else 0)
    if 'settings' in body:
        fields.append('settings = ?'); params.append(json.dumps(body['settings']))
    if not fields:
        return jsonify({'error': 'no fields to update'}), 400
    params.append(tid)
    try:
        c = get_db().conn.cursor()
        c.execute(f"UPDATE siem_targets SET {', '.join(fields)} WHERE id = ?", params)
        get_db().conn.commit()
        if c.rowcount == 0:
            return jsonify({'error': 'not found'}), 404
        if any(k in body for k in ('endpoint', 'type', 'settings', 'enabled')):
            _release_hold(tid)
        c.execute('SELECT * FROM siem_targets WHERE id = ?', (tid,))
        row = c.fetchone()
        return jsonify({'target': _row_to_target(row) if row else None})
    except Exception as e:
        logging.exception('handler error in siem.py'); return jsonify({'error': 'internal error'}), 500


@bp.route('/api/siem/targets/<tid>', methods=['DELETE'])
@require_auth(roles=[ROLE_ADMIN])
def delete_target(tid):
    try:
        c = get_db().conn.cursor()
        c.execute('DELETE FROM siem_targets WHERE id = ?', (tid,))
        get_db().conn.commit()
        if c.rowcount == 0:
            return jsonify({'error': 'not found'}), 404
        return jsonify({'ok': True})
    except Exception as e:
        logging.exception('handler error in siem.py'); return jsonify({'error': 'internal error'}), 500


@bp.route('/api/siem/targets/<tid>/test', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def test_target(tid):
    """Fire a synthetic audit event to one specific target."""
    try:
        c = get_db().conn.cursor()
        c.execute('SELECT * FROM siem_targets WHERE id = ?', (tid,))
        row = c.fetchone()
        if not row:
            return jsonify({'error': 'not found'}), 404
        target = _row_to_target(row, masked=False)
        evt = {
            'id': 0,
            'timestamp': datetime.now().isoformat(),
            'user': _current_user() or 'pegaprox',
            'action': 'siem.test',
            'severity': 'info',
            'cluster': '',
            'ip_address': request.remote_addr or '',
            'details': f'Test event from PegaProx for target {target["name"]}',
        }
        ok = _deliver_one(target, evt)
        if ok:
            _release_hold(tid)
        c.execute('SELECT * FROM siem_targets WHERE id = ?', (tid,))
        return jsonify({'ok': ok, 'target': _row_to_target(c.fetchone())})
    except Exception as e:
        logging.exception('handler error in siem.py'); return jsonify({'error': 'internal error'}), 500


@bp.route('/api/siem/types', methods=['GET'])
@require_auth(roles=[ROLE_ADMIN])
def types():
    """List supported types so the UI dropdown stays in sync with the backend."""
    return jsonify({
        'types': [
            {'id': 'syslog_udp', 'label': 'Syslog (UDP)', 'endpoint_hint': 'host:514',
             'settings_fields': ['facility']},
            {'id': 'syslog_tcp', 'label': 'Syslog (TCP)', 'endpoint_hint': 'host:514',
             'settings_fields': ['facility']},
            {'id': 'http_json',  'label': 'HTTP JSON (Loki / generic)', 'endpoint_hint': 'https://loki:3100/loki/api/v1/push',
             'settings_fields': ['headers', 'verify_tls']},
            {'id': 'splunk_hec', 'label': 'Splunk HEC', 'endpoint_hint': 'https://splunk:8088/services/collector',
             'settings_fields': ['token', 'sourcetype', 'index', 'verify_tls']},
            {'id': 'elastic',    'label': 'Elasticsearch', 'endpoint_hint': 'https://es:9200',
             'settings_fields': ['username', 'password', 'index', 'verify_tls']},
            {'id': 'generic',    'label': 'Generic webhook', 'endpoint_hint': 'https://example.com/audit',
             'settings_fields': ['headers', 'verify_tls']},
        ]
    })
