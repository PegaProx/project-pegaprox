# -*- coding: utf-8 -*-
"""
PegaProx Flask App Factory - Layer 8
Creates and configures the Flask application.
"""

import io
import ipaddress
import json
import os
import re
import sys
import time
import errno
import stat
import logging
import threading
import signal
import gc
import multiprocessing
import ssl
import socket
import weakref
from greenlet import GreenletExit

from flask import Flask, jsonify, request
from flask_cors import CORS
from flask_sock import Sock
from flask_compress import Compress
from pathlib import Path
from werkzeug.datastructures import EnvironHeaders

from pegaprox.constants import (
    PEGAPROX_VERSION, PEGAPROX_BUILD,
    SESSION_TIMEOUT, SSL_CERT_FILE, SSL_KEY_FILE, SSL_DIR,
    API_RATE_LIMIT, API_RATE_WINDOW, SSH_MAX_CONCURRENT,
)
from pegaprox import globals as g
from pegaprox.api import register_blueprints
from pegaprox.core import incus_routes
from pegaprox.utils.auth import BODY_DEADLINE_ENVIRON
from pegaprox.utils.realtime import fd_budget


def get_allowed_origins():
    """Get list of allowed CORS origins (dynamic for Open Source)"""
    origins = set()

    # 1. Environment variable origins (highest priority)
    if g._cors_origins_env:
        for origin in g._cors_origins_env.split(','):
            origin = origin.strip()
            if origin and origin != '*':
                origins.add(origin)

    # 2. Auto-detected origins from successful logins
    origins.update(g._auto_allowed_origins)

    # 3. If nothing configured, allow requests without Origin header (same-origin)
    # This is safe because browsers always send Origin header for cross-origin requests
    if not origins:
        return None  # None = no CORS headers = same-origin only

    return list(origins)


def add_allowed_origin(origin: str):
    """Add an origin to the auto-allowed list (called on successful login)"""
    if origin and origin.startswith(('http://', 'https://')) and origin != '*':
        g._auto_allowed_origins.add(origin)
        logging.info(f"Auto-allowed CORS origin: {origin}")


def create_app():
    """Flask application factory."""
    # root_path must point to the project root (parent of pegaprox/)
    # so that send_from_directory('web', ...) and other relative paths work
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    app = Flask(__name__, root_path=project_root)

    # CORS Configuration - NS: Feb 2026 - only enable if origins are explicitly set
    if g._cors_origins_env:
        allowed_origins = [o.strip() for o in g._cors_origins_env.split(',') if o.strip() and o.strip() != '*']
        if allowed_origins:
            CORS(app, supports_credentials=True, resources={
                r"/api/*": {
                    "origins": allowed_origins,
                    "methods": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
                    "allow_headers": ["Content-Type", "Authorization", "X-Username", "X-Session-Id"],
                    "expose_headers": ["Content-Type"],
                    "supports_credentials": True
                }
            })
    # else: no CORS init = browser same-origin policy applies (safest default)

    # Gzip compression
    # MK Nov 2026 - text/javascript is what Python 3.12+ guesses for .js, Flask's /static
    # sends that, and react, chart, jspdf and noVNC went out uncompressed
    app.config['COMPRESS_MIMETYPES'] = [
        'text/html', 'text/css', 'text/xml', 'text/plain', 'text/javascript',
        'application/json', 'application/javascript', 'application/xml'
    ]
    app.config['COMPRESS_LEVEL'] = 6
    app.config['COMPRESS_MIN_SIZE'] = 500
    # MK Nov 2026 - a file response is a stream, and flask-compress leaves gzip out for
    # streams by default: a client that only offers gzip got /static/css as it is
    app.config['COMPRESS_ALGORITHM_STREAMING'] = ['zstd', 'br', 'gzip', 'deflate']
    # The page (utils/index_page.py) brings its own codings and ETags and is marked for it.
    # flask-compress must not touch it, it would even gzip the plain one for "gzip;q=0".
    app.config['COMPRESS_REGISTER'] = False
    _compress = Compress(app)

    @app.after_request
    def compress_response(response):
        if getattr(response, 'pp_encoded', False):
            return response
        coded = 'Content-Encoding' in response.headers
        response = _compress.after_request(response)
        # send_file compared If-None-Match with the file's plain ETag before flask-compress put
        # ":gzip" (":zstd", ...) behind it, and for a stream flask-compress only looks again on
        # /static. So /portal, /status and /sw.js never got their 304 once they were compressed.
        if (response.is_streamed and not coded and 'Content-Encoding' in response.headers
                and request.method in ('GET', 'HEAD')):
            response.make_conditional(request)
        return response

    # Max request size - NS: Feb 2026 - separate limit for file uploads (#82)
    _default_max = int(os.environ.get('PEGAPROX_MAX_REQUEST_SIZE', 10 * 1024 * 1024))  # 10 MB default for API
    _upload_max = int(os.environ.get('PEGAPROX_MAX_UPLOAD_SIZE', 100 * 1024 * 1024 * 1024))  # MK: 100 GB for uploads (#116)
    app.config['MAX_CONTENT_LENGTH'] = _upload_max  # set high, we check per-route below
    # NS Oct 2026 - a flight recorder bundle is checked by sending it back whole, and at its
    # caps it is larger than an API call may be: that route takes what a standby may hand
    # to the active (ha.FORWARD_MAX_BODY)
    from pegaprox.core.ha import FORWARD_MAX_BODY as _bundle_max
    _BUNDLE_PATHS = ('/api/timeline/evidence/verify',)
    # MK Dec 2026 - the import of an Incus backup takes the tarball as the body itself
    # (api/incus_backups_api.py, streamed to the member as it comes): that route, and no other,
    # takes application/octet-stream and nothing else
    _RAW_BODY_ENDPOINTS = frozenset(('incus_backups.import_backup',))

    # Request validation & rate limiting
    # LW: Mar 2026 - ACME HTTP-01 challenge route, must be unauthenticated (#96)
    @app.route('/.well-known/acme-challenge/<token>')
    def acme_challenge(token):
        from pegaprox.core.acme import get_challenge_response
        response = get_challenge_response(token)
        if response:
            return response, 200, {'Content-Type': 'text/plain'}
        return '', 404

    @app.before_request
    def validate_request():
        if request.path.startswith('/static/') or request.path.startswith('/images/'):
            return None
        if request.path.startswith('/ws'):
            return None
        # MK: Mar 2026 - ACME challenges must bypass all security checks (#96)
        if request.path.startswith('/.well-known/'):
            return None

        # NS: Feb 2026 - per-route size limits: uploads get the big limit, everything else 10MB
        # MK: Mar 2026 - removed global config mutation, was causing 413s on subsequent uploads (#119)
        is_upload = request.path.endswith('/upload')
        max_size = _upload_max if is_upload else _default_max
        if request.path in _BUNDLE_PATHS:
            max_size = max(_default_max, _bundle_max)
        if request.content_length and request.content_length > max_size:
            return jsonify({'error': f'Request too large. Max {max_size // (1024*1024)} MB'}), 413
        # H-6 (security audit): a chunked Transfer-Encoding request carries NO
        # Content-Length, so the check above is skipped and an unauth client could
        # stream an unbounded body → OOM DoS. Pin werkzeug's per-request cap so the
        # limit is enforced when the body is actually read (counts real bytes,
        # works for chunked too). Per-request, not a global config mutation — so
        # uploads keep their big ceiling without the #119 cross-request race.
        try:
            request.max_content_length = max_size
        except Exception:
            pass

        if request.path.startswith('/api/'):
            skip_paths = ['/api/auth/login', '/api/auth/check', '/api/events', '/api/health', '/api/sse',
                          '/api/vmware/migrations']
            # MK Sep 2026 (#625) - a group member's signed call is not a client: every
            # write a standby forwards comes from its one address, next to its sync, and
            # the forwarded request counts against the client's own address inside
            peer_call = False
            if request.path.startswith('/api/ha/peer/'):
                from pegaprox.api.ha import signed_member_call
                peer_call = signed_member_call()
            # MK Nov 2026 - the same for a federation member's signed call: a lease round
            # and the sync come from one member address. Switched off (the default), no
            # call is a member's and none is checked
            if request.path.startswith('/api/federation/peer/'):
                from pegaprox.core import federation as _fed_core
                if _fed_core.enabled():
                    if request.path in ('/api/federation/peer/relay',
                                        '/api/federation/peer/relay/upload',
                                        '/api/federation/peer/relay/stream'):
                        # a relayed request is judged by its headers, under its own domain;
                        # the budgets per sending site stand in for the address limit
                        from pegaprox.core import federation_relay as _fed_relay
                        peer_call = _fed_relay.header_verdict(request)[0] in ('member', 'busy')
                    else:
                        from pegaprox.api.federation import request_fed_peer
                        peer_call = request_fed_peer()[0] == 'member'
            # and a relayed request run here: the outer call was counted against its site's
            # budgets, and the address it carries is the user's at that site, for the audit.
            # Counted against it, a member could spend the window of any address here
            from pegaprox.utils.auth import RELAY_ENVIRON
            if request.environ.get(RELAY_ENVIRON):
                peer_call = True
            if not peer_call and not any(request.path.startswith(p) for p in skip_paths):
                # the portal_only hook below looks API tokens up only for a counted request
                request.environ['pegaprox.rate_counted'] = True
                # NS: Mar 2026 - use centralized get_client_ip, respects trusted_proxies
                from pegaprox.utils.audit import get_client_ip
                client_ip = get_client_ip()

                if not _check_api_rate_limit(client_ip):
                    logging.warning(f"Rate limit exceeded for {client_ip}")
                    return jsonify({
                        'error': 'Rate limit exceeded. Please slow down.',
                        'retry_after': API_RATE_WINDOW
                    }), 429

        if request.method in ['POST', 'PUT', 'PATCH'] and request.content_length:
            content_type = request.content_type or ''
            allowed_types = ['application/json', 'multipart/form-data', 'application/x-www-form-urlencoded']
            # MK Dec 2026 - a raw-body route takes its octet-stream here as well; any other body is
            # its own to refuse (415), once require_auth and the portal check have seen the caller
            if request.endpoint in _RAW_BODY_ENDPOINTS:
                allowed_types = allowed_types + ['application/octet-stream']
            if not any(t in content_type for t in allowed_types):
                if request.content_length > 0:
                    return jsonify({'error': 'Invalid Content-Type'}), 415

        # NS: Mar 2026 — CSRF check for multipart uploads.
        # MK May 2026 (audit fix H-1) — also enforced for application/json
        # POST/PUT/PATCH/DELETE. Earlier the assumption was "JSON triggers
        # CORS preflight which blocks cross-origin", which is true for the
        # browser path but doesn't help against subdomain takeover, mis-
        # configured trusted-proxy reflecting Origin, or non-browser tools
        # that already have a session cookie. So now: every state-changing
        # /api/* request must come with X-Requested-With or a matching Origin.
        # Exempt: unauth flows (login, OIDC redirects) where we have no
        # session yet to protect.
        _CSRF_EXEMPT = (
            '/api/auth/login',
            '/api/auth/setup',  # MK May 2026 — first-run wizard, no session yet
            '/api/auth/oidc/authorize',
            '/api/auth/oidc/callback',
            '/api/auth/oidc/config',
            '/api/auth/check',
            '/api/auth/validate',
            '/api/auth/logout',  # logout is idempotent + harmless
            '/api/health',
            '/api/webauthn/auth/begin',
            '/api/webauthn/auth/finish',
            # MK Sep 2026 - the automated installer is not a browser: it carries no
            # session to protect and cannot be made to send Origin or X-Requested-With.
            # Both of these are gated by the installation token instead.
            '/api/auto-install/answer',
            '/api/auto-install/progress',
        )
        if (request.method in ('POST', 'PUT', 'PATCH', 'DELETE')
                and request.path.startswith('/api/')
                and request.path not in _CSRF_EXEMPT):
            # NS Jul 2026 (CodeAnt CSRF) — the CSRF check must run for EVERY state-changing
            # non-exempt /api/* request, not only JSON/form bodies: a cross-site form with
            # enctype=text/plain is a browser "simple request" that previously skipped this gate.
            if True:
                has_xhr = request.headers.get('X-Requested-With') == 'XMLHttpRequest'
                origin = request.headers.get('Origin', '')
                referer = request.headers.get('Referer', '')
                allowed_origins = get_allowed_origins() or []
                # NS: only trust the forwarded host from a trusted proxy — otherwise a client
                # sets X-Forwarded-Host to its own domain and its foreign Origin matches.
                # (Same discipline as X-Forwarded-Proto in add_security_headers below.)
                from pegaprox.utils.audit import _is_trusted_proxy
                fwd_host = (request.headers.get('X-Forwarded-Host', '')
                            if _is_trusted_proxy(request.remote_addr) else '')

                # NS May 2026 (#382 follow-up) — safer Origin matcher.
                # The previous version used `value.startswith(f"{scheme}://{host}")`
                # which (a) had a suffix-confusion bug — `https://pegaprox.com`
                # would match an Origin of `https://pegaprox.com.attacker.com`
                # because that string really does start with the substring —
                # and (b) was strict about scheme, which broke users behind
                # Apache/nginx reverse proxies that don't forward
                # X-Forwarded-Proto (cklabautermann's report).
                # New approach: parse the URL, compare *hostname* (and port
                # if both sides specify one). Scheme is irrelevant for CSRF;
                # the browser controls Origin and won't lie about hostname.
                # HTTPS enforcement happens elsewhere (HSTS, secure cookie flag).
                from urllib.parse import urlparse

                def _collapse_folded_host(hp):
                    # NS Jul 2026 (#626) — a duplicated `Host` header (e.g. a reverse
                    # proxy injecting its own Host on top of one the client already
                    # sent) is folded by the WSGI layer into a comma-joined value such
                    # as "example.com, example.com". Collapse it ONLY when every part
                    # is identical; a value carrying genuinely different hosts is
                    # ambiguous/hostile and is left intact so it fails the match below
                    # (fail-closed — we never pick one host out of a conflicting set).
                    if ',' not in hp:
                        return hp
                    parts = [p.strip() for p in hp.split(',') if p.strip()]
                    # Host names are case-insensitive, so "Example.com, example.com"
                    # is still one host — collapse it. Genuinely different hosts
                    # (even ignoring case) are left intact and fail the match.
                    if parts and all(p.lower() == parts[0].lower() for p in parts):
                        return parts[0]
                    return hp

                def _host_port(hp):
                    # split request.host or fwd_host into (host, port|None)
                    if not hp: return ('', None)
                    hp = _collapse_folded_host(hp)
                    # NS Oct 2026 (#1155) - an IPv6 literal host arrives bracketed, as
                    # "[2001:db8::1]" or "[2001:db8::1]:8443". The bare rpartition(':')
                    # below both mis-split it and left req_host bracketed, while
                    # urlparse().hostname on the Origin side strips the brackets, so the
                    # origin match never equalled it. Over an IPv6 URL every
                    # state-changing /api/* request then failed closed with 403. Peel the
                    # brackets here so both sides compare as the bare address.
                    # MK Oct 2026 - only "[addr]" or "[addr]:port" is one host. A folded second
                    # Host ("[a],b"), a port that is no number or anything else after the
                    # bracket stays whole and matches no Origin, the way a malformed name
                    # does below; peeling it to the first address let it pass for an :80/:443 one
                    if hp.startswith('['):
                        end = hp.find(']')
                        rest = hp[end + 1:] if end != -1 else None
                        port = rest[1:] if rest and rest[0] == ':' else ''
                        if rest == '':
                            return (hp[1:end].lower(), None)
                        if port.isascii() and port.isdigit() and len(port) <= 5:
                            return (hp[1:end].lower(), int(port))
                        return (hp.lower(), None)
                    if ':' in hp:
                        h, _, p = hp.rpartition(':')
                        try: return (h.lower(), int(p))
                        except ValueError: return (hp.lower(), None)
                    return (hp.lower(), None)

                req_host, req_port = _host_port(request.host)
                fwd_h, fwd_p = _host_port(fwd_host)

                def _origin_ok(value):
                    if not value: return False
                    if value in allowed_origins:
                        return True
                    # NS May 2026 (pentest finding) — Python's urlparse silently
                    # normalises tabs/whitespace inside the scheme: 'ht\ttp://x'
                    # parses as scheme='http'. Browsers never produce that, but
                    # an attacker with raw HTTP control could craft it. Lock the
                    # scheme prefix down with a strict, byte-exact check before
                    # parsing — only the two browser-realistic prefixes pass.
                    if not (value.startswith('http://') or value.startswith('https://')):
                        return False
                    try:
                        u = urlparse(value)
                        # MK May 2026: u.port can ValueError for malformed authority
                        # like "localhost:5000.attacker.com" — guard explicitly.
                        try:
                            cand_port = u.port
                        except (ValueError, TypeError):
                            return False
                    except Exception:
                        return False
                    # Defensive: reject userinfo. RFC 6454 origins have no userinfo;
                    # `http://evil.com:80@localhost` parses with hostname=localhost,
                    # which would otherwise slip through.
                    if u.username or u.password:
                        return False
                    if u.scheme not in ('http', 'https'):  # belt + braces
                        return False
                    if not u.hostname:
                        return False
                    cand_host = u.hostname.lower()
                    # A portless Origin implies its scheme's default port
                    # (https -> 443, http -> 80). Comparing that *effective* port
                    # (NS Jul 2026, #626 hardening) keeps an https Origin from ever
                    # matching a :80 target, while the common reverse-proxy cases
                    # (portless Origin vs the site's default-port Host, or vs a
                    # proxy-dropped unknown port) still pass. https://host:9999 is
                    # never accepted against an unknown-port target.
                    eff_cand = cand_port if cand_port is not None else (443 if u.scheme == 'https' else 80)
                    # accept against request host or proxy-forwarded host
                    targets = [(req_host, req_port)]
                    if fwd_h:
                        targets.append((fwd_h, fwd_p))
                    for t_host, t_port in targets:
                        if cand_host != t_host:
                            continue
                        if t_port is None:
                            # target port unknown (proxy dropped it) — accept only a
                            # standard :80/:443 origin, never e.g. https://host:9999.
                            if eff_cand in (80, 443):
                                return True
                        elif eff_cand == t_port:
                            return True
                        # any other combination is a real port mismatch → reject
                    return False

                # accept either a same-origin Origin/Referer OR XHR + same-origin
                # (XHR alone is not enough — fetch() lets attacker set X-R-W on
                # same-origin, but cross-origin requests can also set it freely
                # in non-browser contexts).
                # MK May 2026: Referer parses as a full URL — pass it directly to
                # _origin_ok which now uses urlparse, no manual splitting needed.
                # Origin is authoritative when the browser sends it: a matching Referer must not
                # rescue a foreign Origin (the `origin and not _origin_ok(origin)` guard below sits
                # inside the not-ok_origin branch, so a same-host Referer skipped it entirely).
                if origin:
                    ok_origin = _origin_ok(origin)
                else:
                    ok_origin = _origin_ok(referer)
                if not ok_origin:
                    # If neither Origin nor Referer matches, only allow when XHR
                    # marker is set AND there's no foreign Origin/Referer.
                    if not has_xhr:
                        return jsonify({'error': 'CSRF validation failed'}), 403
                    if origin and not _origin_ok(origin):
                        return jsonify({'error': 'CSRF validation failed'}), 403
                    if referer and not _origin_ok(referer):
                        return jsonify({'error': 'CSRF validation failed'}), 403

        return None

    # Security headers
    @app.after_request
    def add_security_headers(response):
        response.headers['X-Content-Type-Options'] = 'nosniff'
        # NS May 2026 (#381) — relaxed from DENY to SAMEORIGIN so plugins
        # can ship a frontend UI that the dashboard embeds in an iframe tab.
        # Cross-origin clickjacking remains prevented; same-origin embedding
        # is the documented plugin-frontend contract.
        response.headers['X-Frame-Options'] = 'SAMEORIGIN'
        response.headers['X-XSS-Protection'] = '1; mode=block'
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'

        # MK: Mar 2026 - tightened CSP, removed dead tailwindcss CDN ref (#118)
        # NS May 2026 (#381) — frame-ancestors 'self' instead of 'none' to
        # match the X-Frame-Options switch above. This is the modern equivalent.
        csp = (
            "default-src 'self'; "
            # NS Jul 2026 (CodeAnt config) — 'unsafe-eval' dropped: Babel is pre-compiled at build
            # time (web/Dev/build.sh) and never runs in the browser, so nothing needs eval().
            "script-src 'self' 'unsafe-inline' "
                "https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' "
                "https://fonts.googleapis.com https://cdn.jsdelivr.net; "
            "font-src 'self' data: https://fonts.gstatic.com https://fonts.googleapis.com; "
            "img-src 'self' data: blob:; "
            "connect-src 'self' wss: ws: https://cdn.jsdelivr.net; "
            "frame-ancestors 'self'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        # NS Oct 2026 - an SVG opened as a page runs its scripts under this origin, and an
        # admin can upload one as the login background (#1065). As an <img> or a CSS
        # background the sandbox changes nothing.
        if response.mimetype == 'image/svg+xml':
            csp += "; sandbox"
        # MK Nov 2026 - so is an answer another site of the federation gave (linked mode)
        elif request.environ.get('pegaprox.fed_relayed'):
            csp += "; sandbox"
        response.headers['Content-Security-Policy'] = csp

        # LW: Mar 2026 - only trust X-Forwarded-Proto from trusted proxies
        from pegaprox.utils.audit import _is_trusted_proxy
        is_https = request.is_secure or (_is_trusted_proxy(request.remote_addr) and request.headers.get('X-Forwarded-Proto') == 'https')
        if is_https:
            response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'

        # NS: kein Cache fuer API/auth-stuff, sonst leakt session-state via shared
        # caches (browser-cache nach logout, reverse-proxy mit zu generouser
        # cache config, browser-back-button mit cred response). semgrep findung
        # vom 2026-05-06. /static/* darf weiter gecacht werden, das sind die
        # JS-libs.
        path = request.path or ''
        if path.startswith('/api/') or path in ('/', '/portal', '/oidc/callback'):
            # don't override if a route explicitly set its own Cache-Control
            if 'Cache-Control' not in response.headers:
                response.headers['Cache-Control'] = 'no-store, private'
                response.headers['Pragma'] = 'no-cache'  # http/1.0 fallback, harmless

        return response

    # Register all API blueprints
    register_blueprints(app)
    # MK Nov 2026 - linked mode: a cluster path with another site's cluster id goes to the
    # relay route (core/federation_relay.py). A WSGI wrapper, not a request hook, installed
    # inside the lease fast path below; with the federation off it moves no path
    from pegaprox.core import federation_relay as _fed_relay
    app.wsgi_app = _fed_relay.RemotePaths(app.wsgi_app)
    # MK Nov 2026 (#352) - a console upgrade whose Connection header lost its `upgrade`
    # token on the way gets it back before routing, as the console ports did it
    from pegaprox.utils.ws_lenient import LenientUpgrade
    app.wsgi_app = LenientUpgrade(app.wsgi_app)

    # MK Oct 2026 - portal_only on the routes require_auth does not guard. require_auth holds
    # the account on every route behind it, with the record it loads anyway; the rest find
    # their caller themselves (a ws or SSE token, ?session=, the cookie the SSH server sends)
    # or take none, and are held here before their body runs. A route behind require_auth
    # costs a lookup of its view and nothing more. After the IP lists, before the standby
    # hands a write on.
    @app.before_request
    def hold_portal_only_accounts():
        if request.endpoint is None or not request.path.startswith('/api/'):
            return None
        view = app.view_functions.get(request.endpoint)
        if getattr(view, '_pp_auth', None) is not None:
            return None
        from pegaprox.utils.auth import portal_only_request_refusal
        return portal_only_request_refusal(
            look_up_tokens=bool(request.environ.get('pegaprox.rate_counted')))

    # MK Nov 2026 - the arguments of the cluster and PBS routes go into the API path of the
    # cluster as they are, in every route that takes one. One that holds what no name there
    # holds (sanitization.odd_route_argument) is refused here, before any route asks the
    # cluster with it and before a standby hands the call on.
    _ARG_LABELS = {'node': 'node name', 'node_name': 'node name', 'storage': 'storage name',
                   'storage_name': 'storage name', 'storage_id': 'storage name',
                   'snapname': 'snapshot name', 'vm_type': 'guest type', 'vmtype': 'guest type'}

    def _caller_known():
        """Whether an API token or a session that holds comes with the request, looked up
        where and in the order require_auth looks. A forwarded write and a relayed request
        carry a session of their own, which holds here as in the route."""
        from pegaprox.utils.auth import validate_session, validate_api_token
        bearer = request.headers.get('Authorization', '')
        if bearer.startswith('Bearer pgx_') and validate_api_token(bearer[7:]):
            return True
        return bool(validate_session(request.headers.get('X-Session-ID') or request.cookies.get('session_id')))

    def _request_names():
        """The query string, an urlencoded form and a JSON object of the request. A multipart
        body is left out: parsing it here would spool a whole upload before require_auth has
        looked at the caller, and the one cluster route that takes one checks its node."""
        out = [request.args]
        # MK Nov 2026 - the same goes for any body on that route: it may be as large as an
        # upload (validate_request), and a JSON or form body sent to it was read here whole,
        # from a client nobody had signed in yet. Only what an API call may carry, with its
        # length told up front
        if (request.max_content_length or 0) > _default_max and \
                (request.content_length is None or request.content_length > _default_max):
            return out
        form = request.mimetype == 'application/x-www-form-urlencoded'
        # MK Jan 2027 - and no body at all of a caller without a token or a session that
        # holds: 10 MB of form made five million fields to unquote (17 s of the event loop for
        # everyone) before require_auth answered 401 without needing them. Every cluster route
        # that takes a body is behind require_auth; the caller is looked up only for a body
        if not (form or request.is_json) or not _caller_known():
            return out
        if form:
            request.get_data(cache=True)    # parsed from the cached bytes, a standby forwards them
            out.append(request.form)
        else:
            # silent covers a ValueError only: a body nested too deep raised a RecursionError
            # here, a 500 before require_auth had looked at the caller. It is no object then,
            # and the route answers for it as before
            try:
                body = request.get_json(silent=True)
            except (RecursionError, ValueError):
                body = None
            if isinstance(body, dict):
                out.append(body)
        return out

    @app.before_request
    def refuse_odd_route_arguments():
        rule = request.url_rule
        if rule is None or not request.view_args:
            return None
        on_cluster = rule.rule.startswith('/api/clusters/')
        if not on_cluster and not rule.rule.startswith('/api/pbs/'):
            return None
        # MK Dec 2026 - an Incus cluster answers the routes written for it and no other
        # (core/incus_routes.py): the rest reach into the PVE API. Before the route runs, and
        # after the sign-in check of require_auth: a caller who is not signed in gets its 401,
        # so the refusal tells nobody which ids are Incus clusters. The registry is asked
        # only about an id an Incus manager was built for
        cid = request.view_args.get('cluster_id')
        if on_cluster and incus_routes.may_be_incus(cid):
            refused = incus_routes.refusal(g.cluster_managers.get(cid), rule.rule, request.endpoint)
            if refused is not None:
                from pegaprox.utils.auth import require_auth

                def _not_on_incus(**_kw):
                    # MK Dec 2026 - and the cluster check of the routes: a caller the cluster is
                    # not for gets the 403 of any other id, not the kind of this one
                    from pegaprox.api.helpers import check_cluster_access
                    ok, err = check_cluster_access(cid)
                    return (jsonify(refused), 400) if ok else err
                return require_auth()(_not_on_incus)(**request.view_args)
        from pegaprox.utils.sanitization import odd_route_argument, odd_request_name
        name = odd_route_argument(rule.rule, request.view_args)
        label = None if name is None else _ARG_LABELS.get(name, name.replace('_', ' '))
        if label is None and rule.rule.startswith('/api/clusters/<cluster_id>/'):
            # MK Nov 2026 - and the names a cluster route takes from the query string or the
            # body (sanitization.NAME_VALUE_LABELS), which reach the API path the same way
            label = odd_request_name(*_request_names())
        if label is None:
            return None
        if on_cluster:
            # an XCP-ng pool and an ESXi host name their hosts freely ('xen host #1') and
            # put no argument into a URL path. Looked up only here: a standby refuses its
            # consoles before anything asks the cluster registry
            mgr = g.cluster_managers.get(request.view_args.get('cluster_id'))
            if mgr is not None and getattr(mgr, 'cluster_type', 'proxmox') in ('xcpng', 'esxi'):
                return None
        return jsonify({'error': f'Invalid {label}'}), 400

    # MK Sep 2026 (#625) - a standby takes its configuration from the active instance
    # and would lose a local change at the next sync, so it refuses writes. With the
    # live view on it also holds connections to the clusters, and a write there is an
    # action on them (start, migrate, delete) that only the active takes. Registered
    # here and not in validate_request: before_request hooks run in registration
    # order, and the IP allow list is hooked in by the settings blueprint above, so
    # this runs after the CSRF, rate-limit and IP checks.
    # Open on a standby: the pairing/promotion routes and signing in and out. A TOTP
    # code travels inside /api/auth/login. Enrolment (/api/auth/2fa/*), setup, password
    # changes, tokens and preferences are writes like any other: refused here, and
    # forwarded to the active while forwarding is on.
    _STANDBY_WRITABLE = (
        '/api/auth/login',
        '/api/auth/logout',
        '/api/auth/oidc/callback',
        '/api/webauthn/auth/begin',
        '/api/webauthn/auth/finish',
    )
    # Writes that only ever change this instance, so no sync can undo them and nothing
    # would be lost. Matched on the route that serves the request, not on the path
    # text, so a parameter or an encoded character cannot stretch an entry.
    # Not POST /api/settings/server: one body mixes local keys with synced ones.
    _STANDBY_LOCAL_WRITES = frozenset((
        # the caller's own session; sessions are per instance and never synced
        ('DELETE', '/api/user/sessions/<token>'),
        # the live stream: its short-lived token and which clusters it carries, both in
        # memory here. Not /api/ws/token - every caller of that one opens a console,
        # which _STANDBY_CONSOLES below decides.
        ('POST', '/api/sse/token'),
        ('POST', '/api/sse/subscribe'),
        # a read that takes its filter in the body; the GET beside it is open anyway
        ('POST', '/api/snapshots/overview'),
        # the migration preflights read the clusters and change nothing (core/preflight.py);
        # a dry run of the migrations themselves goes to the active like any write
        ('POST', '/api/clusters/<cluster_id>/migration-preflight'),
        ('POST', '/api/cross-cluster-migrate/preflight'),
        # the what-if simulator reads the cluster and takes its scenario in the body
        ('POST', '/api/clusters/<cluster_id>/whatif'),
        ('POST', '/api/clusters/<cluster_id>/whatif/ranking'),
        # the ESXi VM detail watch: which VMs the live stream pushes details for, a dict
        # in this process like the SSE subscription (vmware.vm.view, the per-server
        # check still applies). The push only reads the VM, its guest info and its
        # performance from the ESXi host.
        ('POST', '/api/vmware/<vmware_id>/vms/<vm_id>/watch'),
        ('DELETE', '/api/vmware/<vmware_id>/vms/<vm_id>/watch'),
        # restarts this process and changes nothing
        ('POST', '/api/settings/server/restart'),
        # Not the ACME request and DNS-complete routes and not the hardware-monitoring
        # consent, although what they mean to change is local: each saves back the whole
        # settings dict it loaded, so a sync that lands in between (the ACME call waits
        # 30 s for DNS) is overwritten with the older copy until the active changes
        # something. Set those before pairing or after promotion.
        # login lockouts are counters in this process
        ('DELETE', '/api/security/locked-ips/<ip_address>'),
        ('DELETE', '/api/security/locked-users/<username>'),
        ('DELETE', '/api/security/locked-ips'),
        ('DELETE', '/api/security/locked-users'),
    ))
    # Consoles: a standby that serves users opens them itself, for the browser sessions
    # it serves, the way an active instance does. Any other standby opens none and hands
    # none on, the UI offers the active instance instead (ha.CONSOLE_WRITES).
    from pegaprox.core.ha import CONSOLE_WRITES as _STANDBY_CONSOLES
    # v3: a write refused here goes to the active instead, when a signed-in browser sent
    # it (api/ha.py forward_to_active). These stay refused.
    _STANDBY_NOT_FORWARDED = frozenset((
        # This instance's own settings: run on the active they would set the active's
        # port, domain, certificate and so on to what the form here shows. The server
        # form sends its local keys every time, whatever else changed.
        ('POST', '/api/settings/server'),
        ('POST', '/api/settings/acme/request'),
        ('POST', '/api/settings/acme/dns/complete'),
        ('POST', '/api/hardware-monitoring/consent'),
        ('POST', '/api/hardware-monitoring/redfish-consent'),
        ('POST', '/api/config/restore'),
        ('POST', '/api/security/cors'),
        # MK Oct 2026 - the broadcast banners, stored with the settings: a standby shows
        # them and leaves them to the settings page of the active
        ('POST', '/api/settings/banners'),
        ('PUT', '/api/settings/banners/<banner_id>'),
        ('DELETE', '/api/settings/banners/<banner_id>'),
        # the code and the loaded plugins of a process: an update or a plugin switched
        # on would happen to the active and not here
        ('POST', '/api/pegaprox/update'),
        ('POST', '/api/pegaprox/update/rollback'),
        ('POST', '/api/plugins/<plugin_id>/reload'),
        ('POST', '/api/plugins/<plugin_id>/enable'),
        ('POST', '/api/plugins/<plugin_id>/disable'),
        ('POST', '/api/plugins/rescan'),
        ('DELETE', '/api/plugins/<plugin_id>'),
        ('POST', '/api/clusters/<cluster_id>/pools/refresh-cache'),
        # a security key is bound to the host the browser sees, and the active would
        # answer for its own
        ('POST', '/api/webauthn/register/begin'),
        ('POST', '/api/webauthn/register/finish'),
        # rows of tables every instance keeps for itself, named by an id from this one's
        # copy: on the active the same id is another row, or none. Not the drift, alert
        # and inbox acks: a forwarding standby reads those lists from the active
        # (ha.FORWARDED_READS), so their ids are the active's
        ('DELETE', '/api/auto-install/runs/<run_id>'),
        ('POST', '/api/insights/force-snapshot'),
    ))
    # The plugin proxy, and the plugin routes behind it that open a console. A plugin
    # handler serves every method from one function and most never look at which one
    # they got, so a GET reaches their write paths too: on a standby nothing of a plugin
    # runs but its console where consoles open. Its GETs are read on the active while
    # this standby forwards, its writes go there like any other.
    from pegaprox.core.ha import (FORWARDED_READS as _ha_forwarded_reads,
                                  FORWARD_ENVIRON as _FORWARD_ENVIRON,
                                  PLUGIN_PROXY_RULE as _PLUGIN_PROXY_RULE,
                                  PLUGIN_CONSOLE_PATHS as _PLUGIN_CONSOLE_PATHS)

    @app.before_request
    def refuse_writes_on_standby():
        rule = request.url_rule.rule if request.url_rule is not None else None
        if request.method == 'GET' and rule in _ha_forwarded_reads:
            # the progress of a job the active runs, or a view only its tables hold: from
            # there while this standby hands its writes on, else our own (empty) copy.
            # The task lists only for an XCP-ng pool (ha.XCPNG_TASK_READS)
            from pegaprox.core import ha
            if ha.is_standby() and ha.forwards_read(rule, request.view_args):
                from pegaprox.api.ha import forward_to_active
                return forward_to_active(read=True)
            return None
        plugin_call = rule == _PLUGIN_PROXY_RULE
        if request.method not in ('POST', 'PUT', 'PATCH', 'DELETE') and not plugin_call:
            return None
        path = request.path
        if not path.startswith('/api/') or path.startswith('/api/ha/') or path in _STANDBY_WRITABLE:
            return None
        # a federation member's call to this host is answered here, never forwarded: a
        # standby answers 503 FED_STANDBY itself (api/federation._peer_or_refuse)
        if path.startswith('/api/federation/peer/'):
            return None
        if (request.method, rule) in _STANDBY_LOCAL_WRITES:
            return None
        from pegaprox.core import ha
        view_args = request.view_args or {}
        if not ha.is_standby():
            # MK Oct 2026 (#625) - the leader hands its lead on: writes wait until the
            # member it goes to caught up (design 7.1)
            active = ha.takes_writes()
            pausing = active and ha.handing_over()
            if active and not pausing:
                return None
            # MK Oct 2026 (#625) - automatic failover: this instance leads and holds no
            # lease right now (it ran out, or the takeover wait is on), or less of it than
            # a write may take (Q16). A change taken now might be one the next leader never
            # sees. The consoles stay: they are the user's, on the instance the browser is on.
            if (request.method, rule) in _STANDBY_CONSOLES or (
                    plugin_call and view_args.get('subpath') in _PLUGIN_CONSOLE_PATHS):
                return None
            if pausing:
                from pegaprox.api.ha import transfer_refusal
                return transfer_refusal()
            # never None: takes_writes() said no, and a second look at the state may find
            # a standby by now, or a lease that a renewal just extended. Either would wave
            # the write through
            from pegaprox.api.ha import write_gate_refusal
            return write_gate_refusal()
        if plugin_call and view_args.get('subpath') in _PLUGIN_CONSOLE_PATHS:
            # never forwarded: the browser connects to the instance that opened it. Where
            # consoles open, only for a plugin the leader runs as well - one switched off
            # there stays loaded in this process until it restarts, so the synced
            # plugin_state decides, not what is loaded here
            from pegaprox.api.ha import by_api_token, PLUGIN_CONSOLE_ERROR
            if ha.consoles_here() and not by_api_token():
                from pegaprox.api.plugins import plugin_runs_here
                if plugin_runs_here(view_args.get('plugin_id')):
                    return None
                return jsonify({'error': PLUGIN_CONSOLE_ERROR, 'code': 'HA_STANDBY'}), 409
            forwardable = False
        elif (request.method, rule) in _STANDBY_CONSOLES:
            from pegaprox.api.ha import by_api_token
            if ha.consoles_here() and not by_api_token():
                return None
            forwardable = False
        elif plugin_call and request.method not in ('POST', 'PUT', 'PATCH', 'DELETE'):
            # a GET of a plugin is read on the active, and nowhere when that does not
            # answer: run here it could change this copy. HEAD and OPTIONS go nowhere
            from pegaprox.api.ha import forward_to_active
            read = forward_to_active(read=True)
            if read is not None:
                return read
            forwardable = False
        else:
            # a path no route serves goes nowhere: forwarded, it would only cost the active
            forwardable = rule is not None and (request.method, rule) not in _STANDBY_NOT_FORWARDED
        if forwardable:
            from pegaprox.api.ha import forward_to_active
            forwarded = forward_to_active()
            if forwarded is not None:
                return forwarded
        return jsonify({
            'error': 'This is a standby instance. Make changes and act on the active '
                     'instance; its configuration arrives here with the next sync.',
            'code': 'HA_STANDBY',
        }), 409

    # A read can change shared configuration as well: a plugin serves every method from
    # one function, and the leader runs the reads its members hand over. Around those
    # the leader takes the change count of the shared tables and files (ha.read_mark),
    # and one that moved it tells the members like a write (below). Counted, not guessed
    # from the route: most of them change nothing.
    _READ_MARK = 'pegaprox.ha_read_mark'

    @app.before_request
    def count_around_a_read():
        if request.method != 'GET':
            return None
        rule = request.url_rule.rule if request.url_rule is not None else None
        if rule != _PLUGIN_PROXY_RULE and request.environ.get(_FORWARD_ENVIRON) is None:
            return None
        from pegaprox.core import ha
        mark = ha.read_mark()
        if mark is not None:
            request.environ[_READ_MARK] = mark
        return None

    # The active tells its members after a write, so the change shows there in seconds
    # and not at their next poll (ha.nudge_members, one call for a burst). A forwarded
    # write runs through here on the active as well. Not for the HA routes, not for the
    # writes above that only ever change this instance (signing in, the live stream)
    # and not for the consoles: the members would only find nothing new, and a console
    # over vnc-poll sends a POST for every screen update and key press while it is open.
    @app.after_request
    def tell_the_members_about_a_write(response):
        try:
            if request.method in ('POST', 'PUT', 'PATCH', 'DELETE') and 200 <= response.status_code < 300:
                path = request.path
                rule = request.url_rule.rule if request.url_rule is not None else None
                if (path.startswith('/api/') and not path.startswith('/api/ha/')
                        and path not in _STANDBY_WRITABLE
                        and (request.method, rule) not in _STANDBY_LOCAL_WRITES
                        and (request.method, rule) not in _STANDBY_CONSOLES
                        and not (rule == _PLUGIN_PROXY_RULE and (request.view_args or {}).get(
                            'subpath') in _PLUGIN_CONSOLE_PATHS)):
                    _note_and_nudge()
            elif _READ_MARK in request.environ:
                # the count says something changed while it ran: the members pull either
                # way, but only a read that went through for a signed-in user is the
                # journal's "who wrote it" - another connection may have made the change
                from pegaprox.core import ha
                if ha.read_mark() != request.environ[_READ_MARK]:
                    # a forwarded read runs for the signed-in user its member vouched for
                    signed_in = (bool((getattr(request, 'session', None) or {}).get('user'))
                                 or request.environ.get(ha.FORWARD_ENVIRON) is not None)
                    _note_and_nudge(journal=signed_in and 200 <= response.status_code < 300)
        except Exception as e:
            logging.debug(f"[HA] no note to the members after {request.path}: {e}")
        return response

    def _note_and_nudge(journal=True):
        from pegaprox.core import ha
        # who wrote what, for the copy a member keeps should a sync not carry it over
        # (ha.note_write)
        if journal:
            mark = request.environ.get(ha.FORWARD_ENVIRON)
            ha.note_write((getattr(request, 'session', None) or {}).get('user', ''),
                          request.method, request.path,
                          mark.get('via') if isinstance(mark, dict) else '')
        ha.nudge_members()

    # MK Oct 2026 (#625) - a write the exit refused in an automatic group (ha.guard: the
    # lease ran out, or no majority confirmed it) reaches most routes as a failed cluster
    # call, and they answered 400 or 500 with the guard's own words. The caller hears what
    # the write gate says instead: 503 HA_NO_LEASE, try again. A 2xx for what did go out
    # and a 503 of the route's own stay as they are.
    #
    # MK Nov 2026 - the same for a write the federation refused at its exit: this
    # instance holds no live lease on the enrolled cluster it went to. The route answered
    # whatever its failed cluster call made of it; the caller hears 409 FED_NO_LEASE. One
    # environ lookup, no federation call, when nothing was refused.
    @app.after_request
    def say_no_lease_after_a_refused_write(response):
        if 400 <= response.status_code < 600:
            from pegaprox.core.federation import FED_REFUSED_ENVIRON
            refused = request.environ.get(FED_REFUSED_ENVIRON)
            if refused:
                from pegaprox.api.federation import lease_refusal
                resp, status = lease_refusal(refused[0])
                resp.status_code = status
                return resp
        if 400 <= response.status_code < 600 and response.status_code != 503:
            from pegaprox.core import ha
            if request.environ.get(ha.GUARD_REFUSED_ENVIRON):
                from pegaprox.api.ha import guard_refusal
                resp, status = guard_refusal()
                resp.status_code = status
                return resp
        return response

    # and the same for a refusal that no route caught on its way up
    from pegaprox.core.ha import NoLease
    from pegaprox.core.federation import LeaseRefused

    @app.errorhandler(NoLease)
    def refused_at_the_exit(e):
        from pegaprox.api.ha import guard_refusal
        return guard_refusal()

    @app.errorhandler(LeaseRefused)
    def refused_by_the_federation(e):
        from pegaprox.api.federation import lease_refusal
        return lease_refusal(e.cluster_id)

    # NS Jan 2027 - a request does not end with a transaction open on its connection, which
    # belongs to the greenlet that serves every later request of the same socket
    # (core/db.py end_open_transaction)
    @app.teardown_request
    def end_a_transaction_left_open(exc=None):
        try:
            from pegaprox.core.db import end_open_transaction
            if end_open_transaction():
                logging.warning(f"[DB] {request.method} {request.path} left a transaction open - rolled back")
        except Exception as e:
            logging.error(f"[DB] the transaction {request.path} left open was not rolled back: {e}")

    # the lease calls of automatic failover, answered before Flask where Flask would
    # answer them with 200 anyway (_LeaseFastPath). It takes the hooks as they are now,
    # before any plugin is loaded: one that hooks into requests turns it off
    app.wsgi_app = _LeaseFastPath(app, app.wsgi_app, _default_max)

    # Load enabled plugins
    from pegaprox.api.plugins import load_enabled_plugins
    load_enabled_plugins(app)

    return app


# --- the lease calls of automatic failover, before Flask -------------------------------------
#
# MK Oct 2026 (#625) - a leader in automatic mode renews its lease before every write, so
# a member answers renewals many times a second. Through Flask one cost a member about
# 1.0 ms of CPU (2 ms with TLS and pywsgi), more than three times the answer itself: a
# request context and the URL map, the CSRF, rate-limit and IP hooks, the signature
# checked twice (once before the body for the rate limit), the after-request headers.
# Here it is 0.37 ms (1.05 ms with TLS and pywsgi).
# _LeaseFastPath answers POST /api/ha/peer/renew and /api/ha/peer/vote in the WSGI layer
# instead, and only a call the Flask path would answer with 200 as well: a member we hold
# a key of signed it, the IP lists let its address through (settings.ip_lists_pass, the
# function check_ip_whitelist goes by), its body is within both caps, its headers are what
# the CSRF and content-type checks take, and nothing asks a hook to act (compression, a
# CORS setup, a hook nobody here looked at). Anything else goes down the Flask path
# untouched and is refused there as before. The one thing done before that is known is
# the signature check; it spends the nonce, so its verdict goes along (api/ha.py
# request_peer) and a call is judged once whichever way it takes.

_LEASE_ROUTES = {'/api/ha/peer/renew': 'renew', '/api/ha/peer/vote': 'vote'}
_LENGTH_RE = re.compile(r'[0-9]{1,9}')
# the hooks the fast path stands in for, by name: what each does for these two routes is
# done above or cannot apply (refuse_writes_on_standby lets /api/ha/ through,
# count_around_a_read and tell_the_members_about_a_write look at other methods and paths,
# say_no_lease_after_a_refused_write at a refusal of an exit, and these send through none;
# hold_portal_only_accounts holds an account, and a call carrying one goes to Flask below;
# refuse_odd_route_arguments looks at the cluster and PBS routes only;
# end_a_transaction_left_open rolls back what a route left open on the database, and the
# lease state these two change is kept in a file)
_STOOD_IN_FOR = {
    'before': ('validate_request', 'check_ip_whitelist', 'hold_portal_only_accounts',
               'refuse_odd_route_arguments', 'refuse_writes_on_standby', 'count_around_a_read'),
    'after': ('compress_response', 'add_security_headers', 'tell_the_members_about_a_write',
              'say_no_lease_after_a_refused_write', '_say_we_hold_the_key'),
    'teardown': ('end_a_transaction_left_open',),
}


def _request_hooks(app):
    """The functions Flask runs around a request of the 'ha' blueprint, in order."""
    out = []
    for table in (app.before_request_funcs, app.after_request_funcs, app.teardown_request_funcs,
                  app.url_value_preprocessors):
        for key in (None, 'ha'):
            out.append(tuple(table.get(key, ())))
    return tuple(out)


def _hooks_known(app):
    def names(table):
        return sorted(getattr(f, '__name__', '') for key in (None, 'ha') for f in table.get(key, ()))
    befores, afters = names(app.before_request_funcs), names(app.after_request_funcs)
    return (befores == sorted(_STOOD_IN_FOR['before'])
            and afters == sorted(_STOOD_IN_FOR['after'])
            and names(app.teardown_request_funcs) == sorted(_STOOD_IN_FOR['teardown'])
            and not any(app.url_value_preprocessors.get(k) for k in (None, 'ha')))


class _LeaseFastPath:
    """The WSGI app in front of Flask: a renewal or a vote the Flask path would answer
    with 200 is answered here, everything else goes to `wsgi_app` as it came."""

    def __init__(self, app, wsgi_app, max_size):
        self.app, self.wsgi_app, self.max_size = app, wsgi_app, max_size
        self.hooks = _request_hooks(app)
        # a CORS setup puts headers on these answers too (flask-cors sends them without
        # an Origin): Flask's to make
        self.on = _hooks_known(app) and not g._cors_origins_env
        self.answered = 0
        self._after_made = {}

    def __call__(self, environ, start_response):
        kind = _LEASE_ROUTES.get(environ.get('PATH_INFO'))
        if (kind is not None and self.on and environ.get('REQUEST_METHOD') == 'POST'
                and _request_hooks(self.app) == self.hooks):
            resp = self._answer(environ, kind)
            if resp is not None:
                self.answered += 1
                return resp(environ, start_response)
        return self.wsgi_app(environ, start_response)

    def _answer(self, environ, kind):
        """The answer to a call that passes every check of the Flask path, None for any
        other (the Flask path judges it; a body read here is handed on with it)."""
        from pegaprox.core import ha, ha_wire
        import pegaprox.api.ha as ha_api
        from pegaprox.api.settings import ip_lists_pass
        from pegaprox.utils.audit import client_ip_from, _is_trusted_proxy
        get = environ.get
        length = get('CONTENT_LENGTH') or ''
        # the size, content-type and CSRF checks of validate_request, met the one way a
        # member's call meets them: JSON, X-Requested-With and neither Origin nor Referer.
        # A member signs and sends no account: a session or token is Flask's to judge
        if (get('QUERY_STRING') or get('SCRIPT_NAME') or get('HTTP_TRANSFER_ENCODING')
                or get('HTTP_UPGRADE') or get('HTTP_ORIGIN') or get('HTTP_REFERER')
                or get('HTTP_COOKIE') or get('HTTP_X_SESSION_ID') or get('HTTP_AUTHORIZATION')
                or get('HTTP_X_REQUESTED_WITH') != 'XMLHttpRequest'
                or 'application/json' not in (get('CONTENT_TYPE') or '')
                or (get('HTTP_ACCEPT_ENCODING') or 'identity').strip().lower() != 'identity'
                or not _LENGTH_RE.fullmatch(length)
                or not 0 < int(length) <= min(self.max_size, ha_api._MAX_PEER_BODY)):
            return None
        claimed = (get('HTTP_X_PEGAPROX_PEER') or '').partition(':')[0]
        digest = get('HTTP_X_PEGAPROX_PEER_BODY')
        rec = (ha._load().get('members') or {}).get(claimed)
        # a member we hold a key of: a paired instance, and no key recorded on the way
        if not rec or not rec.get('public_key') or not digest:
            return None
        path = environ['PATH_INFO']
        ip = client_ip_from(get('REMOTE_ADDR'),
                            lambda name: get('HTTP_' + name.upper().replace('-', '_')))
        # the lists let a member's signed call through here, or refuse it whatever it is
        if not ip_lists_pass(ip, path, lambda: True)[0]:
            return None
        n = int(length)
        try:
            body = environ['wsgi.input'].read(n)
        except (OSError, ValueError):
            # the caller went away: Flask finds the body short, as it would have
            body = b''
        environ['wsgi.input'] = io.BytesIO(body)
        # the digest the headers name is the one the rate limit's look before the body
        # checks the signature over (signed_member_call): the same call passes both
        if len(body) != n or digest != ha_wire.body_digest(body):
            return None
        verdict = ha.peer_verdict(EnvironHeaders(environ), 'POST', path, body)
        if verdict[0] != 'member' or not verdict[1].get('keyed'):
            environ[ha_api._PEER_VERDICT] = verdict
            return None
        https = get('wsgi.url_scheme') in ('https', 'wss') or (
            _is_trusted_proxy(get('REMOTE_ADDR')) and get('HTTP_X_FORWARDED_PROTO') == 'https')
        try:
            try:
                data = json.loads(body)
            except ValueError:
                data = None
            # api/ha.py _lease_call, as the route runs it, and jsonify's bytes
            out = self._json(ha.lease_request(verdict[1]['instance_id'], kind,
                                              data if isinstance(data, dict) else {}))
        except Exception:
            propagate = self.app.config['PROPAGATE_EXCEPTIONS']
            if propagate is None:
                propagate = self.app.testing or self.app.debug
            if propagate:
                raise
            self.app.logger.error(f'Exception on {path} [POST]', exc_info=True)
            from werkzeug.exceptions import InternalServerError
            resp = InternalServerError().get_response()
            for k, v in self._after(path, https):
                resp.headers[k] = v
            return resp
        # the headers of the answer as Flask's would come out (a header set through a
        # werkzeug Response cost more than the rest of the answer): its own two, then what
        # the after-request hooks put on in the order Flask runs them
        headers = [('Content-Type', self.app.json.mimetype), ('Content-Length', str(len(out)))]
        headers += self._after(path, https)

        def respond(environ, start_response):
            start_response('200 OK', headers)
            return [out]
        return respond

    def _json(self, obj):
        """The bytes jsonify() makes of `obj` (flask.json.provider DefaultJSONProvider)."""
        provider = self.app.json
        if (provider.compact is None and self.app.debug) or provider.compact is False:
            text = provider.dumps(obj, indent=2)
        else:
            text = provider.dumps(obj, separators=(',', ':'))
        return f'{text}\n'.encode()

    def _after(self, path, https):
        """What the after-request hooks add: the blueprint's mark that we hold the key,
        the app's security headers, flask-compress' Vary. The same for every call to a
        path, so made once, by the app's own add_security_headers on an empty answer
        (`https` stands for request.is_secure and a trusted proxy's X-Forwarded-Proto)."""
        key = (path, https)
        held = self._after_made.get(key)
        if held is None:
            from pegaprox.core import ha
            hook = next(f for f in self.app.after_request_funcs[None]
                        if f.__name__ == 'add_security_headers')
            blank = self.app.response_class()
            blank.headers.clear()
            scheme = 'https' if https else 'http'
            with self.app.test_request_context(path, method='POST', base_url=f'{scheme}://localhost',
                                               environ_base={'REMOTE_ADDR': '192.0.2.1'}):
                sec = list(hook(blank).headers.items())
            held = self._after_made[key] = ([(ha.PEER_KEYED_HEADER, '1')] + sec
                                            + [('Vary', 'Accept-Encoding')])
        return held


# MK Sep 2026 - the sweep this used to carry ran whenever the map passed 1024 entries
# and removed only EXPIRED windows. Keep the map just above the threshold with LIVE
# windows and you get a full scan on every single request that frees nothing: O(n) per
# request with n still climbing, which is a better attack than the one it was added to
# stop. The shared counter sweeps on a clock and evicts the oldest keys once the ceiling
# is genuinely breached, so neither the map nor the work per request can run away.
def _check_api_rate_limit(client_ip: str) -> bool:
    """Simple sliding window rate limiter."""
    if API_RATE_LIMIT <= 0:
        return True
    return g.api_rate_window.allow(client_ip)


def _sri(data):
    """The sha384 integrity string of some bytes, as web/index.html writes them."""
    import base64
    import hashlib
    return 'sha384-' + base64.b64encode(hashlib.sha384(data).digest()).decode('ascii')


# NS Oct 2026 - --download-static wrote whatever the CDN served for react@18, chart.js@4 and
# friends into static/ unchecked, and the app then ran it as its own code. Every file is now
# fetched at an exact version and kept only when it hashes to the copy this repository ships
# (for react, react-dom, chart.js and xterm that is also the SRI hash web/index.html carries).
# noVNC is 45 module files: one digest over all of them as downloaded, before the import rewrite.
_NOVNC_SHA384 = 'sha384-1MofzirpfH0EVfkfVyRyOwvUg2NQKMuDXnCeYaFnB5Mm/m+6yRVLY8tIk5Yw04fS'


def download_static_files():
    """Download all required static files for offline operation."""
    import urllib.request
    import re as _re

    print("=" * 60)
    print("PegaProx Static Files Downloader")
    print("=" * 60)
    print()

    static_files = {
        'js': [
            ('react.production.min.js', 'https://cdn.jsdelivr.net/npm/react@18.3.1/umd/react.production.min.js',
             'sha384-DGyLxAyjq0f9SPpVevD6IgztCFlnMF6oW/XQGmfe+IsZ8TqEiDrcHkMLKI6fiB/Z'),
            ('react-dom.production.min.js', 'https://cdn.jsdelivr.net/npm/react-dom@18.3.1/umd/react-dom.production.min.js',
             'sha384-gTGxhz21lVGYNMcdJOyq01Edg0jhn/c22nsx0kyqP0TxaV5WVdsSH1fSDUf5YJj1'),
            ('babel.min.js', 'https://cdn.jsdelivr.net/npm/@babel/standalone@7.28.6/babel.min.js',
             'sha384-JPppEYE7ZC9vFS/7cNjjowtWnUZ23GWT7OnRptB9bRQlXx1ufYwKfNbS2DrBYZ4a'),
            ('chart.umd.min.js', 'https://cdn.jsdelivr.net/npm/chart.js@4.5.1/dist/chart.umd.min.js',
             'sha384-jb8JQMbMoBUzgWatfe6COACi2ljcDdZQ2OxczGA3bGNeWe+6DChMTBJemed7ZnvJ'),
            ('xterm.min.js', 'https://cdn.jsdelivr.net/npm/xterm@5.3.0/lib/xterm.min.js',
             'sha384-xjfWUeCWdMtvpAb/SmM6lMzS6pQGcQa0loOl1d97j6Odw0vjK9nW3+dTb/bn/mwH'),
            ('xterm-addon-fit.min.js', 'https://cdn.jsdelivr.net/npm/xterm-addon-fit@0.8.0/lib/xterm-addon-fit.min.js',
             'sha384-dpjGwSSISUTz2taP54Bor7qkyMR20sSO9oe11UVYnGs2/YdUBf7HW30XKQx9PCzn'),
        ],
        'css': [
            ('xterm.min.css', 'https://cdn.jsdelivr.net/npm/xterm@5.3.0/css/xterm.min.css',
             'sha384-9ftsg11+LSxVUaknegCfeKvlkO9EdIPI2op725RqY87IvhyGjElmpjZlP3LhTQjn'),
        ]
    }

    os.makedirs('static/js', exist_ok=True)
    os.makedirs('static/css', exist_ok=True)

    ctx = ssl.create_default_context()  # NS: Feb 2026 - use default SSL verification for downloads

    success = 0
    failed = 0

    for subdir, files in static_files.items():
        print(f"Downloading {subdir} files...")
        for filename, url, integrity in files:
            dest = f'static/{subdir}/{filename}'
            print(f"  {filename}...", end=' ')
            try:
                req = urllib.request.Request(url, headers={
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                })
                with urllib.request.urlopen(req, timeout=30, context=ctx) as response:
                    data = response.read()
                if _sri(data) != integrity:
                    # the file already in static/ stays as it is
                    raise ValueError('hash does not match the pinned release, not written')
                with open(dest, 'wb') as f:
                    f.write(data)
                print(f"OK ({len(data):,} bytes)")
                success += 1
            except Exception as e:
                print(f"FAILED: {e}")
                failed += 1

    # MK: Mar 2026 - tailwind.min.css is now a full CLI build, don't overwrite it (#118)
    if os.path.exists('static/css/tailwind.min.css'):
        sz = os.path.getsize('static/css/tailwind.min.css')
        print(f"\n  tailwind.min.css already exists ({sz:,} bytes), skipping")
        print("  (rebuild with: npx tailwindcss -i input.css -o static/css/tailwind.min.css --minify)")
    else:
        print("\n  WARNING: static/css/tailwind.min.css missing!")
        print("  Run: npx tailwindcss -i input.css -o static/css/tailwind.min.css --minify")
        failed += 1

    # LW: Mar 2026 - download Google Fonts for offline (#118)
    print("\nDownloading Google Fonts for offline use...")
    os.makedirs('static/fonts', exist_ok=True)

    _gfonts = {
        'plus-jakarta-sans': {
            'family': 'Plus Jakarta Sans',
            'weights': {
                '400': 'https://fonts.gstatic.com/s/plusjakartasans/v8/LDIbaomQNQcsA88c7O9yZ4KMCoOg4IA6-91aHEjcWuA_KU7NShXUEKi4Rw.woff2',
                '500': 'https://fonts.gstatic.com/s/plusjakartasans/v8/LDIbaomQNQcsA88c7O9yZ4KMCoOg4IA6-91aHEjcWuA_AU7NShXUEKi4Rw.woff2',
                '600': 'https://fonts.gstatic.com/s/plusjakartasans/v8/LDIbaomQNQcsA88c7O9yZ4KMCoOg4IA6-91aHEjcWuA_zUnNShXUEKi4Rw.woff2',
                '700': 'https://fonts.gstatic.com/s/plusjakartasans/v8/LDIbaomQNQcsA88c7O9yZ4KMCoOg4IA6-91aHEjcWuA_9EnNShXUEKi4Rw.woff2',
                '800': 'https://fonts.gstatic.com/s/plusjakartasans/v8/LDIbaomQNQcsA88c7O9yZ4KMCoOg4IA6-91aHEjcWuA_KUnNShXUEKi4Rw.woff2',
            }
        },
        'jetbrains-mono': {
            'family': 'JetBrains Mono',
            'weights': {
                '400': 'https://fonts.gstatic.com/s/jetbrainsmono/v18/tDbY2o-flEEny0FZhsfKu5WU4zr3E_BX0PnT8RD8yKxjPVmUsaaDhw.woff2',
                '500': 'https://fonts.gstatic.com/s/jetbrainsmono/v18/tDbY2o-flEEny0FZhsfKu5WU4zr3E_BX0PnT8RD8-axjPVmUsaaDhw.woff2',
                '600': 'https://fonts.gstatic.com/s/jetbrainsmono/v18/tDbY2o-flEEny0FZhsfKu5WU4zr3E_BX0PnT8RD8FapjPVmUsaaDhw.woff2',
                '700': 'https://fonts.gstatic.com/s/jetbrainsmono/v18/tDbY2o-flEEny0FZhsfKu5WU4zr3E_BX0PnT8RD8LapjPVmUsaaDhw.woff2',
            }
        }
    }

    font_css = "/* LW: Mar 2026 - local Google Fonts for offline mode (#118) */\n"
    for font_id, font_info in _gfonts.items():
        for weight, url in font_info['weights'].items():
            fname = f"{font_id}-{weight}.woff2"
            dest = f"static/fonts/{fname}"
            print(f"  {fname}...", end=' ')
            try:
                req = urllib.request.Request(url, headers={
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                })
                with urllib.request.urlopen(req, timeout=30, context=ctx) as response:
                    data = response.read()
                with open(dest, 'wb') as f:
                    f.write(data)
                print(f"OK ({len(data):,} bytes)")
                success += 1
            except Exception as e:
                print(f"FAILED: {e}")
                failed += 1

            font_css += f"""@font-face {{
  font-family: '{font_info['family']}';
  font-style: normal;
  font-weight: {weight};
  font-display: swap;
  src: url('/static/fonts/{fname}') format('woff2');
}}
"""

    try:
        with open('static/css/fonts.css', 'w') as f:
            f.write(font_css)
        print("  fonts.css... OK")
        success += 1
    except Exception as e:
        print(f"  fonts.css... FAILED: {e}")
        failed += 1

    # Download noVNC for offline VNC console
    print("\nDownloading noVNC for offline VNC console...")
    novnc_base = 'https://cdn.jsdelivr.net/npm/@novnc/novnc@1.4.0'
    novnc_files = [
        'core/rfb.js', 'core/display.js', 'core/inflator.js', 'core/deflator.js',
        'core/websock.js', 'core/encodings.js', 'core/des.js', 'core/ra2.js', 'core/base64.js',
        'core/decoders/copyrect.js', 'core/decoders/hextile.js', 'core/decoders/raw.js',
        'core/decoders/rre.js', 'core/decoders/tight.js', 'core/decoders/tightpng.js',
        'core/decoders/zrle.js', 'core/decoders/jpeg.js',
        'core/input/keyboard.js', 'core/input/keysym.js', 'core/input/keysymdef.js',
        'core/input/gesturehandler.js', 'core/input/domkeytable.js', 'core/input/util.js',
        'core/input/vkeys.js', 'core/input/xtscancodes.js', 'core/input/fixedkeys.js',
        'core/util/browser.js', 'core/util/cursor.js', 'core/util/element.js',
        'core/util/events.js', 'core/util/eventtarget.js', 'core/util/int.js',
        'core/util/logging.js', 'core/util/strings.js', 'core/util/md5.js',
        'vendor/pako/lib/zlib/inflate.js', 'vendor/pako/lib/zlib/zstream.js',
        'vendor/pako/lib/zlib/deflate.js', 'vendor/pako/lib/zlib/messages.js',
        'vendor/pako/lib/zlib/trees.js', 'vendor/pako/lib/zlib/adler32.js',
        'vendor/pako/lib/zlib/crc32.js', 'vendor/pako/lib/zlib/inffast.js',
        'vendor/pako/lib/zlib/inftrees.js', 'vendor/pako/lib/utils/common.js',
    ]

    for subdir in ['core', 'core/decoders', 'core/input', 'core/util',
                   'vendor/pako/lib/zlib', 'vendor/pako/lib/utils']:
        os.makedirs(f'static/js/novnc/{subdir}', exist_ok=True)

    novnc_success = 0
    novnc_failed = 0
    fetched = {}

    for filepath in novnc_files:
        url = f"{novnc_base}/{filepath}"
        filename = filepath.split('/')[-1]
        print(f"  {filename}...", end=' ')
        try:
            req = urllib.request.Request(url, headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            })
            with urllib.request.urlopen(req, timeout=30, context=ctx) as response:
                fetched[filepath] = response.read()
            print("OK")
        except Exception as e:
            print(f"FAILED: {e}")
            novnc_failed += 1
            failed += 1

    # written whole and as pinned, or not at all: every module imports the others
    bundle = b''.join(fp.encode() + b'\0' + fetched.get(fp, b'') + b'\0' for fp in novnc_files)
    if not novnc_failed and _sri(bundle) != _NOVNC_SHA384:
        print("  noVNC: the files do not match the pinned 1.4.0 release, nothing written")
        novnc_failed = len(novnc_files)
        failed += novnc_failed
    if novnc_failed:
        fetched = {}

    for filepath, raw in fetched.items():
        dest = f"static/js/novnc/{filepath}"
        try:
            content = raw.decode('utf-8')

            file_dir = '/'.join(filepath.split('/')[:-1])
            pattern = r'''from\s+(['"])(\.{1,2}/[^'"]+)\1'''

            def rewrite_import(match):
                quote = match.group(1)
                rel_path = match.group(2)
                if rel_path.startswith('./'):
                    resolved = f"/static/js/novnc/{file_dir}/{rel_path[2:]}"
                elif rel_path.startswith('../'):
                    parts = file_dir.split('/') if file_dir else []
                    rest = rel_path
                    while rest.startswith('../'):
                        if parts:
                            parts.pop()
                        rest = rest[3:]
                    parent = '/'.join(parts)
                    resolved = f"/static/js/novnc/{parent}/{rest}" if parent else f"/static/js/novnc/{rest}"
                else:
                    resolved = rel_path
                while '//' in resolved:
                    resolved = resolved.replace('//', '/')
                return f"from {quote}{resolved}{quote}"

            content = _re.sub(pattern, rewrite_import, content)

            with open(dest, 'w') as f:
                f.write(content)
            novnc_success += 1
            success += 1
        except Exception as e:
            print(f"  {filepath}... FAILED: {e}")
            novnc_failed += 1
            failed += 1

    rfb_entry = '''// noVNC entry point for PegaProx offline mode
// Auto-generated by --download-static
export { default } from '/static/js/novnc/core/rfb.js';
export * from '/static/js/novnc/core/rfb.js';
'''
    try:
        with open('static/js/novnc/rfb.min.js', 'w') as f:
            f.write(rfb_entry)
        print("  rfb.min.js (entry point)... OK")
        success += 1
    except Exception as e:
        print(f"  rfb.min.js... FAILED: {e}")
        failed += 1

    print(f"\n  noVNC: {novnc_success}/{len(novnc_files)} files downloaded")
    print()
    print("=" * 60)
    print(f"Done: {success} succeeded, {failed} failed")
    print("=" * 60)

    if failed == 0:
        print("\nAll static files downloaded!")
        print("  PegaProx can run fully offline now (including VNC console)")
    else:
        print("\nSome downloads failed, will use CDN fallback")

    return failed == 0


def _path_diagnostics(path):
    """owner/mode of a path and of its parent, plus who we are.

    #633: the operator needs to compare the two. The whole bug was a cert the
    service user could not reach, and the log said nothing about who owned it.
    """
    try:
        import pwd
        import grp
    except ImportError:      # non-POSIX, ids only
        pwd = grp = None

    def _name(getter, attr, num):
        if getter is None:
            return str(num)
        try:
            return getattr(getter(num), attr)
        except (KeyError, OSError):
            return str(num)

    lines = []
    target = os.path.abspath(path)
    for p in (target, os.path.dirname(target)):
        try:
            st = os.stat(p)
            lines.append("  %s owner=%s:%s mode=0o%03o" % (
                p,
                _name(pwd and pwd.getpwuid, 'pw_name', st.st_uid),
                _name(grp and grp.getgrgid, 'gr_name', st.st_gid),
                stat.S_IMODE(st.st_mode)))
        except OSError as e:
            lines.append("  %s cannot stat: %s" % (p, e.strerror))
    lines.append("  this process uid=%s(%s) gid=%s(%s)" % (
        os.geteuid(), _name(pwd and pwd.getpwuid, 'pw_name', os.geteuid()),
        os.getegid(), _name(grp and grp.getgrgid, 'gr_name', os.getegid())))
    return "\n".join(lines)


def _tls_setup_failed(reason, path):
    """Fail closed, or return None if plaintext was asked for explicitly.

    #633: this used to print a WARNING and fall through with ssl_context=None,
    which bound cleartext HTTP on the port that was meant to be TLS. TLS clients
    then got "Invalid http version: '\\x16\\x03\\x01...'" and the dashboard was
    down while the service looked healthy. A downgrade has to be a decision, not
    an accident.
    """
    detail = "TLS is enabled but there is no usable certificate: %s\n%s" % (
        reason, _path_diagnostics(path))
    if os.environ.get('PEGAPROX_ALLOW_PLAINTEXT', '').strip().lower() in ('1', 'true', 'yes', 'on'):
        logging.getLogger(__name__).error(
            "%s\n  PEGAPROX_ALLOW_PLAINTEXT is set, so serving PLAINTEXT HTTP on the "
            "TLS port anyway - every TLS client will fail against it.", detail)
        return None
    raise SystemExit(
        "%s\n  Refusing to serve plaintext on the TLS port. Fix the certificate, or put "
        "PegaProx behind a reverse proxy (the reverse_proxy setting), or set "
        "PEGAPROX_ALLOW_PLAINTEXT=1 to serve cleartext there on purpose." % detail)


def _unreadable(path):
    """The OSError from opening path, or None if it opens fine.

    os.path.exists() is not enough: it is False for a cert in a directory we
    cannot search, which is how EACCES ended up in the "no certificates" branch
    and got a valid cert overwritten (#633).
    """
    try:
        with open(path, 'rb'):
            return None
    except OSError as e:
        return e


def _unloadable(cert_file, key_file):
    """The exception from actually loading the cert+key into an SSL context, or
    None if the pair parses.

    MK #633 follow-up (adversarial review of #637): readable != loadable. A
    truncated, empty, corrupt or mismatched cert/key opens fine (so _unreadable
    says it's ok) but blows up later at ssl_ctx.load_cert_chain() as an UNCAUGHT
    ssl.SSLError - a raw traceback instead of the actionable message, for what is
    the most common non-permission cert failure. Load it here so a bad-but-present
    pair routes through the same fail-closed path as a missing one.
    """
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert_file, key_file)
        return None
    except (ssl.SSLError, OSError, ValueError) as e:
        return e


def _tls_server_context(cert_file, key_file):
    """The context of the HTTPS listener, with the pair loaded."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert_file, key_file)
    return ctx


def _generate_self_signed(cert_file, key_file, domain, app_name):
    from OpenSSL import crypto
    key = crypto.PKey()
    key.generate_key(crypto.TYPE_RSA, 2048)
    cert = crypto.X509()
    cert.get_subject().C = "DE"
    cert.get_subject().ST = "State"
    cert.get_subject().L = "City"
    cert.get_subject().O = app_name or "PegaProx"
    cert.get_subject().OU = app_name or "PegaProx"
    cert.get_subject().CN = domain or app_name or "PegaProx"
    cert.set_serial_number(1000)
    cert.gmtime_adj_notBefore(0)
    cert.gmtime_adj_notAfter(365 * 24 * 60 * 60)
    cert.set_issuer(cert.get_subject())
    cert.set_pubkey(key)
    cert.sign(key, 'sha256')
    # #1129: written in place, a power cut or a hard VM kill right after generation left
    # both files at 0 bytes (data not yet on disk), and every later start refused them.
    # Write each to a temp file, fsync, then rename over the target.
    _write_atomic(key_file, crypto.dump_privatekey(crypto.FILETYPE_PEM, key), 0o600)
    _write_atomic(cert_file, crypto.dump_certificate(crypto.FILETYPE_PEM, cert), 0o644)


def _acme_renewal_check():
    """One round of the ACME renewal thread. A renewal is written to the audit log like
    one from the settings page, and production logs at WARNING, so a renewed pair that
    a listener did not take up is said at that level."""
    from pegaprox.api.helpers import load_server_settings, acme_dns_config_from_settings
    settings = load_server_settings()
    domain = settings.get('domain')
    if not (settings.get('acme_enabled') and domain):
        return
    from pegaprox.core.acme import check_and_renew, get_cert_info
    # renew INTO the dir the TLS listener loads from (config/ssl). The old heuristic
    # wrote to the retired <root>/ssl, so a renewed cert was issued but never served.
    renewed = check_and_renew(
        domain, settings.get('acme_email', ''),
        SSL_DIR, staging=settings.get('acme_staging', False),
        directory_url=settings.get('acme_directory_url', ''),
        challenge_type=settings.get('acme_challenge_type') or 'http-01',
        dns_provider=settings.get('acme_dns_provider') or 'manual',
        dns_config=acme_dns_config_from_settings(settings)
    )
    if not renewed:
        return
    from pegaprox.utils.audit import log_audit
    from pegaprox.utils.served_pair import serves, load_error
    expires = (get_cert_info(SSL_DIR) or {}).get('expires', '?')
    if serves(SSL_CERT_FILE) is False:
        error = load_error(SSL_CERT_FILE)
        todo = f"it does not load: {error}" if error else "restart PegaProx to serve it"
        logging.warning(f"[ACME] Certificate for {domain} renewed (expires {expires}), but the "
                        f"previous one is still served, {todo}")
        log_audit('system', 'settings.acme_renewed',
                  f"Certificate renewed for {domain}, expires {expires}. Not served yet, {todo}")
    else:
        logging.info(f"[ACME] Certificate for {domain} renewed and served, expires {expires}")
        log_audit('system', 'settings.acme_renewed', f"Certificate renewed for {domain}, expires {expires}")


def _write_atomic(path, data, mode):
    tmp = path + '.tmp'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        # a short write (disk filling up) must not get renamed over the target
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    try:
        dfd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def _blank(path, err):
    """True if path holds no certificate material at all: missing, or present and empty.
    An empty pair is what an interrupted generation leaves behind (#1129); there is
    nothing in it to protect, unlike a corrupt or mismatched pair (#633)."""
    if err is not None:
        return err.errno == errno.ENOENT
    try:
        return os.path.getsize(path) == 0
    except OSError:
        return False


def _resolve_ssl_context(reverse_proxy, domain='', app_name='PegaProx',
                         cert_file=SSL_CERT_FILE, key_file=SSL_KEY_FILE):
    """(cert, key) for the TLS listener, or None for plaintext.

    Posture (#633): TLS unless a reverse proxy terminates it for us. If TLS is
    the posture and we cannot load or generate a usable pair, we do not come up.
    """
    if reverse_proxy:
        return None      # nginx/haproxy/traefik owns TLS, plain HTTP on the bind

    cert_err, key_err = _unreadable(cert_file), _unreadable(key_file)
    if (cert_err is None or key_err is None) and _blank(cert_file, cert_err) and _blank(key_file, key_err):
        # #1129: zero-byte leftovers of an interrupted generation - drop them and
        # generate below, exactly as if the pair had never been written
        print("SSL certificate files are empty (an interrupted generation) - replacing them")
        for path, err in ((cert_file, cert_err), (key_file, key_err)):
            if err is None:
                try:
                    os.remove(path)
                except OSError as e:
                    return _tls_setup_failed("cannot remove the empty %s: %s" % (path, e.strerror), path)
        cert_err = key_err = OSError(errno.ENOENT, 'empty file removed')
    if cert_err is None and key_err is None:
        # MK #633 follow-up: readable isn't enough - a corrupt/mismatched pair has
        # to fail here with a clear reason, not crash later at load_cert_chain.
        bad = _unloadable(cert_file, key_file)
        if bad is not None:
            return _tls_setup_failed(
                "%s and %s are present but do not load as a cert/key pair: %s"
                % (cert_file, key_file, bad), cert_file)
        print("SSL certificates found - starting with HTTPS")
        return (cert_file, key_file)

    # Present but not readable is NOT "missing". Never generate over it - that
    # would report the wrong problem, and destroy a working cert if the write
    # happened to succeed.
    for path, err in ((cert_file, cert_err), (key_file, key_err)):
        if err is not None and err.errno != errno.ENOENT:
            return _tls_setup_failed("cannot read %s: %s" % (path, err.strerror), path)

    # MK #633 follow-up: only a genuinely empty pair (BOTH missing) may be
    # generated. If one half is present and only the other is ENOENT, generation
    # would clobber the surviving half - so fail closed and name the missing one.
    if cert_err is None or key_err is None:
        present, missing = (cert_file, key_file) if key_err is not None else (key_file, cert_file)
        return _tls_setup_failed(
            "%s is present but its counterpart %s is missing - refusing to regenerate "
            "over the existing half" % (present, missing), missing)

    # MK 2026-06-08 (#531): generate into the persisted config/ssl dir, and
    # create the dir first - on a fresh container the old target did not exist,
    # generation failed with ENOENT and we fell back to plain HTTP.
    print("No SSL certificates found. Generating self-signed certificate...")
    try:
        os.makedirs(os.path.dirname(os.path.abspath(cert_file)), exist_ok=True)
        _generate_self_signed(cert_file, key_file, domain, app_name)
    except ImportError:
        return _tls_setup_failed("pyOpenSSL is not installed (pip install pyOpenSSL)", cert_file)
    except Exception as e:
        return _tls_setup_failed("could not generate one: %s" % e, cert_file)
    bad = _unloadable(cert_file, key_file)
    if bad is not None:      # a generator that emits a pair we can't load is a bug, not plaintext
        return _tls_setup_failed("generated a certificate that will not load: %s" % bad, cert_file)
    print("Self-signed certificate generated: %s" % cert_file)
    return (cert_file, key_file)


def _start_managers(config, only=None):
    """Cluster managers (Proxmox and XCP-ng) for `config` as load_config() returns it,
    then the PBS and ESXi servers and the ESXi hosts XHM treats as clusters.

    The same in every role: on a standby with the live view they start as well and
    only read, since everything in them that acts asks ha.is_active() first. A standby
    that reloads some of them (ha.reload_managers) passes those clusters in `config`
    and the servers in `only`, as 'pbs:<id>' and 'vmware:<id>'; None is every server."""
    from pegaprox.core.pbs import load_pbs_servers
    from pegaprox.core.vmware import load_vmware_servers
    from pegaprox.models.tasks import PegaProxConfig
    from pegaprox.core.managers import build_manager, cluster_type_of, UnknownClusterType

    for cluster_id, cluster_data in config.items():
        config_obj = PegaProxConfig(cluster_data)
        ctype = cluster_type_of(cluster_data)
        try:
            manager = build_manager(cluster_id, config_obj, ctype)
        except UnknownClusterType as e:
            # MK Dec 2026 - a row of a type this version has no manager for stays in the
            # database, untouched; it built a Proxmox VE manager before
            logging.error(f"Cluster {cluster_id} is not started: {e}")
            continue
        if config_obj.paused:
            # MK Dec 2026 - paused by an admin: listed like any other, never started. What
            # skips a cluster that is not connected skips this one too
            from pegaprox.core.manager import hold_paused
            hold_paused(manager)
            g.cluster_managers[cluster_id] = manager
            print(f"Cluster {cluster_data['name']} is paused - its manager is not started")
            continue
        manager.start()
        g.cluster_managers[cluster_id] = manager
        label = {'xcpng': 'XCP-ng manager for pool', 'incus': 'Incus manager for cluster'}.get(
            ctype, 'PegaProx manager for cluster')
        print(f"Started {label}: {cluster_data['name']}")

    pbs_ids = vmw_ids = None
    if only is not None:
        pbs_ids = {key[4:] for key in only if key.startswith('pbs:')}
        vmw_ids = {key[7:] for key in only if key.startswith('vmware:')}
        if not pbs_ids and not vmw_ids:
            return

    try:
        load_pbs_servers(only=pbs_ids)
    except Exception as e:
        logging.warning(f"Failed to load PBS servers at startup: {e}")

    try:
        load_vmware_servers(only=vmw_ids)
        # NS: register ESXi hosts as XHM-capable clusters
        from pegaprox.core.esxi_cluster import ESXiClusterManager
        for vmw_id, vmw_mgr in list(g.vmware_managers.items()):
            if vmw_ids is not None and vmw_id not in vmw_ids:
                continue
            if getattr(vmw_mgr, 'server_type', '') == 'esxi':
                g.cluster_managers[vmw_id] = ESXiClusterManager(vmw_id, vmw_mgr)
                logging.info(f"Registered ESXi host '{vmw_mgr.name}' as XHM cluster {vmw_id}")
    except Exception as e:
        logging.warning(f"Failed to load VMware servers at startup: {e}")


def main(debug_mode=False):
    """Main entry point - starts PegaProx server."""
    # MK Dec 2026 - the two capabilities of the group's virtual IP come in as ambient ones
    # (the systemd drop-in, the compose override), which every program started from here
    # would inherit: ssh, scp, qemu-img, pip. They stay with this process and go to none of
    # those. Before the first thread: each thread has its own set (core/ha_vip_net.py)
    from pegaprox.core import ha_vip_net
    ha_vip_net.hold_back_from_children()
    from pegaprox.utils.auth import (load_users, load_sessions, backfill_initialized_marker,
                                     initialization_state, INIT_UNINITIALIZED, INIT_UNKNOWN,
                                     INIT_NO_ACCOUNTS, SETUP_REOPEN_FILE)
    from pegaprox.utils.audit import load_audit_log
    from pegaprox.core.config import load_config
    from pegaprox.background.broadcast import start_broadcast_thread
    from pegaprox.background.alerts import start_alert_thread
    from pegaprox.background.scheduler import start_scheduler_thread
    from pegaprox.background.password_expiry import start_password_expiry_thread
    from pegaprox.background.cross_cluster_lb import start_cross_cluster_lb_thread
    from pegaprox.background.cross_cluster_replication import start_cross_cluster_replication_thread
    from pegaprox.background.syslog_server import start_syslog_server
    from pegaprox.api.schedules import start_scheduler as start_actions_scheduler
    from pegaprox.api.helpers import load_server_settings, acme_dns_config_from_settings
    from pegaprox.utils.rbac import get_pool_membership_cache
    from pegaprox.constants import AUDIT_RETENTION_DAYS

    # Initialize SSH semaphore
    g.init_ssh_semaphore(SSH_MAX_CONCURRENT)

    # Configure logging
    # MK May 2026 (#357): env-var override (PEGAPROX_LOG_LEVEL) wins over default
    # but --debug still forces DEBUG so the troubleshooting path doesn't need an
    # extra knob. Unset env + no --debug → previous WARNING default.
    from pegaprox.constants import LOG_LEVEL as _ENV_LOG_LEVEL
    if debug_mode:
        log_level = logging.DEBUG
    elif _ENV_LOG_LEVEL is not None:
        log_level = _ENV_LOG_LEVEL
    else:
        log_level = logging.WARNING
    logging.basicConfig(
        level=log_level,
        format='%(asctime)s [%(name)s] %(levelname)s: %(message)s' if debug_mode else '%(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    # MK Sep 2026 - CWE-117 at the sink. Names, URLs and error strings the caller chose
    # reach log lines all over this tree; CR/LF forges a line and ESC repaints the
    # operator's terminal. Guarding the call sites means seventy-five edits and a
    # seventy-sixth somebody forgets, so it goes on the handlers instead. Tracebacks
    # arrive via exc_info and keep their newlines.
    # MK Sep 2026 (follow-up) - the handler filter alone missed the per-cluster loggers
    # in core/manager.py and core/xcpng.py: their handlers are attached when a cluster is
    # constructed, long after this runs, and a cluster logger writes through its own
    # handlers before propagating here. The record factory sanitises at construction, so
    # it covers loggers that do not exist yet. Both stay: the filter is harmless and the
    # sanitiser is idempotent.
    from pegaprox.utils.sanitization import (install_log_injection_filter,
                                             install_log_record_sanitizer)
    install_log_record_sanitizer()
    install_log_injection_filter()

    if not debug_mode:
        logging.getLogger('werkzeug').setLevel(logging.ERROR)
        logging.getLogger('gevent').setLevel(logging.ERROR)
        logging.getLogger('urllib3').setLevel(logging.ERROR)

    # MK Oct 2026 (#625) - one process per config directory, before anything here writes
    # to it (the DB encryption below already does). A second one - started by hand next
    # to the service, say - shares the database and the HA state and acts next to it.
    from pegaprox.core import ha
    try:
        # and never on the state directory of a witness (pegaprox/witness.py)
        ha.check_not_a_witness_dir()
        ha.lock_config_dir()
    except ha.HaError as e:
        print(f"\n[FATAL] {e}\n")
        sys.exit(1)
    # MK Dec 2026 - the group's virtual IP this config directory added before a crash or a
    # restart is still on its interface until its lifetime ends: it goes first, before this
    # process could act in any role (core/ha_vip.py). Only what its note lists
    from pegaprox.core import ha_vip
    ha_vip.boot_cleanup()

    if debug_mode:
        print("=" * 50)
        print("DEBUG MODE ENABLED")
        print("=" * 50)

    # Check optional libraries
    print("\nChecking optional libraries...")
    missing_libs = []
    try:
        import websocket
        print("  ✓ websocket-client (VNC console and VM terminal)")
    except ImportError:
        missing_libs.append('websocket-client')
        print("  ✗ websocket-client - VNC console and VM terminal will NOT work!")

    try:
        import paramiko
        print("  ✓ paramiko (SSH features)")
    except ImportError:
        missing_libs.append('paramiko')
        print("  ✗ paramiko - SSH features disabled")

    # MK Dec 2026 - the post-quantum key exchanges, offered first where this host has them
    from pegaprox.utils.pq_kex import key_exchange_status, startup_lines
    try:
        _kx = key_exchange_status()
    except Exception as e:  # a diagnostic, never a reason not to start
        _kx = None
        print(f"  ⚠ key exchange status could not be read: {e}")
    if _kx is not None:
        for _line in startup_lines(_kx):
            print(_line)

    GEVENT_AVAILABLE = False
    try:
        from gevent.pywsgi import WSGIServer
        GEVENT_AVAILABLE = True
        print("  ✓ gevent (high performance)")
    except ImportError:
        print("  ✗ gevent - using Flask dev server (slower)")

    ARGON2_AVAILABLE = False
    try:
        import argon2
        ARGON2_AVAILABLE = True
        print("  ✓ argon2-cffi (secure password hashing)")
    except ImportError:
        print("  ⚠ argon2-cffi - using PBKDF2 fallback")

    try:
        import XenAPI
        print("  ✓ XenAPI (XCP-ng integration)")
    except ImportError:
        print("  ✗ XenAPI - XCP-ng clusters disabled (pip install XenAPI)")

    if missing_libs:
        print(f"\n  Install missing: pip install {' '.join(missing_libs)}")
    print()

    # NS May 2026 — auto-encrypt every DB under CONFIG_DIR on first boot if
    # sqlcipher3 is available. MUST run BEFORE create_app(): plugin loader +
    # push-inbox initialiser open DB connections inside create_app(), so by
    # the time we'd hit the post-create_app point it's already too late and
    # SQLCipher fails the PRAGMA key handshake against a plain file.
    # Idempotent on subsequent boots (state == 'encrypted' short-circuits).
    #
    # Covers pegaprox.db (main) + syslog.db (Apr 2026 syslog server) — both
    # get opened through dbcrypto.connect() so both must be encrypted in lock-
    # step. ensure_db_encrypted() handles 'missing' state cleanly (noop) so
    # only-pegaprox-no-syslog deployments are fine.
    try:
        from pegaprox.core import dbcrypto as _dbcrypto
        from pegaprox.constants import CONFIG_DIR as _CFGDIR
        for _db_name in ('pegaprox.db', 'syslog.db'):
            _db_path = os.path.join(_CFGDIR, _db_name)
            _r = _dbcrypto.ensure_db_encrypted(_db_path)
            if _r.get('action') == 'migrated':
                print(f"  ✓ {_db_name} auto-encrypted ({_r['rows_copied']} rows, {_r['duration_s']}s)")
                print(f"    backup: {_r['backup_path']}")
            elif _r.get('action') == 'no-backend' and _dbcrypto.SQLCIPHER_ERROR:
                print(f"  ⚠ sqlcipher3 is installed but does not load here ({_dbcrypto.SQLCIPHER_ERROR}) - "
                      f"{_db_name} stays plain until a package built for this machine and this Python "
                      f"version is installed")
            elif _r.get('action') == 'no-backend':
                print(f"  ⚠ sqlcipher3 not installed - {_db_name} stays plain (field-level encryption still active)")
            elif _r.get('action') == 'failed':
                # the database is as it was and opens plain, the log has the reason
                print(f"  ⚠ {_db_name} could not be encrypted and stays plain for now (see the [DBCRYPTO] "
                      f"error in the log), the next start tries again")
    except RuntimeError as _e:
        # corrupt / unknown-key — refuse to start
        print(f"\n[FATAL] {_e}\n")
        sys.exit(1)
    except Exception as _e:
        # don't take down boot for a non-fatal hiccup — log and continue
        logging.error(f"[DBCRYPTO] auto-encrypt check failed: {_e}", exc_info=True)

    # MK Sep 2026 (#625) - an active that was down while its standby got promoted still
    # reads "active" from its own state file. Ask the peer once, before anything here
    # can act on the clusters with the configuration from before the outage: create_app()
    # below is the first thing that starts threads (importing the blueprints starts the
    # storage balancer at module import, register_blueprints the drift and multi-SDN
    # scanners, the SIEM worker and the snapshot scheduler), and the managers and the
    # other loops come after that. If the peer holds a newer epoch this steps down to
    # standby without a restart, so the role read further down is already the right one.
    # An unreachable peer changes nothing: every acting loop started below checks
    # ha.is_active() on each tick, so it stops the moment the ha loop steps us down.
    # The markers go first: a member whose state file is gone comes up passive.
    # In an automatic group the same call asks for the lease instead (ha.lease_boot): a
    # leader on disk renews with its majority here or goes on as a standby, and what
    # starts once below goes by ha.acting_process().
    _ha_markers = ha.check_markers_at_boot()
    if _ha_markers == 'missing':
        print("HA state file missing on a group member - staying passive until it is restored or unpaired")
    try:
        _ha_boot = ha.check_peer_at_boot(timeout=5)
    except Exception as e:
        _ha_boot = f'check failed: {e}'
    logging.info(f"[HA] boot check: {_ha_boot} (role {ha.role()}, epoch {ha.epoch()})")
    if ha.role() != ha.ROLE_STANDALONE or ha.peer():
        print(f"HA role at boot: {ha.role()}, epoch {ha.epoch()} ({_ha_boot})")

    # Create Flask app (plugins + push inbox will hit the DB here)
    app = create_app()

    # Init user system
    print("Initializing user system...")
    g.users_db = load_users()
    print(f"Loaded {len(g.users_db)} users")

    # Init audit log
    print("Initializing audit log...")
    n_audit = load_audit_log()
    print(f"Loaded {n_audit} audit entries (retention: {AUDIT_RETENTION_DAYS} days)")

    # Load sessions
    print("Loading sessions...")
    load_sessions()
    print(f"Loaded {len(g.active_sessions)} active sessions")

    # MK May 2026 — backfill initialized marker for upgrades from pre-setup-wizard
    # builds (pre-init installs already had users; we just stamp the marker so the
    # /login path's is_initialized() doesn't fall through to NOT_INITIALIZED).
    backfill_initialized_marker()

    _init_state = initialization_state()
    if _init_state == INIT_UNINITIALIZED:
        print("\n" + "=" * 50)
        print("FIRST-RUN SETUP REQUIRED")
        print("  No admin account exists yet — open the PegaProx URL")
        print("  in a browser to create the first administrator via the")
        print("  setup wizard. /api/auth/login is disabled until that")
        print("  is done.")
        print("=" * 50 + "\n")
    elif _init_state == INIT_UNKNOWN:
        # not a fresh install - the store simply did not answer. Both login and
        # setup refuse in this state, so say which one the operator is looking at.
        print("\n" + "=" * 50)
        print("USER STORE UNREADABLE")
        print("  Could not read the user table. Login and the setup wizard")
        print("  are BOTH refused until this is resolved - check the")
        print("  encryption key and the permissions on config/.")
        print("=" * 50 + "\n")
    elif _init_state == INIT_NO_ACCOUNTS:
        # NS Oct 2026 (#991) - not a fresh install either: the setup wizard stays shut
        print("\n" + "=" * 50)
        print("NO ACCOUNTS")
        print("  This install holds configuration but no user account.")
        print("  Login and the setup wizard are refused. To create a new")
        print("  administrator, create this file on the server, then open")
        print(f"  the PegaProx URL: {SETUP_REOPEN_FILE}")
        print("=" * 50 + "\n")

    # MK Sep 2026 (#625) - a standby holds the configuration and acts on none of it.
    # The role is read once: every role change restarts the process, and so does a
    # change of the live view or of how the managers connect.
    standby = ha.is_standby()
    live_managers = ha.managers_wanted()

    if standby and live_managers:
        # the live view: the managers start here too and only read. One short pull
        # first, so they start from the active's configuration of now - starting from
        # the one this instance stopped with would restart it right after the first sync.
        _ha_pull = ha.boot_pull(timeout=10)
        logging.warning(f"[HA] standby with the live view: cluster, PBS and ESXi managers start "
                        f"read-only, nothing acts from here (sync at start: {_ha_pull})")
    elif standby:
        logging.warning("[HA] standby, live view off: no cluster, PBS or ESXi managers are "
                        "started - they stay down until this instance is promoted or the "
                        "live view is switched on")

    # Load existing configuration
    config = load_config()

    if live_managers:
        _start_managers(config)
        try:
            ha.note_managers_started(ha.manager_signature())
        except Exception as e:
            # without a baseline a standby never restarts for new connection settings
            logging.warning(f"[HA] could not note what the managers started from: {e}")

    # Start background threads
    start_broadcast_thread()
    print("Started WebSocket live updates broadcast thread")

    start_alert_thread()
    print("Started alert monitoring thread")

    start_scheduler_thread()
    print("Started task scheduler thread")

    # NS: Mar 2026 - the scheduled_actions scheduler (UI-created schedules, #134)
    # background/scheduler.py only handles the old scheduled_tasks table
    start_actions_scheduler()
    print("Started scheduled actions thread")

    start_password_expiry_thread()
    print("Started password expiry check thread")

    start_cross_cluster_lb_thread()
    print("Started cross-cluster load balancer thread")

    start_cross_cluster_replication_thread()
    print("Started cross-cluster replication scheduler thread")

    # the weekly restore tests of the auto-verify policy; they run on the active only
    from pegaprox.background.restore_tests import start_restore_test_thread
    start_restore_test_thread()
    print("Started restore test schedule thread")

    # the OCFS2 domains every 5 minutes, one probe per node; only the active looks
    from pegaprox.background.ocfs2_health import start_ocfs2_health_thread
    start_ocfs2_health_thread()
    print("Started OCFS2 status thread")

    # aio=native on the guest disks of the OCFS2 datastores; only the active writes
    from pegaprox.background.ocfs2_aio import start_ocfs2_aio_thread
    start_ocfs2_aio_thread()
    print("Started OCFS2 aio thread")

    # MAC addresses, notes and configured IPs for the search; the loop itself only reads
    # where users are served
    from pegaprox.background.guest_index import start_guest_index_thread
    start_guest_index_thread()
    print("Started guest search index thread")

    # MK Dec 2026 (#1132) - the SMART values of every disk as a history, a pass every
    # smart_history_interval minutes on the active while an admin has switched it on
    from pegaprox.background.smart_history import start_smart_history_thread
    start_smart_history_thread()
    print("Started SMART history thread")

    # MK Dec 2026 (#1133) - the values of this host and of this process, a sample a minute in
    # every role: a standby too, for the status shows every member of an HA group. A thread
    # that cannot be had must not keep the app from starting: the values stay unset then
    try:
        from pegaprox.background.host_status import start_host_status_thread
        start_host_status_thread()
        print("Started host status thread")
    except Exception as e:
        logging.warning(f"Host status thread failed to start: {e}")

    # a PBS that was not up when its manager connected is tried again (#1156). On a
    # standby without the live view there is no PBS manager, and the loop idles
    from pegaprox.core.pbs import start_reconnect_loop
    start_reconnect_loop()
    print("Started PBS reconnect thread")

    try:
        start_syslog_server()
        print("Started integrated syslog server")
    except Exception as e:
        logging.warning(f"Syslog server failed to start: {e}")

    # #625: not on a standby - the plans are the active's, and so is any run in flight.
    # The reset of DR plans a crash left running or testing (#238) is start_heartbeat's
    # recover_orphan_runs, which asks ha.is_active() right before it writes. A copy of
    # it here wrote on the role read once above.
    if not standby:
        from pegaprox.background.site_recovery import start_heartbeat
        start_heartbeat()
        print("Started site recovery heartbeat monitor")

        # Start plugin background tasks
        from pegaprox.api.plugins import start_plugin_backgrounds
        start_plugin_backgrounds()

        # MK Dec 2026 - classic Corporate is gone with 1.6: its accounts and its interface lock
        # move to Corporate Redesigned. Asked right before it writes, as recover_orphan_runs
        # does; a standby takes them with the next sync, and until then reads them as the redesign
        if ha.is_active():
            from pegaprox.core.db import get_db
            get_db().retire_classic_corporate()

    # #625: pulls from the active on a standby, watches the peer on an active,
    # idles while unpaired
    ha.start_loop()

    # Warm up pool cache
    def warmup_pool_cache():
        time.sleep(5)
        for cluster_id in g.cluster_managers:
            try:
                get_pool_membership_cache(cluster_id)
                print(f"  Pool cache warmed for cluster: {cluster_id}")
            except Exception as e:
                print(f"  Warning: Could not warm pool cache for {cluster_id}: {e}")

    threading.Thread(target=warmup_pool_cache, daemon=True).start()
    print("Started pool cache warmup thread")

    # MK: Mar 2026 - ACME auto-renewal thread (#96)
    def acme_renewal_loop():
        time.sleep(30)  # wait for server to fully start
        while True:
            try:
                _acme_renewal_check()
            except Exception as e:
                # at debug level a production start never showed this
                logging.warning(f"[ACME] Renewal check error: {e}")
            time.sleep(86400)  # check once per day

    threading.Thread(target=acme_renewal_loop, daemon=True).start()
    print("Started ACME auto-renewal thread")

    # Load server settings
    server_settings = load_server_settings()
    port = server_settings.get('port', 5000)
    bind_host = os.environ.get('PEGAPROX_HOST')

    # NS Mar 2026 - reverse proxy mode: skip SSL, bind localhost, trust proxy headers
    reverse_proxy = server_settings.get('reverse_proxy_enabled', False)
    if os.environ.get('PEGAPROX_BEHIND_PROXY', '').lower() in ('1', 'true', 'yes'):
        reverse_proxy = True

    # load trusted proxy IPs for X-Forwarded-For (loopback always trusted)
    from pegaprox.utils.audit import load_trusted_proxies
    trusted = os.environ.get('PEGAPROX_TRUSTED_PROXIES', '') or server_settings.get('trusted_proxies', '')
    load_trusted_proxies(trusted)
    if trusted:
        print(f"Trusted proxies: {trusted}")

    if not bind_host:
        if reverse_proxy:
            custom_bind = server_settings.get('proxy_bind_address', '').strip()
            if custom_bind:
                bind_host = custom_bind
                print(f"Reverse proxy mode — custom bind: {bind_host}")
            else:
                bind_host = '127.0.0.1'
                print("Reverse proxy mode — binding to 127.0.0.1 only")
        elif _test_ipv6_available():
            bind_host = '::'
            print("IPv6 available — binding dual-stack (::)")
        else:
            bind_host = '0.0.0.0'
            print("IPv6 not available — binding IPv4 only (0.0.0.0)")
    else:
        if ':' in bind_host and not _test_ipv6_available():
            print(f"WARNING: IPv6 bind address '{bind_host}' requested but IPv6 not available")
            print("Falling back to 0.0.0.0")
            bind_host = '0.0.0.0'

    # Publish the resolved listen address for anything that has to reach us from
    # this host later (see globals.SERVER_BIND_HOST). MK Sep 2026 (#957)
    g.SERVER_BIND_HOST = bind_host
    g.SERVER_BIND_PORT = port

    # MK: when behind proxy, SSL is handled by nginx/haproxy - we run plain HTTP
    #
    # MK Aug 2026: we deliberately do NOT gate on the `ssl_enabled` setting here.
    # The pre-#633 code only ever used it as a fast path - its else-branch generated
    # a cert and served HTTPS regardless - so with the toggle off (which is the
    # api/helpers.py default) every existing install is in fact running TLS. Honouring
    # it now would silently downgrade all of them to cleartext on upgrade. Posture
    # stays "TLS unless a reverse proxy terminates it"; wiring the toggle up properly
    # is its own change (#638).
    domain = server_settings.get('domain', '')
    app_name = server_settings.get('app_name', 'PegaProx')
    if reverse_proxy:
        print("SSL disabled (handled by reverse proxy)")

    # Check for SSL certificates (skipped entirely behind a reverse proxy).
    # MK Aug 2026 (#633): this fails closed now - see _resolve_ssl_context(). It used
    # to warn and fall through to plain HTTP on the port that was supposed to be TLS.
    ssl_context = _resolve_ssl_context(reverse_proxy, domain, app_name)

    # Start the extra HTTP redirect port if SSL is enabled (not needed behind reverse proxy).
    # Plain HTTP on the TLS port itself is redirected whatever this says.
    http_redirect_port = -1
    if ssl_context and not reverse_proxy:
        http_redirect_port = _resolve_http_redirect_port(server_settings.get('http_redirect_port'), port)

    if http_redirect_port > 0:
        redirect_thread = threading.Thread(
            target=_start_http_redirect,
            args=(bind_host, http_redirect_port, port, domain),
            daemon=True
        )
        redirect_thread.start()

    # Determine workers
    # MK 2026-05-31 (v2) — auto-scale with CPU, no hardcoded cap.
    # Two-part fix:
    #   (1) `workers` was previously just a log-label — _start_gevent_server
    #       prints "(N greenlets)" but never passed `spawn=Pool(N)` to
    #       WSGIServer, so the server actually spawned UNLIMITED greenlets.
    #       Now plumbed through (see _start_gevent_server below).
    #   (2) Formula changed: `min(cpu_count*2, 16)` capped huge customer
    #       boxes at 16. `max(8, cpu_count * 4)` gives:
    #           1c VM:   8 workers
    #           4c:     16 workers (same as old default)
    #           8c:     32 workers
    #           32c:   128 workers
    #       gevent greenlets are extremely cheap (a few KB stack) so 100s
    #       per request handler are fine; the I/O-bound workload benefits
    #       from a generous pool when /health + /vms-backup-status + a
    #       dashboard refresh all fire at the same time.
    # NS 2026-06-05 — raised floor + multiplier: EACH live SSE/WebSocket stream
    # holds a pool slot for its whole lifetime, so max(8, cpu*4) (=16 on a 4c
    # box) could be consumed by ~16 open dashboard tabs and starve all other API
    # traffic (root of #526's "health spammed, absurdly large time"). Greenlets
    # are cheap so a big pool is fine. Still PEGAPROX_WORKERS-overridable.
    #           1c VM: 32    4c: 64    8c: 128    32c: 512
    cpu_count = multiprocessing.cpu_count()
    workers = int(os.environ.get('PEGAPROX_WORKERS', max(32, cpu_count * 16)))

    print(f"System: {cpu_count} CPU cores detected")
    print(f"Memory optimization: Garbage collection tuned for {workers} workers")
    gc.set_threshold(700, 10, 10)

    # Start with Gevent if available
    use_gevent = os.environ.get('PEGAPROX_SERVER', 'auto').lower()

    if use_gevent == 'gevent' or (use_gevent == 'auto' and GEVENT_AVAILABLE):
        if GEVENT_AVAILABLE:
            _start_gevent_server(app, bind_host, port, ssl_context, domain, workers)
            return

    # Fallback to Flask development server
    print("Starting PegaProx with Flask development server")
    print("WARNING: Not recommended for production!")
    print("Install gevent for better performance: pip install gevent")

    # the consoles are routes of this app now; the dev server serves them on this port,
    # whole frames only with the patch (#945.5). No legacy console ports here.
    _forget_console_script()
    try:
        from pegaprox.utils.ws_sendall import apply_sendall_patch
        apply_sendall_patch()
    except Exception as _e:
        logging.warning(f"[ws-patch] could not make simple-websocket write whole frames: {_e}")

    # the group's virtual IP here as well, on threads (core/ha_vip.py), and given up on a
    # stop the way the gevent server does it: first, before the server goes
    from pegaprox.core import ha_vip
    released = []

    def _stop_dev_server(signum, frame):
        # nothing but the delete in the handler; the lines follow once the server is gone
        released.extend(ha_vip.release_now('shutting down', audit=False))
        if signum == signal.SIGINT:
            raise KeyboardInterrupt
        raise SystemExit(0)

    try:
        signal.signal(signal.SIGINT, _stop_dev_server)
        signal.signal(signal.SIGTERM, _stop_dev_server)
    except ValueError:
        # not on the main thread: what it holds ends with its kernel lifetime
        pass
    ha_vip.start()
    try:
        if ssl_context:
            print(f"HTTPS on https://{bind_host}:{port}")
            from pegaprox.utils.served_pair import ServedPair
            app.run(host=bind_host, port=port, debug=False, threaded=True,
                    ssl_context=ServedPair(ssl_context[0], ssl_context[1], _tls_server_context).context)
        else:
            print(f"HTTP on http://{bind_host}:{port}")
            app.run(host=bind_host, port=port, debug=False, threaded=True)
    finally:
        released.extend(ha_vip.release_now('shutting down', audit=False))
        ha_vip.say_released(released, 'shutting down')


# MK Nov 2026 - the consoles (VNC, node shell, VM terminal) are routes of the main port.
# port+1 and port+2 used to be servers of their own, an asyncio one and a subprocess; they
# stay as listeners of this same app for proxies, firewalls and federation peers that still
# send consoles there, and answer nothing but the console paths. Each has a request pool of
# its own, so a flood there leaves the main port alone. PEGAPROX_LEGACY_CONSOLE_PORTS=0
# turns them off.
_CONSOLE_PATHS = re.compile(r'/api/clusters/[^/]+/(?:vms/[^/]+/(?:qemu|lxc)/\d+/'
                            r'(?:vncwebsocket|termwebsocket)|nodes/[^/]+/shellws)')
_LEGACY_NOTE_EVERY = 3600.0


def _forget_console_script():
    """Delete the script the SSH console server of older versions wrote and ran on port+2
    (.ssh_ws_server.py, in the package's api folder, CONFIG_DIR or the temp folder). Only
    a plain file of our own: nothing follows a link, and another user's file in the shared
    temp folder stays where it is."""
    import stat
    import tempfile
    from pegaprox.constants import CONFIG_DIR
    api_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'api')
    for folder in (api_dir, CONFIG_DIR, tempfile.gettempdir()):
        path = os.path.join(folder or '.', '.ssh_ws_server.py')
        try:
            st = os.lstat(path)
            if stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid():
                os.unlink(path)
                logging.info(f"[console] removed {path}, the SSH console server is gone")
        except OSError:
            pass


def legacy_console_ports_on():
    return os.environ.get('PEGAPROX_LEGACY_CONSOLE_PORTS', '1').strip().lower() not in (
        '0', 'false', 'no', 'off')


_CONSOLES_ONLY_BODY = b'Not Found - this port only answers consoles\n'


class _ConsolePathsOnly:
    """The WSGI app of a legacy console port: a websocket upgrade (a GET) of a console path
    goes to the app, anything else gets a 404 - a plain GET there would spend its console
    token on the 426 of the HTTP route (fullmatch: a '$' would also take a path ending in a newline,
    which gevent decodes from %0A). Says once an hour per port and client that something
    still uses it."""

    def __init__(self, wsgi_app, port):
        self.wsgi_app = wsgi_app
        self.port = port
        self._noted = {}

    def __call__(self, environ, start_response):
        if (environ.get('REQUEST_METHOD') != 'GET'
                or 'websocket' not in str(environ.get('HTTP_UPGRADE', '')).lower()
                or not _CONSOLE_PATHS.fullmatch(environ.get('PATH_INFO') or '')):
            body = _CONSOLES_ONLY_BODY
            start_response('404 Not Found', [('Content-Type', 'text/plain'),
                                             ('Content-Length', str(len(body)))])
            return [body]
        peer = environ.get('REMOTE_ADDR') or '?'
        now = time.monotonic()
        if now - self._noted.get(peer, -_LEGACY_NOTE_EVERY) >= _LEGACY_NOTE_EVERY:
            if len(self._noted) > 256:
                self._noted.clear()
            self._noted[peer] = now
            logging.info(f"[console] a console from {peer} came in on legacy port {self.port}; "
                         "consoles are served on the main port now - point the proxy or "
                         "firewall there (PEGAPROX_LEGACY_CONSOLE_PORTS=0 turns this port off)")
        return self.wsgi_app(environ, start_response)


def _test_ipv6_available():
    """Test if the system supports IPv6 sockets - Issue #71"""
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('::', 0))
        s.close()
        return True
    except (OSError, socket.error):
        return False


def _host_for_location(host_value):
    """Host header value -> host part of the http->https Location, '' when it is unusable.

    A name or an IPv4 address loses its ":port" as before. An IPv6 literal keeps its
    brackets (#1158): the split on the last ':' made "[2001:db8::10]" "[2001:db8:".
    Bracketed is taken only as "[addr]" or "[addr]:port" with a real IPv6 address inside
    (no zone id); anything else with a '[' gives '' and the caller says localhost.
    Both redirect handlers use this, so they read one Host header the same way.
    """
    hv = (host_value or '').strip()
    if hv.startswith('['):
        inner, sep, rest = hv[1:].partition(']')
        if sep and '%' not in inner and (not rest or re.fullmatch(r':[0-9]{0,5}', rest)):
            try:
                ipaddress.IPv6Address(inner)
                return f'[{inner}]'
            except ValueError:
                pass
        return ''
    return hv.rsplit(':', 1)[0] if ':' in hv else hv


# what a port below 1024 takes, in the log and in http_redirect_state
_NEEDS_PORT_PRIVILEGE = 'needs root or CAP_NET_BIND_SERVICE'

# where _may_bind_port80 looks; tests point these at files of their own
_PROC_STATUS = '/proc/self/status'
_UNPRIVILEGED_PORT_START = '/proc/sys/net/ipv4/ip_unprivileged_port_start'
_CAP_NET_BIND_SERVICE = 10


def _may_bind_port80():
    """Whether this process may open port 80: as root, with CAP_NET_BIND_SERVICE in its
    effective set (the systemd units of the deb, deploy.sh and the appliances hand it over
    as an ambient capability), or where the kernel lets anyone have it (Docker sets
    ip_unprivileged_port_start to 0 inside a container)."""
    if os.geteuid() == 0:
        return True
    try:
        with open(_PROC_STATUS) as fh:
            for line in fh:
                if line.startswith('CapEff:'):
                    if int(line.split()[1], 16) >> _CAP_NET_BIND_SERVICE & 1:
                        return True
                    break
    except (OSError, ValueError, IndexError):
        pass
    try:
        with open(_UNPRIVILEGED_PORT_START) as fh:
            return int(fh.read().strip()) <= 80
    except (OSError, ValueError):
        return False


def _resolve_http_redirect_port(setting, https_port):
    """The extra plain-HTTP port to open next to the TLS one, or -1 for none.

    -1 or nothing stored: none. 0 (auto): 80 where _may_bind_port80() says it can be
    opened, otherwise none and one line in the log. Anything above: that port, unless it is
    https_port itself. PEGAPROX_HTTP_PORT, when set, wins over the setting.

    MK Nov 2026 - auto looked at the uid only, and the deb, deploy.sh, the appliances
    and the Docker image all run as the pegaprox user, so 0 meant the same as -1
    there although the units allow port 80. A PEGAPROX_HTTP_PORT that is no number
    stopped the start.
    """
    raw = os.environ.get('PEGAPROX_HTTP_PORT', '').strip()
    if raw:
        try:
            setting = int(raw)
        except ValueError:
            print(f"WARNING: PEGAPROX_HTTP_PORT={raw!r} is not a port number, ignoring it")
    try:
        wanted = -1 if setting is None else int(setting)
    except (TypeError, ValueError):
        wanted = -1
    if wanted == 0 and _may_bind_port80():
        wanted = 80
    elif wanted == 0:
        try:
            import pwd
            user = pwd.getpwuid(os.geteuid()).pw_name
        except Exception:
            user = f'uid {os.geteuid()}'
        print(f"HTTP redirect auto: port 80 not available for user {user} "
              f"({_NEEDS_PORT_PRIVILEGE}), HTTP on port {https_port} still redirects")
        g.HTTP_REDIRECT_STATE.update(extra_port=80, extra_error=_NEEDS_PORT_PRIVILEGE)
        return -1
    if wanted > 65535:
        print(f"WARNING: HTTP redirect port {wanted} is out of range, no extra port opened")
        return -1
    # MK Nov 2026 - the TLS port itself: the extra listener took it first, the main one then
    # stopped the start with "Address already in use", and plain HTTP there redirects anyway
    if wanted == https_port:
        print(f"HTTP redirect port {wanted} is the HTTPS port, which redirects plain HTTP "
              f"itself, no extra port opened")
        return -1
    return wanted if wanted > 0 else -1


def _read_request_head(sock, limit=8192):
    """A plain-HTTP request head, read up to its blank line under one deadline.

    Both redirect listeners read through this: the plain branch of the TLS port and the
    extra port. The deadline is PEGAPROX_HEADER_TIMEOUT for the whole head (below, with the
    other server timeouts), the one the TLS side gets in _IdleTimeoutMixin; each recv waits
    5 s at most. With 5 s per recv alone, a byte every 4 s held a pool slot for hours.
    Returns the text, which is '' when the client closed without sending anything, or None
    once the deadline has passed.

    MK Nov 2026 - a blank line of LF alone ends it too (printf 'GET / HTTP/1.0\\n\\n' | nc).
    Such a head never showed CRLF CRLF, and the next recv ran out without an answer.
    """
    until = time.monotonic() + _HEADER_TIMEOUT if _HEADER_TIMEOUT > 0 else None
    data = b''
    while b'\r\n\r\n' not in data and b'\n\n' not in data and len(data) < limit:
        left = 5.0 if until is None else min(5.0, until - time.monotonic())
        if left <= 0:
            return None
        sock.settimeout(left)
        chunk = sock.recv(1024)
        if not chunk:
            break
        data += chunk
    return data.decode('utf-8', errors='ignore')


def _port_number(value):
    """value as a TCP port, 1-65535, or None"""
    value = (value or '').strip()
    if not re.fullmatch(r'[0-9]{1,5}', value):
        return None
    port = int(value)
    return port if 0 < port <= 65535 else None


def _port_of_host(host_value):
    """The port a Host header names ("name:8443", "[2001:db8::10]:8443"), or None."""
    hv = (host_value or '').strip()
    if hv.startswith('['):
        if not _host_for_location(hv):
            return None
        rest = hv.partition(']')[2]
    elif hv.count(':') == 1:
        rest = hv[hv.index(':'):]
    else:
        return None
    return _port_number(rest[1:]) if rest.startswith(':') else None


def _http_reply(status, body='', location=None):
    head = f"HTTP/1.1 {status}\r\n"
    if location:
        head += f"Location: {location}\r\n"
    data = body.encode()
    if data:
        head += "Content-Type: text/plain\r\n"
    return (head + f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n").encode() + data


def _plain_http_reply(request, addr, https_port, domain='', same_port=False):
    """The answer to one plain-HTTP request head, for both redirect listeners: the plain
    branch of the TLS port (`same_port`) and the extra port.

    An ACME token it asks for, a 301 to the HTTPS port, or a 400 for a trusted proxy that
    says its client spoke HTTPS already. There is nothing to redirect that one to, and
    closing without a word showed up as a 502 at the proxy.

    MK Nov 2026 - X-Forwarded-Proto and X-Forwarded-Port count only from a trusted proxy
    (loopback, PEGAPROX_TRUSTED_PROXIES or the trusted_proxies setting), the port only as
    a number. The redirect followed an X-Forwarded-Port from anyone, a value that was no
    number ended it without an answer, and on the TLS port X-Forwarded-Proto https from
    anyone closed the connection.
    """
    # a line may end in LF alone, as pywsgi takes it on the TLS side (_read_request_head)
    lines = [l.rstrip('\r') for l in re.split(r'\r?\n\r?\n', request, maxsplit=1)[0].split('\n')]
    parts = lines[0].split(' ')
    path = parts[1].replace('\r', '').replace('\n', '') if len(parts) >= 2 else '/'
    # MK Nov 2026 - only a path goes after the host. A target that starts with an at sign
    # made the Location https://host:5000@other.host/x, which names other.host. The absolute
    # form of a client that takes us for a proxy keeps its path, any other target is /.
    if not path.startswith('/'):
        m = re.match(r'[A-Za-z][A-Za-z0-9+.-]*://[^/]*(/.*)?$', path)
        path = (m.group(1) if m else None) or '/'

    # MK: Mar 2026 - serve ACME challenges on port 80 instead of redirecting
    # MK Nov 2026 - on the TLS port as well: with port 80 forwarded to it, the redirect went
    # to :5000, and Let's Encrypt follows a redirect only to port 80 or 443. The answer is
    # public anyway, an unknown token is redirected like any other path.
    if path.startswith('/.well-known/acme-challenge/'):
        from pegaprox.core.acme import get_challenge_response
        key_auth = get_challenge_response(path.split('/')[-1])
        if key_auth:
            return _http_reply('200 OK', key_auth)

    host_value, fwd_proto, fwd_port = None, '', ''
    for line in lines[1:]:
        low = line.lower()
        if low.startswith('host:'):
            if host_value is None:
                host_value = line.split(':', 1)[1]
        elif low.startswith('x-forwarded-proto:'):
            fwd_proto = line.split(':', 1)[1].strip().lower()
        elif low.startswith('x-forwarded-port:'):
            fwd_port = line.split(':', 1)[1]

    from pegaprox.utils.audit import _is_trusted_proxy
    trusted = bool(addr) and _is_trusted_proxy(addr[0])
    if trusted and fwd_proto == 'https':
        return _http_reply('400 Bad Request', 'Plain HTTP here only redirects to HTTPS, and '
                                              'X-Forwarded-Proto says the client used HTTPS already.\n')

    # NS Jul 2026 (CodeAnt http-response-splitting) - the Host header is untrusted; reject
    # non-hostname chars before it can reach the Location header. A configured domain wins.
    host = _host_for_location(host_value) or 'localhost'
    if not re.match(r'^[A-Za-z0-9._\-\[\]:]+$', host):
        host = 'localhost'
    if domain:
        host = domain.rsplit(':', 1)[0] if ':' in domain and not domain.startswith('[') else domain

    # MK Nov 2026 - on the TLS port, the port in the Host header is the one the client reached
    # this listener through (docker -p 8443:5000, a port forward), so HTTPS is there as well.
    # The extra port is no such port and sends the client to the TLS port.
    port = _port_number(fwd_port) if trusted else None
    if port is None and same_port:
        port = _port_of_host(host_value)
    port = port or https_port
    location = f'https://{host}{path}' if port == 443 else f'https://{host}:{port}{path}'
    return _http_reply('301 Moved Permanently', location=location)


def _answer_plain_http(client, addr, https_port, domain='', same_port=False):
    """Read one plain-HTTP request head from `client`, send what _plain_http_reply says, close."""
    try:
        request = _read_request_head(client)
        if request is None:
            return
        client.settimeout(5.0)
        client.sendall(_plain_http_reply(request, addr, https_port, domain, same_port))
    except Exception:
        pass
    finally:
        try:
            client.close()
        except Exception:
            pass


# clients the extra redirect port serves at once; the next one waits in the backlog
_REDIRECT_CLIENTS = 64


def _refuse_plain_http(client):
    """MK Dec 2026 - the plain-HTTP branch of a legacy console port with TLS: the 404 of
    _ConsolePathsOnly, read and answered like the redirect of the main port. It sent that
    redirect (and an ACME token) before, on a port that answers consoles only."""
    try:
        if _read_request_head(client) is None:
            return
        client.settimeout(5.0)
        client.sendall(b'HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n'
                       b'Content-Length: %d\r\nConnection: close\r\n\r\n' % len(_CONSOLES_ONLY_BODY)
                       + _CONSOLES_ONLY_BODY)
    except Exception:
        pass
    finally:
        try:
            client.close()
        except Exception:
            pass


def _start_http_redirect(bind_host, http_redirect_port, https_port, domain):
    """Start a simple HTTP server that redirects to HTTPS using raw sockets

    MK Nov 2026 - it answered one client after the other with a 5 s timeout on each, so
    three connections that sent nothing held the next redirect back for 15 s, and its one
    recv(4096) lost the Host of a head that came in two segments. Each client now gets a
    thread of its own, a greenlet under gevent, at most _REDIRECT_CLIENTS at a time, and
    its head is read the way the TLS port reads it (_read_request_head).
    """
    try:
        use_ipv6 = ':' in bind_host
        af = socket.AF_INET6 if use_ipv6 else socket.AF_INET
        sock = socket.socket(af, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if use_ipv6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        sock.bind((bind_host, http_redirect_port))
        sock.listen(100)
        sock.settimeout(1.0)
    except PermissionError:
        print(f"WARNING: Cannot bind to port {http_redirect_port} ({_NEEDS_PORT_PRIVILEGE}). "
              f"HTTP redirect not available on it.")
        g.HTTP_REDIRECT_STATE.update(extra_port=http_redirect_port, extra_error=_NEEDS_PORT_PRIVILEGE)
        return
    except OSError as e:
        if e.errno == errno.EADDRINUSE:
            print(f"WARNING: Port {http_redirect_port} already in use. HTTP redirect not available on it.")
            why = 'already in use'
        else:
            print(f"WARNING: HTTP redirect server failed: {e}")
            why = e.strerror or str(e)
        g.HTTP_REDIRECT_STATE.update(extra_port=http_redirect_port, extra_error=why)
        return
    except Exception as e:
        print(f"WARNING: HTTP redirect server failed: {e}")
        g.HTTP_REDIRECT_STATE.update(extra_port=http_redirect_port, extra_error=str(e) or 'failed')
        return

    print(f"HTTP redirect server listening on port {http_redirect_port}")
    g.HTTP_REDIRECT_STATE.update(extra_port=http_redirect_port, extra_error='')
    slots = threading.BoundedSemaphore(_REDIRECT_CLIENTS)

    def serve(client, addr):
        try:
            _answer_plain_http(client, addr, https_port, domain)
        finally:
            slots.release()

    while True:
        try:
            client, addr = sock.accept()
        except socket.timeout:
            continue
        except Exception as e:
            if 'Bad file descriptor' not in str(e):
                logging.debug(f"HTTP redirect accept error: {e}")
            continue
        slots.acquire()
        try:
            threading.Thread(target=serve, args=(client, addr), daemon=True).start()
        except Exception as e:
            slots.release()
            client.close()
            logging.debug(f"HTTP redirect client not served: {e}")


def _create_listener(bind_host, port_num):
    """Create a listener socket, IPv6 dual-stack if needed - Issue #71"""
    is_ipv6 = ':' in bind_host
    if is_ipv6:
        try:
            listener = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            listener.bind((bind_host, port_num))
            listener.listen(128)
            listener.setblocking(False)
            return listener
        except OSError as e:
            print(f"WARNING: IPv6 listener on port {port_num} failed ({e}), using IPv4")
            return ('0.0.0.0', port_num)
    else:
        return (bind_host, port_num)


# #777 (Frisch12) — the gevent pywsgi request pool holds one greenlet per CONNECTION, and an idle
# keep-alive (or a client that finished the TLS handshake then went silent) parks in
# read_requestline forever, pinning its pool slot; once the pool fills, gevent.baseserver stops
# accepting and the whole instance goes unreachable while the process sits idle. This mixin bounds
# ONLY the inter-request idle read — a request that is actually being served (headers/body, SSE
# streams, uploads, websocket upgrades) is never touched. PEGAPROX_KEEPALIVE_TIMEOUT=0 restores the
# old unbounded behaviour.
_KEEPALIVE_IDLE_TIMEOUT = float(os.environ.get('PEGAPROX_KEEPALIVE_TIMEOUT', '75'))
# MK Sep 2026 - how long a connection may take to finish saying hello. The keepalive
# timeout above covers the wait for the NEXT request line on an idle connection; these two
# cover the two phases before that where a client can simply stop and hold a pool slot
# forever: the TLS handshake, and the headers after the request line. Generous on purpose -
# a phone on a bad train connection still completes both inside a second - but finite,
# because `workers` slots held open is the whole server.
_HANDSHAKE_TIMEOUT = float(os.environ.get('PEGAPROX_HANDSHAKE_TIMEOUT', '30'))
_HEADER_TIMEOUT = float(os.environ.get('PEGAPROX_HEADER_TIMEOUT', '30'))
# NS Oct 2026 (#1052) - and the body after the headers. handle() clears the socket timeout
# and the bounds above end with the headers, so a POST that announces a Content-Length and
# never sends it parked in get_json() - or, on a route that answers without reading it, in
# pywsgi's discard of the rest - for as long as the client liked. Until the request is
# signed in (lift_body_deadline) its body has this long to arrive; after that an ISO
# upload takes as long as the link needs.
_BODY_TIMEOUT = float(os.environ.get('PEGAPROX_BODY_TIMEOUT', '30'))
# and the answer: how long a client may take none of it (_IdleTimeoutMixin._sendall)
_SEND_TIMEOUT = float(os.environ.get('PEGAPROX_SEND_TIMEOUT', '60'))
_SEND_SLICE = 64 * 1024
# MK Jan 2027 - the longest the reads of all connections together may keep the loop from
# going round (utils/concurrent.py hub_held): a client that keeps its data waiting (queued
# requests, a body in one-byte chunks, websocket frames) is read without a wait, and then
# nobody else is served and no timer fires, the clocks above included. Past it the next
# read, or the next request of a connection, gives the loop its turn first
_HUB_HELD = 0.02
# MK Jan 2027 - and once the pool has no slot left, how long a connection may have waited for
# its client before its slot is taken back (_ClientWait). Each wait has all of it, however
# many its address has: an office behind one NAT address that reconnects after a restart
# opens dozens at once, and each handshake still needs a round trip
_SLOT_GRACE = float(os.environ.get('PEGAPROX_SLOT_GRACE', '1'))


class _ClientWait:
    """A connection that holds a slot of the main port's request pool and waits for its client.

    Each clock above ends one connection; how many of them wait at once had no bound. `workers`
    sockets that finished the TLS handshake and said nothing held every slot for the 75 s of
    the request line, as many more stood in the listen backlog for the slots coming free, and
    gevent accepted nobody else meanwhile: 64 sockets of a client without an account shut the
    port. A shorter clock only brings the client back sooner.

    So each wait for the client is registered while it lasts: the first byte, the TLS
    handshake, a plain-HTTP head, the request line, the headers, a body still on its clock, the
    first message of a websocket nobody signed in for (waiting_for_the_client) and the close of
    a websocket. When one begins while no slot is left, or a kept-alive connection wants its
    slot back, a registered wait is ended with the exception its own clock raises, so the
    connection leaves the way it has for that, and it does not get to wait again. No wait
    younger than _SLOT_GRACE gives way. Of the older ones, the address with the most of them
    goes first and of its waits the oldest; between addresses with as many, the oldest wait.
    The grace was split between the waits of an address once, and 32 handshakes from one NAT
    address had 31 ms each, less than a round trip: they were cut although nobody else
    waited, and a few waits of an office went before the sockets of a client spread over
    many addresses. A route working on a request and the writing of an answer are no wait
    and never cut short. Nor is a wait whose client has sent what its socket still holds
    unread: that time is the server's, its clock starts again (_restart_the_answered).
    """
    slots = None                     # the main port's pool, set when the server starts
    _waiting = {}                    # address -> {wait: None}, in the order they began
    _of = {}                         # greenlet -> the wait it is in now
    _gave_way = weakref.WeakSet()    # greenlets whose slot was taken back
    _later = None                    # the timer of the next look, while no wait is old enough
    _poll = None                     # select.poll as it was before gevent patched it

    def __init__(self, address, ends_with, kept=False, sock=None):
        self.address = address[0] if isinstance(address, tuple) and address else address
        self.ends_with = ends_with
        # kept: a slot held on purpose (an HA or federation peer between its lease calls)
        self.kept = kept
        # the connection's socket, where what the client sent waits to be read
        self.sock = sock
        self.fd = None
        self.greenlet = None
        self.since = None

    def __enter__(self):
        import gevent
        me = gevent.getcurrent()
        if me in self._gave_way:
            raise self.ends_with
        slots = self.slots
        # a connection of another server, or one waiting outside the pool, holds no slot
        if self.kept or slots is None or me not in slots:
            return self
        self.greenlet, self.since = me, time.monotonic()
        # the number, taken now: the handshake's wrap_socket detaches the raw socket
        try:
            fd = self.sock.fileno() if self.sock is not None else -1
        except (OSError, ValueError, AttributeError):
            fd = -1
        self.fd, self.sock = (fd if fd >= 0 else None), None
        self._waiting.setdefault(self.address, {})[self] = None
        self._of[me] = self
        self.wanted()
        return self

    def __exit__(self, *exc):
        mine = self._waiting.get(self.address)
        if mine and self in mine:
            del mine[self]
            if not mine:
                del self._waiting[self.address]
        if self.greenlet is not None and self._of.get(self.greenlet) is self:
            del self._of[self.greenlet]

    @classmethod
    def over(cls):
        """End the wait of this greenlet while its block goes on (the TLS handshake is done)."""
        import gevent
        wait = cls._of.get(gevent.getcurrent())
        if wait is not None:
            wait.__exit__()

    @classmethod
    def wanted(cls):
        """A slot is wanted: while the pool is full, one wait gives way. From the loop, as a
        Timeout fires, when every registered greenlet is parked."""
        if cls.slots is not None and cls.slots.full():
            import gevent
            gevent.get_hub().loop.run_callback(cls._take_a_slot_back)

    @classmethod
    def _take_a_slot_back(cls):
        import gevent
        if cls._later is not None:
            cls._later.stop()
            cls._later.close()
            cls._later = None
        slots = cls.slots
        # one slot is enough. The pool lets one go a little after its greenlet ended, so a
        # dead greenlet in it is a slot on its way
        while slots is not None and slots.full() and not any(g.dead for g in slots.greenlets):
            now, due, most, soonest = time.monotonic(), None, 0, None
            cls._restart_the_answered(now)
            for its in cls._waiting.values():
                # in the order they began: those past the grace come first
                over = 0
                for wait in its:
                    left = _SLOT_GRACE - (now - wait.since)
                    if left > 0:
                        soonest = left if soonest is None else min(soonest, left)
                        break
                    over += 1
                if not over:
                    continue
                oldest = next(iter(its))
                if over > most or (over == most and oldest.since < due.since):
                    due, most = oldest, over
            if due is None:
                if soonest is not None:
                    cls._later = gevent.get_hub().loop.timer(soonest, ref=False)
                    cls._later.start(cls._take_a_slot_back)
                return
            due.__exit__()
            if due.greenlet.dead:
                continue
            cls._gave_way.add(due.greenlet)
            due.greenlet.throw(due.ends_with)

    @classmethod
    def _restart_the_answered(cls, now):
        """NS Jan 2027 - a wait past its grace whose client has sent what its socket still
        holds unread waits for the server, so its clock starts again. A wait's age went on
        while the loop was held by a busy route or the process did not get the CPU, and the
        look for a slot runs before the reads of the same round: a client that had answered
        in time was cut as a slow one. Asked without waiting, all of them in one call, and
        with poll: select() refuses a descriptor past 1023. A client that sends nothing, or
        a byte now and then that is read as it comes, has nothing waiting and gives way as
        before."""
        over = [wait for its in cls._waiting.values() for wait in its
                if wait.fd is not None and now - wait.since >= _SLOT_GRACE]
        if not over:
            return
        if cls._poll is None:
            try:
                from gevent.monkey import get_original
                cls._poll = get_original('select', 'poll')
            except (ImportError, AttributeError):
                cls._poll = False        # no poll on this platform: ages count as before
        if not cls._poll:
            return
        import select
        asked = cls._poll()
        for wait in over:
            asked.register(wait.fd, select.POLLIN)
        try:
            sent = {fd for fd, events in asked.poll(0) if events & select.POLLIN}
        except OSError:
            return
        for wait in over:
            if wait.fd in sent:
                # to the end of its address's waits, which stay in the order of their clocks
                its = cls._waiting[wait.address]
                del its[wait]
                its[wait] = None
                wait.since = now


# MK Nov 2026 - and the wait for the next request held a slot all along. A connection is
# one greenlet of the pool from accept to close, so each browser held the five or so
# sockets it keeps alive between two polls, and 64 slots were full at about eleven users:
# gevent stopped accepting for everybody. A connection that served a request now waits for
# the next one outside the pool and takes a slot again when the request line is in
# (_IdleTimeoutMixin.read_requestline), as a new connection would. The keep-alive window
# above still ends the wait. This many may wait outside at once, a descriptor and a TLS
# session each; past it a connection waits in its slot as before, and 0 keeps every one
# there.
def _idle_connection_budget():
    # a typo here must not keep the instance from starting, as with the console budgets
    try:
        return max(0, int(os.environ.get('PEGAPROX_MAX_IDLE_CONNECTIONS') or fd_budget(8)))
    except ValueError:
        logging.warning("PEGAPROX_MAX_IDLE_CONNECTIONS is no number, using the default")
        return fd_budget(8)


_MAX_IDLE_CONNECTIONS = _idle_connection_budget()
_idle_out = None       # gevent Group of the connections waiting outside the pool
# and each kept the database connection its requests opened, two descriptors and about
# 0.4 MB: 2000 of them were 0.8 GB, for a client that never signed in. Past this many
# waiting, one gives its database connection up (reopening it costs a few ms of the hub
# on the next request), below it keeps it as before
_IDLE_WITH_DB = 256


class _ReadsInTurn:
    """The socket file a request body is read from, giving the loop its turn when it went
    _HUB_HELD without one. pywsgi parses a chunked body a byte at a time from here, and a
    client that keeps one-byte chunks coming was read for as long as it liked."""

    def __init__(self, raw):
        from pegaprox.utils.concurrent import hub_held, yield_to_hub
        self._raw, self._held, self._turn = raw, hub_held, yield_to_hub

    def read(self, *args):
        if self._held() >= _HUB_HELD:
            self._turn()
        return self._raw.read(*args)

    def readline(self, *args):
        if self._held() >= _HUB_HELD:
            self._turn()
        return self._raw.readline(*args)

    def __getattr__(self, name):
        return getattr(self._raw, name)


class _BodyTimedOut(TimeoutError):
    """The request body did not arrive in time. An OSError on purpose: werkzeug answers it
    like a client that went away (400), and the HA fast path reads it as a short body."""


class _BodyDeadline:
    """pywsgi's request body with a clock on it.

    Every read has to be done by the deadline, the discard after the response included.
    lift() takes the clock off for the rest of the request. A read that runs out raises
    _BodyTimedOut and marks the connection for closing: the rest of the body is still on
    the wire, so nothing after it can be read as the next request.
    """

    def __init__(self, body, seconds, address=None, sock=None):
        self._body = body
        self._address = address
        self._sock = sock
        self._raw = getattr(body, 'rfile', None)
        if self._raw is not None:
            # the turns are taken in the reads, where the Timeout of _timed can fire then
            body.rfile = _ReadsInTurn(self._raw)
        self._until = time.monotonic() + seconds
        self.expired = False
        self._release = None

    @property
    def lifted(self):
        return self._until is None

    def lift(self, release=None):
        """release: called once the request is done, to give back the account's share
        (utils/auth.py lift_body_deadline)"""
        self._until = None
        self._release = release

    def done(self):
        release, self._release = self._release, None
        if release is not None:
            release()

    @property
    def rfile(self):
        # simple-websocket finds the socket through here, as on pywsgi's own Input
        return self._raw if self._raw is not None else self._body.rfile

    def _timed(self, read, *args):
        if self._until is None:
            return read(*args)
        if self.expired:
            raise _BodyTimedOut('request body not received in time')
        import gevent
        # what is already buffered is read without waiting, so it still comes through
        # after the deadline; only the wait for more is cut off
        t = gevent.Timeout(max(self._until - time.monotonic(), 0.01))
        t.start()
        try:
            with _ClientWait(self._address, t, sock=self._sock):
                return read(*args)
        except gevent.Timeout as ex:
            if ex is not t:
                raise
            self.expired = True
            raise _BodyTimedOut('request body not received in time')
        finally:
            t.close()

    def read(self, length=None):
        return self._timed(self._body.read, length)

    def readline(self, size=None):
        return self._timed(self._body.readline, size)

    def readlines(self, hint=None):
        return list(self)

    def __iter__(self):
        return self

    def __next__(self):
        line = self.readline()
        if not line:
            raise StopIteration
        return line

    def _discard(self):
        try:
            self._timed(self._body._discard)
        except _BodyTimedOut:
            pass


# MK Nov 2026 - a flask-sock route hands its connection back to pywsgi when it returns, and
# simple-websocket's reader can still be waiting on it then (for the client's answer to our
# close frame, say). pywsgi ends a connection by closing the raw descriptor under the gevent
# socket, past the reader's watcher, and libev aborts the whole process when it meets that
# watcher ("I/O watcher with invalid fd found in epoll_ctl"). So the handler waits for the
# reader before the connection is pywsgi's again, and no request is read after a websocket.
_WS_SERVER_ENVIRON = 'pegaprox.simple_websocket'
_WS_SETTLE_TIMEOUT = 2.0


def _note_websocket_servers():
    """simple_websocket.Server puts itself in its request's environ. Idempotent."""
    try:
        import simple_websocket
    except Exception:
        return False
    server = simple_websocket.Server
    if getattr(server, '_pegaprox_noted', False):
        return True
    original_init = server.__init__

    def _init(self, environ, *args, **kwargs):
        original_init(self, environ, *args, **kwargs)
        environ[_WS_SERVER_ENVIRON] = self

    server.__init__ = _init
    # MK Jan 2027 - the reader takes what one recv brought (4096 bytes, hundreds of empty
    # frames) and reads again, which finds more at once while the client keeps sending: no
    # other greenlet ran, a socket nobody signed in for included. It gives the loop its turn
    # as the server's reads do (_HUB_HELD)
    original_events = server._handle_events

    def _handle_events(self):
        from pegaprox.utils.concurrent import hub_held, yield_to_hub
        going = original_events(self)
        if hub_held() >= _HUB_HELD:
            yield_to_hub()
        return going

    server._handle_events = _handle_events
    server._pegaprox_noted = True
    return True


def waiting_for_the_client(address, wait, sock=None):
    """wait() as a wait for the client inside a route, while the connection still holds its
    slot of the request pool (_ClientWait): what it returns, or None once the slot is wanted,
    as from a client that sent nothing in time. MK Jan 2027 - the first message of
    /api/ws/updates, which carries the session: until it comes nobody is signed in on the
    socket, and 64 silent ones held the pool as silent handshakes did. sock: the socket the
    message comes on, so a message not read yet is not the client's delay."""
    import gevent
    with gevent.Timeout(None, False) as cut, _ClientWait(address, cut, sock=sock):
        return wait()
    return None


def _settle_websocket(ws, timeout=_WS_SETTLE_TIMEOUT, address=None):
    """Until simple-websocket's reader is done with the socket. A client that never answers
    our close gets the socket closed by gevent, which hands the waiting reader an error
    before the descriptor goes."""
    reader = getattr(ws, 'thread', None)
    if reader is None:
        return
    import gevent
    # a wait for the client too (_ClientWait): when its slot is wanted the join ends early,
    # and what follows runs as for a close left unanswered
    sock = getattr(ws, 'sock', None)
    with gevent.Timeout(None, False) as cut, _ClientWait(address, cut, sock=sock):
        reader.join(timeout=timeout)
    if reader.is_alive():
        try:
            ws.sock.close()
        except Exception:
            pass
        reader.join(timeout=1.0)


class _IdleTimeoutMixin:
    """Bound the idle wait for the next request line, the header read after it, the
    body of a request nobody has signed in for yet, and each write of the answer.

    Compose ahead of a gevent pywsgi handler class in the MRO so `super().read_requestline()`
    reaches the real handler.

    MK Sep 2026 - read_requestline was the only bounded phase, so `GET / HTTP/1.1` followed by
    headers dribbled one byte at a time held a slot indefinitely: the request line arrived
    promptly, and everything after it was unbounded. A WebSocket upgrade completes its
    headers in one packet like any other request, so a live console is unaffected.
    """
    _idle_timeout = _KEEPALIVE_IDLE_TIMEOUT
    _header_timeout = _HEADER_TIMEOUT
    _body_timeout = _BODY_TIMEOUT
    _send_timeout = _SEND_TIMEOUT
    _max_idle = _MAX_IDLE_CONNECTIONS
    client_address = None       # the peer, once pywsgi set it: what _ClientWait goes by

    def get_environ(self):
        env = super().get_environ()
        to = self._body_timeout
        if to and to > 0 and self.wsgi_input is not None:
            # pywsgi hands a request that only asks for an upgrade its raw rfile, and a POST
            # with `Connection: Upgrade` is never upgraded: the route read the body from
            # there, off the clock. Neither WebSocket library reads frames from wsgi.input
            # (geventwebsocket uses the handler's rfile, simple-websocket the socket behind
            # clock.rfile), so every request gets the clock.
            clock = _BodyDeadline(self.wsgi_input, to, self.client_address,
                                  getattr(self, 'socket', None))
            env['wsgi.input'] = clock
            self.wsgi_input = clock
            env[BODY_DEADLINE_ENVIRON] = clock
        return env

    def run_application(self):
        try:
            return super().run_application()
        finally:
            ws = (self.environ or {}).get(_WS_SERVER_ENVIRON)
            if ws is not None:
                self.close_connection = True
                _settle_websocket(ws, address=self.client_address)

    def handle_one_response(self):
        try:
            return super().handle_one_response()
        finally:
            if getattr(self.wsgi_input, 'expired', False):
                self.close_connection = True
            done = getattr(self.wsgi_input, 'done', None)
            if done is not None:
                done()

    def _sendall(self, data):
        # NS Oct 2026 (#1052) - the mirror image of a body that never arrives: a client that
        # asks for index.html (7 MB) and reads none of it parks this write, and the slot,
        # once the socket buffers are full. Like nginx's send_timeout, the clock is on
        # progress, not on the whole answer: a slow link keeps going.
        to = self._send_timeout
        if not to or to <= 0 or not data:
            return super()._sendall(data)
        import gevent
        view = memoryview(data)
        for at in range(0, len(view), _SEND_SLICE):
            t = gevent.Timeout(to)
            t.start()
            try:
                super()._sendall(view[at:at + _SEND_SLICE])
            except gevent.Timeout as ex:
                if ex is not t:
                    raise
                self.close_connection = True
                # pywsgi lets a client that went away go quietly
                raise OSError(errno.EPIPE, f'the client took nothing for {to:g}s')
            finally:
                t.close()

    def handle_one_request(self):
        # MK Jan 2027 - pywsgi waits between two requests only while the next one has not
        # come: one queued already (pipelining, no login needed) is read from the buffer, a
        # route like /api/health does no I/O and its answer fits the socket buffer, so a
        # client that kept requests queued on one connection was served alone until it
        # stopped. Once the loop went _HUB_HELD without a round, it gets one first; a
        # connection that waits for each request wakes just after one and pays nothing
        from pegaprox.utils.concurrent import hub_held, yield_to_hub
        if hub_held() >= _HUB_HELD:
            yield_to_hub()
        result = super().handle_one_request()
        if not isinstance(result, tuple):
            return result
        # pywsgi writes its own 400 and 414 straight to the socket, past _sendall, and a
        # client can have filled the buffers with the answers before it: same clock
        import gevent
        self.status = result[0]
        to = self._send_timeout if self._send_timeout and self._send_timeout > 0 else None
        try:
            with gevent.Timeout(to, False):
                self.socket.sendall(result[1])
        except OSError:
            pass
        return None

    def read_request(self, raw_requestline):
        # before the clock: the wait for a slot is not the client's
        self._back_into_the_pool()
        to = self._header_timeout
        if not to or to <= 0:
            return super().read_request(raw_requestline)
        import gevent
        t = gevent.Timeout(to)
        t.start()
        try:
            with _ClientWait(self.client_address, t, sock=getattr(self, 'socket', None)):
                return super().read_request(raw_requestline)
        except gevent.Timeout as ex:
            if ex is t:
                # pywsgi turns a falsy return into a clean 400 and closes the connection
                return False
            raise
        finally:
            t.close()

    def _wait_out_of_the_pool(self):
        """Before the next request line of a connection that served one: its slot goes back
        to the pool while the client takes its time, unless _max_idle connections wait
        outside already. The first request keeps the slot it was accepted with. True for a
        peer that keeps its slot on purpose."""
        global _idle_out
        if not self.__dict__.get('_kept_alive'):
            self._kept_alive = True
            return False
        # an HA member renews its lease on a kept-alive connection many times a second, a
        # federation member asks for its lease votes every ten seconds and waits five for
        # them: those keep their slot as before, so a pool full of slow requests never holds
        # up a renewal. Only once one was answered, a forged call waits outside like the
        # rest. Not the relayed calls of a member, they come on as many connections as it
        # likes (core/federation_relay.py). The vote's path is federation.LEASE_PATH
        path = str(getattr(self, 'path', '') or '')
        if getattr(self, 'code', None) == 200 and (
                path.startswith('/api/ha/peer/')
                or path.split('?', 1)[0] == '/api/federation/peer/lease-vote'):
            return True
        import gevent
        import gevent.pool
        from pegaprox.utils.realtime import _leave_request_pool
        if _idle_out is None:
            _idle_out = gevent.pool.Group()
        # a Group lets go of a connection that ends without another request by itself
        if len(_idle_out) < self._max_idle and _leave_request_pool():
            _idle_out.add(gevent.getcurrent())
            if len(_idle_out) > _IDLE_WITH_DB:
                try:
                    from pegaprox.core.db import get_db
                    get_db().release_connection()
                except Exception:
                    logging.debug("could not release the database connection of an idle "
                                  "connection", exc_info=True)

    def _back_into_the_pool(self):
        """A request line came in: a slot again, waiting while the pool is full as a new
        connection waits to be accepted. Counts as waiting outside until it has one."""
        pool = getattr(getattr(self, 'server', None), 'pool', None)
        if pool is None:
            return
        import gevent
        from pegaprox.utils.realtime import _rejoin_request_pool
        if pool is _ClientWait.slots and gevent.getcurrent() not in pool:
            # a connection that served its client waits for a slot now: one waiting only
            # for its client gives it way
            _ClientWait.wanted()
        _rejoin_request_pool(pool)
        if _idle_out is not None:
            _idle_out.discard(gevent.getcurrent())

    def read_requestline(self):
        # MK Nov 2026 - out of the request pool while a kept-alive connection waits, see
        # _MAX_IDLE_CONNECTIONS; read_request takes a slot again
        kept = self._wait_out_of_the_pool()
        to = self._idle_timeout
        if not to or to <= 0:
            return super().read_requestline()          # disabled → old unbounded behaviour
        import gevent
        t = gevent.Timeout(to)
        t.start()
        try:
            with _ClientWait(self.client_address, t, kept=kept,
                             sock=getattr(self, 'socket', None)):
                return super().read_requestline()
        except gevent.Timeout as ex:
            if ex is t:
                return b''    # idle → empty requestline; gevent closes the conn, slot returns
            raise
        finally:
            t.close()


def _no_delay(sock):
    """TCP_NODELAY on an accepted connection.

    MK Oct 2026 (#625) - pywsgi sends the head of a response and its body in two writes.
    With Nagle on, the body waits for the client to ack the head, and a client with
    nothing to send acks 40 ms late: every answer on a kept-alive connection took 40 ms
    more than the network did (a renewal of the HA leader on a LAN: 43 ms instead of 1.5).
    """
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except (OSError, AttributeError):
        pass


def _should_bypass_gevent_upgrade(app, environ):
    """Is this request one that flask-sock will handshake itself?

    geventwebsocket upgrades every request carrying `Upgrade: websocket` at the
    WSGI layer, before Flask routes anything. Our three `@sock.route` endpoints
    are served by simple_websocket, which performs its own handshake once it is
    reached, so the client got two 101 responses, read the second as a frame and
    closed with 1002 (#945.3).

    Decided from the URL map instead of by matching path suffixes: flask-sock
    registers its rules with websocket=True, so this keeps working when a route
    is added or renamed. Anything unroutable, or a werkzeug without websocket
    routing, answers False and leaves the previous behaviour alone.
    MK Sep 2026
    """
    env = environ or {}
    # only an upgrade can be double-upgraded, so ordinary traffic never reaches
    # the routing lookup below
    if 'websocket' not in str(env.get('HTTP_UPGRADE', '')).lower():
        return False
    try:
        adapter = app.url_map.bind('localhost')
        rule = adapter.match(env.get('PATH_INFO', '/'),
                             method=env.get('REQUEST_METHOD', 'GET'),
                             websocket=True, return_rule=True)[0]
        return str(rule.endpoint).startswith('__flask_sock')
    except Exception:
        return False


def _start_gevent_server(app, bind_host, port, ssl_context, domain, workers):
    """Start production server with Gevent."""
    from gevent.pywsgi import WSGIServer

    print(f"Starting PegaProx with Gevent WSGIServer ({workers} greenlets)", flush=True)
    print("Mode: Production (async I/O optimized)", flush=True)

    # #945.5 - simple-websocket writes frames with a bare send(), which is allowed
    # to write only part of one. Has to happen before the first websocket is served.
    try:
        from pegaprox.utils.ws_sendall import apply_sendall_patch
        apply_sendall_patch()
    except Exception as _e:
        logging.warning(f"[ws-patch] could not make simple-websocket write whole frames: {_e}")
    if not _note_websocket_servers():
        logging.warning("[ws-patch] simple-websocket not found, a websocket's end is not waited for")

    # NS: Suppress noisy errors from bots/scanners/disconnects
    import logging as log_module
    log_module.getLogger('gevent').setLevel(log_module.CRITICAL)
    log_module.getLogger('gevent.pywsgi').setLevel(log_module.CRITICAL)
    log_module.getLogger('websockets').setLevel(log_module.CRITICAL)
    log_module.getLogger('websockets.server').setLevel(log_module.CRITICAL)
    log_module.getLogger('websockets.asyncio').setLevel(log_module.CRITICAL)

    # LW: Monkey-patch traceback to suppress SSL errors
    # gevent uses traceback.print_exception directly, bypassing logging
    import traceback as tb_module
    _original_print_exception = tb_module.print_exception
    _original_print_exc = tb_module.print_exc
    _original_format_exception = tb_module.format_exception

    def quiet_print_exception(exc, value=None, tb=None, limit=None, file=None, chain=True):
        exc_type = exc if isinstance(exc, type) else type(exc)
        if exc_type and 'ssl' in exc_type.__name__.lower():
            return
        if value and 'ssl' in str(value).lower():
            return
        _original_print_exception(exc, value, tb, limit, file, chain)

    def quiet_print_exc(limit=None, file=None, chain=True):
        exc_type, exc_value, exc_tb = sys.exc_info()
        if exc_type and 'ssl' in exc_type.__name__.lower():
            return
        _original_print_exc(limit, file, chain)

    def quiet_format_exception(exc, value=None, tb=None, limit=None, chain=True):
        exc_type = exc if isinstance(exc, type) else type(exc)
        if exc_type and 'ssl' in exc_type.__name__.lower():
            return []
        return _original_format_exception(exc, value, tb, limit, chain)

    tb_module.print_exception = quiet_print_exception
    tb_module.print_exc = quiet_print_exc
    tb_module.format_exception = quiet_format_exception

    # NS: Also filter stderr directly as last resort
    import io
    class SSLFilteredStderr:
        def __init__(self, original):
            self._original = original
            self._buffer = []
            self._in_ssl_traceback = False

        def write(self, text):
            if 'Traceback (most recent call last):' in text:
                self._in_ssl_traceback = False
                self._buffer = [text]
                return len(text)
            if self._buffer:
                self._buffer.append(text)
                full_text = ''.join(self._buffer)
                if 'SSLEOFError' in full_text or 'ssl.SSL' in full_text:
                    self._in_ssl_traceback = True
                if text.strip() and not text.startswith(' ') and not text.startswith('Traceback'):
                    if self._in_ssl_traceback:
                        self._buffer = []
                        self._in_ssl_traceback = False
                        return len(text)
                    else:
                        for line in self._buffer:
                            self._original.write(line)
                        self._buffer = []
                return len(text)
            return self._original.write(text)

        def flush(self):
            if self._buffer and not self._in_ssl_traceback:
                for line in self._buffer:
                    self._original.write(line)
            self._buffer = []
            self._original.flush()

        def __getattr__(self, name):
            return getattr(self._original, name)

    sys.stderr = SSLFilteredStderr(sys.stderr)

    os.environ['GEVENT_DEBUG'] = 'off'

    # WebSocket handler
    use_websocket_handler = False
    try:
        from geventwebsocket.handler import WebSocketHandler
        use_websocket_handler = True
        print("WebSocket support: geventwebsocket enabled")
    except ImportError:
        use_websocket_handler = False
        print("WebSocket support: geventwebsocket NOT installed")
        print("  Install with: pip install gevent-websocket")

    # NS: Custom handler to suppress SSL error tracebacks completely
    # These happen when users close browser tabs - totally normal
    if use_websocket_handler:
        class QuietWebSocketHandler(WebSocketHandler):
            # MK Sep 2026 (#945.3) - geventwebsocket upgrades EVERY request that
            # carries `Upgrade: websocket`, at the WSGI layer, before Flask routes
            # anything. Three of our routes are flask-sock (`@sock.route`), and
            # simple_websocket.Server performs its own handshake once it is reached.
            # The client therefore received two 101 responses back to back, parsed
            # the second one as a frame, and closed with 1002 Protocol Error. Hand
            # those paths to the plain WSGI handler so exactly one handshake happens.
            #
            # Decided from the URL map rather than by matching path suffixes: a rule
            # registered by flask-sock carries websocket=True, so this stays correct
            # when a route is added or renamed.
            def run_application(self):
                # `app` is the Flask app from the enclosing _start_gevent_server;
                # self.application may be a WSGI wrapper without a url_map
                if _should_bypass_gevent_upgrade(app, self.environ):
                    from gevent.pywsgi import WSGIHandler as _PlainWSGIHandler
                    return _PlainWSGIHandler.run_application(self)
                return super().run_application()

            def handle_one_response(self):
                try:
                    return super().handle_one_response()
                except Exception as e:
                    if 'ssl' in type(e).__name__.lower() or 'ssl' in str(e).lower():
                        return
                    raise

            def log_error(self, msg, *args):
                if 'ssl' in str(msg).lower() or 'eof' in str(msg).lower():
                    return
                super().log_error(msg, *args)

            def format_request(self):
                # the access line carries the whole query string, and a token can
                # only travel there for some callers (an older auto-install ISO)
                from pegaprox.utils.sanitization import redact_request_line
                return redact_request_line(super().format_request())
    else:
        QuietWebSocketHandler = None

    # Custom error handler to suppress SSL errors (from bots/scanners/disconnects)
    class QuietWSGIServer(WSGIServer):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            # MK Jan 2027 - the socket timeout below starts again with every byte, so a
            # hello sent a byte every 25 s held its slot for days: the handshake in
            # wrap_socket gets one clock for the whole of it. An OSError, so the way out in
            # wrap_socket_and_handle closes the socket
            wrap = getattr(self, 'wrap_socket', None)
            if self.ssl_args is not None and wrap is not None and _HANDSHAKE_TIMEOUT > 0:
                def wrap_in_time(sock, **kw):
                    import gevent
                    with gevent.Timeout(_HANDSHAKE_TIMEOUT, socket.timeout('TLS handshake timed out')):
                        return wrap(sock, **kw)
                self.wrap_socket = wrap_in_time

        def wrap_socket_and_handle(self, client_socket, address):
            """Override to catch SSL errors and the shutdown GreenletExit during handshake.

            MK Sep 2026 - and to put a clock on the handshake. This method already runs
            inside the spawned greenlet, so a TCP connection that opens and then never
            completes its TLS handshake holds a pool slot for as long as it likes; `workers`
            of those and the server answers nobody, no login required. A real handshake is
            a couple of round trips.
            """
            # A socket timeout, not a gevent.Timeout around the call: the handshake does
            # not necessarily happen inside wrap_socket(). With an stdlib SSLContext it can
            # be deferred to the first read, which lands in the handler - outside any timer
            # we start here. A timeout on the socket travels with it and bounds that read
            # too. handle() clears it the moment the connection is up, so keep-alive and
            # long-lived console sockets are untouched.
            if _HANDSHAKE_TIMEOUT > 0:
                try:
                    client_socket.settimeout(_HANDSHAKE_TIMEOUT)
                except Exception:
                    pass
            _no_delay(client_socket)
            try:
                # a full pool may take this slot back (_ClientWait), the handshake then ends as
                # on its timeout. The call covers the whole connection: handle() ends the wait
                with _ClientWait(address, socket.timeout('timed out'), sock=client_socket):
                    return super().wrap_socket_and_handle(client_socket, address)
            except (socket.timeout, OSError) as e:
                if isinstance(e, socket.timeout) or 'timed out' in str(e).lower():
                    try:
                        client_socket.close()
                    except Exception:
                        pass
                    return
                raise
            except GreenletExit:
                # gevent cancels connection greenlets on stop(); expected at exit, and it
                # is a BaseException so the handler below would never see it. Its siblings
                # (KeyboardInterrupt, SystemExit, GeneratorExit) are deliberately not caught.
                return
            except Exception as e:
                if 'ssl' in str(type(e).__name__).lower() or 'ssl' in str(e).lower():
                    return
                raise

        def handle(self, sock, address):
            """The handshake is done by the time we get here, so lift its deadline.

            Everything after this point has its own bounds: _IdleTimeoutMixin for the
            request line, the headers and an anonymous body. A console
            WebSocket lives here for hours and must not inherit a 30s socket timeout.
            """
            try:
                sock.settimeout(None)
            except Exception:
                pass
            _ClientWait.over()
            return super().handle(sock, address)

        def handle_error(self, *args):
            """Suppress SSL errors - they're normal with self-signed certs"""
            exc_info = sys.exc_info()
            exc_type = exc_info[0]
            if exc_type is not None:
                if 'ssl' in exc_type.__name__.lower():
                    return
            pass

        def log_error(self, msg, *args):
            """Suppress SSL error logging"""
            msg_lower = str(msg).lower()
            if 'ssl' in msg_lower or 'eof' in msg_lower or 'broken pipe' in msg_lower:
                return
            print(f"[Server Error] {msg % args if args else msg}")

    # DualProtocolWSGIServer - HTTP and HTTPS on same port
    # If someone visits http://server:5000, they get redirected to https://server:5000
    # MK: Claude helped with the TLS detection logic - checking for 0x16/0x80 bytes
    class DualProtocolWSGIServer(QuietWSGIServer):
        """WSGI Server that detects HTTP vs HTTPS and redirects HTTP to HTTPS"""

        def __init__(self, *args, redirect_domain=None, consoles_only=False, **kwargs):
            self._redirect_domain = redirect_domain
            self._consoles_only = consoles_only
            super().__init__(*args, **kwargs)

        def wrap_socket_and_handle(self, client_socket, address):
            """Peek at first bytes to detect protocol"""
            if not self.ssl_args:
                return super().wrap_socket_and_handle(client_socket, address)
            try:
                # #777 — bound the pre-request wait: a client that opens the socket but never
                # sends a byte would otherwise park here holding a pool slot until TCP gives up.
                # Drop it after the keep-alive idle window (None = disabled = old blocking behaviour).
                # MK Nov 2026 - by the handshake timeout, as on a port without the check. Every
                # TLS port runs it now, and the keep-alive window held a silent socket 75 s
                # instead of 30. A real client sends its hello right after connecting.
                import gevent as _gv
                _pk = (_HANDSHAKE_TIMEOUT if _HANDSHAKE_TIMEOUT > 0
                       else _KEEPALIVE_IDLE_TIMEOUT if _KEEPALIVE_IDLE_TIMEOUT > 0 else None)
                try:
                    with _gv.Timeout(_pk) as _t, _ClientWait(address, _t, sock=client_socket):
                        first_byte = client_socket.recv(1, socket.MSG_PEEK)
                except _gv.Timeout:
                    client_socket.close()
                    return
                if not first_byte:
                    client_socket.close()
                    return
                if first_byte[0] == 0x16 or first_byte[0] == 0x80:
                    return super().wrap_socket_and_handle(client_socket, address)
                else:
                    # NS: #125 - reverse proxy with SSL termination? serve as plain HTTP
                    # only trust forwarded headers from loopback / configured trusted proxies
                    from pegaprox.utils.audit import _is_trusted_proxy
                    if _is_trusted_proxy(address[0]):
                        try:
                            peek = client_socket.recv(8192, socket.MSG_PEEK)
                            if b'x-forwarded-proto' in peek.lower():
                                for hdr in peek.decode('utf-8', errors='ignore').split('\r\n'):
                                    if hdr.lower().startswith('x-forwarded-proto:'):
                                        if hdr.split(':', 1)[1].strip().lower() == 'https':
                                            return self.handle(client_socket, address)
                                        break
                        except Exception:
                            pass
                    self._handle_http_redirect(client_socket, address)
                    return
            except Exception as e:
                if 'ssl' in str(type(e).__name__).lower():
                    return
                try:
                    return super().wrap_socket_and_handle(client_socket, address)
                except Exception:
                    pass

        def _handle_http_redirect(self, client_socket, address):
            """Send HTTP 301 redirect to HTTPS version, under one deadline for the head"""
            if self._consoles_only:
                _refuse_plain_http(client_socket)
                return
            # a plain head that stops halfway holds its slot as a hello that stops does; given
            # back, it ends as on a socket timeout, which _answer_plain_http takes quietly
            with _ClientWait(address, socket.timeout('timed out'), sock=client_socket):
                _answer_plain_http(client_socket, address, self.server_port, self._redirect_domain,
                                   same_port=True)

    # Server args - add WebSocket handler if available
    # MK 2026-05-31 — actually wire `workers` into the request-handler pool.
    # gevent.pywsgi.WSGIServer defaults to `spawn=None` which spawns an
    # unlimited greenlet per request. PEGAPROX_WORKERS was a startup-log
    # label only — never enforced. Now caps the request-handling pool at
    # `workers`; per-request fanouts (storage scan, PBS scan, SSH calls)
    # still spawn inside their own request handler.
    from gevent.pool import Pool as _RequestPool

    # #777 — compose the idle-read timeout (module-scope _IdleTimeoutMixin) onto whichever handler
    # is in use, so an idle keep-alive hands its request-pool slot back instead of pinning it.
    from gevent.pywsgi import WSGIHandler as _BaseWSGIHandler
    if use_websocket_handler and QuietWebSocketHandler:
        class _IdleTimeoutHandler(_IdleTimeoutMixin, QuietWebSocketHandler):
            pass
    else:
        class _IdleTimeoutHandler(_IdleTimeoutMixin, _BaseWSGIHandler):
            pass

    # MK Nov 2026 - a console leaves its pool once it is signed in (utils/realtime.py)
    from pegaprox.utils.realtime import register_request_pool
    request_pool = _RequestPool(workers)
    register_request_pool(request_pool)
    # MK Jan 2027 - the pool whose slots a connection waiting for its client gives way from
    _ClientWait.slots = request_pool
    server_kwargs = {'log': None, 'spawn': request_pool, 'handler_class': _IdleTimeoutHandler}

    is_ipv6_bind = ':' in bind_host

    ssl_ctx = None
    if ssl_context:
        print(f"HTTPS on https://{bind_host}:{port}", flush=True)
        # the context follows cert.pem/key.pem, a renewal is served without a restart
        # (pegaprox/utils/served_pair.py)
        from pegaprox.utils.served_pair import ServedPair
        ssl_ctx = ServedPair(ssl_context[0], ssl_context[1], _tls_server_context).context
        # MK Nov 2026 - plain HTTP on this port is always answered with a redirect.
        # http_redirect_port -1 used to switch this check off too, and with -1 being the
        # default every plain request got a reset, a trusted proxy with X-Forwarded-Proto
        # included. TLS clients see no difference: a Cloudflare tunnel of type HTTPS with
        # No TLS Verify is served here as before. -1 now only means no extra port.
        http_server = DualProtocolWSGIServer(
            _create_listener(bind_host, port), app,
            ssl_context=ssl_ctx,
            redirect_domain=domain,
            **server_kwargs
        )
        g.HTTP_REDIRECT_STATE['same_port'] = port
    else:
        print(f"HTTP on http://{bind_host}:{port}", flush=True)
        print("WARNING: Running without HTTPS - noVNC console may not work!", flush=True)
        http_server = QuietWSGIServer(_create_listener(bind_host, port), app, **server_kwargs)

    # the legacy console ports, see _ConsolePathsOnly
    _forget_console_script()
    legacy_servers = []
    if legacy_console_ports_on():
        for extra in (port + 1, port + 2):
            if extra > 65535:
                continue
            extra_kwargs = dict(server_kwargs, spawn=_RequestPool(max(16, workers // 4)))
            register_request_pool(extra_kwargs['spawn'])
            try:
                if ssl_context:
                    extra_server = DualProtocolWSGIServer(
                        _create_listener(bind_host, extra), _ConsolePathsOnly(app, extra),
                        ssl_context=ssl_ctx, redirect_domain=domain, consoles_only=True, **extra_kwargs)
                else:
                    extra_server = QuietWSGIServer(_create_listener(bind_host, extra),
                                                   _ConsolePathsOnly(app, extra), **extra_kwargs)
                extra_server.start()
                legacy_servers.append(extra_server)
            except Exception as e:
                print(f"WARNING: legacy console port {extra} not available ({e}); consoles "
                      f"still open on {port}", flush=True)
        if legacy_servers:
            print(f"Consoles on port {port}; legacy console port(s) "
                  f"{', '.join(str(x.server_port) for x in legacy_servers)} answer consoles only",
                  flush=True)
    else:
        print(f"Consoles on port {port} only (PEGAPROX_LEGACY_CONSOLE_PORTS=0)", flush=True)

    # Handle graceful shutdown (#780 / #784)
    def signal_handler(signum, frame):
        print("\nShutting down gracefully...")
        # gevent runs signal handlers inside the hub greenlet, and http_server.stop()
        # blocks on pool.join() — illegal there, which is the BlockingSwitchOutError that
        # made a systemd stop exit 1. Defer it to its own greenlet and bound the join so a
        # long-lived SSE or WebSocket connection cannot hold shutdown open. serve_forever()
        # returns once stop() sets the stop event, so there is no sys.exit() to make here.
        from gevent import spawn
        # MK Dec 2026 - the group's virtual IP goes first, on the hub and without waiting for
        # anything: the next leader may claim it the moment this one is gone. The log and
        # audit lines follow in a greenlet of their own
        from pegaprox.core import ha_vip
        gone = ha_vip.release_now('shutting down', audit=False)
        if gone:
            spawn(ha_vip.say_released, gone, 'shutting down')
        for extra_server in legacy_servers:
            spawn(lambda srv=extra_server: srv.stop(timeout=2))
        spawn(lambda: http_server.stop(timeout=10))

    # MK Dec 2026 - the group's virtual IP (core/ha_vip.py; off until an admin sets one),
    # started before the handlers: starting it yields to the hub, and a stop() that a
    # SIGTERM queued in that gap would be undone when serve_forever binds its listener
    from pegaprox.core import ha_vip
    ha_vip.start()

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    print("SSL/WebSocket errors (bots, scanners, disconnects) are suppressed")
    http_server.serve_forever()
    # MK Nov 2026 - consoles, SSE streams and idle connections left the pool, so the stop()
    # above did not end them; they end here, as when their clients go away
    from pegaprox.utils.realtime import end_out_of_pool
    end_out_of_pool(timeout=2)
