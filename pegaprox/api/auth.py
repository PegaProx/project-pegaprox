# -*- coding: utf-8 -*-
"""auth routes (login, logout, 2FA, OIDC, API tokens) - split from monolith dec 2025, NS"""

import time
import threading
import logging
import secrets
import base64
import ipaddress
from datetime import datetime
from urllib.parse import urlparse
from flask import Blueprint, jsonify, request, make_response

from pegaprox.constants import *
from pegaprox.globals import *
from pegaprox.models.permissions import *
from pegaprox.core.db import get_db

from pegaprox.utils.auth import (
    hash_password, verify_password, needs_password_rehash,
    validate_password_policy, load_users, save_users, save_single_user, load_single_user,
    create_initial_admin, is_initialized, initialization_state,
    INIT_UNINITIALIZED, INIT_UNKNOWN, INIT_NO_ACCOUNTS, consume_setup_reopen,
    claim_admin_initialization, release_admin_initialization,
    create_session, validate_session, invalidate_session,
    invalidate_all_user_sessions, cleanup_expired_sessions,
    generate_api_token, create_api_token, validate_api_token, revoke_user_api_tokens,
    list_user_tokens, revoke_api_token, require_auth,
    generate_session_id, mark_admin_initialized, ensure_api_tokens_table,
    dummy_verify_password, mirror_switched_off,
    ARGON2_AVAILABLE, TOTP_AVAILABLE,
    mfa_enrolment_state, MFA_DUE, MFA_SKIPPED_ON_STANDBY,
)
from pegaprox.utils.audit import log_audit, get_client_ip, is_audit_pseudo_actor
from pegaprox.utils.ldap import (get_ldap_settings, ldap_authenticate, ldap_provision_user,
                                 ldap_build_user_row, ldap_entry_account, LDAP_AUTH_SOURCES)
from pegaprox.utils.oidc import (
    get_oidc_settings, get_oidc_endpoints, oidc_build_auth_url,
    oidc_exchange_code, oidc_decode_id_token, oidc_get_user_info, oidc_name_from_id_token,
    oidc_get_user_groups, oidc_get_user_groups_ex, oidc_map_groups_to_role, oidc_provision_user,
    oidc_derive_username, oidc_build_user_row, OIDC_AUTH_SOURCES, oidc_username_claim_value,
    oidc_username_claim_refusal, oidc_id_token_verified, oidc_idp_request_target,
    oidc_subject_refusal, oidc_new_account_refusal,
)
from pegaprox.utils.rbac import get_user_permissions, DEFAULT_TENANT_ID, portal_only_holds
from pegaprox.api.helpers import load_server_settings, save_server_settings, get_login_settings, get_session_timeout, safe_error, effective_reverse_proxy
from pegaprox.utils.sanitization import sanitize_identifier, sanitize_username
from pegaprox.utils.ssh import check_auth_action_rate_limit
from pegaprox.utils.url_security import sanitize_outbound_url, SsrfError
# NS: Mar 2026 - removed add_allowed_origin import (no longer auto-adding on login)
import requests

try:
    import pyotp
    import qrcode
    import io as _io
except ImportError:
    pass

bp = Blueprint('auth', __name__)

# ============================================================================
    

def _oidc_begin(answer):
    """Start an OIDC sign-in: state, nonce and PKCE verifier, carried to the callback
    in the oidc_state cookie. answer(auth_url) builds the response. None when OIDC is
    off or has no client id, or when answer turns the URL down.

    MK Oct 2026 (#768) - the one start of the JSON route and the redirecting one
    """
    config = get_oidc_settings()
    if not config['enabled'] or not config['client_id']:
        return None
    
    # NS: Auto-detect redirect URI if not configured
    # never use Origin header - attacker can spoof it to steal OAuth tokens
    if not config.get('redirect_uri'):
        base_url = request.host_url.rstrip('/')
        # MK: behind reverse proxy, trust forwarded headers for correct scheme/host
        if request.headers.get('X-Forwarded-Proto') == 'https':
            fwd_host = request.headers.get('X-Forwarded-Host') or request.headers.get('Host') or request.host
            base_url = f"https://{fwd_host.split(',')[0].strip()}"
        config['redirect_uri'] = f"{base_url}/oidc/callback"
        logging.info(f"[OIDC] Auto-detected redirect_uri: {config['redirect_uri']}")
    
    # MK: Generate state for CSRF protection
    state = secrets.token_urlsafe(32)

    # Store state in a temporary way (cookie-based since no session yet)
    auth_url, nonce, code_verifier = oidc_build_auth_url(config, state)

    response = answer(auth_url)
    if response is None:
        return None
    from pegaprox.utils.audit import _is_trusted_proxy
    is_secure = request.is_secure or (_is_trusted_proxy(request.remote_addr) and request.headers.get('X-Forwarded-Proto') == 'https')
    # #188: store state + nonce + PKCE code_verifier in cookie
    # NS: Apr 2026 - append redirect_after for portal OIDC flow
    # MK 2026-05-31 — defense-in-depth: `startswith('/')` allows `//attacker.com`
    # (protocol-relative URL), bypassing the intent. Require single leading
    # slash + reject any embedded `//`, `\\`, control chars, or fragment-like
    # constructs. Net effect: only same-origin internal paths get persisted.
    def _safe_internal_path(p):
        if not p or not isinstance(p, str) or len(p) > 200:
            return False
        if not p.startswith('/'):
            return False
        if p.startswith('//') or p.startswith('/\\'):
            return False  # protocol-relative
        if any(c in p for c in ('\r', '\n', '\t', '\\')):
            return False  # control chars / backslash tricks
        return True

    redirect_after = request.args.get('redirect_after', '')
    cookie_val = f"{state}:{nonce}:{code_verifier}"
    if _safe_internal_path(redirect_after):
        cookie_val += f":{redirect_after}"
    response.set_cookie('oidc_state', cookie_val, httponly=True, secure=is_secure, samesite='Lax', max_age=600)
    return response


# what a sign-in hears when no account it may use goes by its name; the reason is logged
_OIDC_UNMATCHED = 'This sign-in could not be matched to a PegaProx account. Contact an administrator.'


def _idp_location(url):
    """Whether url may be the Location of a redirect to the identity provider: an
    absolute https URL, what the login button accepts too (auth.js). A setup with no
    authorize endpoint builds '?client_id=...', and that as a Location would send the
    browser back to the route that answered. A header carries ASCII only.
    """
    if not isinstance(url, str) or not url.isascii():
        return False
    if any(ord(c) <= 0x20 or ord(c) == 0x7f or c == '\\' for c in url):
        return False
    try:
        u = urlparse(url)
        u.port  # a port that is no number in range raises here, not while werkzeug builds the header
        own = urlparse('//' + (request.host or '')).hostname or ''
    except ValueError:
        return False
    if u.scheme != 'https' or not u.hostname or u.username or u.password:
        return False
    # an endpoint under /api/auth/ of this very host would bounce the browser round in a circle
    return not (u.hostname == own and u.path.startswith('/api/auth/'))


@bp.route('/api/auth/oidc/authorize', methods=['GET'])
def oidc_authorize():
    """Initiate OIDC login flow - redirects user to identity provider
    
    NS: Generates CSRF state, stores in session, redirects to IdP
    """
    # MK Nov 2026 - the buttons follow this URL, so it passes the rule the login link's
    # Location does: an absolute https URL of the identity provider, or none at all
    response = _oidc_begin(lambda auth_url: make_response(jsonify({'auth_url': auth_url}))
                           if _idp_location(auth_url) else None)
    if response is None:
        return jsonify({'error': 'OIDC authentication is not configured'}), 400
    return response


@bp.route('/api/auth/oidc/login', methods=['GET'])
def oidc_login():
    """Start the OIDC sign-in with a redirect to the identity provider

    For a bookmark or a portal tile (#768): the same state, nonce, PKCE and cookie as
    /api/auth/oidc/authorize, answered with a 302 instead of JSON, redirect_after
    included. Without a usable OIDC setup it sends the browser to the login page.
    """
    from flask import redirect as flask_redirect
    response = _oidc_begin(lambda auth_url: flask_redirect(auth_url, code=302)
                           if _idp_location(auth_url) else None)
    if response is None:
        # the login page and never this route again, so a broken setup cannot loop
        return flask_redirect('/', code=302)
    return response


@bp.route('/api/auth/oidc/callback', methods=['GET'])
def oidc_callback_redirect():
    """NS: Safety net - if IdP sends GET to API callback URL, redirect to frontend SPA route"""
    from flask import redirect as flask_redirect
    return flask_redirect(f"/oidc/callback?{request.query_string.decode()}")


@bp.route('/api/auth/oidc/callback', methods=['POST'])
def oidc_callback():
    """Handle OIDC callback - exchange code for tokens and create session
    
    LW: Called by frontend after redirect back from IdP
    Frontend sends: {code, state} from URL query params
    """
    # MK: Mar 2026 - use centralized IP resolution (respects trusted_proxies)
    client_ip = get_client_ip()
    oidc_cb_key = f'oidc_cb_{client_ip}'
    if oidc_cb_key in login_attempts_by_ip:
        attempts = login_attempts_by_ip[oidc_cb_key].get('attempts', [])
        recent = [t for t in attempts if time.time() - t < 60]
        if len(recent) >= 10:
            logging.warning(f"[OIDC] Rate limit hit for callback from {client_ip}")
            return jsonify({'error': 'Too many attempts. Try again later.'}), 429
        login_attempts_by_ip[oidc_cb_key] = {'attempts': recent + [time.time()]}
    else:
        login_attempts_by_ip[oidc_cb_key] = {'attempts': [time.time()]}
    
    config = get_oidc_settings()
    if not config['enabled']:
        return jsonify({'error': 'OIDC authentication is not configured'}), 400
    
    # NS: Auto-detect redirect URI if not configured (must match what was sent in authorize!)
    if not config.get('redirect_uri'):
        base_url = request.host_url.rstrip('/')
        if request.headers.get('X-Forwarded-Proto') == 'https':
            fwd_host = request.headers.get('X-Forwarded-Host') or request.headers.get('Host') or request.host
            base_url = f"https://{fwd_host.split(',')[0].strip()}"
        config['redirect_uri'] = f"{base_url}/oidc/callback"
    
    data = request.get_json() or {}
    code = data.get('code', '')
    state = data.get('state', '')
    
    if not code:
        return jsonify({'error': 'Authorization code is required'}), 400
    
    # NS: Verify CSRF state + extract nonce + PKCE verifier (#188)
    stored_cookie = request.cookies.get('oidc_state', '')
    # #188: verbose logging for debugging cookie issues behind reverse proxy
    if not stored_cookie:
        logging.warning(f"[OIDC] oidc_state cookie MISSING — browser didn't send it back. Check proxy cookie forwarding.")
    else:
        logging.debug(f"[OIDC] oidc_state cookie present ({len(stored_cookie)} chars)")
    stored_nonce = None
    stored_verifier = None
    cookie_parts = stored_cookie.split(':')
    stored_state = cookie_parts[0] if cookie_parts else ''
    if len(cookie_parts) >= 2:
        stored_nonce = cookie_parts[1]
    if len(cookie_parts) >= 3:
        stored_verifier = cookie_parts[2]
    # NS: Apr 2026 - redirect_after for portal OIDC flow
    stored_redirect_after = cookie_parts[3] if len(cookie_parts) >= 4 else ''
    if not stored_state or stored_state != state:
        logging.warning(f"[OIDC] State mismatch — stored={stored_state[:8] if stored_state else 'EMPTY'}..., received={state[:8] if state else 'EMPTY'}...")
        return jsonify({'error': 'Invalid state parameter (CSRF protection). Your browser may not be sending cookies — check reverse proxy configuration.'}), 400

    # Step 1: Exchange code for tokens (with PKCE verifier if available)
    token_data = oidc_exchange_code(config, code, code_verifier=stored_verifier)
    if 'error' in token_data:
        logging.warning(f"[OIDC] Token exchange failed: {token_data['error']}")
        return jsonify({'error': 'Authentication failed - please try again'}), 401

    access_token = token_data.get('access_token', '')
    id_token_raw = token_data.get('id_token', '')

    if not access_token:
        return jsonify({'error': 'No access token received'}), 401

    # Step 2: Decode ID token for claims (with nonce + exp validation - MK Feb 2026)
    id_claims = {}
    if id_token_raw:
        id_claims = oidc_decode_id_token(id_token_raw, expected_nonce=stored_nonce, config=config)
        if 'error' in id_claims:
            logging.warning(f"[OIDC] ID token validation failed: {id_claims['error']}")
            return jsonify({'error': f"Authentication failed - {id_claims['error']}"}), 401
    
    # Step 3: Get user info from provider
    userinfo_answer = oidc_get_user_info(config, access_token)
    if userinfo_answer and not isinstance(userinfo_answer, dict):
        logging.warning("[OIDC] The userinfo endpoint answered with something other than an "
                        "object - ignored")
        userinfo_answer = None
    if not userinfo_answer:
        # MK: Fallback to ID token claims
        user_info = id_claims
    else:
        # MK Oct 2026 (#1141) - a userinfo answer without a name takes it from the
        # signature-checked ID token, so the account is not keyed on the sub
        user_info = oidc_name_from_id_token(userinfo_answer, id_claims)
    
    if not user_info or not (user_info.get('preferred_username') or user_info.get('email') or user_info.get('sub')):
        return jsonify({'error': 'Could not retrieve user information from provider'}), 401

    def _sid(value):
        return value if isinstance(value, str) and value else None

    # the ids the verified ID token gives this sign-in. MK Nov 2026 - in both naming modes:
    # an account stays with the subject it is bound to (oidc_subject_refusal)
    entra = config.get('provider') == 'entra'
    verified = oidc_id_token_verified(id_claims)
    token_ids = set()
    if verified:
        token_ids = {_sid(id_claims.get('sub'))}
        if entra:
            token_ids.add(_sid(id_claims.get('oid')))   # the id Graph /me answers with
        token_ids.discard(None)

    # NS Oct 2026 (#1149) - the claim the admin picked names the account, or the sign-in
    # stops here: no quiet fallback to another naming scheme
    claim = config.get('username_claim') or ''
    picked_name = None
    if not claim and not _sid(user_info.get('sub')):
        # MK Nov 2026 - a userinfo answer without a sub (OIDC Core 5.3.2 says it carries one)
        # is about the subject of this sign-in's verified ID token. Without either there is
        # nobody to bind an account to, and no account is made or updated
        if verified and _sid(id_claims.get('sub')):
            user_info = dict(user_info, sub=id_claims['sub'])
        else:
            logging.warning("[OIDC] Sign-in refused: neither the userinfo answer nor a verified "
                            "ID token carries a subject id")
            return jsonify({'error': 'Could not retrieve user information from provider'}), 401
    # with Entra the Graph id when /me answered, else the userinfo sub, plus the token's
    # sub and oid: a Graph answer that comes and goes locks nobody out
    subjects = token_ids | ({_sid(user_info.get('sub'))} - {None})
    unmatched = None
    if claim:
        unmatched = _OIDC_UNMATCHED
        no_claim = jsonify({'error': f"This sign-in carries no usable '{claim}' claim. Ask an "
                                     f"administrator to check the OIDC settings and the claims "
                                     f"the identity provider issues."}), 401
        if claim == 'email' and (entra or (verified and id_claims.get('tid'))):
            # what the settings refuse too: Entra's email is the unverified mail attribute. An
            # Entra tenant set up as a generic provider is told by the tenant id in its token.
            logging.warning("[OIDC] Sign-in refused: email cannot name Entra accounts")
            return no_claim

        subject_info = userinfo_answer
        if isinstance(subject_info, dict) and verified and (
                set(subject_info) <= {'sub'} or (entra and not _sid(id_claims.get('oid')))):
            # AD FS answers userinfo with a sub and nothing else, and that sub need not be the
            # token's: an answer like that says nothing about the user. An Entra token without
            # an oid cannot be tied to a Graph answer either. Either way the signature-checked
            # ID token is the identity, its sub included.
            subject_info = None
            user_info = dict(id_claims)
        elif isinstance(subject_info, dict) and verified and _sid(subject_info.get('sub')) not in token_ids:
            logging.warning("[OIDC] Sign-in refused: the userinfo answer is about another subject "
                            "than the verified ID token")
            return no_claim
        if not _sid(user_info.get('sub')):
            logging.warning("[OIDC] Sign-in refused: the sign-in carries no usable subject id")
            return no_claim
        picked_name = oidc_username_claim_value(subject_info, id_claims, claim)
        if picked_name is None:
            logging.warning(f"[OIDC] Sign-in refused: no usable '{claim}' claim - "
                            f"{oidc_username_claim_refusal(subject_info, id_claims, claim)}")
            return no_claim
        subjects = token_ids | {user_info.get('sub')}
    
    # Step 4: Get group memberships for role mapping
    # NS Sep 2026 - _ex also reports whether the group set is complete. That decides
    # whether this login may revoke or only grant; see oidc_provision_user.
    groups, groups_complete = oidc_get_user_groups_ex(config, access_token)
    role_mapping = oidc_map_groups_to_role(config, groups, id_claims,
                                           groups_complete=groups_complete)
    
    # Step 5: Provision/update local user
    # MK: this has to match the logic in oidc_provision_user or we get mismatches
    # (had a bug where "john.doe" here vs "johndoe" in provision caused 403s)
    users = load_users()
    derived = oidc_derive_username(user_info, users, name=picked_name)
    if not config['auto_create_users']:
        # Check if user already exists. MK Nov 2026 - in the words a held name gets, so the
        # answer does not tell which names are taken
        if derived not in users:
            return jsonify({'error': _OIDC_UNMATCHED}), 403
    else:
        # MK Nov 2026 - the background jobs write their audit entries under a few names, and
        # an account created under one would read those entries as its own. One that exists
        # already signs in as before.
        if derived and derived not in users and is_audit_pseudo_actor(derived):
            logging.warning(f"[OIDC] Sign-in refused: '{derived}' is reserved for entries "
                            f"PegaProx writes itself")
            return jsonify({'error': f"The username '{derived}' is reserved for entries PegaProx "
                                     f"writes itself. Contact an administrator."}), 403

    def _not_this_sign_ins(table):
        # MK Nov 2026 - an OIDC account of that name bound to another subject, or a new one
        # the name reaches only through a fold: told apart from a name another identity
        # source owns, which keeps its own answer
        if not derived:
            return False
        row = table.get(derived)
        if row is None:
            return oidc_new_account_refusal(derived, user_info, name=picked_name) is not None
        return (isinstance(row, dict) and row.get('auth_source', 'local') in OIDC_AUTH_SOURCES
                and oidc_subject_refusal(derived, row, user_info, subjects, name=picked_name) is not None)
    
    # Determine auth_source label
    provider = config.get('provider', 'oidc')
    auth_source = 'entra' if provider == 'entra' else 'oidc'
    
    from pegaprox.core import ha
    on_standby = ha.is_standby()
    if on_standby:
        # MK Oct 2026 (#625) - a standby writes no users row here either, as for a
        # directory login in auth_login: the next sync puts the active's copy back, and
        # an account made here would be gone with it while its session stays. So the
        # sign-in goes through only when the account is here already and the identity
        # provider says what the synced row says. A serving member is a standby too.
        users = load_users()
        built = oidc_build_user_row(user_info, role_mapping, auth_source, users, name=picked_name,
                                    subjects=subjects)
        user = None  # another source owns the name: the answer below, as on the active
        if built is None and (claim or _not_this_sign_ins(users)):
            # NS Oct 2026 (#1149) - a name held by another subject (with a picked claim, any
            # name this sign-in may not use) answers like a missing account: a standby writes
            # nothing, so a different answer would let anyone probe which names are taken
            # unseen. MK Nov 2026 - the automatic order binds as well now
            logging.warning("[OIDC] A sign-in on a standby names an account it may not use "
                            "(another subject's) - answered like a missing one")
            if not config['auto_create_users']:
                return jsonify({'error': _OIDC_UNMATCHED}), 403   # what a missing name got above
            built = (oidc_derive_username(user_info, users, name=picked_name) or '', None)
        if built is not None:
            username, would_be = built
            row = users.get(username) if would_be is not None else None
            # MK Nov 2026 - nor a row not bound to a subject yet: the binding is made on the
            # active, and a standby, which writes nothing, would let every subject of that
            # name in, again and again
            unbound = isinstance(row, dict) and not row.get('oidc_sub')
            if not isinstance(row, dict) or unbound:
                logging.warning(f"[OIDC] '{username}' signs in on a standby that does not "
                                f"hold the account {'bound to a subject ' if unbound else ''}yet - refused")
                return jsonify({
                    'error': 'Your account is not on this instance yet - sign in on the active '
                             'instance once; it reaches this standby with the next sync.',
                    'code': 'HA_STANDBY',
                }), 409
            if not row.get('enabled', True):
                return jsonify({'error': 'Account is disabled'}), 403
            if not _idp_agrees_with_synced_row(would_be, row, username):
                logging.warning(f"[OIDC] '{username}' signs in on a standby with access at the "
                                f"identity provider that differs from the synced account - refused")
                return jsonify({
                    'error': 'Your access changed at the identity provider - sign in on the active '
                             'instance once; it reaches this standby with the next sync.',
                    'code': 'HA_STANDBY',
                }), 409
            user = {**row, 'username': username}
            logging.info(f"[OIDC] User '{username}' authenticated via {provider} from {client_ip} (standby, synced row)")
    else:
        # MK Nov 2026 - a disabled account is refused before anything is written: provisioning
        # would bind it and store this sign-in's groups first. Asked of a row this sign-in may
        # use only, so a name held by another subject does not tell that it is disabled
        held = users.get(derived) if derived else None
        if (isinstance(held, dict) and not held.get('enabled', True)
                and oidc_build_user_row(user_info, role_mapping, auth_source, users, name=picked_name,
                                        subjects=subjects) is not None):
            return jsonify({'error': 'Account is disabled'}), 403
        user = oidc_provision_user(user_info, role_mapping, auth_source=auth_source, name=picked_name,
                                   subjects=subjects)
    
    # NS: SECURITY - oidc_provision_user returns None if local account would be overwritten
    if not user:
        if unmatched is None and _not_this_sign_ins(users):
            return jsonify({'error': _OIDC_UNMATCHED}), 403
        return jsonify({'error': unmatched or 'A local account with this username already exists. Contact an administrator.'}), 403
    
    username = user.get('username', '')
    
    # Check if user is enabled
    users = load_users()
    if username in users and not users[username].get('enabled', True):
        return jsonify({'error': 'Account is disabled'}), 403
    
    # Step 6: Create session via create_session() for proper session rotation + limits
    # MK: create_session() handles max 3 sessions per user, session rotation, save_sessions()
    session_token = create_session(username, user.get('role', ROLE_VIEWER))

    # KG Aug 2026 — stamp last_login here, mirroring auth_login(). Only the password/LDAP
    # handler ever wrote this field, so every OIDC/Entra account showed "Never" in User
    # Management however often it signed in — misleading when reviewing dormant accounts.
    # Placed after create_session and after the disabled-account gate above, so a rejected
    # attempt is not recorded as a login.
    # #625: not on a standby, where no login writes the synced row
    if not on_standby:
        user['last_login'] = datetime.now().isoformat()
        save_single_user(username, user)

    # MK Nov 2026 - a sign-in whose ID token signature went unchecked says so in the audit
    # log, with the reason: the admin's switch, or a key set that could not be loaded
    # (oidc_decode_id_token takes the token on the verified TLS connection then)
    detail = f"OIDC login via {provider} from {client_ip}"
    if not id_token_raw:
        detail += " - no ID token: the token endpoint returned none"
    elif not verified:
        detail += " - ID token signature not checked: " + (
            "oidc_skip_jwt_verification is on" if config.get('oidc_skip_jwt_verification') else
            "the identity provider's key set (JWKS) could not be loaded, the token was taken "
            "on the verified TLS connection to the token endpoint")
    log_audit(username, 'auth.oidc.login', detail)
    
    # NS: Apr 2026 - include portal_only so client portal can validate OIDC users
    fresh_user = users.get(username, user)
    resp_data = {
        'success': True,
        'user': username,
        'role': user.get('role', ROLE_VIEWER),
        'display_name': user.get('display_name', username),
        'auth_source': auth_source,
        'session_id': session_token,
        'portal_only': fresh_user.get('portal_only', False),
    }
    if stored_redirect_after:
        resp_data['redirect_after'] = stored_redirect_after
    response = make_response(jsonify(resp_data))
    
    # Set session cookie (same pattern as regular login)
    from pegaprox.utils.audit import _is_trusted_proxy
    is_secure = request.is_secure or (_is_trusted_proxy(request.remote_addr) and request.headers.get('X-Forwarded-Proto') == 'https')
    response.set_cookie(
        'session_id',
        session_token,
        httponly=True,
        samesite='Strict',
        secure=is_secure,
        max_age=get_session_timeout()
    )
    # Clear OIDC state cookie
    response.delete_cookie('oidc_state')
    
    return response


@bp.route('/api/auth/oidc/config', methods=['GET'])
def oidc_get_public_config():
    """Return public OIDC config (non-sensitive) for login page
    
    NS: Frontend needs to know if OIDC is enabled and button text
    No auth required - this is used on the login page
    """
    config = get_oidc_settings()
    return jsonify({
        'enabled': config['enabled'],
        'provider': config.get('provider', 'entra'),
        'button_text': config.get('button_text', 'Sign in with Microsoft'),
    })


@bp.route('/api/settings/oidc/test', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def oidc_test_connection():
    """Test OIDC configuration by verifying endpoints are reachable
    
    MK: Tests connectivity to OIDC discovery and token endpoints
    """
    data = request.get_json() or {}
    config = get_oidc_settings()
    
    # Override with test data
    for key in ['oidc_client_id', 'oidc_tenant_id', 'oidc_provider', 'oidc_authority', 'oidc_cloud_environment']:
        if key in data:
            short_key = key.replace('oidc_', '')
            config[short_key] = data[key]
    # MK May 2026 (#188 follow-up): accept `oidc_issuer` as an alias for
    # `oidc_authority`. The OIDC spec calls it the "issuer", and external
    # clients / CLI testers / future-Authentik-templates may send the
    # standard term. Drop it onto `config['authority']` so the rest of the
    # endpoint-resolution code (which reads `config.get('authority')`)
    # picks it up unchanged.
    if 'oidc_issuer' in data and not config.get('authority'):
        config['authority'] = data['oidc_issuer']
    
    results = []

    # Step 1: Check endpoints exist
    endpoints = get_oidc_endpoints(config) or {}
    cloud_env = config.get('cloud_environment', 'commercial')
    env_label = {'commercial': 'Commercial', 'gcc': 'GCC', 'gcc_high': 'GCC High', 'dod': 'DoD'}.get(cloud_env, cloud_env)
    results.append({'step': 'Configuration', 'status': 'ok',
                    'detail': f"Provider: {config.get('provider', 'unknown')}, Tenant: {config.get('tenant_id') or 'N/A'}, Cloud: {env_label}"})

    # MK May 2026 (#188 follow-up): if endpoint resolution failed outright
    # (e.g. authority is empty / malformed → SSRF guard rejects discovery URL,
    # or Entra config has no tenant), surface a clean error instead of
    # cascading into AttributeError/KeyError on the empty endpoints dict.
    if endpoints.get('_error'):
        results.append({'step': 'Endpoint Resolution', 'status': 'error',
                        'detail': endpoints.get('_error_detail') or endpoints['_error']})
        return jsonify({'success': False, 'results': results})

    if not endpoints.get('authorization') and not endpoints.get('jwks'):
        results.append({'step': 'Endpoint Resolution', 'status': 'error',
                        'detail': "Could not derive authorization/JWKS URLs. Check that the "
                                  "OIDC authority/issuer URL is set and reachable, and (for Entra) "
                                  "that the tenant_id is configured."})
        return jsonify({'success': False, 'results': results})

    # NS Apr 2026 (#188) — surface whether discovery succeeded so admins immediately see when
    # PegaProx is using the (often wrong) issuer-relative fallback.
    if config.get('provider') != 'entra':
        if endpoints.get('_discovery_used'):
            results.append({'step': 'Discovery', 'status': 'ok',
                            'detail': f"OIDC discovery succeeded — using endpoints from .well-known"})
        else:
            results.append({'step': 'Discovery', 'status': 'warning',
                            'detail': f"Discovery doc not reachable at {config.get('authority','').rstrip('/')}/.well-known/openid-configuration; "
                                      f"using issuer-relative guesses. If this is Authentik/Keycloak/non-Entra, the auth endpoint will likely be wrong."})

    # Step 2: Test authorization endpoint
    try:
        skip_ssl = bool(config.get('oidc_skip_ssl_verify', False))
        # MK May 2026 - SSRF guard. Same pattern as utils/oidc.py (token/discovery/jwks).
        # admin-only endpoint, but Authentik/Keycloak-style on-prem realms run on private
        # nets, so honour the existing oidc_allow_private_ip toggle.
        allow_private_ip = bool(config.get('oidc_allow_private_ip', False))
        try:
            # MK May 2026 (CodeAnt #504) — use normalised URL returned by the guard
            # instead of the raw input so the request hits exactly what was validated.
            validated_auth_url = sanitize_outbound_url(endpoints['authorization'], allow_private=allow_private_ip)
        except SsrfError as guard_err:
            hint = ''
            if not allow_private_ip and 'private' in str(guard_err).lower():
                hint = ' (set "Allow private IP" in OIDC settings if this is intentional)'
            results.append({'step': 'Authorization Endpoint', 'status': 'error',
                            'detail': f"URL rejected by SSRF guard: {guard_err}{hint}"})
            return jsonify({'success': False, 'results': results})
        resp = requests.get(validated_auth_url, allow_redirects=False, timeout=10, verify=not skip_ssl)
        # Auth endpoint should return 200 or redirect
        if resp.status_code in [200, 302, 400]:
            results.append({'step': 'Authorization Endpoint', 'status': 'ok', 'detail': endpoints['authorization']})
        else:
            hint = ''
            if resp.status_code == 404 and not endpoints.get('_discovery_used'):
                hint = ' (discovery failed → using issuer-relative URL; for Authentik the authorize endpoint is one path level above the issuer)'
            results.append({'step': 'Authorization Endpoint', 'status': 'error',
                            'detail': f"HTTP {resp.status_code}{hint}"})
    except Exception as e:
        results.append({'step': 'Authorization Endpoint', 'status': 'error', 'detail': str(e)})

    # Step 3: Test JWKS endpoint
    try:
        # MK May 2026 - same SSRF guard, same allow-private toggle.
        allow_private_ip = bool(config.get('oidc_allow_private_ip', False))
        try:
            # MK May 2026 (CodeAnt #504) — same normalisation as Step 2 above.
            validated_jwks_url = sanitize_outbound_url(endpoints['jwks'], allow_private=allow_private_ip)
            # MK Nov 2026 - with oidc_skip_ssl_verify the same pinned, unverified fetch the
            # sign-in makes, so the test does not fail where the sign-in works
            validated_jwks_url, tls_kw = oidc_idp_request_target(config, validated_jwks_url, allow_private_ip)
        except SsrfError as guard_err:
            hint = ''
            if not allow_private_ip and 'private' in str(guard_err).lower():
                hint = ' (set "Allow private IP" in OIDC settings if this is intentional)'
            results.append({'step': 'JWKS Endpoint', 'status': 'error',
                            'detail': f"URL rejected by SSRF guard: {guard_err}{hint}"})
            return jsonify({'success': False, 'results': results})
        # NS Oct 2026 - not followed: a redirect target is a URL the guard above never saw
        resp = requests.get(validated_jwks_url, allow_redirects=False, timeout=10, **tls_kw)
        if resp.status_code == 200:
            keys = resp.json().get('keys', [])
            results.append({'step': 'JWKS Endpoint', 'status': 'ok', 'detail': f"Found {len(keys)} signing keys"})
        elif 300 <= resp.status_code < 400:
            results.append({'step': 'JWKS Endpoint', 'status': 'warning',
                            'detail': f"HTTP {resp.status_code}: the JWKS URL redirects, "
                                      f"which this test does not follow"})
        else:
            results.append({'step': 'JWKS Endpoint', 'status': 'error', 'detail': f"HTTP {resp.status_code}"})
    except Exception as e:
        results.append({'step': 'JWKS Endpoint', 'status': 'error', 'detail': str(e)})

    # Step 4: Check client_id is set
    client_id = config.get('client_id') or ''
    if client_id:
        results.append({'step': 'Client ID', 'status': 'ok', 'detail': f"{client_id[:8]}..."})
    else:
        results.append({'step': 'Client ID', 'status': 'warning', 'detail': 'Not configured'})

    # Step 5: Check redirect URI
    if config.get('redirect_uri'):
        results.append({'step': 'Redirect URI', 'status': 'ok', 'detail': config['redirect_uri']})
    else:
        results.append({'step': 'Redirect URI', 'status': 'warning', 'detail': 'Not configured - will auto-detect'})

    all_ok = all(r['status'] == 'ok' for r in results)
    return jsonify({'success': all_ok, 'results': results})


# MK May 2026 — first-run setup endpoint. Reachable only while the install
# is uninitialised; closes itself once the first admin is created. Replaces
# the old auto-bootstrapped `pegaprox/admin` default that exposed every
# fresh install to a network-attacker race.
from pegaprox.utils.ratelimit import SlidingWindow as _SlidingWindow

# very light rate-limit, keyed by an UNAUTHENTICATED remote IP - so it needs the
# ceiling the plain dict never had (MK Sep 2026)
_setup_attempts_by_ip = _SlidingWindow(limit=5, window=60, max_keys=2048, name='setup')


@bp.route('/api/auth/setup', methods=['POST'])
def auth_setup():
    state = initialization_state()
    if state == INIT_UNKNOWN:
        # MK Sep 2026 - the user store did not answer. That used to read as "fresh
        # install" and opened this endpoint on a running deployment whose DB had
        # simply become unreadable. Say what is actually wrong instead.
        logging.error("[SETUP] refused: the user store is unreadable, cannot tell "
                      "whether this install already has an administrator")
        return jsonify({
            'error': 'Cannot read the user store - refusing setup. Check the server logs.',
            'code': 'USER_STORE_UNAVAILABLE',
        }), 503
    if state == INIT_NO_ACCOUNTS:
        logging.error(f"[SETUP] refused from {get_client_ip()}: this install holds configuration "
                      f"but no accounts. To create a new administrator on it, create the file "
                      f"{SETUP_REOPEN_FILE} on the server and open the setup page again")
        return jsonify({
            'error': 'This install holds configuration but no accounts - setup stays closed. '
                     'See the server log.',
            'code': 'NO_ACCOUNTS',
        }), 409
    if state != INIT_UNINITIALIZED:
        # already done, no replay
        return jsonify({
            'error': 'PegaProx is already initialised',
            'code': 'ALREADY_INITIALIZED',
        }), 409

    client_ip = get_client_ip()
    now = time.time()
    # crude per-IP rate-limit: max 5 attempts / 60s. Mostly hygiene; the real
    # race-window protection is the operator firewalling 5000 until setup
    # completes. Document that in the install guide.
    if not _setup_attempts_by_ip.allow(client_ip):
        logging.warning(f"[SETUP] rate-limited setup attempt from {client_ip}")
        return jsonify({'error': 'Too many attempts, slow down'}), 429

    data = request.get_json() or {}
    username = sanitize_username(str(data.get('username', '')).strip().lower(), max_length=64)
    password = data.get('password', '')
    display_name = sanitize_identifier(str(data.get('display_name', '')).strip(), max_length=128)
    email = str(data.get('email', '')).strip()[:254]

    if not username or len(username) < 2:
        return jsonify({'error': 'Username must be at least 2 characters'}), 400
    # don't let setup conflict with the legacy default-admin name —
    # avoids confusion in audit logs across the upgrade boundary
    if username == 'pegaprox':
        return jsonify({'error': "Choose a different username ('pegaprox' is reserved)"}), 400
    if not password:
        return jsonify({'error': 'Password required'}), 400
    ok, err = validate_password_policy(password)
    if not ok:
        return jsonify({'error': err}), 400

    # Claim first, create second. The is_initialized() check above and the write
    # below used to be two separate steps with a JSON body read, a password policy
    # check and an argon2 hash in between - all of which yield under gevent. Two
    # concurrent requests both passed the check and both created an administrator,
    # because save_users() upserts. O_EXCL settles who owns this install before any
    # account exists.
    if not claim_admin_initialization():
        logging.warning(f"[SETUP] lost the initialisation race to a concurrent request "
                        f"from {client_ip}")
        return jsonify({
            'error': 'PegaProx is already initialised',
            'code': 'ALREADY_INITIALIZED',
        }), 409

    try:
        admin = create_initial_admin(username, password, display_name=display_name, email=email)
        save_users(admin)
        # save_users() logs its own failure and returns normally, so "it came back" is
        # not evidence that anything was written. Read the account back before telling
        # the operator the install is theirs - otherwise setup answers "Setup complete",
        # the marker is in place, and the install has no account to log in with.
        _persisted = load_users().get(username) or {}
        if not _persisted.get('password_hash'):
            raise RuntimeError("the administrator record was not persisted")
    except Exception as e:
        # Hand the claim back, otherwise the install is bricked: setup says
        # "already initialised" and login has nobody to authenticate. This does
        # re-open the first-run window, so it is an ERROR the operator must see -
        # the alternative is an install nobody can ever finish setting up.
        release_admin_initialization()
        logging.error(f"[SETUP] failed to create initial admin: {e}")
        logging.error("[SETUP] first-run setup is OPEN again after that failure - "
                      "restrict access to this port until it completes")
        return jsonify({'error': 'Setup failed, check server logs'}), 500

    consume_setup_reopen()
    log_audit(username, 'admin.initial_setup',
              f"First admin '{username}' created via setup wizard from {client_ip}")
    logging.info(f"[SETUP] initial admin '{username}' created from {client_ip}")

    return jsonify({
        'success': True,
        'message': 'Setup complete, you can now log in',
        'username': username,
    })


_totp_used = {}
_totp_used_lock = threading.Lock()


def _totp_replayed(username, code):
    """True if this (user, code) pair was already accepted inside the current acceptance
    window. valid_window=1 spans ~90s, so remember for a little longer than that.

    MK Jan 2027 - _totp_used lives in this process only, and the members of an HA group
    all verify against one synced secret, so a code spent on one of them passed on every
    other. A standby spends it at the leader too, whose record is the group's
    (ha.totp_used_at_leader; the leader answers through this function, api/ha.py
    peer_totp_used). No answer from the leader: this record alone decides, so an admin
    can still sign in on a standby to promote it."""
    now = time.time()
    key = (username or '', str(code or ''))
    with _totp_used_lock:
        for k, t in [(k, t) for k, t in _totp_used.items() if now - t > 120]:
            _totp_used.pop(k, None)
        if key in _totp_used:
            return True
        _totp_used[key] = now
    from pegaprox.core import ha
    return ha.is_standby() and ha.totp_used_at_leader(*key)


def _directory_agrees_with_synced_row(ldap_result, row):
    """#625 - would a directory login leave this account's access as the row says?

    What a directory login rewrites and what decides access: the global role, the
    tenant, the extra permissions and the per-tenant overrides. Display name, mail and
    the ldap_* bookkeeping change nothing a check reads. A missing row (a first sign-in)
    or one another identity source owns is never a match. MK Sep 2026
    """
    if not isinstance(row, dict) or row.get('auth_source', 'local') not in LDAP_AUTH_SOURCES:
        return False
    would_be = ldap_build_user_row(ldap_result, row)
    if would_be is None:
        return False
    return _same_access(would_be, row, (ldap_result.get('username') or '').lower())


def _same_access(would_be, row, username):
    """Role, tenant, extra permissions (as a set) and per-tenant overrides: what a
    sign-in rewrites and a check reads. And no stored group a pool grant names that the
    sign-in no longer brings."""
    def _perms(u):
        return sorted(set(u.get('permissions') or []))

    # MK Oct 2026 (#940) - the groups only one way. A group the directory dropped would
    # keep granting its pools here until the next sync, so that is refused - when a grant
    # names it; other memberships churn without changing access. A group the row does not
    # have yet grants nothing here, so it is not: rows written before the groups were
    # stored have none, and refusing on that would keep every directory user out of a
    # standby until they signed in on the active once.
    return (would_be.get('role') == row.get('role')
            and would_be.get('tenant_id') == row.get('tenant_id')
            and _perms(would_be) == _perms(row)
            and (would_be.get('tenant_permissions') or {}) == (row.get('tenant_permissions') or {})
            and not get_db().group_grants_lost(get_db().get_user_directory_groups(username),
                                               would_be.get('groups') or []))


def _idp_agrees_with_synced_row(would_be, row, username):
    """#625 - the same question for an OIDC / Entra sign-in, and the same four answers
    to compare. `would_be` is the row oidc_build_user_row says the sign-in would store;
    display name, mail and the oidc_* bookkeeping change nothing a check reads here
    either. A missing row or one another identity source owns is never a match.
    MK Oct 2026
    """
    if not isinstance(row, dict) or row.get('auth_source', 'local') not in OIDC_AUTH_SOURCES:
        return False
    return isinstance(would_be, dict) and _same_access(would_be, row, username)


def _ha_banner(username='', session=None):
    """ha.banner(), and on a standby whether it shows the clusters live. With the live
    view off its cluster list is empty on purpose, and the UI has to say so. forwarding
    says whether a change made here goes to the active right now or is refused, serving
    whether this standby serves its users like an active instance (consoles here), and
    leader_reachable whether the leader answered the last time this instance asked.

    MK Oct 2026 (#625) - in a group that fails over automatically, for every signed-in
    user: automatic, and no_leader (changes and automation paused, consoles keep
    working), takeover {resume_in} and leader_changed {at} for ten minutes after a
    change (ha.lease_banner). The addresses in them (takeover.leader, leader_changed.to
    and .from) only for an admin the HA tab is open to. Nothing of it in a manual group
    or on an instance of its own."""
    from pegaprox.core import ha
    from pegaprox.api.ha import unconfined_admin
    out = ha.banner()
    if out.get('role') == ha.ROLE_STANDBY:
        out['live_view'] = bool(ha.live_view())
        out['forwarding'] = bool(ha.forwarding())
        out['serving'] = bool(ha.serving())
        out['leader_reachable'] = bool(ha.leader_reachable())
    try:
        # whom the addresses go to is only asked where the group is automatic
        named = ha.lease_in_force() and unconfined_admin(username, session)
        out.update(ha.lease_banner(names=named))
    except Exception as e:
        # the sign-in and the session check answer whatever the lease state says
        logging.warning(f"[HA] no lease banner: {e}")
    return out


def _federation_on():
    """Whether the federation runs here, for the sign-in and the session check. The
    dashboard asks /api/federation/linked only while it does: off, that route answers 404
    to anyone, signed in or not, so the flag tells nobody anything new.

    MK Nov 2026 (#1372)"""
    from pegaprox.core import federation
    return federation.enabled()


@bp.route('/api/auth/login', methods=['POST'])
def auth_login():
    """login endpoint - MK"""
    global users_db, login_attempts_by_ip, login_attempts_by_user

    # MK May 2026 — first-run safety gate. Before the setup wizard runs there
    # is no admin to authenticate against; refusing /login here closes the old
    # hardcoded-creds path (`pegaprox/admin` was bootstrapped automatically
    # which let any network-reachable fresh install be taken over).
    _init_state = initialization_state()
    if _init_state == INIT_UNKNOWN:
        # Not "wrong password" - the store this would authenticate against is gone.
        # Saying so is what tells the operator to look at the DB instead of at the
        # user, and it keeps the setup wizard shut while they do.
        return jsonify({
            'error': 'Cannot read the user store - check the server logs',
            'code': 'USER_STORE_UNAVAILABLE',
        }), 503
    if _init_state == INIT_UNINITIALIZED:
        return jsonify({
            'error': 'PegaProx is not initialised — run the setup wizard first',
            'code': 'NOT_INITIALIZED',
        }), 503
    if _init_state == INIT_NO_ACCOUNTS:
        # NS Oct 2026 (#991) - refused here as before, when this state still read as fresh
        return jsonify({
            'error': 'This install has no accounts - see the server log',
            'code': 'NO_ACCOUNTS',
        }), 503

    # get settings
    login_settings = get_login_settings()
    max_attempts = login_settings['max_attempts']
    lockout_time = login_settings['lockout_time']
    attempt_window = login_settings['attempt_window']
    
    # MK: Mar 2026 - centralized IP resolution, handles trusted proxies + IPv6 normalization
    client_ip = get_client_ip()
    
    current_time = time.time()
    
    # check if ip is locked
    if client_ip in login_attempts_by_ip:
        attempt_info = login_attempts_by_ip[client_ip]
        if attempt_info.get('locked_until', 0) > current_time:
            remaining = int(attempt_info['locked_until'] - current_time)
            logging.warning(f"locked ip tried to login: {client_ip}")
            # NS 2026-04-24 — uniform 401 (audit #5 applied here too). Previously
            # returned 429 with a distinctive body, which let an observer distinguish
            # IP-lockout vs. user-lockout vs. bad credentials.
            resp = jsonify({
                'error': 'Invalid credentials',
                'locked': True,
                'retry_after': remaining
            })
            resp.headers['Retry-After'] = str(remaining)
            return resp, 401
        # cleanup old attempts
        attempt_info['attempts'] = [t for t in attempt_info.get('attempts', []) 
                                    if current_time - t < attempt_window]
        for _name, _times in list((attempt_info.get('by_user') or {}).items()):
            _times[:] = [t for t in _times if current_time - t < attempt_window]
            if not _times:
                attempt_info['by_user'].pop(_name, None)
    
    data = request.get_json()
    if not data:
        return jsonify({'error': 'Invalid request body'}), 400
    
    # sanitize inputs (security stuff)
    username = sanitize_username(data.get('username', '').strip().lower(), max_length=64)
    password = data.get('password', '')[:256]  # limit to prevent DoS
    totp_code = sanitize_identifier(data.get('totp_code', ''), max_length=10)
    # NS Apr 2026 — WebAuthn proof token from a prior /api/webauthn/auth/finish
    webauthn_proof = (data.get('webauthn_proof') or '')[:256]
    
    # print(f"login: {username}")  # DEBUG - remove before commit!! - NS
    
    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400
    
    if len(username) < 2:
        return jsonify({'error': 'Username too short'}), 400
    
    # Check if username is locked out (additional protection against distributed attacks).
    # NS 2026-04-24 — security audit: uniform 401 response here prevents username
    # enumeration. Previously returned 429 "Account temporarily locked" which let an
    # attacker probe whether a username existed (locked vs unknown gave different
    # status codes). Now looks identical to "invalid credentials" to the caller;
    # Retry-After header + retry_after body key tell the UI to show a cooldown timer.
    if username in login_attempts_by_user:
        user_attempt_info = login_attempts_by_user[username]
        if user_attempt_info.get('locked_until', 0) > current_time:
            remaining = int(user_attempt_info['locked_until'] - current_time)
            logging.warning(f"Login attempt for locked user: {username} from {client_ip}, {remaining}s remaining")
            resp = jsonify({
                'error': 'Invalid credentials',
                'locked': True,          # UI hint — not status-code-leaky
                'retry_after': remaining
            })
            resp.headers['Retry-After'] = str(remaining)
            return resp, 401
        # Clean up old attempts
        user_attempt_info['attempts'] = [t for t in user_attempt_info.get('attempts', []) 
                                          if current_time - t < attempt_window]
    
    # Helper function to record failed attempt (both IP and username)
    # MK: Mar 2026 - also logs to audit trail now (was missing, security audit finding)
    def record_failed_attempt(target_username=None, also=()):
        locked = ip_locked = False

        # sec (audit): entries were removed only on a successful login from the same IP, so a
        # rotating source (an IPv6 /64 is free) grew these dicts without bound. Sweep anything
        # whose newest attempt is outside the window and whose lockout has expired.
        _cutoff = current_time - attempt_window
        for _store in (login_attempts_by_ip, login_attempts_by_user):
            for _k in [k for k, v in list(_store.items())
                       if v.get('locked_until', 0) < current_time
                       and max((v.get('attempts') or [0])) < _cutoff]:
                _store.pop(_k, None)

        # Track by IP
        if client_ip not in login_attempts_by_ip:
            login_attempts_by_ip[client_ip] = {'attempts': [], 'locked_until': 0}
        login_attempts_by_ip[client_ip]['attempts'].append(current_time)
        # MK Jan 2027 - and the account it was on: a sign-in takes its own failures back
        # from the address, not those on anybody else's (see the end of the sign-in)
        if target_username:
            login_attempts_by_ip[client_ip].setdefault('by_user', {}).setdefault(
                target_username, []).append(current_time)
        recent_ip = [t for t in login_attempts_by_ip[client_ip]['attempts']
                     if current_time - t < attempt_window]
        if len(recent_ip) >= max_attempts:
            login_attempts_by_ip[client_ip]['locked_until'] = current_time + lockout_time
            logging.warning(f"IP {client_ip} locked out after {len(recent_ip)} failed attempts")
            locked = ip_locked = True
        
        # Track by username (if provided and valid)
        # MK Dec 2026 - `also`: the other accounts a directory entry has, where it has several
        for _name in ([target_username, *also] if target_username else []):
            if _name not in login_attempts_by_user:
                login_attempts_by_user[_name] = {'attempts': [], 'locked_until': 0}
            login_attempts_by_user[_name]['attempts'].append(current_time)
            recent_user = [t for t in login_attempts_by_user[_name]['attempts'] 
                          if current_time - t < attempt_window]
            # Use slightly higher threshold for username (10 attempts) to prevent username enumeration lockout
            if len(recent_user) >= max_attempts * 2:
                login_attempts_by_user[_name]['locked_until'] = current_time + lockout_time
                logging.warning(f"User '{_name}' locked out after {len(recent_user)} failed attempts")
                locked = True
        
        # MK Jan 2027 - the counters before the audit trail: a write to the audit chain may
        # wait, and a sign-in that goes on meanwhile has to find this failure counted
        log_audit(target_username or 'unknown', 'auth.login_failed',
                  f"Failed login from {client_ip}" + (f" for user '{target_username}'" if target_username else ""))
        if ip_locked:
            log_audit(target_username or 'unknown', 'auth.ip_locked', f"IP {client_ip} locked for {lockout_time}s")
        return locked

    def locked_out(names=()):
        """The lockout answer while the address, the typed name or one of `names` is locked,
        else None. A directory sign-in can end on an account of another name.

        MK Jan 2027 - the checks above run when the request comes in, a failure is counted
        once the credentials were judged, and the sign-in waits in between: for the
        directory, for its turn in the threadpool to hash, for the home of a mirror. A burst
        sent at once got past those checks before any of it had failed, and had every guess
        judged. So this is asked again after each such wait, before what the wait returned is
        used. Nothing may yield between this and record_failed_attempt counting. Right or
        wrong credentials, the answer reads the same."""
        now = time.time()
        for _key, _store in ((client_ip, login_attempts_by_ip),
                             *((_name, login_attempts_by_user) for _name in (username, *names))):
            locked_until = _store.get(_key, {}).get('locked_until', 0)
            if locked_until > now:
                remaining = max(1, int(locked_until - now))
                logging.warning(f"Login attempt for '{username}' from {client_ip} refused: "
                                f"'{_key}' is locked, {remaining}s remaining")
                resp = jsonify({'error': 'Invalid credentials', 'locked': True, 'retry_after': remaining})
                resp.headers['Retry-After'] = str(remaining)
                return resp, 401
        return None
    
    # Reload users in case they were updated
    # NS: had a bug where user changes werent reflected until restart
    users_db = load_users()
    
    # =================================================================
    # MK: Feb 2026 - LDAP Authentication (tried before local auth)
    # Flow: LDAP enabled? → Try LDAP bind → JIT provision → session
    # If LDAP fails or disabled → fall through to local password auth
    # =================================================================
    ldap_config = get_ldap_settings()
    ldap_authenticated = False
    # MK Jan 2027 - the directory found the typed name's entry and refused its password
    ldap_refused_entry = False
    ldap_refused_names = []
    # MK Sep 2026 (#625) - set when a standby let a directory login in on the synced row
    ldap_row_untouched = False
    from pegaprox.core import ha
    
    if ldap_config['enabled']:
        ldap_result = ldap_authenticate(username, password)
        
        if ldap_result.get('success'):
            # MK Dec 2026 - the account follows from the directory entry, not from the typed
            # name. A filter on the account name or the mail address gave each spelling an
            # account of its own, and one went around the second factor, the disabled flag
            # and the lockout of the other (ldap_entry_account). From here on username is
            # the entry's account, for the standby branch and the provisioning as well.
            ldap_name, refused, holders = ldap_entry_account(ldap_result, users_db, username)
            # MK Jan 2027 - a first sign-in has no holder yet: the entry's own names then,
            # which its failures under another spelling were counted against as well
            locked = locked_out(holders or (ldap_result.get('entry_names') or [])[:5])
            if locked:
                return locked
            if refused == 'several':
                return jsonify({'error': 'This directory user has more than one PegaProx account. '
                                         'Contact an administrator.'}), 403
            if refused:
                return jsonify({'error': 'This directory user has a PegaProx account under another '
                                         'name. Sign in with that name, or contact an administrator.'}), 403
            if ldap_name != username:
                logging.info(f"[LDAP] '{username}' signs in as '{ldap_name}', the account of its directory entry")
                username = ldap_name
            ldap_result['username'] = username
            # MK Nov 2026 - the background jobs write their audit entries under a few names,
            # and an account created under one would read those entries as its own. One that
            # exists already signs in as before.
            if (ldap_config['auto_create_users'] and ldap_name not in users_db
                    and is_audit_pseudo_actor(ldap_name)):
                logging.warning(f"[LDAP] Refused to create an account named '{ldap_name}': "
                                f"the name is reserved for entries PegaProx writes itself")
                return jsonify({'error': f"The username '{ldap_name}' is reserved for entries "
                                         f"PegaProx writes itself. Contact an administrator."}), 403
            # MK Jan 2027 - the password holds but the directory did not give all the groups.
            # An account that exists keeps what is stored (ldap_build_user_row); a first
            # sign-in has nothing stored, so none is made. Answered here: further down it
            # would end in the local password check and count as a failed attempt
            if (not ldap_result.get('groups_complete', True) and ldap_config['auto_create_users']
                    and ldap_name not in users_db):
                logging.warning(f"[LDAP] '{ldap_name}' signs in for the first time and its groups "
                                f"could not be read - no account is created")
                return jsonify({'error': 'The directory did not answer the lookup of your groups. '
                                         'Try again in a moment.'}), 503
            # LW: LDAP auth succeeded - provision/update local user
            if (ldap_config['auto_create_users'] or username in users_db) and ha.is_standby():
                # MK Sep 2026 (#625) - a standby writes no users row: the next sync puts
                # the active's copy back, and a demotion the directory did here would
                # be undone with it while the session stays. So only let the sign-in
                # through when the directory says what the synced row already says.
                row = users_db.get(username)
                if isinstance(row, dict) and ldap_build_user_row(ldap_result, row) is None:
                    # another source owns the account: local auth decides, as on the active
                    logging.info(f"[LDAP] User '{username}' has local account, skipping LDAP provisioning")
                elif not _directory_agrees_with_synced_row(ldap_result, row):
                    logging.warning(f"[LDAP] '{username}' signs in on a standby with directory "
                                    f"access that differs from the synced account - refused")
                    return jsonify({
                        'error': 'Your directory access changed - sign in on the active '
                                 'instance once; it reaches this standby with the next sync.',
                        'code': 'HA_STANDBY',
                    }), 409
                else:
                    ldap_authenticated = True
                    ldap_row_untouched = True
                    logging.info(f"[LDAP] User '{username}' authenticated via LDAP from {client_ip} (standby, synced row)")
            elif ldap_config['auto_create_users'] or username in users_db:
                user = ldap_provision_user(ldap_result)
                if user is None:
                    # NS: Local account exists - fall through to local auth
                    logging.info(f"[LDAP] User '{username}' has local account, skipping LDAP provisioning")
                else:
                    users_db = load_users()  # Reload after provisioning
                    ldap_authenticated = True
                    logging.info(f"[LDAP] User '{username}' authenticated via LDAP from {client_ip}")
            else:
                logging.warning(f"[LDAP] User '{username}' found in LDAP but auto-create is disabled")
                return jsonify({'error': 'User not authorized in PegaProx. Contact admin.'}), 401
        elif ldap_result.get('error') == 'User not found in LDAP':
            # NS: User not in LDAP - fall through to local auth
            logging.debug(f"[LDAP] User '{username}' not in LDAP, trying local auth")
        elif 'Invalid LDAP credentials' in ldap_result.get('error', ''):
            # MK Dec 2026 - the wrong password is on the account of the entry the bind was
            # tried on, however the name was spelled, and a locked one answers as locked
            _, _, holders = ldap_entry_account(ldap_result, users_db, username)
            locked = locked_out(holders)
            if locked:
                return locked
            if holders:
                _typed = '' if holders == [username] else f" (typed as '{username}')"
                logging.warning(f"[LDAP] Failed login for LDAP user '{', '.join(holders)}'{_typed} from {client_ip}")
                locked = record_failed_attempt(holders[0], also=holders[1:])
                if locked:
                    resp = jsonify({'error': 'Invalid credentials', 'locked': True, 'retry_after': lockout_time})
                    resp.headers['Retry-After'] = str(lockout_time)
                    return resp, 401
                return jsonify({'error': 'Invalid credentials'}), 401
            # MK Jan 2027 - no account holds the entry yet, a person who never signed in: the
            # failure counts against the name as typed (and the entry's own names) all the
            # same, in the unknown-user branch below with its dummy hash, or the lockout never
            # started for them. A blank password is refused before the directory is asked
            # and names no entry
            if ldap_result.get('user_dn'):
                ldap_refused_entry = True
                ldap_refused_names = [n for n in (ldap_result.get('entry_names') or [])[:5] if n != username]
                locked = locked_out(ldap_refused_names)
                if locked:
                    return locked
            # User found in LDAP but wrong password - check if also local user
            if username in users_db and users_db[username].get('auth_source') == 'ldap':
                # Pure LDAP user - don't fall through to local auth
                logging.warning(f"[LDAP] Failed login for LDAP user '{username}' from {client_ip}")
                locked = record_failed_attempt(username)
                if locked:
                    # NS: uniform 401 — retry timing via header, not status code (audit #5)
                    resp = jsonify({'error': 'Invalid credentials', 'locked': True, 'retry_after': lockout_time})
                    resp.headers['Retry-After'] = str(lockout_time)
                    return resp, 401
                return jsonify({'error': 'Invalid credentials'}), 401
            # Else: user exists locally too, fall through to local auth
        else:
            # LDAP server error - log but fall through to local auth
            ldap_err = ldap_result.get('error', '')
            logging.warning(f"[LDAP] Server error during auth: {ldap_err}")
            # NS: Mar 2026 - TLS errors should be surfaced for LDAP-only users (#108)
            # but still fall through for local users so they aren't locked out
            if 'TLS' in ldap_err or 'certificate' in ldap_err.lower():
                if username in users_db and users_db[username].get('auth_source') == 'ldap':
                    return jsonify({'error': ldap_err}), 401
    
    # =================================================================
    # Local Authentication (skipped if LDAP already authenticated)
    # =================================================================
    if not ldap_authenticated:
        # check user exists
        if username not in users_db:
            # NS 2026-04-24 — equalize login timing. Without this the unknown-user branch
            # returns in <1ms while verify_password() takes ~100ms, which is a free
            # username-enumeration oracle via response-time measurement.
            dummy_verify_password(password)
            locked = locked_out(ldap_refused_names)
            if locked:
                return locked
            logging.warning(f"Login attempt for unknown user: {username} from {client_ip}")
            # Don't track by username for unknown users - one the directory found is not unknown
            locked = record_failed_attempt(username if ldap_refused_entry else None, also=ldap_refused_names)
            if locked:
                # NS: uniform 401 — retry via header (audit #5, username enum prevention)
                resp = jsonify({'error': 'Invalid credentials', 'locked': True, 'retry_after': lockout_time})
                resp.headers['Retry-After'] = str(lockout_time)
                return resp, 401
            return jsonify({'error': 'Invalid credentials'}), 401

        user = users_db[username]

        # check user is enabled - a mirror of a federation member counts as disabled while
        # the federation is off here: nothing syncs it, and no mirror guard runs
        if not user.get('enabled', True) or mirror_switched_off(user):
            # burn the same ~100ms even on disabled accounts so existence isn't leaked
            dummy_verify_password(password)
            logging.warning(f"Login attempt for disabled user: {username} from {client_ip}")
            return jsonify({'error': 'Invalid credentials'}), 401

        # NS: LDAP-only users cannot login with local password
        if user.get('auth_source') == 'ldap' and not user.get('password_hash'):
            dummy_verify_password(password)
            logging.warning(f"LDAP user '{username}' tried local login but has no local password")
            return jsonify({'error': 'Please use LDAP credentials to sign in'}), 401
        
        # Verify password
        password_ok = verify_password(password, user['password_salt'], user['password_hash'])
        locked = locked_out()
        if locked:
            return locked
        if not password_ok:
            logging.warning(f"Failed login attempt for user: {username} from {client_ip}")
            locked = record_failed_attempt(username)
            if locked:
                # uniform 401 — same body as IP-lockout + unknown-user paths (audit #5)
                resp = jsonify({
                    'error': 'Invalid credentials',
                    'locked': True,
                    'retry_after': lockout_time
                })
                resp.headers['Retry-After'] = str(lockout_time)
                return resp, 401
            return jsonify({'error': 'Invalid credentials'}), 401
    else:
        user = users_db[username]
        
        # check user is enabled (even LDAP users can be disabled locally)
        if not user.get('enabled', True):
            logging.warning(f"LDAP user '{username}' is disabled locally")
            return jsonify({'error': 'Invalid credentials'}), 401
    
    # MK Nov 2026 - a mirror of another federation member whose home asks for a new
    # password: the change is the home's to take (this instance refuses it), so the account
    # is sent there instead of into a change it cannot make. A mirror only gets this far
    # with the federation on.
    if user.get('fed_home') and user.get('force_password_change'):
        return jsonify({'code': 'FED_PASSWORD_HOME', 'home': user['fed_home'],
                        'error': 'This account has to change its password at its home '
                                 'instance first'}), 409

    # NS Apr 2026 — 2FA: TOTP and/or WebAuthn. If a user has EITHER registered,
    # they must pass ONE of them. WebAuthn short-circuits TOTP when a fresh
    # proof token is supplied.
    has_totp = bool(user.get('totp_enabled') and user.get('totp_secret'))
    has_webauthn = False
    try:
        _db_probe = get_db()
        _cnt_row = _db_probe.query_one(
            'SELECT COUNT(*) AS n FROM webauthn_credentials WHERE username = ?', (username,)
        )
        has_webauthn = bool(_cnt_row and _cnt_row['n'] > 0)
    except Exception as e:
        # MK Sep 2026 - this used to swallow the error into "no key enrolled". For an
        # account whose ONLY second factor is a security key that silently dropped the
        # second factor and let the password alone through. We cannot tell whether a key
        # is required, so we refuse rather than guess downwards.
        logging.error(f"[LOGIN] cannot read WebAuthn enrolment for '{username}': {e}")
        return jsonify({
            'error': 'Cannot verify second-factor enrolment - check the server logs',
            'code': 'MFA_STATE_UNAVAILABLE',
        }), 503

    # MK Nov 2026 - linked mode: the home of a mirror checks the sign-in as well, its second
    # factor included, and vouches for it to the other sites (core/federation_signin.py).
    # A home that does not answer, or an account that signs in at its home only: the
    # sign-in goes on as before, for this site alone
    fed_signin = None
    # MK Nov 2026 - only a passkey the account has leaves the home out (it proves itself to
    # this site, below); any proof field sent for an account without one did so as well
    if user.get('fed_home') and not ldap_authenticated and not (webauthn_proof and has_webauthn):
        from pegaprox.core import federation as _fed_core, federation_signin
        if _fed_core.enabled():
            fed_signin = federation_signin.at_home(username, password, totp_code or None, user)
            locked = locked_out()
            if locked:
                return locked
    if fed_signin:
        if fed_signin['state'] == 'denied':
            record_failed_attempt(username)
            return jsonify(fed_signin['body']), 401
        if fed_signin['state'] == 'busy':
            return jsonify(fed_signin['body']), 429
        if fed_signin['state'] == 'password_home':
            return jsonify(fed_signin['body']), 409
        if fed_signin['state'] == 'requires_2fa':
            return jsonify({'requires_2fa': True, 'message': '2FA required',
                            'methods': ['totp'] + (['webauthn'] if has_webauthn else [])}), 200
    home_checked_2fa = bool(fed_signin and fed_signin['state'] == 'ok'
                            and fed_signin['second_factor'])

    # Federation: a mirror's TOTP secret never travels (it is sealed at its home), only
    # totp_enabled does. Without a passkey such an account signs in at its home; falling
    # back to the password alone would drop the second factor. With one, the passkey is
    # the second factor here and has_totp stays False.
    if (user.get('fed_home') and user.get('totp_enabled') and not user.get('totp_secret')
            and not home_checked_2fa):
        if not has_webauthn:
            return jsonify({'code': 'FED_2FA_HOME', 'home': user['fed_home'],
                            'error': "This account's second factor lives at its home "
                                     'instance of the federation - sign in there'}), 409

    if (has_totp or has_webauthn) and not home_checked_2fa:
        # a directory sign-in wrote its account since the bind, and that may have waited
        locked = locked_out()
        if locked:
            return locked
        # Path A: caller submitted a WebAuthn proof (from /api/webauthn/auth/finish)
        if webauthn_proof and has_webauthn:
            from pegaprox.api.webauthn import consume_webauthn_proof
            if not consume_webauthn_proof(username, webauthn_proof):
                logging.warning(f"Invalid WebAuthn proof for user: {username} from {client_ip}")
                locked = record_failed_attempt(username)
                if locked:
                    resp = jsonify({
                        'error': 'Invalid credentials',
                        'locked': True,
                        'retry_after': lockout_time
                    })
                    resp.headers['Retry-After'] = str(lockout_time)
                    return resp, 401
                return jsonify({'error': 'Invalid hardware-key proof'}), 401
            # proof OK — skip TOTP entirely
        # Path B: caller submitted a TOTP code
        elif totp_code and has_totp:
            if TOTP_AVAILABLE:
                totp = pyotp.TOTP(user['totp_secret'])
                # sec (audit): RFC 6238 5.2 — a code must be accepted once. valid_window=1
                # gives a ~90s window in which an intercepted code was replayable.
                replayed = _totp_replayed(username, totp_code)
                # MK Jan 2027 - on a standby that asked the leader, and waited for its answer:
                # the rest of a burst came in meanwhile, all of it past the check above
                locked = locked_out()
                if locked:
                    return locked
                if replayed:
                    logging.warning(f"Replayed 2FA code for user: {username} from {client_ip}")
                    record_failed_attempt(username)
                    return jsonify({'error': 'Invalid 2FA code'}), 401
                if not totp.verify(totp_code, valid_window=1):
                    logging.warning(f"Invalid 2FA code for user: {username} from {client_ip}")
                    locked = record_failed_attempt(username)
                    if locked:
                        resp = jsonify({
                            'error': 'Invalid credentials',
                            'locked': True,
                            'retry_after': lockout_time
                        })
                        resp.headers['Retry-After'] = str(lockout_time)
                        return resp, 401
                    return jsonify({'error': 'Invalid 2FA code'}), 401
            else:
                return jsonify({'error': '2FA is enabled but pyotp is not installed on server'}), 500
        # Path C: nothing provided yet — tell the UI what's possible
        else:
            methods = []
            if has_totp: methods.append('totp')
            if has_webauthn: methods.append('webauthn')
            return jsonify({
                'requires_2fa': True,
                'message': '2FA required',
                'methods': methods,
            }), 200
    
    # Clear failed attempts on successful login (both IP and username)
    # MK Jan 2027 - of the address's failures only this account's own: the record adds up the
    # failures on every account tried from here, and a sign-in vouches for one. Dropped whole,
    # anybody with an account signed in between guesses on other people's and never reached
    # the limit. The record, its lock with it, goes once nothing is left in it
    ip_attempt_info = login_attempts_by_ip.get(client_ip)
    if ip_attempt_info:
        ip_attempts = ip_attempt_info.get('attempts', [])
        for t in (ip_attempt_info.get('by_user') or {}).pop(username, ()):
            if t in ip_attempts:
                ip_attempts.remove(t)
        if not ip_attempts:
            login_attempts_by_ip.pop(client_ip, None)
    if username in login_attempts_by_user:
        del login_attempts_by_user[username]
    
    # NS: Auto-migrate password to Argon2id if using old PBKDF2 format - Jan 2026
    # Only rehash for locally-authenticated users - LDAP passwords must NEVER be stored locally
    # #625: not on a standby. Its users table is the active's copy; a rehash here comes
    # back as a changed hash with the next sync, and that ends the user's sessions.
    # The active migrates the hash at the user's next login there.
    # The same holds for a mirror of another federation member: the home migrates the
    # hash, and the next sync brings it here.
    rehashed = None
    if (not ldap_authenticated and not ha.is_standby() and not user.get('fed_home')
            and needs_password_rehash(user.get('password_salt', ''), user.get('password_hash', ''))):
        try:
            rehashed = hash_password(password)
        except Exception as e:
            logging.warning(f"Failed to migrate password for {username}: {e}")

    # MK Jan 2027 - `user` was read before the password check, the directory bind, the second
    # factor and the home of a mirror were waited for, and other requests ran meanwhile. The
    # session, the new hash and last_login go onto the account as it is now: one deleted or
    # disabled meanwhile signs in to nothing, nor does a password reset after the check (the
    # hash checked is not the one stored any more)
    checked_hash = user.get('password_hash', '')
    user = load_single_user(username)
    if (user is None or mirror_switched_off(user)
            or (not ldap_authenticated and user.get('password_hash', '') != checked_hash)):
        logging.warning(f"Login for '{username}' from {client_ip}: the account changed while it signed in")
        return jsonify({'error': 'Invalid credentials'}), 401
    if rehashed:
        user['password_salt'], user['password_hash'] = rehashed
        save_single_user(username, user)
        logging.info(f"Migrated password for user '{username}' to Argon2id (Military Grade)")

    # Update last login - not on a standby, where no login writes the synced row
    if not ldap_row_untouched and not ha.is_standby():
        user['last_login'] = datetime.now().isoformat()
        save_single_user(username, user)

    # Create session
    remember = data.get('remember', False)
    session_id = create_session(username, user['role'], remember=bool(remember))
    if fed_signin and fed_signin['state'] == 'ok':
        federation_signin.keep(session_id, fed_signin)
    
    logging.info(f"User '{username}' logged in successfully")
    log_audit(username, 'user.login', f"User logged in" + (" (with 2FA)" if user.get('totp_enabled') else ""))

    # NS: Mar 2026 - removed auto-allow CORS origin on login (security audit)
    # Was allowing any authenticated origin permanently. Use PEGAPROX_ALLOWED_ORIGINS env var instead.

    # NS: Get default theme for response
    settings = load_server_settings()
    default_theme = settings.get('default_theme', 'proxmoxDark')
    
    # NS: Feb 2026 - Check if user needs to set up 2FA (force_2fa setting)
    # NS Oct 2026 (#1076) - the same decision validate_session holds the session to
    _mfa = mfa_enrolment_state(user, settings, username)
    requires_2fa_setup = _mfa == MFA_DUE
    if _mfa == MFA_SKIPPED_ON_STANDBY:
        # MK Sep 2026 (#625) - enrolment is a write, and a standby that cannot hand
        # it to the active (the active is gone, or forwarding is off) refuses it;
        # the setup screen has no way past it. For an admin that is the way to
        # the promote button during a failover, so let them in and say so in the
        # audit trail. While the standby forwards, enrolment goes to the active
        # like any other change, and nobody skips it.
        log_audit(username, 'ha.standby_2fa_skipped',
                  'Forced 2FA enrolment skipped on a standby for an admin without TOTP')
    
    # NS: Debug log for theme sync issues
    user_theme = user.get('theme', '') or default_theme
    logging.info(f"[LOGIN] User {username} theme from DB: '{user.get('theme', '')}', using: '{user_theme}'")
    
    # MK Sep 2026 - imported here, not at the top: one blueprint should not load another
    from pegaprox.utils.auth import active_sessions
    from pegaprox.api.auto_install import autoinstall_access
    autoinstall = autoinstall_access(username, active_sessions.get(session_id) or {})

    response = jsonify({
        'success': True,
        'user': {
            'username': username,
            'role': user['role'],
            'display_name': user.get('display_name', username),
            'email': user.get('email', ''),
            'avatar_url': user.get('avatar_url', ''),
            'auth_source': user.get('auth_source', 'local'),  # NS: For LDAP/Entra/OIDC badge
            'permissions': get_user_permissions(user),  # LW: Frontend can hide/show buttons
            'tenant_id': user.get('tenant_id', DEFAULT_TENANT_ID),
            'totp_enabled': user.get('totp_enabled', False),
            'theme': user_theme,  # NS: Use default if empty
            'language': user.get('language', ''),
            'ui_layout': user.get('ui_layout', 'modern'),
            'taskbar_auto_expand': user.get('taskbar_auto_expand', True),  # NS: Feb 2026
            'sidebar_show_vmid': user.get('sidebar_show_vmid', False),  # NS Jul 2026 — corporate sidebar VMIDs
            'layout_chosen': user.get('layout_chosen', False),
            # MK Oct 2026 - what the server holds the account to: an admin a group mapping
            # promoted keeps the main UI (rbac.portal_only_holds)
            'portal_only': portal_only_holds(user),
            'autoinstall_access': autoinstall,  # 'manage' | 'view' | '', same rule as the routes
        },
        'session_id': session_id,
        'portal_only': portal_only_holds(user),
        'default_theme': default_theme,  # NS: Include for frontend fallback
        'reverse_proxy_enabled': effective_reverse_proxy(settings),
        'air_gap_mode': settings.get('air_gap_mode', False),
        'requires_2fa_setup': requires_2fa_setup,  # NS: Feb 2026 - Force 2FA
        # NS: Security warning if using default password
        'security_warning': 'DEFAULT_PASSWORD' if (user['role'] == ROLE_ADMIN and password == 'admin') else None,
        'requires_password_change': bool(user.get('force_password_change')),
        'ha': _ha_banner(username, active_sessions.get(session_id)),  # MK Sep 2026 (#625) - role, and on a standby where it follows
        'federation_enabled': _federation_on(),
    })
    
    # Set session cookie with security flags
    # NS: Secure flag only when using HTTPS (important for production!)
    from pegaprox.utils.audit import _is_trusted_proxy
    is_secure = request.is_secure or (_is_trusted_proxy(request.remote_addr) and request.headers.get('X-Forwarded-Proto') == 'https')
    response.set_cookie(
        'session_id', 
        session_id, 
        httponly=True,       # JS cant access this cookie
        samesite='Strict',   # CSRF protection
        secure=is_secure,    # only send over HTTPS
        max_age=get_session_timeout()
    )
    
    return response

# NS Apr 2026 — session self-service. Admins could see all sessions via the users API
# already, but regular users had no way to find "where am I still logged in" or revoke
# a lost browser. These two endpoints scope strictly to the caller's own username.

def _revocation_token_for(sess):
    """Stable per-session opaque token used in /api/user/sessions and DELETE.
    Generated lazily and stored on the session itself so subsequent listings
    return the same token. MK May 2026 (audit fix M-5) — replaces returning
    the full session id as 'full_id', which let JS read otherwise-HttpOnly
    credentials and would have been a privilege-escalation vector via XSS."""
    import secrets
    if not sess.get('revocation_token'):
        sess['revocation_token'] = secrets.token_urlsafe(24)
    return sess['revocation_token']


@bp.route('/api/user/sessions', methods=['GET'])
def list_own_sessions():
    """Return the caller's active sessions, newest first."""
    session_id = request.headers.get('X-Session-ID') or request.cookies.get('session_id')
    current = validate_session(session_id)
    if not current:
        return jsonify({'error': 'not authenticated', 'code': 'AUTH_REQUIRED'}), 401
    from pegaprox.utils.auth import active_sessions, sessions_lock
    username = current['user']
    out = []
    with sessions_lock:
        for sid, sess in active_sessions.items():
            # a relayed request's session lives for that request alone
            if sess.get('user') != username or sess.get('fed_relay'):
                continue
            out.append({
                # show a short prefix for display only — full sid never leaves
                # the cookie. revoke_token is the opaque handle the UI passes
                # back to DELETE /api/user/sessions/<token>.
                'id': sid[:8] + '…',
                'revoke_token': _revocation_token_for(sess),
                'ip': sess.get('ip'),
                'user_agent': sess.get('user_agent'),
                'created_at': sess.get('created_at'),
                'last_activity': sess.get('last_activity'),
                'remember': bool(sess.get('remember')),
                'is_current': sid == session_id,
            })
    out.sort(key=lambda s: s.get('last_activity') or 0, reverse=True)
    return jsonify({'sessions': out, 'total': len(out)})


@bp.route('/api/user/sessions/<token>', methods=['DELETE'])
def revoke_own_session(token):
    """Revoke a session by its opaque revocation token.
    MK May 2026 — was previously by-full-sid; now by token (M-5 fix)."""
    session_id = request.headers.get('X-Session-ID') or request.cookies.get('session_id')
    current = validate_session(session_id)
    if not current:
        return jsonify({'error': 'not authenticated', 'code': 'AUTH_REQUIRED'}), 401
    from pegaprox.utils.auth import active_sessions, sessions_lock
    import hmac as _hmac
    username = current['user']

    target_sid = None
    with sessions_lock:
        for sid, sess in active_sessions.items():
            tok = sess.get('revocation_token') or ''
            if tok and _hmac.compare_digest(tok, token) and sess.get('user') == username:
                target_sid = sid
                break
    if not target_sid:
        return jsonify({'error': 'session not found'}), 404
    invalidate_session(target_sid)
    try:
        log_audit(username, 'user.session_revoke', f"revoked session {target_sid[:8]}…")
    except Exception:
        pass
    is_self = target_sid == session_id
    resp = jsonify({'success': True, 'revoked': target_sid[:8] + '…', 'self_logout': is_self})
    if is_self:
        resp.delete_cookie('session_id')
    return resp


@bp.route('/api/auth/logout', methods=['POST'])
def auth_logout():
    """Logout user and invalidate session"""
    session_id = request.headers.get('X-Session-ID') or request.cookies.get('session_id')
    
    if session_id:
        session = validate_session(session_id)
        if session:
            logging.info(f"User '{session['user']}' logged out")
            log_audit(session['user'], 'user.logout', f"User logged out")
        # sec (audit): logout dropped the session but left a live SSE token (and its already-open
        # stream) behind for up to its full 10-minute TTL.
        try:
            from pegaprox.utils.realtime import invalidate_user_sse_tokens, invalidate_user_ws_tokens
            invalidate_user_sse_tokens(session['user'])
            invalidate_user_ws_tokens(session['user'])
        except Exception:
            pass
        invalidate_session(session_id)
    
    response = jsonify({'success': True})
    response.delete_cookie('session_id')
    return response

@bp.route('/api/health', methods=['GET'])
def health_check():
    """Unauthenticated health endpoint for Docker/LB probes"""
    return jsonify({'status': 'ok', 'version': PEGAPROX_VERSION})


@bp.route('/api/auth/check', methods=['GET'])
def auth_check():
    """Check if current session is valid"""
    from pegaprox.core import ha
    session_id = request.headers.get('X-Session-ID') or request.cookies.get('session_id')

    session = validate_session(session_id)
    if not session:
        # NS: Feb 2026 - Include LDAP/OIDC status so login page can show indicators
        settings = load_server_settings()
        ldap_enabled = settings.get('ldap_enabled', False)
        oidc_enabled = settings.get('oidc_enabled', False)
        oidc_button_text = settings.get('oidc_button_text', 'Sign in with Microsoft')
        login_background = settings.get('login_background', '')
        # MK May 2026 — first-run signal so the React shell can show the setup
        # wizard instead of the login form on an uninitialised install.
        return jsonify({
            'authenticated': False,
            'initialized': is_initialized(),
            'ldap_enabled': ldap_enabled,
            'oidc_enabled': oidc_enabled,
            'oidc_button_text': oidc_button_text,
            'login_background': login_background,
            # the role only; where a standby follows is for signed-in users (#625)
            'ha_role': ha.role(),
        }), 401
    
    # Get user info - always fresh from database
    users_db = load_users()
    user = users_db.get(session['user'], {})
    
    # NS: Feb 2026 - If user was disabled while session is active, force logout
    if not user or not user.get('enabled', True) or mirror_switched_off(user):
        logging.info(f"[AUTH_CHECK] User '{session['user']}' is disabled or deleted, invalidating session")
        invalidate_session(session_id)
        return jsonify({'authenticated': False, 'reason': 'account_disabled'}), 401
    
    logging.debug(f"auth_check for {session['user']}: ui_layout = {user.get('ui_layout')}")
    
    # LW: Check password expiry status - Dec 2025
    password_expiry = None
    settings = load_server_settings()
    
    # Check if user should be subject to password expiry
    # MK: admins are exempt by default, but can opt-in via settings
    # NS: LDAP/OIDC users are ALWAYS exempt - they don't have local passwords
    is_admin = session['role'] == ROLE_ADMIN
    is_external_auth = user.get('auth_source', 'local') in ('ldap', 'oidc', 'entra')
    include_admins = settings.get('password_expiry_include_admins', False)
    # MK Nov 2026 - a mirror of a federation member is held to its home's policy: its
    # password_changed_at does not travel, and the change it would be sent to is refused here
    should_check_expiry = (settings.get('password_expiry_enabled') and not is_external_auth
                           and not user.get('fed_home') and (not is_admin or include_admins))
    
    if should_check_expiry:
        expiry_days = settings.get('password_expiry_days', 90)
        warning_days = settings.get('password_expiry_warning_days', 14)
        
        changed_at = user.get('password_changed_at')
        if changed_at:
            try:
                changed_date = datetime.fromisoformat(changed_at.replace('Z', '+00:00'))
                # a stamp with an offset (the database's own are UTC) goes to local
                # time first; a naive one is local already
                if changed_date.tzinfo:
                    changed_date = changed_date.astimezone().replace(tzinfo=None)
                days_since = (datetime.now() - changed_date).days
                days_until_expiry = expiry_days - days_since
                
                password_expiry = {
                    'enabled': True,
                    'days_until_expiry': days_until_expiry,
                    'expired': days_until_expiry <= 0,
                    'warning': days_until_expiry <= warning_days and days_until_expiry > 0,
                    'expiry_days': expiry_days
                }
            except:
                pass  # couldn't parse date, skip
        else:
            # no password_changed_at means old user, treat as expired
            password_expiry = {
                'enabled': True,
                'days_until_expiry': 0,
                'expired': True,
                'warning': False,
                'expiry_days': expiry_days
            }
    
    # Get default theme from settings
    default_theme = settings.get('default_theme', 'proxmoxDark')
    
    # NS: Debug log for theme sync issues
    user_theme = user.get('theme', '') or default_theme
    logging.debug(f"[AUTH_CHECK] User {session['user']} theme from DB: '{user.get('theme', '')}', using: '{user_theme}'")
    
    # NS: always check DB for latest role, session might be stale if admin changed it
    # This ensures role changes by admin take effect immediately
    fresh_role = user.get('role', session['role'])
    if fresh_role != session['role']:
        # MK: Update session to match DB (avoids stale role in session)
        old_role = session['role']
        session['role'] = fresh_role
        logging.info(f"[AUTH_CHECK] Updated stale session role for {session['user']}: {old_role} → {fresh_role}")
    
    # NS: Get effective permissions for UI visibility
    user_permissions = get_user_permissions(user)
    
    # NS: Feb 2026 - Check if user needs to set up 2FA (force_2fa setting)
    # skip OIDC/Entra users (they use their IdP's MFA), optionally admins, and #625 admins
    # on a standby that cannot enrol them (see auth_login)
    requires_2fa_setup = mfa_enrolment_state(user, settings, session['user']) == MFA_DUE
    
    from pegaprox.api.auto_install import autoinstall_access
    return jsonify({
        'authenticated': True,
        'session_id': session_id,
        'user': {
            'username': session['user'],
            'role': fresh_role,
            'display_name': user.get('display_name', session['user']),
            'email': user.get('email', ''),
            'avatar_url': user.get('avatar_url', ''),
            'auth_source': user.get('auth_source', 'local'),  # NS: For LDAP/Entra/OIDC badge
            'tenant_id': user.get('tenant_id', DEFAULT_TENANT_ID),  # MK: For multi-tenant UI
            'permissions': user_permissions,  # LW: So frontend knows what buttons to show
            'theme': user_theme,
            'language': user.get('language', ''),
            'ui_layout': user.get('ui_layout', 'modern'),
            'taskbar_auto_expand': user.get('taskbar_auto_expand', True),  # NS: Feb 2026
            'sidebar_show_vmid': user.get('sidebar_show_vmid', False),  # NS Jul 2026 — corporate sidebar VMIDs
            'totp_enabled': user.get('totp_enabled', False),
            'layout_chosen': user.get('layout_chosen', False),
            'portal_only': portal_only_holds(user),
            'autoinstall_access': autoinstall_access(session['user'], session),
        },
        'password_expiry': password_expiry,
        'requires_2fa_setup': requires_2fa_setup,
        'reverse_proxy_enabled': effective_reverse_proxy(settings),
        'air_gap_mode': settings.get('air_gap_mode', False),
        'default_theme': default_theme,
        'ha': _ha_banner(session['user'], session),
        'federation_enabled': _federation_on(),
    })


@bp.route('/api/auth/validate', methods=['GET'])
def auth_validate():
    """Simple session validation for WebSocket auth (shell, VNC)
    
    MK: Shell/VNC WebSocket needs a simple endpoint to validate session
    Returns 200 if valid, 401 if not
    """
    # Check both cookie (sent via requests.get with cookies=) and header
    session_id = request.cookies.get('session') or request.cookies.get('session_id') or request.headers.get('X-Session-ID')
    
    if not session_id:
        return jsonify({'valid': False, 'error': 'No session'}), 401
    
    session = validate_session(session_id)
    if not session:
        return jsonify({'valid': False, 'error': 'Invalid session'}), 401

    # NS Aug 2026 (audit) — validate_session only proves the session is fresh; require_auth does the
    # account-state gate, but this decorator-less WS-auth endpoint bypasses it. Recheck 'enabled' so
    # a just-disabled operator can't keep authenticating the shell/VNC WebSocket. Use the indexed
    # get_user() (not whole-table load_users(), which can degrade to {} under gevent/WAL contention
    # and falsely 401 a live user).
    try:
        _u = get_db().get_user(session['user'])
    except Exception:
        _u = load_users().get(session['user'])
    # tolerant of a transient lookup miss (only reject a record that EXISTS and is disabled) — a
    # deleted/disabled account already had its sessions invalidated, so a None here is a transient
    # read, not a live disabled user, and must not false-401 a valid console handshake.
    if _u is not None and (not _u.get('enabled', True) or mirror_switched_off(_u)):
        return jsonify({'valid': False, 'error': 'Account disabled'}), 401

    from pegaprox.core import ha
    return jsonify({
        'valid': True,
        'user': session['user'],
        'role': session['role'],
        # #625 - the SSH server pins no new host key on a standby (see ssh_security)
        'known_hosts_only': ha.is_standby(),
    })


@bp.route('/api/auth/verify-password', methods=['POST'])
@require_auth()
def verify_password_api():
    """Verify current user's password — for re-auth before sensitive ops (#256)"""
    # MK: security audit — rate limit to prevent brute-force after session compromise
    from pegaprox.utils.audit import get_client_ip
    client_ip = get_client_ip()
    vp_key = f'verify_pw_{client_ip}'
    if vp_key in login_attempts_by_ip:
        attempts = login_attempts_by_ip[vp_key].get('attempts', [])
        recent = [t for t in attempts if time.time() - t < 300]
        if len(recent) >= 5:
            return jsonify({'error': 'Too many attempts. Try again in 5 minutes.'}), 429
        login_attempts_by_ip[vp_key] = {'attempts': recent + [time.time()]}
    else:
        login_attempts_by_ip[vp_key] = {'attempts': [time.time()]}

    data = request.get_json() or {}
    password = data.get('password', '')

    username = request.session['user']
    users = load_users()
    user = users.get(username, {})

    auth_source = user.get('auth_source', 'local')
    # MK Jun 2026 (#587): OIDC/Entra admins have no local password — they re-auth via the
    # ladder below (WebAuthn / TOTP / session fallback). The old unconditional
    # "Password required" 400 fired before we even knew the auth source, so the
    # Re-Configure Cluster flow just hung for SSO admins. Only require it for local/ldap.
    if not password and auth_source in ('local', 'ldap'):
        return jsonify({'error': 'Password required'}), 400

    # MK Jan 2027 - the window above is per address, and a token tests its owner's password
    # here from as many addresses as it is sent from. The account's tries count in the budget
    # of the other password prompts too (utils.auth.reauth_attempts), before the comparison
    from pegaprox.utils.auth import reauth_attempts
    if auth_source in ('local', 'ldap') and not reauth_attempts.allow(username):
        return jsonify({'error': 'Too many attempts. Try again in 5 minutes.'}), 429

    if auth_source == 'local':
        if not user.get('password_hash') or not verify_password(password, user.get('password_salt', ''), user['password_hash']):
            return jsonify({'error': 'Invalid password'}), 401
        reauth_attempts.reset(username)
    elif auth_source == 'ldap':
        from pegaprox.utils.ldap import ldap_authenticate
        result = ldap_authenticate(username, password)
        if not result.get('success'):  # only a sign-in the directory confirmed, not "no error"
            return jsonify({'error': 'Invalid password'}), 401
        reauth_attempts.reset(username)
    elif auth_source in ('oidc', 'entra'):
        # NS May 2026: stolen-cookie replay risk — the original "session valid → accept"
        # made re-auth a no-op for OIDC users. attacker with the cookie passes the gate
        # for sensitive ops (delete cluster, rotate creds, etc).
        # NS May 2026 (v0.9.9.1 follow-up) — TOTP step-up was wrong as a hard
        # requirement: PegaProx blocks OIDC users from enrolling TOTP at /2fa/setup
        # ("2FA is managed by your OIDC provider"), so a strict TOTP gate locks
        # OIDC admins out of re-auth-gated ops entirely. Correct ladder:
        #   1. WebAuthn proof (works regardless of auth_source — independent enrolment)
        #   2. TOTP if the user happens to have one (e.g. ex-local user converted to OIDC)
        #   3. Fall back to session-validity acceptance + warning log so the
        #      admin can see the soft state in the audit trail.
        # Properly fixing #3 requires an OIDC `prompt=login` redirect flow which
        # is a bigger piece of work — tracked separately.
        if user.get('role') != 'admin':
            return jsonify({'error': 'Admin access required'}), 403

        # Path A: WebAuthn proof token (preferred for OIDC users)
        webauthn_proof = (data.get('webauthn_proof') or '')[:256]
        try:
            db = get_db()
            wa_row = db.query('SELECT COUNT(*) AS n FROM webauthn_credentials WHERE username = ?', (username,))
            has_webauthn = bool(wa_row and wa_row[0]['n'] > 0)
        except Exception as e:
            # Same trap as the login path: swallowing this into False drops the whole
            # WebAuthn rung of the ladder below, and the session fallback then waves the
            # caller straight through. That turns a database hiccup into a re-auth bypass
            # for exactly the admins who secured themselves with a key. Refuse instead.
            logging.error(f"[AUTH] OIDC re-auth cannot read WebAuthn enrolment for '{username}': {e}")
            return jsonify({
                'error': 'Cannot verify second-factor enrolment - check the server logs',
                'code': 'MFA_STATE_UNAVAILABLE',
            }), 503

        if has_webauthn:
            if not webauthn_proof:
                return jsonify({
                    'error': 'WebAuthn verification required for re-authentication',
                    'requires_webauthn': True,
                }), 401
            from pegaprox.api.webauthn import consume_webauthn_proof
            if not consume_webauthn_proof(username, webauthn_proof):
                logging.warning(f"[AUTH] OIDC re-auth bad WebAuthn proof for admin '{username}'")
                return jsonify({'error': 'Invalid WebAuthn proof'}), 401
            logging.info(f"[AUTH] OIDC re-auth via WebAuthn for admin '{username}'")

        # Path B: TOTP if available (ex-local users still carry a totp_secret)
        elif user.get('totp_secret'):
            totp_code = (data.get('totp_code') or '').strip()
            if not totp_code:
                return jsonify({
                    'error': 'TOTP code required for re-authentication',
                    'requires_totp': True,
                }), 401
            try:
                import pyotp
                if not pyotp.TOTP(user['totp_secret']).verify(totp_code, valid_window=1):
                    logging.warning(f"[AUTH] OIDC re-auth bad TOTP for admin '{username}'")
                    return jsonify({'error': 'Invalid TOTP code'}), 401
            except Exception as e:
                logging.error(f"[AUTH] TOTP verify error for '{username}': {e}")
                return jsonify({'error': 'TOTP verification failed'}), 500
            logging.info(f"[AUTH] OIDC re-auth via TOTP for admin '{username}'")

        # Path C: nothing local enrolled — accept on session validity, but log it
        # loudly. OIDC admins who care about replay-resistance should register a
        # WebAuthn credential (Settings → Account → Security keys).
        else:
            logging.warning(
                f"[AUTH] OIDC re-auth on session-validity only for admin '{username}' "
                "(no WebAuthn / TOTP enrolled — recommend WebAuthn enrolment)"
            )
    else:
        return jsonify({'error': 'Password verification not supported for this account type'}), 400

    return jsonify({'success': True})


@bp.route('/api/auth/change-password', methods=['POST'])
@require_auth()
def auth_change_password():
    """Change current user's password
    
    NS: Security feature - invalidates all other sessions after password change
    This way if someone stole your session, changing password kicks them out
    """
    global users_db
    
    data = request.get_json()
    current_password = data.get('current_password', '')
    new_password = data.get('new_password', '')
    
    if not current_password or not new_password:
        return jsonify({'error': 'Current and new password required'}), 400
    
    # Validate password policy
    is_valid, error_msg = validate_password_policy(new_password)
    if not is_valid:
        return jsonify({'error': error_msg}), 400
    
    username = request.session['user']
    
    # NS: rate limit this - someone with a stolen session could brute-force the current password
    if not check_auth_action_rate_limit(f'pwd_change:{username}', max_attempts=5, window=300):
        return jsonify({'error': 'Too many password change attempts. Try again in 5 minutes.'}), 429
    
    users_db = load_users()
    
    if username not in users_db:
        return jsonify({'error': 'User not found'}), 404
    
    user = users_db[username]
    
    # NS: LDAP/OIDC users cannot change their password here - they must change it in their identity provider
    if user.get('auth_source', 'local') in ('ldap', 'oidc', 'entra'):
        provider_name = {'ldap': 'LDAP/Active Directory', 'oidc': 'your OIDC provider', 'entra': 'Microsoft Entra ID'}.get(user['auth_source'], 'your identity provider')
        return jsonify({'error': f'Password is managed by {provider_name}. Please change it there.'}), 400

    # a mirror's password is its home's to change - the same refusal the identity
    # provider gets, with the instance named
    from pegaprox.api.federation import refuse_own_mirror
    refused = refuse_own_mirror('change the password')
    if refused:
        return refused
    
    # Verify current password
    if not verify_password(current_password, user['password_salt'], user['password_hash']):
        log_audit(username, 'user.password_change_failed', 'Incorrect current password')
        return jsonify({'error': 'Current password is incorrect'}), 401
    
    # Update password
    salt, password_hash = hash_password(new_password)
    # MK Jan 2027 - the check and the hash took time: the new password goes onto the account
    # as it is now, and only while it still holds the hash just checked (load_single_user)
    checked_hash = user['password_hash']
    user = load_single_user(username)
    if user is None:
        return jsonify({'error': 'User not found'}), 404
    if user.get('password_hash') != checked_hash:
        return jsonify({'error': 'Current password is incorrect'}), 401
    user['password_salt'] = salt
    user['password_hash'] = password_hash
    user['password_changed_at'] = datetime.now().isoformat()  # LW: reset expiry timer
    
    # Clear forced password change flag (#144)
    if user.get('force_password_change'):
        user['force_password_change'] = False

    # Mark admin initialized if this is the default admin
    if user.get('is_default'):
        user['is_default'] = False
        mark_admin_initialized()

    # NS Jan 2027 - a new password that was not stored leaves the old one working
    if not save_single_user(username, user):
        return jsonify({'error': 'The account was not stored'}), 500
    
    # NS 2026-04-24 — security audit finding #1: invalidate ALL sessions including the
    # caller's current one. If a stolen cookie is the one changing the password, we don't
    # want it to keep access. Frontend reads relogin_required and redirects to /login.
    current_session_id = request.cookies.get('session_id') or request.headers.get('X-Session-ID')
    sessions_removed = invalidate_all_user_sessions(username)  # no except_session — all go
    tokens_revoked = revoke_user_api_tokens(username)  # sec (audit): tokens survived a password change
    from pegaprox.utils.realtime import invalidate_user_sse_tokens
    invalidate_user_sse_tokens(username)               # ...as did the SSE stream token

    logging.info(f"User '{username}' changed their password — all sessions invalidated, {tokens_revoked} token(s) revoked")
    log_audit(username, 'user.password_changed', f"Password changed, {sessions_removed} session(s) invalidated (incl. current), {tokens_revoked} API token(s) revoked")

    resp = jsonify({
        'success': True,
        'sessions_invalidated': sessions_removed,
        'relogin_required': True,       # UI hint
    })
    # drop the session cookie so the browser stops sending the now-dead SID
    resp.delete_cookie('session_id')
    return resp


# ============================================
# TOTP 2FA API Routes
# ============================================

@bp.route('/api/auth/2fa/setup', methods=['POST'])
@require_auth()
def setup_2fa():
    """Generate TOTP secret and QR code for 2FA setup"""
    global users_db
    
    refused = _refuse_own_mirror('set up the second factor')
    if refused:
        return refused
    refused = _refuse_api_token('Setting up 2FA')
    if refused:
        return refused
    if not TOTP_AVAILABLE:
        return jsonify({'error': '2FA not available. Please install pyotp and qrcode: pip install pyotp qrcode[pil]'}), 500
    
    username = request.session['user']
    logging.info(f"2FA setup requested for user: {username}")  # MK: Debug
    # MK Jan 2027 - the body first, as disable_2fa reads it: it arrives when the client sends it
    _body = request.get_json(silent=True)
    _pw = _body.get('password', '') if isinstance(_body, dict) else ''
    users_db = load_users()
    
    if username not in users_db:
        logging.warning(f"2FA setup failed - user not found: {username}")
        return jsonify({'error': 'User not found'}), 404
    
    user = users_db[username]
    
    # NS: OIDC/Entra users should use their IdP's MFA, not PegaProx 2FA
    # PegaProx 2FA only works for login form (LDAP + local), not OIDC redirect flow
    if user.get('auth_source', 'local') in ('oidc', 'entra'):
        provider_name = 'Microsoft Entra ID' if user.get('auth_source') == 'entra' else 'your OIDC provider'
        return jsonify({'error': f'2FA is managed by {provider_name}. Please enable MFA there instead.'}), 400

    # MK Sep 2026 (audit) — REPLACING an existing factor needs the password, enrolling a
    # first one does not. Nothing here looked at totp_enabled, so a live session on an
    # account that already had 2FA could enrol a new secret and verify it with its own
    # authenticator: the account's second factor becomes the attacker's, and the password
    # they never knew is now the only thing they lack. disable_2fa - the weaker operation,
    # since it leaves the account on one factor rather than handing the second one over -
    # has always asked for the password. Same question, same rate limit.
    checked_hash = None
    if user.get('totp_enabled') and user.get('totp_secret'):
        if not _pw:
            return jsonify({'error': 'Password required to replace an existing 2FA device',
                            'code': 'PASSWORD_REQUIRED'}), 400
        if not check_auth_action_rate_limit(f'2fa_setup:{username}', max_attempts=5, window=300):
            return jsonify({'error': 'Too many attempts. Try again in 5 minutes.'}), 429
        if user.get('auth_source') == 'ldap':
            if not ldap_authenticate(username, _pw).get('success'):
                return jsonify({'error': 'Invalid LDAP password'}), 401
        elif not verify_password(_pw, user['password_salt'], user['password_hash']):
            return jsonify({'error': 'Invalid password'}), 401
        else:
            checked_hash = user.get('password_hash', '')

    # Generate new secret
    secret = pyotp.random_base32()
    
    # Store pending secret (not activated yet), on the account as it is after the password
    # check (MK Jan 2027, load_single_user)
    user = load_single_user(username)
    if user is None:
        return jsonify({'error': 'User not found'}), 404
    if checked_hash is not None and user.get('password_hash', '') != checked_hash:
        return jsonify({'error': 'Invalid password'}), 401
    user['totp_pending_secret'] = secret
    if not save_single_user(username, user):
        return jsonify({'error': 'The account was not stored'}), 500
    logging.info(f"2FA setup: saved pending secret for user {username}")  # MK: Debug
    
    # Generate provisioning URI
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name=username, issuer_name='PegaProx')
    
    # Generate QR code as base64
    qr = qrcode.QRCode(version=1, box_size=10, border=5)
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    
    buffer = _io.BytesIO()
    img.save(buffer, format='PNG')
    qr_base64 = base64.b64encode(buffer.getvalue()).decode()
    
    return jsonify({
        'secret': secret,
        'qr_code': f'data:image/png;base64,{qr_base64}',
        'uri': uri
    })


@bp.route('/api/auth/2fa/verify', methods=['POST'])
@require_auth()
def verify_2fa_setup():
    """Verify TOTP code and activate 2FA"""
    global users_db
    
    refused = _refuse_own_mirror('set up the second factor')
    if refused:
        return refused
    refused = _refuse_api_token('Setting up 2FA')
    if refused:
        return refused
    if not TOTP_AVAILABLE:
        return jsonify({'error': '2FA not available'}), 500
    
    data = request.get_json()
    code = data.get('code', '') if data else ''
    
    if not code:
        logging.warning("2FA verify: no code provided")  # MK: Debug
        return jsonify({'error': 'TOTP code required'}), 400
    
    username = request.session['user']
    
    # NS: only 1M possible 6-digit codes, easy to brute force without this
    # NS: tightened from 5/300s to 3/120s — reduces brute-force success probability
    if not check_auth_action_rate_limit(f'totp_verify:{username}', max_attempts=3, window=120):
        return jsonify({'error': 'Too many verification attempts. Try again in 2 minutes.'}), 429
    
    logging.info(f"2FA verify requested for user: {username}, code length: {len(code)}")  # MK: Debug
    users_db = load_users()
    
    if username not in users_db:
        logging.warning(f"2FA verify: user not found: {username}")
        return jsonify({'error': 'User not found'}), 404
    
    user = users_db[username]
    pending_secret = user.get('totp_pending_secret')
    
    if not pending_secret:
        logging.warning(f"2FA verify: no pending secret for user {username}. User keys: {list(user.keys())}")  # MK: Debug
        return jsonify({'error': 'No pending 2FA setup'}), 400
    
    # Verify the code
    totp = pyotp.TOTP(pending_secret)
    if not totp.verify(code, valid_window=1):
        return jsonify({'error': 'Invalid TOTP code'}), 401
    
    # Activate 2FA
    user['totp_secret'] = pending_secret
    user['totp_enabled'] = True
    del user['totp_pending_secret']
    if not save_single_user(username, user):
        return jsonify({'error': 'The account was not stored'}), 500
    
    logging.info(f"User '{username}' enabled 2FA")
    log_audit(username, '2fa.enabled', "User enabled 2FA")
    
    return jsonify({'success': True, 'message': '2FA enabled'})


@bp.route('/api/auth/2fa/disable', methods=['POST'])
@require_auth()
def disable_2fa():
    """Disable 2FA for current user"""
    global users_db
    
    refused = _refuse_own_mirror('disable the second factor')
    if refused:
        return refused
    refused = _refuse_api_token('Disabling 2FA')
    if refused:
        return refused
    data = request.get_json()
    password = data.get('password', '')
    
    if not password:
        return jsonify({'error': 'Password required to disable 2FA'}), 400
    
    username = request.session['user']
    
    # NS: same issue as pwd change - stolen session + unlimited guesses = bad
    if not check_auth_action_rate_limit(f'2fa_disable:{username}', max_attempts=5, window=300):
        return jsonify({'error': 'Too many attempts. Try again in 5 minutes.'}), 429
    
    users_db = load_users()
    
    if username not in users_db:
        return jsonify({'error': 'User not found'}), 404
    
    user = users_db[username]
    
    # NS: OIDC/Entra users manage MFA through their IdP - shouldn't have PegaProx 2FA
    if user.get('auth_source', 'local') in ('oidc', 'entra'):
        return jsonify({'error': '2FA is managed by your identity provider'}), 400
    
    # NS: Feb 2026 - LDAP users verify against LDAP (they have no local password hash)
    if user.get('auth_source') == 'ldap':
        ldap_result = ldap_authenticate(username, password)
        if not ldap_result.get('success'):
            return jsonify({'error': 'Invalid LDAP password'}), 401
    else:
        # Local users verify against local password hash
        if not verify_password(password, user['password_salt'], user['password_hash']):
            return jsonify({'error': 'Invalid password'}), 401
    
    # Disable 2FA - on the account as it is after the check (MK Jan 2027, load_single_user)
    checked_hash = None if user.get('auth_source') == 'ldap' else user.get('password_hash', '')
    user = load_single_user(username)
    if user is None:
        return jsonify({'error': 'User not found'}), 404
    if checked_hash is not None and user.get('password_hash', '') != checked_hash:
        return jsonify({'error': 'Invalid password'}), 401
    user['totp_enabled'] = False
    user.pop('totp_secret', None)
    user.pop('totp_pending_secret', None)
    if not save_single_user(username, user):
        return jsonify({'error': 'The account was not stored'}), 500
    
    logging.info(f"User '{username}' disabled 2FA")
    log_audit(username, '2fa.disabled', "User disabled 2FA")
    
    return jsonify({'success': True, 'message': '2FA disabled'})


@bp.route('/api/auth/2fa/status', methods=['GET'])
@require_auth()
def get_2fa_status():
    """Get 2FA status for current user"""
    username = request.session['user']
    users_db = load_users()
    
    if username not in users_db:
        return jsonify({'error': 'User not found'}), 404
    
    user = users_db[username]
    
    return jsonify({
        'enabled': user.get('totp_enabled', False),
        'available': TOTP_AVAILABLE
    })


# =====================================================
# USER PREFERENCES - LW
# Per-user settings (theme, language)
# =====================================================

# =============================================================================
# NS: Feb 2026 - API Token Management Endpoints
# MK: Users can create tokens for CI/CD, scripts, monitoring integrations
# LW: Admins can see all tokens, users can only manage their own
# =============================================================================

def _api_token_admin_scope():
    """The tenant an admin.api holder may act in, or None for a global admin.

    MK Sep 2026 - admin.api was the whole gate on "list every token" and "revoke any
    token". It is an admin-only builtin, so a non-admin only ever holds it through a
    custom role, which is by definition a tenant delegation - and that delegate could
    read every other tenant's token inventory (owner, prefix, role, permissions, last
    used IP) and revoke any of it. Same rule the user-management routes use.
    """
    from pegaprox.api.users import _caller_tenant_or_none
    # MK Dec 2026 - the tenant the caller acts in, as the user management reads it
    return _caller_tenant_or_none()


def _manages_token_owner(owner, scope, users, caller=None, token_id=None):
    """Whether the tokens of `owner` are the caller's to list and revoke, for a caller below a
    global admin acting in `scope`: its own, and those of an account of that tenant it may
    manage (api/users.py _caller_can_manage_user).

    MK Dec 2026 - inside its tenant every token was a delegate's, a global admin's stored
    there or in the default tenant included: it read their inventory and revoked them.
    MK Jan 2027 - for an API token its own is the token itself (`token_id`), not every token
    of its owner: a token on a tenant's role of an administrator is below the owner's others."""
    if owner == request.session.get('user'):
        if not request.session.get('api_token'):
            return True
        if token_id is not None and str(token_id) == str(request.session.get('token_id')):
            return True
    from pegaprox.api.users import _caller_can_manage_user
    account = users.get(owner)
    return (isinstance(account, dict) and account.get('tenant_id', DEFAULT_TENANT_ID) == scope
            and _caller_can_manage_user(account, caller))


def _refuse_api_token(what):
    """403 when an API token asks for `what`, None for a signed-in session.

    NS Oct 2026 (#1001) - minting a token and enrolling a second factor act on the
    owner's credentials, and both were judged by the owner's account. A token scoped
    to viewer minted an admin token: the one-active-token rule only held it back until
    a DELETE of the calling token landed while the POST body was still arriving, and
    the new token then outlived the revocation. Enrolment let the same token put its
    own authenticator on an owner who had none, which locks the owner out of the
    login. Neither has a use without a browser: the one-token rule already refused
    every token-made token that did not win that race.
    """
    if not (getattr(request, 'session', None) or {}).get('api_token'):
        return None
    return jsonify({'error': f'{what} needs an interactive sign-in - an API token '
                             'cannot do it',
                    'code': 'INTERACTIVE_SESSION_REQUIRED'}), 403


@bp.route('/api/auth/tokens', methods=['GET'])
@require_auth()
def list_api_tokens():
    """List API tokens for current user (or all users for admin)"""
    ensure_api_tokens_table()
    username = request.session['user']
    role = request.session.get('role', ROLE_VIEWER)
    
    # MK 2026-06-10 (RBAC): the admin.api perm (not the admin role) sees all tokens — admin holds it via all-perms.
    from pegaprox.utils.rbac import has_permission as _has_perm
    from pegaprox.utils.auth import build_authz_user
    # sec (audit): the raw record kept the OWNER's admin role, so an admin-owned viewer token
    # could enumerate every user's tokens here (and revoke any of them below).
    if _has_perm(build_authz_user(username, request.session), 'admin.api') and request.args.get('all') == 'true':
        try:
            db = get_db()
            cursor = db.conn.cursor()
            cursor.execute('''
                SELECT id, token_prefix, username, name, role, permissions, expires_at,
                       last_used_at, last_used_ip, created_at, revoked
                FROM api_tokens ORDER BY created_at DESC
            ''')
            tokens = [dict(row) for row in cursor.fetchall()]
            _scope = _api_token_admin_scope()
            if _scope is not None:
                _users = load_users()
                _caller = build_authz_user(username, request.session)
                tokens = [t for t in tokens
                          if _manages_token_owner(t.get('username'), _scope, _users, _caller, t.get('id'))]
            return jsonify({'tokens': tokens})
        except Exception as e:
            return jsonify({'error': safe_error(e, 'Failed to list tokens')}), 500

    tokens = list_user_tokens(username)
    return jsonify({'tokens': tokens})


@bp.route('/api/auth/tokens', methods=['POST'])
@require_auth()
def create_api_token_endpoint():
    """Create a new API token for the current user"""
    refused = _refuse_own_mirror('draw API tokens')
    if refused:
        return refused
    # before the body is read: the race in _refuse_api_token was won while it arrived
    refused = _refuse_api_token('Creating an API token')
    if refused:
        return refused
    username = request.session['user']
    data = request.get_json() or {}
    
    token_name = data.get('name', '').strip()
    if not token_name:
        return jsonify({'error': 'Token name is required'}), 400
    
    if len(token_name) > 64:
        return jsonify({'error': 'Token name too long (max 64 chars)'}), 400
    
    # LW: Check for duplicate names
    existing = list_user_tokens(username)
    active_names = [t['name'] for t in existing if not t.get('revoked')]
    if token_name in active_names:
        return jsonify({'error': f'Token name "{token_name}" already exists'}), 400
    
    # NS: Max 10 active tokens per user
    active_count = sum(1 for t in existing if not t.get('revoked'))
    if active_count >= 1:
        return jsonify({'error': 'You already have an active token. Revoke it first to create a new one.'}), 400
    
    role = data.get('role')
    expires_days = data.get('expires_days')
    
    if expires_days is not None:
        try:
            expires_days = int(expires_days)
            if expires_days < 1 or expires_days > 365:
                return jsonify({'error': 'Expiry must be between 1 and 365 days'}), 400
        except (ValueError, TypeError):
            return jsonify({'error': 'Invalid expires_days value'}), 400
    
    result = create_api_token(username, token_name, role=role, expires_days=expires_days)
    
    if 'error' in result:
        return jsonify(result), 400
    
    # MK: Audit log
    log_audit(username, 'token.created', f"API token '{token_name}' created")
    
    return jsonify(result)


def _refuse_own_mirror(what):
    from pegaprox.api.federation import refuse_own_mirror
    return refuse_own_mirror(what)


@bp.route('/api/auth/tokens/<int:token_id>', methods=['DELETE'])
@require_auth()
def revoke_api_token_endpoint(token_id):
    """Revoke an API token"""
    username = request.session['user']
    role = request.session.get('role', ROLE_VIEWER)
    
    # MK 2026-06-10 (RBAC): the admin.api perm can revoke any token (admin holds it via all-perms).
    from pegaprox.utils.rbac import has_permission as _has_perm
    from pegaprox.utils.auth import build_authz_user
    if _has_perm(build_authz_user(username, request.session), 'admin.api'):
        try:
            db = get_db()
            cursor = db.conn.cursor()
            cursor.execute('SELECT username, name FROM api_tokens WHERE id = ?', (token_id,))
            row = cursor.fetchone()
            if row:
                _scope = _api_token_admin_scope()
                if (_scope is not None
                        and not _manages_token_owner(dict(row)['username'], _scope, load_users(),
                                                     token_id=token_id)):
                    return jsonify({'error': 'Token not found'}), 404
                # Federation Phase 2: a mirrored token is the home's to revoke. Asked after
                # the tenant check: a delegate learns nothing of another tenant's tokens
                # here, not even where one is homed
                from pegaprox.core import federation as _fed_core
                if _fed_core.enabled():
                    _fed = get_db().conn.execute(
                        'SELECT token_hash FROM api_tokens WHERE id = ?', (token_id,)).fetchone()
                    try:
                        _fed_owner = _fed_core.foreign_home(
                            'api_tokens', (_fed['token_hash'],)) if _fed is not None else ''
                    except _fed_core.FederationError as e:
                        return jsonify({'code': 'FED_UNAVAILABLE',
                                        'error': f'Cannot tell where this token is homed - {e}'}), 503
                    if _fed_owner:
                        return jsonify({'code': 'FED_FOREIGN', 'home': _fed_owner,
                                        'error': 'This token belongs to another instance '
                                                 'of the federation - revoke it there'}), 409
                cursor.execute('UPDATE api_tokens SET revoked = 1 WHERE id = ?', (token_id,))
                db.conn.commit()
                # and its consoles, as revoke_api_token ends them for the owner
                from pegaprox.utils.auth import end_token_channels_of
                end_token_channels_of(token_id)
                token_owner = dict(row)['username']
                token_name = dict(row)['name']
                log_audit(username, 'token.revoked', f"Revoked API token '{token_name}' (user: {token_owner})")
                return jsonify({'success': True})
            return jsonify({'error': 'Token not found'}), 404
        except Exception as e:
            return jsonify({'error': safe_error(e, 'Failed to revoke token')}), 500

    # Federation Phase 2: a token of a mirrored account is the home's to revoke
    from pegaprox.core import federation as _fed_core
    if _fed_core.enabled():
        _fed_row = get_db().conn.execute(
            'SELECT token_hash FROM api_tokens WHERE id = ? AND username = ?',
            (token_id, username)).fetchone()
        try:
            _fed_owner = _fed_core.foreign_home(
                'api_tokens', (_fed_row['token_hash'],)) if _fed_row is not None else ''
        except _fed_core.FederationError as e:
            return jsonify({'code': 'FED_UNAVAILABLE',
                            'error': f'Cannot tell where this token is homed - {e}'}), 503
        if _fed_owner:
            return jsonify({'code': 'FED_FOREIGN', 'home': _fed_owner,
                            'error': 'This token belongs to another instance of the '
                                     'federation - revoke it there'}), 409
    if revoke_api_token(token_id, username):
        log_audit(username, 'token.revoked', f"Revoked API token id={token_id}")
        return jsonify({'success': True})
    return jsonify({'error': 'Token not found or not owned by you'}), 404


# GET /api/user/preferences is in users.py (has full implementation)
