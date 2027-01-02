# -*- coding: utf-8 -*-
"""shared helpers for all api routes - split from monolith dec 2025, NS"""

import os
import re
import json
import threading
import time
import logging
from datetime import datetime

from pegaprox.constants import (
    SESSION_TIMEOUT, SERVER_SETTINGS_FILE,
    LOGIN_MAX_ATTEMPTS, LOGIN_LOCKOUT_TIME, LOGIN_ATTEMPT_WINDOW,
    TASK_USER_CACHE_TTL,
)
from pegaprox.globals import (
    cluster_managers, active_sessions, users_db,
    task_pegaprox_users_cache, task_pegaprox_users_lock,
)
from pegaprox.core.db import get_db, current_ui_layout
from pegaprox.models.permissions import ROLE_ADMIN
from pegaprox.utils.rbac import acts_as_admin

def effective_reverse_proxy(settings=None):
    """#614 — the frontend builds console (VNC/SSH) WebSocket URLs from
    reverse_proxy_enabled. PEGAPROX_BEHIND_PROXY forces behind-proxy mode at boot
    (app.py) but is never persisted, so report the OR of the persisted setting and
    the env override — otherwise `PEGAPROX_BEHIND_PROXY=true` alone leaves consoles
    dialing port+1/+2, which the reverse proxy can't route."""
    if settings is None:
        settings = load_server_settings()
    return bool(settings.get('reverse_proxy_enabled', False)) or \
        os.environ.get('PEGAPROX_BEHIND_PROXY', '').lower() in ('1', 'true', 'yes')


def load_server_settings():
    """Load server settings from SQLite database
    
    SQLite migration
    """
    defaults = {
        'domain': '',
        'port': 5000,  # Web server port
        'ssl_enabled': False,
        # MK Jul 2026 — #612 Phase 2: auto-reconcile cross-cluster EVPN drift. OFF by
        # default → the drift scanner is detect-only (never writes to a production SDN
        # uninvited); opt in to let it re-push the desired definition to drifted members.
        'multi_sdn_drift_reconcile': False,
        # MK Nov 2026 - OCFS2 datastores: nothing is written to a node or formatted while the
        # first is off, and a mounted datastore is not grown online unless both are on
        # (core/ocfs2_state.py). Written by their own path, see save_server_settings.
        # Online grow is on until saved, as ocfs2_state.SWITCH_DEFAULTS has it: the lab ran
        # it under load and cut off half way
        'ocfs2_enabled': False,
        'ocfs2_online_grow': True,
        # the same for heartbeat regions changed while o2cb runs (on until saved: the lab ran
        # them in every region stage, see ocfs2_state.SWITCH_DEFAULTS), and reflink clones
        'ocfs2_online_regions': True,
        'ocfs2_fast_clone': False,
        # MK Dec 2026 - a node whose journal of a datastore aborted fences itself, on until saved
        # (ocfs2_state.SWITCH_DEFAULTS); the nodes get it with their node scripts
        'ocfs2_journal_fence': True,
        # MK Dec 2026 - and the VM start guard of the nodes, on until saved as well
        'ocfs2_vm_start_guard': True,
        # MK: Mar 2026 - ACME / Let's Encrypt auto-certs (#96)
        'acme_enabled': False,
        'acme_email': '',
        'acme_staging': False,  # use LE staging for testing
        'acme_challenge_type': 'http-01',
        'acme_dns_provider': 'manual',
        'acme_dns_rfc2136_nameserver': '',
        'acme_dns_rfc2136_port': 53,
        'acme_dns_rfc2136_zone': '',
        'acme_dns_rfc2136_key_name': '',
        'acme_dns_rfc2136_secret': '',
        'acme_dns_rfc2136_algorithm': 'hmac-sha512',
        'acme_dns_rfc2136_ttl': 60,
        'acme_dns_propagation_seconds': 30,
        'acme_dns_cloudflare_token': '',
        'acme_dns_cloudflare_zone': '',
        'acme_dns_cloudflare_zone_id': '',
        'acme_dns_cloudflare_account_id': '',
        'acme_allow_private_ca': False,  # #685 — opt-in to reach a private/internal ACME CA (mirrors oidc_allow_private_ip)
        'logo_url': '',
        'app_name': 'PegaProx',
        # HTTP redirect port - NS Jan 2026
        # Now that we have protocol detection on the main port, this is only needed
        # if you want HTTP:80 → HTTPS:5000 redirect
        # 0 = auto (80 if the service may open it, see app._may_bind_port80), -1 = no
        # extra port, or a specific port
        'http_redirect_port': -1,  # no extra port by default - protocol detection handles same-port redirect
        # Brute force protection settings
        'login_max_attempts': 5,
        'login_lockout_time': 300,  # 5 min
        'login_attempt_window': 600,  # 10 min
        # Password policy settings
        'password_min_length': 8,
        'password_require_uppercase': True,
        'password_require_lowercase': True,
        'password_require_numbers': True,
        'password_require_special': False,  # too annoying for most users
        # LW: Password expiry - Dec 2025
        'password_expiry_enabled': False,  # disabled by default
        'password_expiry_days': 90,  # days until password expires
        'password_expiry_warning_days': 14,  # warn this many days before
        'password_expiry_email_enabled': True,  # send email notifications
        'password_expiry_include_admins': False,  # MK: opt-in for admins, otherwise they could lock themselves out
        # Session settings
        'session_timeout': SESSION_TIMEOUT,  # Use constant (8h HIPAA default)
        # NS: SMTP Settings - Dec 2025
        'smtp_enabled': False,
        'smtp_host': '',
        'smtp_port': 587,
        'smtp_user': '',
        'smtp_password': '',  # stored encrypted ideally
        'smtp_from_email': '',
        'smtp_from_name': 'PegaProx Alerts',
        'smtp_tls': True,
        'smtp_ssl': False,
        'smtp_verify_tls': True,  # MK Oct 2026 - check the relay's certificate (see below for older setups)
        # Alert notification settings
        'alert_email_recipients': [],  # list of email addresses
        'alert_cooldown': 300,  # Don't send same alert within 5 min
        # NS Apr 2026 (#331) — email notification when a new PegaProx release appears.
        # Opt-in; re-uses alert_email_recipients. Dedupes via last-notified-version.
        'alert_update_available': False,
        'alert_last_notified_version': '',
        # NS 2026-04-24 — when true, validate_session() invalidates a session if the
        # source IP changes. Default off because mobile roaming / carrier NAT
        # legitimately shifts IPs mid-session.
        'strict_session_ip': False,
        # MK Apr 2026 — when true, /api/metrics needs no auth. Useful for setups
        # where a reverse proxy/mutual-TLS already gates scrapes. Default off.
        'metrics_public': False,
        # When enabled, the Syslog viewer only shows hostnames belonging to
        # the currently selected cluster instead of all collected syslog rows.
        'syslog_filter_by_selected_cluster': False,
        # NS 2026-06-05 (audit N1): gate the syslog RECEIVER (UDP+TCP :1514).
        # Default True preserves the always-on behaviour; set False to close the
        # port on installs that don't ingest syslog. (DoS-safe either way now —
        # ingestion is bounded-queue + batched off-hub.)
        'syslog_enabled': True,
        # NS 2026-06-05 (S1): retention for the syslog receiver DB (syslog.db). The
        # receiver only INSERTs, so without a sweep it grows unbounded on the same
        # volume as the main DB. Pruned ~hourly by the drain loop.
        'syslog_retention_days': 30,
        # Webhook alert channels (Slack, Discord, Teams, ntfy, generic)
        # Each: {id, name, type, url, enabled, ...type-specific fields}
        'alert_webhooks': [],
        # IP Whitelisting - Jan 2026
        'ip_whitelist_enabled': False,
        'ip_whitelist': '',  # Comma-separated IPs/CIDRs
        'ip_blacklist': '',  # Comma-separated IPs/CIDRs (always blocked)
        # NS: Feb 2026 - LDAP defaults (must be here so get_ldap_settings always has values!)
        # Without these, a partial save (e.g. only ldap_enabled=True) causes "LDAP not configured"
        'ldap_enabled': False,
        'ldap_server': '',
        'ldap_port': 389,
        'ldap_use_ssl': False,
        'ldap_use_starttls': True,  # MK Nov 2026 - a new setup starts encrypted and checked (see below for older ones)
        'ldap_bind_dn': '',
        'ldap_bind_password': '',
        'ldap_base_dn': '',
        'ldap_user_filter': '(&(objectClass=person)(sAMAccountName={username}))',
        'ldap_username_attribute': 'sAMAccountName',
        'ldap_email_attribute': 'mail',
        'ldap_display_name_attribute': 'displayName',
        'ldap_group_base_dn': '',
        'ldap_group_filter': '(&(objectClass=group)(member={user_dn}))',
        'ldap_admin_group': '',
        'ldap_user_group': '',
        'ldap_viewer_group': '',
        'ldap_default_role': 'viewer',
        'ldap_auto_create_users': True,
        'ldap_group_mappings': [],
        'ldap_verify_tls': True,
        'ldap_ca_cert': '',  # PEM, one or more CA certificates the directory's certificate is checked against
        # NS: Mar 2026 - reverse proxy support (nginx/haproxy)
        'reverse_proxy_enabled': False,
        'trusted_proxies': '',  # comma-separated IPs/CIDRs, empty = loopback only
        'proxy_bind_address': '',  # custom bind addr when behind proxy on different host
        # OIDC defaults
        'oidc_enabled': False,
        'oidc_provider': 'entra',
        'oidc_cloud_environment': 'commercial',  # NS: commercial, gcc, gcc_high, dod
        'oidc_client_id': '',
        'oidc_client_secret': '',
        'oidc_tenant_id': '',
        'oidc_authority': '',
        'oidc_scopes': 'openid profile email',
        'oidc_redirect_uri': '',
        'oidc_admin_group_id': '',
        'oidc_user_group_id': '',
        'oidc_viewer_group_id': '',
        'oidc_default_role': 'viewer',
        'oidc_auto_create_users': True,
        'oidc_button_text': 'Sign in with Microsoft',
        'oidc_group_mappings': [],
        'oidc_skip_jwt_verification': False,  # NS: disable JWT sig check for broken JWKS envs
        'oidc_skip_ssl_verify': False,        # NS Apr 2026 (#188): self-signed-cert escape hatch
        'oidc_username_claim': '',            # NS Oct 2026 (#1149): '' = preferred_username, then email
        'oidc_groups_claim': '',              # #1199: '' = the 'groups' claim
        # MK May 2026 (#412 SeeJayEmm): SSRF guard's default behaviour rejects
        # any discovery URL that resolves to a private/loopback IP. Internal IdPs
        # (Keycloak/Authentik/Authentik-on-LAN at 10.x or 192.168.x) are the
        # exact use case that breaks. Opt-in knob to relax the guard for the
        # OIDC discovery path SPECIFICALLY — metadata IPs (169.254.169.254
        # etc.) are still rejected, and the guard remains on for all other
        # outbound paths (webhook, SAML metadata fetch, plugin upstream).
        'oidc_allow_private_ip': False,
        # NS May 2026 (PVE 9.2 parity) — extra audiences (comma-separated)
        # accepted on the JWT verify alongside the client_id.
        'oidc_audiences': '',
        # MK Oct 2026 (#1189, #1167) - layout and language pinned for everyone, '' = users choose.
        # Admins are exempt unless ui_lock_admins is on (see ui_lock below)
        'ui_layout_lock': '',
        'ui_language_lock': '',
        'ui_lock_admins': False,
        # MK Dec 2026 (#1132) - the SMART history of the disks (background/smart_history.py):
        # off until an admin switches it on, because a SMART read can wake a disk from
        # standby; then one pass every smart_history_interval minutes
        'smart_history_enabled': False,
        'smart_history_interval': 15,
    }
    
    try:
        db = get_db()
        saved = db.get_server_settings()
        if saved:
            # Merge with defaults (so new fields are always present)
            merged = {**defaults, **saved}
            # MK Oct 2026 - a relay set up before the certificate check keeps sending without
            # it until an admin turns it on; a new setup gets the check
            if 'smtp_verify_tls' not in saved:
                merged['smtp_verify_tls'] = not str(saved.get('smtp_host') or '').strip()
            # MK Nov 2026 - the same for LDAP. A directory that has a server keeps running the
            # way it did, a TLS key it never stored is the old default (off). Without a server
            # nothing was set up, and the new defaults win over a stored off as well: every save
            # writes back all keys it read, so an install that saved anything holds the old
            # defaults without anyone having chosen them
            if str(saved.get('ldap_server') or '').strip():
                for _k in ('ldap_use_starttls', 'ldap_verify_tls'):
                    if _k not in saved:
                        merged[_k] = False
            else:
                merged['ldap_use_starttls'] = not merged.get('ldap_use_ssl')
                merged['ldap_verify_tls'] = True
            return merged
    except Exception as e:
        logging.error(f"Error loading server settings from database: {e}")
        # NS May 2026 - plain-JSON SERVER_SETTINGS_FILE fallback removed (encrypted DB only).

    return defaults


def decrypt_secret_setting(value, *, label='secret'):
    """Decrypt an encrypted server setting, preserving legacy plaintext values."""
    if not value or value == '********':
        return ''
    try:
        return get_db()._decrypt(str(value))
    except RuntimeError as e:
        logging.error(f"Failed to decrypt {label}: {e}")
        return ''
    except Exception as e:
        if str(value).startswith(('aes256:', 'gAAAA')):
            logging.error(f"Could not decrypt encrypted {label}: {e}")
            return ''
        logging.warning(f"Could not decrypt {label}; treating as legacy plaintext: {e}")
        return str(value)


def acme_dns_config_from_settings(settings):
    """Build DNS-01 provider config, decrypting secrets only for use."""
    settings = settings or {}
    return {
        'nameserver': settings.get('acme_dns_rfc2136_nameserver', ''),
        'port': settings.get('acme_dns_rfc2136_port', 53),
        'zone': settings.get('acme_dns_rfc2136_zone', ''),
        'key_name': settings.get('acme_dns_rfc2136_key_name', ''),
        'secret': decrypt_secret_setting(
            settings.get('acme_dns_rfc2136_secret', ''),
            label='ACME RFC 2136 secret'
        ),
        'algorithm': settings.get('acme_dns_rfc2136_algorithm', 'hmac-sha512'),
        'ttl': settings.get('acme_dns_rfc2136_ttl', 60),
        'propagation_seconds': settings.get('acme_dns_propagation_seconds', 30),
        'token': decrypt_secret_setting(
            settings.get('acme_dns_cloudflare_token', ''),
            label='ACME Cloudflare token'
        ),
        'cloudflare_zone': settings.get('acme_dns_cloudflare_zone', ''),
        'zone_id': settings.get('acme_dns_cloudflare_zone_id', ''),
        'account_id': settings.get('acme_dns_cloudflare_account_id', ''),
    }


def save_server_settings(settings):
    """Save server settings to SQLite database
    
    SQLite migration
    """
    try:
        from pegaprox.core.ha import STAMPS_ZONE_SETTING
        # MK Oct 2026 (#625) - the zone the schedule stamps are in is written with the
        # stamps only. A caller read every setting before a change of the group zone, and
        # writing that value back would make the next look move stamps that are in place
        # MK Oct 2026 - nor the broadcast banners, which api/banners.py writes on its own:
        # a caller that saves back what it read a while ago would drop a banner added in
        # between
        from pegaprox.api.banners import BANNERS_KEY
        # MK Nov 2026 - nor the federation switches, which have their own routes: a settings
        # form that saves back what it read a while ago would undo a toggle
        from pegaprox.core.federation import SETTING_KEY as FEDERATION_SWITCH, DR_SETTING_KEY
        # nor the OCFS2 switches, for the same reason and worse: one switched off to stop
        # the node writes would be on again. The settings save writes them one by one
        # (ocfs2_state.save_switch), and a config restore leaves them as they are here
        from pegaprox.core.ocfs2_state import SWITCHES as OCFS2_SWITCHES
        # MK Dec 2026 (#1132) - nor the SMART history switch and its interval: switched off
        # because the reads wake disks, it must stay off. The settings save and a restore
        # write them through smart_history.save, each turn with its audit line
        from pegaprox.background.smart_history import SWITCH as SMART_SWITCH, INTERVAL as SMART_INTERVAL
        # nor the Incus image remotes: PUT /api/incus/image-remotes writes them on its own,
        # and a form saving back an older read would put a removed remote back. A config
        # restore leaves them as they are here, like the switches above
        from pegaprox.core.incus_catalog import REMOTES_SETTING as INCUS_REMOTES
        settings = {k: v for k, v in settings.items()
                    if k not in (STAMPS_ZONE_SETTING, BANNERS_KEY, FEDERATION_SWITCH, DR_SETTING_KEY,
                                 SMART_SWITCH, SMART_INTERVAL, INCUS_REMOTES) + OCFS2_SWITCHES}
        db = get_db()
        db.save_server_settings(settings)
        return True
    except Exception as e:
        logging.error(f"Error saving server settings: {e}")
        return False


# The layouts and languages an admin can pin for everyone (#1189, #1167). The languages are
# the ones the UI ships, SUPPORTED_LANGS in web/src/contexts.js.
# MK Dec 2026 - classic Corporate is gone with 1.6. A save that still names 'corporate' (an
# older page, a script) pins the redesign, and a stored one reads as that (current_ui_layout)
UI_LAYOUT_LOCKS = ('modern', 'corporate-redesigned', 'cloud')
UI_LANGUAGE_LOCKS = ('de', 'en', 'it', 'fr', 'es', 'pt', 'ko', 'zh', 'pl', 'ru')
UI_LOCKED = 'UI_LOCKED'


def _checkbox(value):
    """True or False for a checkbox sent as JSON or as a form field, None for anything else.
    bool('false') is True, so a string is read and never cast."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        word = value.strip().lower()
        if word in ('true', '1', 'yes', 'on'):
            return True
        if word in ('false', '0', 'no', 'off', ''):
            return False
    return None


def ssl_verify_refusal(data):
    """Reads ssl_verify of an ESXi or PBS server in a request body, in place: True or False
    afterwards, or no ssl_verify at all where it came as null or '' (the stored setting then
    stays, off where none is stored). Why the request is refused where it is neither, else
    None. NS Jan 2027 - the managers hand it to requests as verify=, where a string names a
    CA bundle file on this host: the error of a connection test told which files exist, and
    with /dev/ptmx as the file the read never came back and the whole process stood still."""
    value = data.get('ssl_verify')
    if value is None or value == '':
        data.pop('ssl_verify', None)
        return None
    flag = _checkbox(value)
    if flag is None:
        return 'ssl_verify is true or false'
    data['ssl_verify'] = flag
    return None


def apply_ui_lock(source, settings):
    """Check the lock keys a server settings save carries (the JSON body or request.form)
    and write them into settings. Returns (audit line or '', error or None); on an error
    settings is left as it was. A key the save does not carry stays as stored."""
    # MK Oct 2026 - a value outside the lists is refused, not stored as ''. A typo would
    # lift the lock the admin meant to set, and nobody would see it
    changes = {}
    for key, allowed in (('ui_layout_lock', UI_LAYOUT_LOCKS), ('ui_language_lock', UI_LANGUAGE_LOCKS)):
        if key not in source:
            continue
        value = source.get(key)
        value = value.strip() if isinstance(value, str) else None
        if key == 'ui_layout_lock':
            value = current_ui_layout(value)
        if value is None or value not in ('',) + allowed:
            return '', f"{key} is empty or one of {', '.join(allowed)}"
        changes[key] = value
    if 'ui_lock_admins' in source:
        flag = _checkbox(source.get('ui_lock_admins'))
        if flag is None:
            return '', 'ui_lock_admins is true or false'
        changes['ui_lock_admins'] = flag

    # the audit line goes by what was in effect, so a stored value ui_lock() reads as no
    # lock is not reported as a lock that was lifted
    was = ui_lock(settings)
    said = []
    for key, label in (('ui_layout_lock', 'layout'), ('ui_language_lock', 'language')):
        before = was[label]
        if key in changes and changes[key] != before:
            said.append(f"{label} {before or 'users choose'} -> {changes[key] or 'users choose'}")
    if 'ui_lock_admins' in changes and changes['ui_lock_admins'] != was['admins']:
        said.append('administrators ' + ('included' if changes['ui_lock_admins'] else 'exempt'))
    settings.update(changes)
    return ('Interface lock: ' + ', '.join(said)) if said else '', None


def ui_lock(settings=None):
    """The lock as GET /api/interface/lock hands it out: {'layout', 'language', 'admins'}.

    A stored value outside the lists counts as no lock, as a restored or hand-edited
    config can bring one. A stored 'corporate' pins the redesign."""
    if settings is None:
        settings = load_server_settings()
    layout = current_ui_layout(settings.get('ui_layout_lock'))
    language = settings.get('ui_language_lock')
    layout = layout if isinstance(layout, str) and layout in UI_LAYOUT_LOCKS else ''
    language = language if isinstance(language, str) and language in UI_LANGUAGE_LOCKS else ''
    return {'layout': layout, 'language': language, 'admins': settings.get('ui_lock_admins') is True}


def ui_lock_holds(role, lock):
    """Whether the lock binds an account of this role.

    role is the stored one, what auth_login and auth_check report as user.role (fresh_role
    there) and what the browser goes by, so the UI and the server agree on who is held.
    So an admin a tenant mapping lowers is exempt as well, and so is an admin's API token
    bound to a lower role: the preferences are the account's, not the token's."""
    if not (lock['layout'] or lock['language']):
        return False
    return lock['admins'] or role != ROLE_ADMIN


def get_session_timeout():
    # get timeout from settings
    try:
        settings = load_server_settings()
        return settings.get('session_timeout', SESSION_TIMEOUT)
    except:
        return SESSION_TIMEOUT  # fallback

def _fmt_size(size_bytes):
    # NS: simple bytes formatter, nothing fancy
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024**2:
        return f"{size_bytes/1024:.1f} KB"
    elif size_bytes < 1024**3:
        return f"{size_bytes/1024**2:.1f} MB"
    else:
        return f"{size_bytes/1024**3:.1f} GB"
    # TODO: add TB support? probably overkill

def get_login_settings():
    # MK: pulled these out to be configurable via settings
    try:
        settings = load_server_settings()
    except:
        settings = {}  # w/e just use defaults
    return {
        'max_attempts': settings.get('login_max_attempts', LOGIN_MAX_ATTEMPTS),
        'lockout_time': settings.get('login_lockout_time', LOGIN_LOCKOUT_TIME),
        'attempt_window': settings.get('login_attempt_window', LOGIN_ATTEMPT_WINDOW)
    }

def register_task_user(upid: str, username: str, cluster_id: str = None):
    """Register which PegaProx user initiated a task - persists to database"""
    if not upid or not username:
        return
    
    # Update in-memory cache
    with task_pegaprox_users_lock:
        task_pegaprox_users_cache[upid] = {'user': username, 'timestamp': time.time()}
        # S2 (regression scan): this dict was never evicted (TASK_USER_CACHE_TTL was
        # dead) → slow unbounded RSS creep over weeks. Bound it: when over the cap,
        # drop the oldest ~10% by timestamp. The DB row remains the source of truth
        # (get_task_user falls back to the DB on a cache miss).
        if len(task_pegaprox_users_cache) > 50000:
            try:
                _old = sorted(task_pegaprox_users_cache.items(),
                              key=lambda kv: kv[1].get('timestamp', 0))[:5000]
                for _k, _ in _old:
                    task_pegaprox_users_cache.pop(_k, None)
            except Exception:
                task_pegaprox_users_cache.clear()
    
    # Persist to database
    try:
        db = get_db()
        cursor = db.conn.cursor()
        cursor.execute('''
            INSERT OR REPLACE INTO task_users (upid, username, cluster_id, created_at)
            VALUES (?, ?, ?, ?)
        ''', (upid, username, cluster_id, datetime.now().isoformat()))
        db.conn.commit()
    except Exception as e:
        logging.debug(f"Failed to persist task user to DB: {e}")

def get_task_user(upid: str) -> str:
    """Get PegaProx user who initiated a task - checks cache first, then database"""
    if not upid:
        return None
    
    # Check in-memory cache first (fast path)
    with task_pegaprox_users_lock:
        data = task_pegaprox_users_cache.get(upid)
        if data:
            return data.get('user')
    
    # Check database (slow path, but persists across restarts)
    try:
        db = get_db()
        cursor = db.conn.cursor()
        cursor.execute('SELECT username FROM task_users WHERE upid = ?', (upid,))
        row = cursor.fetchone()
        if row:
            username = row[0]
            # Update cache for future lookups
            with task_pegaprox_users_lock:
                task_pegaprox_users_cache[upid] = {'user': username, 'timestamp': time.time()}
            return username
    except Exception as e:
        logging.debug(f"Failed to get task user from DB: {e}")
    
    return None



def get_connected_manager(cluster_id):
    """Get a cluster manager, return (manager, None) if connected, (None, error_response) if not"""
    from flask import jsonify
    if cluster_id not in cluster_managers:
        return None, (jsonify({'error': 'Cluster not found'}), 404)
    manager = cluster_managers[cluster_id]
    if not manager.is_connected:
        if cluster_paused(manager):
            # not connected on purpose: the UI says paused, not offline
            return None, (jsonify({'error': CLUSTER_PAUSED_TEXT, 'code': 'CLUSTER_PAUSED',
                                   'paused': True, 'offline': True}), 503)
        return None, (jsonify({
            'error': 'Cluster not connected',
            'offline': True,
            'connection_error': manager.connection_error
        }), 503)
    return manager, None

def acting_user():
    """The identity an authorization decision should be made against.

    require_auth stashes the RAW stored record in g.current_user. That record carries no
    effective_role, so handing it straight to get_user_clusters gives an API token its
    OWNER's scope — and for an admin owner get_user_clusters answers None, "all clusters",
    which makes a caller's own filtering a no-op rather than a refusal. Every route that
    scopes its own output wants this function, not g.current_user.

    #491 — for an API token, floor the acting role to the token's grant (like
    build_authz_user) so an admin-owned scoped token can't reach clusters outside its
    scope. H2 (scale audit): reuse the user require_auth already fetched, else fetch just
    that one — don't re-scan the whole users table per cluster route, which is also why
    this does not simply call build_authz_user. MK Sep 2026, Aikido 700487434.
    """
    from flask import request, g
    user = getattr(g, 'current_user', None)
    if user is None:
        try:
            user = get_db().get_user(request.session['user']) or {}
        except Exception:
            from pegaprox.utils.auth import load_users
            user = load_users().get(request.session['user'], {})
    if request.session.get('api_token') and isinstance(user, dict) and 'effective_role' not in user:
        from pegaprox.utils.auth import apply_token_role
        user = apply_token_role(user, request.session.get('role'))
    return user


def caller_acts_as_admin():
    """rbac.acts_as_admin for the caller of this request. request.session['role'] is the
    account's role as stored: neither a token's floor nor a tenant override lowers it, so it
    is no answer to "may this caller skip the tenant checks". NS Oct 2026 (#1060)"""
    return acts_as_admin(acting_user())


def caller_tenant():
    """The tenant the caller of this request acts in (rbac.acting_tenant): None for a global
    admin, UNRESOLVED_TENANT, which no tenant is, for a role that resolves to no single one.

    MK Jan 2027 - the one tenant a delegate manages, as api/users.py has read it since
    December. The tenant stored on the account made an account of the default tenant that
    holds another tenant's role, as a directory mapping leaves one, a delegate of the
    default tenant."""
    from pegaprox.utils.rbac import acting_tenant, UNRESOLVED_TENANT
    if caller_acts_as_admin():
        return None
    return acting_tenant(dict(acting_user() or {})) or UNRESOLVED_TENANT


def find_user_key(users, name):
    """The key an account is stored under, for a username taken from a route, or None.

    The exact key first, then the lower-cased name. The admin routes used to lower-case
    first, and an OIDC fallback account kept the case of the subject id (oidc_Wd...), so
    it answered 404 everywhere: no edit, no delete, no 2FA reset (#1141). MK"""
    if not isinstance(name, str) or not name:
        return None
    if name in users:
        return name
    lowered = name.lower()
    return lowered if lowered in users else None


# MK Nov 2026 (#1367) - what follows the account name in each route under /api/users/, by
# method. The keys of the old OIDC accounts carry a '/' from the sub, so the name is a path
# and /api/users/x/2fa reads as "the second factor of x" and as "the account x/2fa" alike.
# tests/test_user_name_with_slash_1367.py holds this table against the url_map.
ACCOUNT_ROUTE_TAILS = {
    'GET': ('/vm-access', '/permissions'),
    'PUT': ('', '/password', '/permissions'),
    'DELETE': ('', '/2fa', '/oidc-binding', '/tenant-permissions/<tenant_id>'),
}
# the converters werkzeug matches with: path is [^/].*?, a plain variable one segment
_ACCOUNT_ROUTE_PATTERNS = {
    method: [re.compile('([^/].*?)' + '[^/]+'.join(re.escape(p) for p in re.split(r'<[^>]+>', tail)))
             for tail in tails]
    for method, tails in ACCOUNT_ROUTE_TAILS.items()
}


def account_route_readings(method, path):
    """Every account name the address `path` can stand for under `method`, one per route
    that matches it."""
    prefix = '/api/users/'
    if not path.startswith(prefix):
        return []
    rest = path[len(prefix):]
    found = (p.fullmatch(rest) for p in _ACCOUNT_ROUTE_PATTERNS.get('GET' if method == 'HEAD' else method, ()))
    return [m.group(1) for m in found if m]


def unambiguous_account(view):
    """For a route that takes an account name under /api/users/ (below require_auth): a
    request whose address also names another account the caller can see is refused with
    409, and nothing happens to either account.

    werkzeug answers DELETE /api/users/x/2fa with the 2FA route of x, also when it was sent
    to delete the account x/2fa: x would lose its second factor instead. Nothing in the
    request tells the two apart (the server decodes %2F before routing), so neither is
    done. Only accounts in the caller's own tenant count for a tenant-scoped caller: it
    cannot have meant another one, and a 409 must not tell it which names exist elsewhere."""
    import functools

    @functools.wraps(view)
    def guarded(*args, **kwargs):
        from flask import request, jsonify
        routed = kwargs.get('username')
        others = [n for n in account_route_readings(request.method, request.path) if n != routed]
        if not others:
            return view(*args, **kwargs)
        from pegaprox.utils.auth import load_users
        from pegaprox.utils.rbac import DEFAULT_TENANT_ID
        users = load_users()
        routed_key = find_user_key(users, routed)
        keys = {find_user_key(users, n) for n in others} - {None, routed_key}
        if keys and not caller_acts_as_admin():
            tenant = caller_tenant()
            keys = {k for k in keys if users[k].get('tenant_id', DEFAULT_TENANT_ID) == tenant}
        if keys:
            other = sorted(keys)[0]
            return jsonify({'error': f"This address also names the account '{other}', so it is not clear "
                                     f"which account is meant. Nothing was changed.",
                            'code': 'ACCOUNT_AMBIGUOUS', 'account': other}), 409
        return view(*args, **kwargs)

    guarded._pp_account_route = True
    return guarded


def kept_at_its_site(cluster_id):
    """The answer for another site's cluster (its id carries the site after a '~', which no
    cluster id of this instance holds) on a route that keeps its data on this instance
    (schedules): that site leads the cluster and runs what is kept for it, so a row stored
    here would never run. None for any other id."""
    from flask import jsonify
    if not isinstance(cluster_id, str) or '~' not in cluster_id or cluster_id in cluster_managers:
        return None
    return jsonify({'error': 'This is kept at the site that leads the cluster - set it up '
                             'there', 'code': 'FED_KEPT_THERE'}), 409


def check_cluster_access(cluster_id):
    """Check if current user can access a cluster based on tenant or VM ACLs.
    Returns (True, None) if allowed, (False, error_response) if not.
    """
    from flask import request, jsonify
    if not user_reaches_cluster(acting_user(), cluster_id, request.session.get('user', '')):
        return False, (jsonify({'error': 'Access denied to this cluster'}), 403)
    return True, None


def user_reaches_cluster(user, cluster_id, username=None):
    """What check_cluster_access decides, as a bool and for the `user` handed in, so a reader
    without a request (the live stream) can ask it for a subscriber. `username` defaults to
    the record's own. NS Jan 2027"""
    from pegaprox.utils.rbac import get_user_clusters
    allowed = get_user_clusters(user)
    if allowed is not None and cluster_id not in allowed:
        # #248: check VM ACLs as fallback — users with VM-level access can reach the cluster
        if username is None:
            username = user.get('username', '') if isinstance(user, dict) else ''
        from pegaprox.utils.rbac import load_vm_acls, acl_grants_user, acl_group_keys_for
        cluster_acls = load_vm_acls().get(cluster_id, {})
        # MK Dec 2026 - a row naming one of their directory groups as well. Groups that
        # cannot be read reach nothing; the rows naming the account still do (#635)
        try:
            gkeys = acl_group_keys_for(cluster_acls.values(), username,
                                       user.get('groups', []) if isinstance(user, dict) else [])
        except Exception as e:
            logging.error(f"[VM-ACL] directory groups of '{username}' unread for {cluster_id}: {e}")
            gkeys = frozenset()
        for vmid, acl in cluster_acls.items():
            if acl_grants_user(acl, username, gkeys):
                return True
        # #555: pool fallback — any pool grant in THIS cluster lets the user reach it
        # (per-VM gating still runs downstream via user_can_access_vm)
        try:
            groups = user.get('groups', []) if isinstance(user, dict) else []
            # sec-review: a {pool: []} row is truthy as a dict but grants nothing — match
            # the rest of the pool model (user_has_any_pool_access) and require a real perm.
            _pp = get_db().get_user_pool_permissions(cluster_id, username, groups)
            if any(p for p in _pp.values()):
                return True
        except Exception:
            pass
        return False
    return True


_BACKUP_VOLID_RES = (
    re.compile(r'[A-Za-z][A-Za-z0-9_.-]*:backup/(vm|ct)/([1-9][0-9]*)/[^/\s]+'),
    re.compile(r'[A-Za-z][A-Za-z0-9_.-]*:backup/vzdump-(qemu|lxc|openvz)-([1-9][0-9]*)-[^/\s]+'),
)


def backup_volid_guest(volid):
    """(vmid, 'qemu' or 'lxc') of the guest a backup was taken of, or None when `volid` is not
    a backup volume id of either shape PVE hands out: storage:backup/(vm|ct)/<id>/<time> of a
    backup server, storage:backup/vzdump-<type>-<id>-... of a file storage.

    MK Nov 2026 - the restore, verify and delete routes found the id anywhere in the string, so
    a path of the host with /ct/<own id>/ in it passed as a backup of the caller's own guest,
    and PVE restores a path as root when PegaProx signs in with root@pam's password."""
    for rx in _BACKUP_VOLID_RES:
        m = rx.fullmatch(str(volid or ''))
        if m:
            return int(m.group(2)), ('qemu' if m.group(1) in ('vm', 'qemu') else 'lxc')
    return None


# MK Jan 2027 - a VMID stands for one guest only while that guest exists. Its backups stay
# when it goes, and PVE gives the number to the next guest made, maybe another customer's: a
# grant on that one answered for every backup the number ever had, to list, browse, restore
# into the caller's VM and delete. So a backup is asked whether it was taken after the number
# last lost its guest (db.vmid_vacated_at), for a caller confined on the cluster; admins and
# operators of the whole cluster keep every backup.


def _vzdump_taken(cluster_id, node, volid, vmid):
    """Epoch at which the vzdump file `volid` was written, as the node's storage listing says
    (the file name has the node's wall clock only), None when nobody can say."""
    storage = str(volid).partition(':')[0]
    cm = cluster_managers.get(cluster_id)
    if cm is None or not node or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{0,63}', storage):
        return None
    r = cm._api_get(f"https://{cm.host}:{cm.api_port}/api2/json/nodes/{node}/storage/{storage}/content",
                    params={'content': 'backup', 'vmid': int(vmid)}, timeout=30)
    if r.status_code != 200:
        return None
    return next((b.get('ctime') for b in (r.json().get('data') or [])
                 if isinstance(b, dict) and b.get('volid') == volid), None)


def _guest_node(cluster_id, vmid):
    cm = cluster_managers.get(cluster_id)
    if cm is None:
        return None
    row = next((g for g in cm.get_vm_resources(max_age=5) or [] if str(g.get('vmid')) == str(vmid)), None)
    return (row or {}).get('node')


def backup_of_earlier_guest(cluster_id, user, volid=None, taken=None, seen=None, guest=None):
    """True when the backup was left by a guest that held its VMID before the one there now,
    and `user` is confined on the cluster (caller_is_scoped): the grant they hold is on the
    guest of today. Comes after the VMID check a route makes, it does not replace it.

    The backup is `volid` (its guest from the name, backup_volid_guest) or `guest`, (vmid,
    kind), where a route has the two without a volid (a PBS snapshot). `taken` is its epoch
    where a listing has one; else the time in a PBS snapshot's name, or of a vzdump file the
    node's listing. It may be a callable that gives it, asked only for a confined caller on a
    number that lost its guest: a route on a whole PBS group hands in one that lists the
    group (pbs._group_taken). A number that lost its guest and a backup of unknown time, or a
    state that cannot be read, count as the earlier guest's. `seen` is a dict a listing
    passes for all its rows."""
    seen = {} if seen is None else seen
    if guest is None:
        guest = backup_volid_guest(volid)
        if guest is None:
            return False
    vmid = int(guest[0])
    if ('confined', cluster_id) not in seen:
        seen[('confined', cluster_id)] = bool(caller_is_scoped(user, cluster_id))
    if not seen[('confined', cluster_id)]:
        return False
    key = ('vacated', cluster_id, vmid)
    try:
        if key not in seen:
            seen[key] = get_db().vmid_vacated_at(cluster_id, vmid)
        vacated = seen[key]
        if not vacated:
            return False
        if callable(taken):
            taken = taken()
        if isinstance(taken, str) and taken.isdigit():
            taken = int(taken)
        if isinstance(taken, bool) or not isinstance(taken, (int, float)) or taken <= 0:
            from pegaprox.core.recovery import backup_time
            taken = None
            if volid and ':backup/' in str(volid) and re.search(r'/\d{4}-\d{2}-\d{2}T', str(volid)):
                taken = backup_time(volid)
            elif volid:
                taken = _vzdump_taken(cluster_id, _guest_node(cluster_id, vmid), volid, vmid)
        return not isinstance(taken, (int, float)) or taken <= vacated
    except Exception as e:
        logging.warning(f"[BACKUP] which guest of {cluster_id}/{vmid} a backup is of cannot be told, "
                        f"refusing it: {type(e).__name__}: {e}")
        seen[key] = float('inf')
        return True


def backups_of_guests_now(cluster_id, user, rows):
    """The rows of a backup listing or of a storage's content without the backups
    backup_of_earlier_guest refuses, each judged by the ctime of its row. Rows of other
    content (disk images, ISOs) stay as they are."""
    seen = {}
    return [r for r in rows or []
            if not (isinstance(r, dict) and r.get('volid') and r.get('content', 'backup') == 'backup'
                    and backup_of_earlier_guest(cluster_id, user, r['volid'], r.get('ctime'), seen))]


def caller_is_scoped(user, cluster_id):
    """True when this caller is confined to specific resources in `cluster_id`.

    Confined means: they reached the cluster through a non-owning tenant (the #248 ACL / #555 pool
    fallback in check_cluster_access), OR they hold a pool grant here, OR they hold any VM-ACL entry
    here. Admins and plain cluster-wide operators (their tenant owns the cluster and they have no
    pool/ACL grant) are NOT confined and keep whole-cluster views.

    sec (private disclosure Sep 2026 — audit): the confinement predicate was open-coded in several
    endpoints as `(not is_owner) or user_has_any_pool_access(...)`, which misses the VM-ACL-scoped
    caller whose tenant DOES own the cluster — the Client Portal case. Those endpoints therefore
    treated a portal user as a cluster-wide operator and handed back the whole cluster. Centralised
    here so the rule can't drift between call sites again."""
    from pegaprox.utils.rbac import (get_user_clusters, user_has_any_pool_access, get_vm_acls,
                                     acls_unavailable, acl_grants_user, acl_group_keys_for)
    if not user:
        return True   # unknown identity → treat as confined (fail closed)
    if acts_as_admin(user):
        return False
    username = user.get('username', '')
    if not username:
        # MK Jan 2027 - pool grants and VM ACLs are found by the username, and the record
        # as stored (g.current_user, acting_user()) has none: on it no grant ever matched
        # and a caller held to one guest passed for an operator of the whole cluster.
        # Without the name there is no telling, so confined (_request_caller has the name)
        return True
    tenant_clusters = get_user_clusters(user, include_pools=False)
    if tenant_clusters is not None and cluster_id not in tenant_clusters:
        return True
    try:
        if user_has_any_pool_access(user, cluster_id):
            return True
    except Exception:
        return True
    try:
        _acls = get_vm_acls()
        if acls_unavailable(_acls):
            # the store no longer raises on a failed read, it answers with an empty
            # snapshot - which would walk past this loop and report "not confined".
            # Same answer as the except below: cannot tell, so treat as confined.
            return True
        _rows = _acls.get(cluster_id, {}) or {}
        # MK Dec 2026 - a row naming one of their directory groups confines them too; a failed
        # read of the groups raises into the except below: confined (#635)
        _gkeys = acl_group_keys_for(_rows.values(), username, user.get('groups', []))
        for _vmid, acl in _rows.items():
            # the wildcard counts here too: a user whose only reach is a '*' row is
            # still confined to that row's VM, not a cluster-wide operator
            if acl_grants_user(acl, username, _gkeys):
                return True
    except Exception:
        return True
    return False


def job_sender(session, caller):
    """Who a job that runs on after its request acts for, as the route judged it. The job
    asks job_sender_refusal with it before it sends its next call."""
    from pegaprox.utils.rbac import quota_tenant
    session = session or {}
    token = bool(session.get('api_token'))
    return {'user': session.get('user', ''), 'api_token': token,
            'role': session.get('role') if token else None,
            'token_id': session.get('token_id') if token else None,
            'created_at': (caller or {}).get('created_at') or '',
            'tenant': quota_tenant(caller or {})}


def job_sender_refusal(sender, cluster_id, perms):
    """Why the route would turn the sender of a job away now, or None.

    MK Jan 2027 - a deploy is judged once, when it is asked for, and its job posts with the
    cluster's own credentials minutes or an hour later, after a pull, a download or a clone.
    By then the account may be deleted (or made again under its name), disabled, kept to the
    Client Portal, in another tenant, confined to some guests, without the cluster or a
    permission, or its API token revoked. Read by the account's own row; one that cannot be
    read sends nothing. A token relayed by another site has no id here and is held to its
    role alone, as schedules._creator holds it."""
    from pegaprox.utils.auth import resolve_authz_user, api_token_alive
    from pegaprox.utils.rbac import has_permission, portal_only_holds, quota_tenant
    name = (sender or {}).get('user') or ''
    if not name:
        return 'no account sent it'
    if sender.get('api_token') and sender.get('token_id') is not None \
            and api_token_alive(sender['token_id']) is not True:
        return f'the API token {name} sent it with is revoked or expired'
    auth = {'user': name}
    if sender.get('api_token'):
        auth.update(api_token=True, role=sender.get('role'))
    user = resolve_authz_user(auth)
    if not user or (user.get('created_at') or '') != (sender.get('created_at') or ''):
        return f'{name} is not the account that sent it any more'
    if not user.get('enabled', True):
        return f'{name} is disabled'
    if portal_only_holds(user):
        return f'{name} may only use the Client Portal'
    for perm in perms:
        if perm and not has_permission(user, perm):
            return f'{name} no longer holds {perm}'
    if caller_is_scoped(user, cluster_id):
        return f'{name} no longer reaches this cluster as a whole'
    if quota_tenant(user) != sender.get('tenant'):
        return f'{name} acts in another tenant now'
    return None


def clusters_seen_whole(user):
    """The clusters `user` is confined in none of (caller_is_scoped), or None when nothing
    confines them anywhere: every cluster, and what belongs to none.

    MK Jan 2027 - None from get_user_clusters only says that no tenant narrows the caller:
    an admin, or an account of the default tenant without a cluster list. A VM ACL row or a
    pool grant still holds such an account to some guests, and the audit log and the
    installation-wide features read that None as "sees everything". Every cluster the
    installation knows is asked then: the stored ones, the loaded ones, and each ESXi host
    by the key its guests' ACL rows have (<prefix>:<host id>). The rows of a cluster that is
    gone confine nobody."""
    from pegaprox.globals import vmware_managers
    from pegaprox.utils.rbac import get_user_clusters, get_vm_acls
    theirs = get_user_clusters(user, include_pools=False)
    if theirs is not None:
        return [c for c in theirs if not caller_is_scoped(user, c)]
    if acts_as_admin(user):
        return None
    known = set(cluster_managers)
    try:
        known.update(r['id'] for r in get_db().conn.execute('SELECT id FROM clusters').fetchall())
    except Exception as e:
        # cannot tell which clusters there are: not the whole of them either
        logging.warning(f"[authz] the clusters could not be read to scope a caller: {e}")
        return [c for c in sorted(known) if not caller_is_scoped(user, c)]
    known.update(k for k in (get_vm_acls() or {})
                 if isinstance(k, str) and k.partition(':')[2] in vmware_managers)
    whole = [c for c in sorted(known) if not caller_is_scoped(user, c)]
    return None if len(whole) == len(known) else whole


def affinity_rules_in_view(user, rules, cluster_id=None):
    """The affinity rules `user` may read. A rule names every guest it groups, so a caller
    confined in the rule's cluster (caller_is_scoped) only gets the rules whose members it
    may all view; a rule without members or with a member that is no vmid stays out.

    MK Nov 2026 - one place for the cluster route and the flat /api/affinity-rules list,
    which had only filtered by cluster and so named the other pools' guests. The cluster
    is `cluster_id`, else the rule's own cluster_id (the flat list mixes clusters)."""
    from pegaprox.utils.rbac import user_can_access_vm, acts_as_admin
    scoped = {}

    def _visible(rule):
        cid = cluster_id or rule.get('cluster_id')
        if not cid:
            # a row without a cluster belongs to no tenant
            return acts_as_admin(user)
        if cid not in scoped:
            scoped[cid] = caller_is_scoped(user, cid)
        if not scoped[cid]:
            return True
        members = rule.get('vm_ids') or rule.get('vms') or []
        if not members:
            return False
        try:
            return all(user_can_access_vm(user, cid, int(v), 'vm.view') for v in members)
        except (TypeError, ValueError):
            return False

    return [r for r in rules if _visible(r)]


_affinity_rules_off_said = set()


def affinity_rule_in_force(cluster_id, rule):
    """Whether a stored affinity rule may still act: its author, read by its own row as it
    stands now, passes what create_cluster_affinity_rule asked (cluster.config, vm.migrate on
    every member).

    MK Jan 2027 - the route asked once and stored no author. The balancer migrates the
    members of an enforced rule with the cluster's credentials on every cycle, and the
    migrate routes refuse a move that breaks one, so a rule went on moving a guest that had
    been taken from its author and given to another tenant's customer, and held that
    customer's own moves back. Asked wherever a rule is applied, as a schedule asks its
    creator before each run (#1093). Fails closed: a missing, disabled or unreadable author
    and a check that raised mean the rule does not act. A rule with no author on record
    (older than the column, or derived from ProxLB tags) acts as before. Logged once while off."""
    name = rule.get('created_by') or ''
    if not name:
        return True
    from pegaprox.utils.auth import resolve_authz_user
    from pegaprox.utils.rbac import has_permission, user_can_access_vm
    why = f"its author '{name}' is gone or may no longer make it"
    try:
        author = resolve_authz_user({'user': name})
        ok = bool(author and author.get('enabled', True) and has_permission(author, 'cluster.config'))
        if ok and not acts_as_admin(author):
            for v in rule.get('vm_ids') or rule.get('vms') or []:
                # the route takes vmids only; anything else is an admin's to name
                if not (isinstance(v, int) or str(v).isdigit()) \
                        or not user_can_access_vm(author, cluster_id, int(v), 'vm.migrate'):
                    ok = False
                    break
    except Exception as e:
        ok, why = False, f"the rights of its author '{name}' could not be read ({type(e).__name__})"
    said = (cluster_id, rule.get('id'))
    if ok:
        _affinity_rules_off_said.discard(said)
    elif said not in _affinity_rules_off_said:
        _affinity_rules_off_said.add(said)
        logging.warning(f"[AFFINITY] rule '{rule.get('name')}' ({rule.get('id')}) of {cluster_id} "
                        f"is not applied: {why}")
    return ok


def alert_rule_in_force(rule):
    """Whether a stored alert rule of a cluster may still read and send: its author, read by
    its own row as it stands now, passes what create_cluster_alert asked (cluster.config,
    and not confined in the rule's cluster, which a cluster its tenant no longer holds is).

    MK Jan 2027 - the route asked once and stored no author, and the alert loops read the
    rule's guest, node or cluster with the cluster's credentials and post names and values
    to its channels for as long as it is stored. A cluster handed to another tenant went on
    reporting the new tenant's guests into the channel of the old tenant's administrator.
    Fails closed on an author that is gone, disabled or cannot be read. A rule with no
    author on record (older than the field, or made through POST /api/alerts) acts as before."""
    name = rule.get('created_by') or ''
    if not name:
        return True
    from pegaprox.utils.auth import resolve_authz_user
    from pegaprox.utils.rbac import has_permission
    try:
        author = resolve_authz_user({'user': name})
        return bool(author and author.get('enabled', True)
                    and has_permission(author, 'cluster.config')
                    and not caller_is_scoped(author, rule.get('cluster_id') or ''))
    except Exception as e:
        logging.debug(f"[ALERTS] the author of rule {rule.get('id')} could not be read: {type(e).__name__}")
        return False


def alert_scope(user, cluster_id):
    """Which alerts of `cluster_id` `user` may read: a predicate over what an alert is
    about (target_type, target_id), or None for all of them.

    A caller confined in the cluster (caller_is_scoped) gets the cluster's own and those
    of the guests it may view. Nothing about a node: its pools, OSDs, clock and QDevice, a
    node threshold, a task without a guest - a pool or guest grant reaches none of them,
    and the alerts name the nodes. Nor anything of the cluster's configuration as a whole
    ('config': what a drift scan counted, a cross-cluster vNet), which the routes refuse
    it (require_unconfined). A cluster-wide caller gets them all, a node's only with
    node.view, which the node pages ask, and a guest's only with vm.view, which the guest
    list and the guest routes ask. The active-alerts list and the push inbox both go by
    this, so the bell shows nothing the list does not. Fails closed."""
    from pegaprox.utils.rbac import user_can_access_vm, has_permission
    try:
        confined = caller_is_scoped(user, cluster_id)
    except Exception:
        confined = True
    if confined:
        def _sees(target_type, target_id):
            if target_type == 'cluster':
                return True
            if target_type != 'vm':
                return False
            try:
                return bool(user_can_access_vm(user, cluster_id, int(target_id), 'vm.view'))
            except Exception:
                return False
        return _sees
    # MK Jan 2027 - vm.view is asked as node.view is: a role without it gets no guest list,
    # and read every guest's alerts here. Each fails closed on its own.
    hidden = set()
    for target, perm in (('node', 'node.view'), ('vm', 'vm.view')):
        try:
            if has_permission(user, perm):
                continue
        except Exception:
            pass
        hidden.add(target)
    if not hidden:
        return None
    return lambda target_type, target_id: target_type not in hidden


# MK Oct 2026 - what a confined caller does not get of a node's maintenance: the guests in it
# (moving, pending, failed, placed off their pin, the templates moved or left behind) and the
# HA rules held off over them, which the maintenance plan does not show such a caller either.
# Status, counts and the note stay; the note names no guest.
MAINTENANCE_GUEST_FIELDS = ('failed_vms', 'pending_vms', 'current_vm', 'off_pin_vms',
                            'templates_moved', 'templates_left', 'ha_rules_off', 'ha_rules_kept_on',
                            # how the node left its OCFS2 domain: a busy leave names what held a mount
                            'ocfs2')


def sees_whole_maintenance(user, cluster_id):
    """Whether `user` gets the guests of a maintenance in `cluster_id`: when caller_is_scoped
    says no. An admin a tenant override lowers where they live is asked as that role (see
    rbac.acts_as_admin). Fails closed."""
    try:
        return not caller_is_scoped(user, cluster_id)
    except Exception as e:
        logging.warning(f"[MAINT] scope on {cluster_id} unknown, maintenance guests left out: {e}")
        return False


def maintenance_without_guests(task):
    """A maintenance task as to_dict() gives it, less MAINTENANCE_GUEST_FIELDS. A new dict."""
    if not isinstance(task, dict):
        return task
    return {k: v for k, v in task.items() if k not in MAINTENANCE_GUEST_FIELDS}


def nodes_in_maintenance_view(nodes):
    """Whether a node map of get_node_status() (or of /node-progress) has a maintenance on it."""
    return isinstance(nodes, dict) and any(
        isinstance(n, dict) and n.get('maintenance_task') for n in nodes.values())


def nodes_without_maintenance_guests(nodes):
    """The node map with every maintenance_task less its guests. get_node_status() answers
    from the manager's cache, which the broadcast loop shares: the nodes that change are
    copies, the map is never written to."""
    return {name: (dict(n, maintenance_task=maintenance_without_guests(n['maintenance_task']))
                   if isinstance(n, dict) and isinstance(n.get('maintenance_task'), dict) else n)
            for name, n in nodes.items()}


# MK Nov 2026 - the node reads a confined caller polls (/metrics from every open tab) take the
# guest list the broadcast loop read a moment ago instead of walking the cluster once more.
# Placing a guest (restore, clone, migrate) asks a fresh one.
GUEST_NODES_AGE = 6


def guest_nodes_of(user, cluster_id, mgr, max_age=0):
    """The nodes of `cluster_id` a guest `user` may see (vm.view) runs on, as a set.

    One rule for where a confined caller may place a guest (restore, clone, migrate) and for
    which nodes they may read. Asked guest by guest: get_user_vms knows the VM-ACLs only, so a
    caller confined by a pool came back as unrestricted (#1081). Raises when the guest list did
    not answer - an unread list is not a caller without guests."""
    from pegaprox.utils.rbac import user_vm_access
    if mgr is None:
        raise LookupError(f'no manager for {cluster_id}')
    rows = mgr.get_vm_resources(max_age=max_age) if max_age else mgr.get_vm_resources()
    if getattr(rows, 'unavailable', False):
        raise RuntimeError(f'the guest list of {cluster_id} did not answer')
    # the account read once for all guests, not the per-VM gate per row
    may_view = user_vm_access(user, cluster_id, 'vm.view')
    nodes = set()
    for r in rows or []:
        node = r.get('node')
        # one guest per node is enough, the rest of that node is not asked
        if not node or node in nodes or not str(r.get('vmid', '')).isdigit():
            continue
        if may_view(int(r['vmid']), r.get('type')):
            nodes.add(node)
    return nodes


def _request_caller():
    """acting_user() with the username its stored record does not carry, which the pool and
    ACL checks key on. No load of the whole users table: these run on polled reads."""
    from flask import request
    user = acting_user()
    if not user:
        return None
    user = dict(user)
    user.setdefault('username', request.session.get('user', ''))
    return user


# MK Nov 2026 - a polled node read of a confined caller takes the node set its stream's
# resources pass found (realtime._sse_node_scope, renewed about every 10 s while a tab is
# open), or one an earlier read worked out, when that is at most this many seconds old. The
# Client Portal case, one guest among 10k, asks nearly every guest for its one node, and
# /metrics alone is polled every 15 s per tab. Placing a guest (max_age=0) never takes it.
GUEST_SCOPE_REUSE = 30
_read_node_scope = {}
_read_node_scope_lock = threading.Lock()


def _node_scope_key(cluster_id, who):
    """The key the stream keeps a node set under: cluster, account, the role it acts with.
    None without a username, so two callers can never share one."""
    username = who.get('username')
    if not username:
        return None
    return (cluster_id, username, who.get('effective_role', who.get('role')))


def _reused_node_scope(key):
    now = time.monotonic()
    try:
        from pegaprox.utils import realtime
        had = realtime._sse_node_scope.get(key)
    except Exception:
        had = None
    # only a node set: "whole cluster" or "unseen" of the stream are no answer for a read
    if had is not None and isinstance(had[1], frozenset) and now - had[0] <= GUEST_SCOPE_REUSE:
        return set(had[1])
    had = _read_node_scope.get(key)
    if had is not None and now - had[0] <= GUEST_SCOPE_REUSE:
        return set(had[1])
    return None


def _keep_node_scope(key, nodes):
    now = time.monotonic()
    with _read_node_scope_lock:
        _read_node_scope[key] = (now, frozenset(nodes))
        if len(_read_node_scope) > 4096:
            for k in [k for k, (t, _n) in _read_node_scope.items() if now - t > GUEST_SCOPE_REUSE]:
                del _read_node_scope[k]
            if len(_read_node_scope) > 4096:
                _read_node_scope.clear()


def forget_node_scopes():
    """Drop every node set kept for the reads and the streams (tests: the next cluster_1 has
    other guests on other nodes)."""
    with _read_node_scope_lock:
        _read_node_scope.clear()
    try:
        from pegaprox.utils import realtime
        with realtime._sse_node_scope_lock:
            realtime._sse_node_scope.clear()
    except Exception:
        pass


def caller_guest_nodes(cluster_id, max_age=GUEST_NODES_AGE, user=None):
    """None when the caller of this request sees every node of `cluster_id` (the admin, an
    operator of the cluster), else the set of nodes their guests run on (guest_nodes_of).
    Confined when caller_is_scoped cannot tell. Raises when the guests cannot be read.
    max_age > 0 (a polled read) may take a node set of the last GUEST_SCOPE_REUSE seconds."""
    who = user if user is not None else _request_caller()
    if not who:
        return set()
    try:
        scoped = caller_is_scoped(who, cluster_id)
    except Exception as e:
        logging.warning(f"[SCOPE] scope on {cluster_id} unknown, asked as confined: {e}")
        scoped = True
    if not scoped:
        return None
    key = _node_scope_key(cluster_id, who) if max_age else None
    if key is not None:
        reused = _reused_node_scope(key)
        if reused is not None:
            return reused
    nodes = guest_nodes_of(who, cluster_id, cluster_managers.get(cluster_id), max_age)
    if key is not None:
        _keep_node_scope(key, nodes)
    return nodes


def node_map_for_caller(cluster_id, nodes):
    """A node map of get_node_status() or of /node-progress as the caller of this request may
    see it. Whole for the admin and an operator of the cluster. A confined caller gets the
    nodes their own guests run on, a maintenance there without the guests in it, and {} when
    their guests cannot be read. The map is the manager's cache, which the broadcast loop
    shares: a cut is a new dict, the map is never written to."""
    if not isinstance(nodes, dict):
        return nodes
    try:
        mine = caller_guest_nodes(cluster_id)
    except Exception as e:
        logging.warning(f"[SCOPE] guests on {cluster_id} unread, no nodes for a confined caller: {e}")
        return {}
    if mine is None:
        return nodes
    return nodes_without_maintenance_guests({name: n for name, n in nodes.items() if name in mine})


def require_guest_node(cluster_id, node, user=None, max_age=GUEST_NODES_AGE):
    """Gate for a route about one node of `cluster_id`. None when the caller sees every node
    there or one of their guests runs on `node`, else the error response to return: 403 when
    none does, 503 when their guests cannot be read."""
    from flask import jsonify
    try:
        mine = caller_guest_nodes(cluster_id, max_age=max_age, user=user)
    except Exception as e:
        logging.error(f"[SCOPE] cannot read the caller's guests on {cluster_id}: {e}")
        return jsonify({'error': 'Cannot read your guests on this cluster - check the server logs'}), 503
    if mine is None or (isinstance(node, str) and node in mine):
        return None
    return jsonify({'error': 'Access denied: none of your guests run on this node'}), 403


def incus_create_members(cluster_id, user=None):
    """The members of an Incus cluster a confined caller who makes guests there may see for
    a create: every member, as the create route takes any of them (or lets Incus place the
    guest). Empty for anyone else and on any other cluster. Such a caller holds vm.create and
    a grant on a project that carries vm.create or pool.admin (incus_policy.create_grants).
    MK Dec 2026 - a tenant whose granted project held no guest yet saw no member at all, and
    the create wizard had no member to read the images, pools and networks of (seen on Incus
    7.0.2). The member list, the pools and the networks of a member are what it gets beyond
    its guests' members; nothing of another tenant's guests."""
    mgr = cluster_managers.get(cluster_id)
    if getattr(mgr, 'cluster_type', None) != 'incus':
        return frozenset()
    who = user if user is not None else _request_caller()
    if not who:
        return frozenset()
    from pegaprox.utils.rbac import has_permission
    if not has_permission(who, 'vm.create'):
        return frozenset()
    caller = incus_caller(who, cluster_id)
    if caller is None or not caller.confined or not caller.projects:
        return frozenset()
    try:
        return frozenset(n for n in (mgr.get_node_status() or {}) if isinstance(n, str))
    except Exception as e:
        logging.warning(f"[SCOPE] members of {cluster_id} unread for a create: {e}")
        return frozenset()


def started_incus_task(mgr, upid, starter, user):
    """Whether the caller started an Incus create, clone, pull or import of ours, whose
    starter (new_task_owner, new_task_starter) is `starter`; user: the caller's authz user.

    MK Jan 2027 - the account's name is also on an API token of it minted on a narrower
    role, and the name alone let such a token cancel, read and list what its owner started.
    The name counts for a session and a token on the account's own role; any other token
    started only what it started itself, as a bulk run keeps its token (vms._may_cancel)."""
    from flask import request
    from pegaprox.utils.rbac import acts_as_account
    if not (isinstance(starter, str) and starter and starter == request.session.get('user')):
        return False
    if acts_as_account(user):
        return True
    tid = request.session.get('token_id') if request.session.get('api_token') else None
    read = getattr(mgr, 'new_task_token', None)
    return tid is not None and callable(read) and read(upid) == tid


def scope_vm_rows(cluster_id, rows, *, vmid_key='vmid', type_key='type'):
    """Filter a list of per-VM row dicts to the VMs the current caller may actually see.

    MK Sep 2026 (#773 follow-up audit) — several read endpoints (costs / power / topology /
    top-vms) enumerate EVERY VM on a cluster via get_vm_resources() and hand back per-VM rows
    (vmid / name / node / usage / cost). check_cluster_access above only gates cluster
    REACHABILITY — its own #555 pool fallback (line 402) admits a pool-scoped user and defers
    "per-VM gating downstream" — so without this filter a pool-/ACL-scoped user received per-VM
    data for VMs outside their grant (the same class as the #773 /resources leak).

    Admins and plain cluster-wide operators keep every row (user_can_access_vm returns True for
    them); a pool-/ACL-scoped caller is confined to their VMs. A row whose vmid can't be parsed
    is dropped (fail closed).

    MK Dec 2026 - this asked user_can_access_vm row by row, and that is four or five SQL
    statements and a walk over the cluster's ACL rows per guest: 2-3 s of blocked hub for one
    global search at 10k guests, for a plain operator as well. user_vm_access reads the account
    once and answers each row from that."""
    from flask import request
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import user_vm_access
    user = build_authz_user(request.session.get('user', ''), request.session)
    may_view = user_vm_access(user, cluster_id, 'vm.view')
    out = []
    for r in rows or []:
        try:
            vmid = int(r.get(vmid_key))
        except (TypeError, ValueError):
            continue
        if may_view(vmid, r.get(type_key)):
            out.append(r)
    return out


def without_foreign_guests(cluster_id, rows):
    """Storage content rows without the guests of another hypervisor, for a confined caller.

    NS Jan 2027 - Proxmox VE lists an ESXi import storage as one row per VM of that host:
    content 'import', format 'vmx', the VM's name and datastore in the volid, and no vmid, the
    VM is not of this cluster. With no vmid the row passed the content routes as shared
    content, an ISO would, to everybody, while get_esxi_vms refuses a confined caller that
    very inventory. What was uploaded to an import directory (ova, vmdk, qcow2) stays shared.
    Asked only when such a row is there."""
    def foreign(r):
        return isinstance(r, dict) and r.get('content') == 'import' and r.get('format') == 'vmx'
    rows = list(rows or [])
    if any(foreign(r) for r in rows) and require_unconfined(cluster_id):
        return [r for r in rows if not foreign(r)]
    return rows


def scope_job_rows(cluster_id, rows, *, vmid_key='vmid', type_key='type', status_key='status'):
    """scope_vm_rows for the rows of deploy jobs (OCI runs, blueprint and template-library
    deployments). MK Jan 2027 - such a row names the guest the job is to make: the number
    free when it was queued, or the one typed in, reserved by nothing and kept by a job
    that failed. Whoever holds a guest on it by now passed scope_vm_rows for a job that was
    never theirs, with its image, starter and error. Only a 'completed' job made the guest
    its VMID names, and a confined caller (caller_is_scoped) cannot start a deploy: it gets
    the completed rows, then cut per guest. Cluster-wide callers keep every row."""
    rows = list(rows or [])
    if rows and caller_is_scoped(_request_caller(), cluster_id):
        rows = [r for r in rows if r.get(status_key) == 'completed']
    return scope_vm_rows(cluster_id, rows, vmid_key=vmid_key, type_key=type_key)


def check_pbs_access(pbs_id):
    """Check if current user can access a PBS server based on its linked clusters.
    Returns (True, None) if allowed, (False, error_response) if not.
    
    A PBS server is accessible if:
    - User is admin (full access), OR
    - PBS has no linked_clusters (backward compatibility - accessible to all), OR
    - User has access to at least one of the PBS's linked clusters
    """
    from flask import request, jsonify
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import get_user_clusters
    from pegaprox.globals import pbs_managers

    # Check if PBS exists
    if pbs_id not in pbs_managers:
        return False, (jsonify({'error': 'PBS server not found'}), 404)

    pbs_mgr = pbs_managers[pbs_id]
    # #491 — floor an admin-owned scoped API token to its effective_role so a viewer/user token
    # can't ride the owner's stored admin role past the linked-cluster tenant gate below (mirrors
    # check_cluster_access). get_user_clusters() already honors effective_role.
    user = build_authz_user(request.session.get('user', ''), request.session)

    # Admins have full access - not one a tenant override lowered where they live
    if acts_as_admin(user):
        return True, None
    
    # Get PBS linked clusters
    pbs_linked = pbs_mgr.linked_clusters or []
    
    # If PBS has no linked clusters, allow access (backward compatibility)
    if not pbs_linked:
        return True, None
    
    # Get user's allowed clusters
    user_clusters = get_user_clusters(user)
    
    # If user has access to all clusters (None), allow
    if user_clusters is None:
        return True, None
    
    # Check if user has access to at least one linked cluster
    for cluster_id in pbs_linked:
        if cluster_id in user_clusters:
            return True, None
    
    return False, (jsonify({'error': 'Access denied to this PBS server'}), 403)


def bounded_limit(value, default=50, maximum=1000):
    """Clamp a caller-supplied row limit.

    NS Sep 2026 (audit) — several routes took ?limit= with Flask's type=int, which stops
    a string but not `?limit=99999999`, and handed it straight to a SQL LIMIT or to the
    upstream PVE/PBS API. type=int is a parser, not a bound.

    1000 is deliberately generous: the frontend's largest ask on these routes is 200.
    The audit CSV export is NOT routed through here — it documents ?limit=10000 in the
    UI and is a deliberate export, so capping it would break a feature rather than close
    a hole.
    """
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    if n <= 0:
        return default
    return min(n, maximum)


def require_unconfined(cluster_id, user=None):
    """sec (audit): guard for a WHOLE-CLUSTER operation — one with no per-object notion, so
    user_can_access_vm has nothing to ask about: rebooting a node, draining it, rewriting the
    cluster's credentials or network, arming fencing, wiping a disk.

    check_cluster_access gates reachability and its #248/#555 fallbacks deliberately admit a
    pool-/ACL-scoped caller, deferring the real decision downstream. For these routes downstream
    is where the decision has to happen, and the only correct answer for a confined caller is no.

    user: the identity to ask about. A read the UI polls passes _request_caller(), which is
    the record require_auth already fetched; without it the whole users table is loaded.

    Returns an error response to `return`, or None when the caller may proceed."""
    from flask import request, jsonify
    from pegaprox.utils.auth import build_authz_user
    if user is None:
        user = build_authz_user(request.session.get('user', ''), request.session)
    if caller_is_scoped(user, cluster_id):
        return jsonify({'error': 'Access denied: this action affects the whole cluster'}), 403
    return None


def rates_for_caller(rates):
    """A power or cost rates row as the caller of this request may read it.

    NS Jan 2027 - the figures and the currency go to everyone who reached the row, their own
    report is costed with them. The note, the time of the last save and the account that
    made it are the operator's: they stay for a caller not confined in the row's cluster,
    as the host profiles with the same three fields ask of their readers (require_unconfined),
    and on the shared '__default__' row, which no tenant owns, for an administrator. The row
    names its own cluster: one without rates of its own is answered with the default row.
    Returns `rates` itself or a copy with the three emptied."""
    if not isinstance(rates, dict):
        return rates
    cid = rates.get('cluster_id')
    if cid == '__default__':
        whole = caller_acts_as_admin()
    else:
        whole = not caller_is_scoped(_request_caller(), cid)
    return rates if whole else dict(rates, notes='', updated_at=None, updated_by='')


def confined_root_refusal(what):
    """The 403 for a caller confined on the cluster who asks for a change Proxmox keeps for
    root@pam (#1102). MK Jan 2027 - moved here from api/vms.py, the backup jobs answer with
    it too."""
    from flask import jsonify
    return jsonify({'error': f'{what[:1].upper()}{what[1:]} is a change Proxmox keeps for root@pam. '
                             'It reaches the host, so it needs access to the whole cluster.',
                    'code': 'PVE_ROOT_CLUSTER_WIDE'}), 403


def caller_unconfined():
    """Whether the caller of this request sees every cluster and no tenant override lowers
    them where they live: the bar of the banners, the interface lock and the HA routes
    (api/ha._unconfined). False when that cannot be told."""
    from flask import request
    try:
        from pegaprox.api.ha import _unconfined
        from pegaprox.utils.auth import build_authz_user
        session = getattr(request, 'session', None) or {}
        return _unconfined(build_authz_user(session.get('user', ''), session)) is True
    except Exception as e:
        logging.warning(f"[authz] could not resolve the caller's cluster scope: {e}")
        return False


def refuse_confined(what):
    """403 for a caller limited to a tenant or to specific clusters (caller_unconfined), None
    for one who may go on. `what` opens the answer: "<what> is for accounts that ...".

    MK Dec 2026 - for a route that acts on the whole installation or reads what belongs to all
    of it (plugins, the alert channels, the support bundle): a permission held inside one
    tenant, or for some clusters, is no say over what every tenant shares."""
    from flask import jsonify
    if caller_unconfined():
        return None
    return jsonify({'error': f'{what} is for accounts that are not limited to a tenant '
                             'or to specific clusters'}), 403


def tenant_quota_gate(user, what, adds, cluster='', hold=None):
    """The tenant quota for an operation that adds guests or resources: (refusal, warning).

    `adds` is {vms, cores, memory_gb, disk_gb} or a callable returning it, called only when the
    caller's tenant has a quota at all (it may cost a call to the cluster). 'block' refuses
    with 403 like the create routes; 'warn' lets it through, writes an audit line and hands
    back what the caller adds to its answer as quota_warning. Open on a failed check, as the
    create routes are: a quota bug must not stop the work. MK Oct 2026

    hold: where the operation lands, {'cluster_id', 'vmid' or 'vmids', 'grow', 'fill', 'ttl',
    'key', 'alive'} (rbac.quota_hold). The check and the hold on what it lets through are taken
    under one lock per tenant, so two operations at once do not both fit into one slot, and
    every check after it counts the hold until the cluster shows the guest or the growth.
    A request that ends in a refusal or an error (400 and up) drops its hold again;
    quota_hold_alive() ties it to a task that runs on after the answer."""
    from flask import jsonify
    from pegaprox.utils import rbac
    tid = rbac.quota_tenant(user)
    try:
        if not rbac.tenant_has_quota(tid):
            return None, None
    except Exception as e:
        logging.debug(f"[quota] {what} pre-flight skipped: {e}")
        return None, None
    tok = None
    with rbac.quota_tenant_lock(tid):
        try:
            a = adds() if callable(adds) else adds
            if not a:
                return None, None
            seen = {}
            v = rbac.quota_verdict(tid, add_vms=a.get('vms', 0), add_cores=a.get('cores', 0),
                                   add_mem_gb=a.get('memory_gb', 0), add_disk_gb=a.get('disk_gb', 0),
                                   counted=seen)
        except Exception as e:
            logging.debug(f"[quota] {what} pre-flight skipped: {e}")
            return None, None
        msg = ''
        if v is not None:
            msg = (f"Tenant quota exceeded ({', '.join(v['violations'])}) - usage {v['usage']} "
                   f"vs quota {v['quota']}")
            if v.get('enforce') == 'block':
                return (jsonify({'error': msg, 'quota': v}), 403), None
        if hold:
            try:
                tok = _hold_quota(rbac, tid, a, hold, seen)
            except Exception as e:
                logging.debug(f"[quota] {what}: no hold kept: {e}")
    if v is None:
        return None, None
    try:
        from pegaprox.utils.audit import log_audit
        log_audit((user or {}).get('username') or 'system', 'tenant.quota_warning',
                  f"{what}: {msg}", cluster=cluster or None, cluster_id=(hold or {}).get('cluster_id'))
    except Exception:
        pass
    return None, {'violations': v['violations'], 'usage': v['usage'], 'quota': v['quota'],
                  'message': msg}


def _hold_quota(rbac, tid, adds, hold, seen):
    cid = hold.get('cluster_id')
    vmids = hold.get('vmids')
    if vmids is None:
        vmids = [hold['vmid']] if hold.get('vmid') not in (None, '') else []
    base = None
    if hold.get('grow') and len(vmids) == 1:
        try:
            base = (seen.get(cid) or {}).get(int(vmids[0]))
        except (TypeError, ValueError):
            base = None
    tok = rbac.quota_hold(tid, cid, adds, vmids=vmids, grow=bool(hold.get('grow')), base=base,
                          ttl=hold.get('ttl'), key=hold.get('key'), alive=hold.get('alive'),
                          fill=bool(hold.get('fill')))
    if tok is None:
        return None
    from flask import g, has_request_context, after_this_request
    if has_request_context():
        g.quota_holds = getattr(g, 'quota_holds', []) + [tok]

        @after_this_request
        def _drop_unless_it_went_through(resp):
            if resp.status_code >= 400:
                rbac.quota_release(tok)
            return resp
    return tok


def quota_hold_alive(alive=None, vmids=None, key=None):
    """Tie the hold this request's quota gate took to the task that carries the work on:
    alive() answering False (the task failed) drops it; vmids once the landing VMID is
    known, key for a release from elsewhere (rbac.quota_release_key)."""
    from flask import g, has_request_context
    if not has_request_context():
        return
    from pegaprox.utils import rbac
    for tok in getattr(g, 'quota_holds', []):
        rbac.quota_hold_update(tok, vmids=vmids, alive=alive, key=key)


def guest_size(manager, node, vm_type, vmid):
    """{cores, memory_gb, disk_gb} of a guest as the tenant quota counts it: cores and memory
    from its row in the live view the manager keeps, disk from every volume in its config
    (the row's maxdisk is the boot disk, or a container's rootfs, alone). Where the live view
    has no row, its config gives all three; {} when neither can be read. An Incus guest as
    its manager counts it (guest_footprint), whose config is no PVE one."""
    from pegaprox.utils.rbac import guest_footprint, config_footprint
    if is_incus(manager):
        try:
            return incus_method(manager, 'guest_footprint')(node, vmid, vm_type) or {}
        except Exception as e:
            logging.debug(f"[quota] Incus footprint of {vmid} unreadable: {e}")
            return {}
    if getattr(manager, 'cluster_type', '') == 'esxi':
        # MK Jan 2027 - the adapter of a standalone ESXi host takes the id alone: the config read
        # below raised a TypeError, and its live-view rows carry no disk size, so every ESXi
        # source weighed 0 GB of disk. The read the ESXi legs size their volumes from
        # (core/xhm.py), its disks with every byte; an error answer stays unread
        try:
            got = manager.get_vm_disks_for_export(str(vmid))
        except Exception as e:
            logging.warning(f"[quota] the disks of ESXi VM {vmid} were not read: {e}")
            return {}
        data = got.get('data') if isinstance(got, dict) and 'error' not in got else None
        if not isinstance(data, dict):
            return {}
        disks = [d for d in (data.get('disks') or []) if isinstance(d, dict)]
        return {'cores': int(data.get('cpu_count') or 0),
                'memory_gb': float(data.get('memory_mb') or 0) / 1024.0,
                'disk_gb': sum(float(d.get('capacity_bytes') or 0) for d in disks) / 1024.0 ** 3}
    row = None
    try:
        for g_ in (manager.get_vm_resources(max_age=30) or []):
            if str(g_.get('vmid')) == str(vmid):
                row = g_
                break
    except Exception as e:
        logging.debug(f"[quota] live view of {vmid} unreadable: {e}")
    kind = vm_type or (row or {}).get('type') or 'qemu'
    cfg = None
    try:
        got = manager.get_vm_config(node or (row or {}).get('node'), vmid, kind)
        if isinstance(got, dict) and got.get('success', True) is not False:
            if getattr(manager, 'cluster_type', 'proxmox') == 'xcpng':
                # XAPI's record: vCPUs, memory and VDI sizes in bytes
                c = got.get('config') or {}
                cfg = {'cores': int(c.get('vcpus') or 0),
                       'memory_gb': float(c.get('memory') or 0) / 1024.0 ** 3,
                       'disk_gb': sum(float((d or {}).get('size') or 0) for d in (c.get('disks') or []))
                       / 1024.0 ** 3}
            else:
                cfg = config_footprint(got, kind)
    except Exception as e:
        # a footprint not read opens the check: said where it is seen
        logging.warning(f"[quota] config of {vmid} unreadable: {e}")
    if row is not None:
        fp = guest_footprint(row)
        if cfg:
            fp['disk_gb'] = max(fp['disk_gb'], cfg['disk_gb'])
        return fp
    return cfg or {}


# MK Oct 2026 (#1159) - a PBS datastore or a share that only takes backups, ISOs and templates
# is not room for guests, and it made the storage figure of a cluster look far bigger
GUEST_DISK_CONTENT = ('images', 'rootdir')


def holds_guest_disks(storage):
    """True when a storage takes VM or CT disks: its content (a comma list as Proxmox sends
    it, or a list) names images or rootdir."""
    content = storage.get('content') if isinstance(storage, dict) else None
    if isinstance(content, str):
        content = content.split(',')
    if not isinstance(content, (list, tuple, set)):
        return False
    return any(str(c).strip() in GUEST_DISK_CONTENT for c in content)


def guest_storage_totals(rows):
    """(used, total) bytes over the storages that hold guest disks. One row per storage, so
    a shared one has to come in once and not once per node."""
    used = total = 0
    for row in rows or ():
        if holds_guest_disks(row):
            used += int(row.get('used') or 0)
            total += int(row.get('total') or 0)
    return used, total


def node_shell_address(mgr, node):
    """The address a shell for `node` logs in at, or None: then there is no shell.

    MK Oct 2026 (#1143) - both node shells fell back to the cluster's connection host
    when the node's own address was not found (the main port one always, its lookup
    read an undefined port), so the shell of every node opened on that one host under
    the clicked node's name. Only a member of the cluster resolves, through the
    manager's own lookup; nothing stands in for it, least of all an address the
    browser sends along.
    """
    if not node or not isinstance(node, str):
        return None
    try:
        # an XCP-ng pool answers membership from XAPI itself, its nodes are a poll cache
        if getattr(mgr, 'cluster_type', 'proxmox') != 'xcpng' and node not in (mgr.nodes or {}):
            return None
        return mgr.member_node_ip(node) or None
    except Exception as e:
        logging.warning(f"[SHELL] no address for node {node!r}: {e}")
        return None


NODE_SHELL_SSH_OFF = ('SSH is switched off for this cluster in its settings, so the node '
                      'shell stays closed')


def node_shell_refusal(mgr):
    """Why the node shell of this cluster stays closed - a sentence, or None.

    MK Nov 2026 - neither shell asked the cluster's SSH switch: both log in with what the
    operator types into the dialog and never went through _ssh_connect, so with SSH
    switched off a node shell still opened. Only the switch counts here. A cluster
    without SSH credentials of its own still has a shell, the login is the operator's.
    Asked by the node shell socket (api/vms.py) and by the ws token validate call.
    """
    from pegaprox.utils.ssh import ssh_blocked_for
    if mgr is not None and cluster_paused(mgr):
        return CLUSTER_PAUSED_TEXT
    if mgr is not None and ssh_blocked_for(mgr) == 'SSH_DISABLED':
        return NODE_SHELL_SSH_OFF
    return None


# MK Dec 2026 - a paused cluster (POST /api/clusters/<id>/pause) gets no call from PegaProx
CLUSTER_PAUSED_TEXT = 'The cluster is paused in PegaProx - resume it first'


def cluster_paused(mgr):
    """Whether an admin paused this manager's cluster."""
    return getattr(getattr(mgr, 'config', None), 'paused', False) is True


def paused_refusal(mgr):
    """409 for a route that would reach a paused cluster, None for any other."""
    from flask import jsonify
    if not cluster_paused(mgr):
        return None
    return jsonify({'error': CLUSTER_PAUSED_TEXT, 'code': 'CLUSTER_PAUSED', 'paused': True}), 409


# NS Oct 2026 - an XCP-ng pool asks for its own xapi.vm.* permission next to the vm.* one,
# as its power, config and migrate routes already did (#1110)
XAPI_TWINS = {'vm.config': 'xapi.vm.config', 'vm.snapshot': 'xapi.vm.snapshot',
              'vm.clone': 'xapi.vm.clone', 'vm.delete': 'xapi.vm.delete',
              'vm.migrate': 'xapi.vm.migrate'}


def xapi_permission_missing(cluster_id, user, perm):
    """The xapi.vm.* permission `user` lacks for `perm` when `cluster_id` is an XCP-ng
    pool, else None."""
    twin = XAPI_TWINS.get(perm)
    if not twin or getattr(cluster_managers.get(cluster_id), 'cluster_type', 'proxmox') != 'xcpng':
        return None
    from pegaprox.utils.rbac import has_permission
    return None if has_permission(user, twin) else twin


def check_vmware_access(vmware_id):
    """NS Jul 2026 (CodeAnt re-scan IDOR) — tenant gate for a VMware/ESXi server, mirroring
    check_pbs_access. Most vmware.py routes only had a role perm and never scoped to tenant, so
    any vmware.* holder could read/act on ANOTHER tenant's ESXi. A server is accessible if the
    caller is a global admin, the server has no linked_clusters (backward-compat), the caller is
    all-cluster (get_user_clusters None), or the caller reaches one of the server's linked clusters.
    Returns (True, None) or (False, error_response)."""
    from flask import request, jsonify
    from pegaprox.utils.rbac import get_user_clusters
    from pegaprox.globals import vmware_managers

    if vmware_id not in vmware_managers:
        return False, (jsonify({'error': 'VMware server not found'}), 404)
    # #491 — floor an admin-owned scoped API token to its effective_role (mirrors check_cluster_access).
    # NS Oct 2026 (#1101) - resolve by the account's own row through acting_user (g.current_user,
    # the record require_auth already fetched and refused when it was gone), not build_authz_user:
    # that re-read the whole users table, and the {} a failed read answers is a role-less
    # default-tenant identity get_user_clusters hands every cluster. A transient read therefore let
    # any vmware-view holder past this server gate onto another tenant's ESXi (detail, performance,
    # watch, the VM list) - the same empty-read hole closed for the console. No account, no reach.
    user = acting_user()
    if not user:
        return False, (jsonify({'error': 'Unauthorized', 'code': 'AUTH_REQUIRED'}), 401)
    if acts_as_admin(user):
        return True, None
    linked = getattr(vmware_managers[vmware_id], 'linked_clusters', None) or []
    if not linked:
        return True, None   # backward-compat: unlinked server is accessible to all
    # MK Sep 2026 - include_pools=False. get_user_clusters() with pools counts a cluster
    # the caller only REACHES through a pool grant, so holding one pool on a Proxmox
    # cluster that happens to be linked here handed them the ESXi server's whole
    # inventory. A pool grant is a claim on VMs inside that cluster, not a claim on the
    # server it is linked to; tenant ownership is the right question for that boundary.
    uc = get_user_clusters(user, include_pools=False)
    if uc is None:
        return True, None
    if any(c in uc for c in linked):
        return True, None
    return False, (jsonify({'error': 'Access denied to this VMware server'}), 403)


def vmware_server_reach(user):
    """check_vmware_access's answer for every ESXi server at once, for a caller that lists
    servers instead of naming one. Returns reaches(linked_clusters) -> bool.

    NS Oct 2026 - GET /api/vmware and the 'vmware_servers' stream frame asked for vmware.view
    and nothing else, so every holder read every tenant's servers (host, account, notes, last
    error). Same rule as the gate: a global admin, an unlinked server, an unconfined caller, or
    a linked cluster the caller owns - pool grants do not count. The caller's reach is resolved
    once, not once per server."""
    from pegaprox.utils.rbac import get_user_clusters

    if not user:
        return lambda linked: False
    if acts_as_admin(user):
        return lambda linked: True
    uc = get_user_clusters(user, include_pools=False)

    def reaches(linked):
        if not linked or uc is None:
            return True
        return any(c in uc for c in linked)
    return reaches


def safe_error(e, default_msg='An internal error occurred'):
    """Return a safe error message for API responses.
    MK Feb 2026 - logs full exception but returns generic message to client.
    Prevents leaking internal paths, stack traces, and DB details.
    """
    logging.error(f"[API] {default_msg}: {e}", exc_info=True)
    return default_msg


def parse_pve_error(response_text, fallback='Proxmox API error'):
    """Extract user-friendly error from Proxmox API response.
    PVE returns JSON like {"data":null,"message":"some error\\n"} or plain text.

    MK May 2026 — defense-in-depth: HTML-escape the extracted message before
    returning. Reflecting raw upstream response text into our JSON error
    field gets flagged by Snyk Code as reflected-XSS-via-JSON even though
    Flask's jsonify sets Content-Type: application/json (which prevents
    browser execution). Escaping makes the trace clean and gives us a
    safety net if a future code path returns this string as text/html.
    """
    import html
    if not response_text:
        return fallback
    try:
        import json
        # PVE often has literal newlines in JSON strings — strip them
        cleaned = response_text.replace('\n', ' ').replace('\r', '')
        data = json.loads(cleaned)
        msg = data.get('message') or data.get('errors') or data.get('error')
        if isinstance(msg, dict):
            msg = '; '.join(f"{k}: {v}" for k, v in msg.items())
        if msg:
            return html.escape(str(msg).strip()[:500])
    except (json.JSONDecodeError, ValueError, AttributeError):
        pass
    # plain text — truncate and clean
    text = response_text.strip()[:200]
    if '<html' in text.lower():
        return fallback
    return html.escape(text) if text else fallback


def pve_refusal(response_text, fallback='Proxmox API error'):
    """(text, errors) of something Proxmox VE refused.

    MK Nov 2026 - a parameter PVE refuses comes back as its reason per field, next to the
    bare message 'Parameter verification failed.' that parse_pve_error takes. text then
    names the fields ("dport: invalid icmp-type '010' - ..."), errors has them as PVE sent
    them. Without fields it is parse_pve_error's text and {}; a body with neither a
    message nor fields ({"data": null}) is the fallback, not that JSON."""
    import html
    import json
    try:
        body = json.loads((response_text or '').replace('\n', ' ').replace('\r', ''))
    except ValueError:
        body = None
    if isinstance(body, dict):
        errs = body.get('errors')
        if isinstance(errs, dict) and errs:
            text = '; '.join(f'{k}: {str(v).strip()}' for k, v in errs.items())
            # the quotes stay, PVE names the value it refused in them
            return html.escape(text[:500], quote=False), errs
        if not body.get('message'):
            return fallback, {}
    return parse_pve_error(response_text, fallback), {}


# MK Oct 2026 (#1142) - a 401 or 403 from a system behind PegaProx (Proxmox VE, PBS, an ESXi
# server) is about the credentials PegaProx keeps for it, never about the caller's session.
# Handed on as it came, the browser read the 401 as its own session running out and signed
# the user off at every click on a server whose stored password had stopped working.
UPSTREAM_AUTH = 'UPSTREAM_AUTH'
UPSTREAM_AUTH_STATUSES = (401, 403)


def upstream_status(status, default=500):
    """The status to answer for an upstream one: its 401 and 403 are a 502 (#1142)."""
    if status in UPSTREAM_AUTH_STATUSES:
        return 502
    return status or default


def upstream_failure(status, error='', system='Proxmox VE', default=500, **extra):
    """(response, status) for an upstream system that answered `status`.

    401 and 403 go out as 502 with code UPSTREAM_AUTH and say whose credentials were
    refused; everything else keeps its status, as before. extra: more fields of the body.
    """
    from flask import jsonify
    if status in UPSTREAM_AUTH_STATUSES:
        said = ('refused the stored credentials' if status == 401
                else 'does not allow this with the stored credentials')
        msg = f'{system} {said} (HTTP {status})'
        return jsonify({**extra, 'error': f'{msg}: {error}' if error else msg,
                        'code': UPSTREAM_AUTH, 'upstream_status': status}), 502
    return jsonify({**extra, 'error': error}), status or default


# MK Nov 2026 - reads that answered 200 with [] or {} when Proxmox VE refused them or did not
# answer at all, so a node looked as if it had no interfaces, tasks, pools or certificates.
# One shape for all of them: 502 with the reason and the status PVE sent, 503 when the
# cluster is out of reach, 504 when PVE took the read and was too slow (timed_out). `what`
# names the read in English ("the task list of node pve1").
PVE_READ_FAILED = 'PVE_READ_FAILED'
PVE_UNREACHABLE = 'PVE_UNREACHABLE'
PVE_TIMEOUT = 'PVE_TIMEOUT'


def pve_read_failed(status, text, what, code=None, **extra):
    """(response, status) for a read Proxmox VE answered with `status` instead of 200.
    text: the body it sent (or a reason of our own when status is 0). 401 and 403 go out
    as UPSTREAM_AUTH (#1142); another 4xx keeps its status, as the passthroughs do; a 5xx
    or no status at all is a 502."""
    from flask import jsonify
    reason = parse_pve_error(text or '', f'HTTP {status}' if status else 'no answer')
    if status in UPSTREAM_AUTH_STATUSES:
        return upstream_failure(status, reason, **extra)
    body = {**extra, 'error': f'Could not read {what}: {reason}', 'code': code or PVE_READ_FAILED}
    if status:
        body['upstream_status'] = status
    return jsonify(body), status if 400 <= (status or 0) < 500 else 502


def pve_unreachable(what, **extra):
    from flask import jsonify
    return jsonify({**extra, 'error': f'Cluster temporarily unreachable: could not read {what}',
                    'code': PVE_UNREACHABLE, 'offline': True}), 503


def pve_timed_out(what, **extra):
    """504 for a read Proxmox VE took but did not answer in time: the cluster is there and
    the read was too slow, so this is no 'offline'."""
    from flask import jsonify
    return jsonify({**extra, 'error': f'Proxmox VE took too long to send {what}',
                    'code': PVE_TIMEOUT, 'timeout': True}), 504


# MK Dec 2026 - Incus support, phase 2 (#542). What the Incus arms of the routes share: a
# route asks is_incus() after its own access and permission checks, hands every write the
# caller it checked (incus_caller), and answers a failure the way the manager said it.

def is_incus(manager):
    return getattr(manager, 'cluster_type', None) == 'incus'


def incus_caller(user, cluster_id):
    """The Caller of core/incus_policy a write goes out for: `user` is the identity the
    route authorized (build_authz_user), never g.current_user. None for none, which the
    manager refuses (403, fail closed)."""
    from pegaprox.core.incus_policy import caller_of
    return caller_of(user, cluster_id)


class IncusMissing(Exception):
    """The Incus manager has no such method (not built yet): the route answers NOT_ON_INCUS."""


def incus_method(manager, name):
    """The method `name` of an Incus manager; raises IncusMissing for one it does not have.
    The gate (core/incus_routes.py) lists a route only once it has, this is the second
    line: nothing falls through to the Proxmox VE code after an Incus arm."""
    fn = getattr(manager, name, None)
    if not callable(fn):
        raise IncusMissing(name)
    return fn


def incus_missing():
    from flask import jsonify
    from pegaprox.core.incus_routes import NOT_ON_INCUS
    return jsonify(dict(NOT_ON_INCUS)), 400


ONLY_ON_INCUS = {'error': 'Only available on an Incus cluster', 'code': 'ONLY_ON_INCUS'}


def incus_gate(cluster_id):
    """(manager, None) of an Incus cluster the caller reaches, else (None, the response):
    the access check first, then the cluster, then its type. MK Dec 2026 - the order the
    Incus administration routes share (api/incus_profiles_api.py, incus_projects_api.py)."""
    from flask import jsonify
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return None, err
    mgr = cluster_managers.get(cluster_id)
    if mgr is None:
        return None, (jsonify({'error': 'Cluster not found'}), 404)
    if not is_incus(mgr):
        return None, (jsonify(ONLY_ON_INCUS), 400)
    return mgr, None


def incus_admin_gate(cluster_id, what):
    """incus_gate of an admin's write, after the bar of the whole installation
    (refuse_confined): nothing of the cluster is looked at for a caller limited to a
    tenant or to clusters. The role is require_auth's, asked before."""
    refused = refuse_confined(what)
    if refused:
        return None, refused
    return incus_gate(cluster_id)


def incus_side_refusal(cluster_ids, error=None):
    """400 NOT_ON_INCUS when one of `cluster_ids` is an Incus cluster, None otherwise. MK Dec
    2026 - for the routes outside /api/clusters/<id>, which the gate of core/incus_routes.py
    never sees; asked after their access checks (#542)."""
    from flask import jsonify
    from pegaprox.core.incus_routes import NOT_ON_INCUS
    for cid in cluster_ids:
        if isinstance(cid, str) and is_incus(cluster_managers.get(cid)):
            return jsonify(dict(NOT_ON_INCUS, error=error) if error else dict(NOT_ON_INCUS)), 400
    return None


def incus_failed(result, fallback='The Incus cluster refused it', **more):
    """(response, status) for a manager answer of an Incus write or read that did not go
    through: its http_status (403 a refused caller, 404 a guest that is gone, 409 a changed
    one), its code; 500 when it says no status. MK Dec 2026 - phase 3b: a write past a limit
    of its project, which Incus answers with a 500 of its own, is the caller's: 403
    INCUS_PROJECT_LIMIT with what Incus said (core/incus_projects.mark_limit)."""
    from flask import jsonify
    if not isinstance(result, dict):
        return jsonify({'error': fallback, **more}), 500
    from pegaprox.core.incus_projects import mark_limit
    result = mark_limit(result)
    status = result.get('http_status')
    if isinstance(status, bool) or not isinstance(status, int) or not 400 <= status <= 599:
        status = 500
    body = {**more, 'error': str(result.get('error') or fallback)}
    if result.get('code'):
        body['code'] = str(result['code'])
    return jsonify(body), status


def incus_read(manager, method, args, what, kw=None):
    """(rows, None) of an Incus read, or (None, response): NOT_ON_INCUS for a method the
    manager does not have yet, unread_failure for an UnreadList or UnreadDict (a read that
    did not answer is no empty list), the manager's status for a refusal."""
    try:
        got = incus_method(manager, method)(*args, **dict(kw or {}))
    except IncusMissing:
        return None, incus_missing()
    bad = unread_failure(got, what)
    if bad:
        return None, bad
    if isinstance(got, dict) and got.get('success') is False:
        return None, incus_failed(got)
    return got, None


def unread_failure(result, what, **extra):
    """None for an answer that was read. For the UnreadList or UnreadDict a manager read
    hands back when it did not answer (core/manager.py), the error response to send."""
    if not getattr(result, 'unavailable', False):
        return None
    if getattr(result, 'timed_out', False):
        return pve_timed_out(what, **extra)
    if getattr(result, 'offline', False):
        return pve_unreachable(what, **extra)
    return pve_read_failed(getattr(result, 'status', 0) or 0, getattr(result, 'text', '') or '',
                           what, code=getattr(result, 'code', None), **extra)


NOT_A_MEMBER = 'INCUS_NOT_A_MEMBER'


def incus_member_refusal(mgr, node, status=404):
    """None when `node` is a member of this Incus cluster, else the response to send: 503
    while the cluster is not connected or its members were not read (no answer is no "not
    a member"), `status` with NOT_A_MEMBER for a name that is none. MK Dec 2026 - phase 3a:
    the node routes ask this before the manager dials a member over SSH or asks Incus about
    it, so a URL name that is no member reaches nothing."""
    from flask import jsonify
    if not getattr(mgr, 'is_connected', False):
        return jsonify({'error': 'Cluster not connected', 'offline': True}), 503
    members = mgr.get_node_status()
    bad = unread_failure(members, 'the members of this cluster')
    if bad:
        return bad
    if not isinstance(node, str) or node not in (members or {}):
        return jsonify({'error': f'{str(node)[:64]} is not a member of this cluster',
                        'code': NOT_A_MEMBER}), status
    return None


INCUS_ROLLING_PERM = 'node.maintenance'


def incus_rolling_denied(mgr, user):
    """Whether `user` may not run a rolling update of this cluster as an Incus one asks (below),
    outside a request too (the scheduler asks at run time)."""
    if not is_incus(mgr):
        return False
    from pegaprox.utils.rbac import has_permission
    return not (user and has_permission(user, INCUS_ROLLING_PERM))


def incus_rolling_refusal(mgr, user):
    """None, or the 403 for a rolling update of an Incus cluster that `user` (an authz user)
    may not run. MK Dec 2026 - such a run evacuates and restores each member through Incus,
    which the maintenance routes give only with node.maintenance: a run asks it as well.
    Any other manager: None (a Proxmox VE run asks node.update, and node.reboot to reboot)."""
    if not incus_rolling_denied(mgr, user):
        return None
    from flask import jsonify
    return jsonify({'error': 'An Incus rolling update takes each member into maintenance and out of it: it needs '
                             'the node.maintenance permission', 'code': 'MISSING_PERMISSION',
                    'required': INCUS_ROLLING_PERM}), 403


def rolling_exit_kwargs(mgr, who):
    """What a rolling update hands exit_maintenance_mode besides the node. An Incus member
    is restored by an operation, and the run waits for it (wait=True): the next member is
    evacuated only once the guests of this one are back. {} for any other manager."""
    if is_incus(mgr):
        return {'who': who or 'system', 'wait': True}
    return {}


# MK Oct 2026 (#763, #954) - the two evacuation options of a rolling update. The run started
# by hand (settings.py) and the scheduled one (schedules.py) are two copies of the loop; what
# the options do in either of them is written down once, here. Each reads its flags from the
# state of the run, mgr._rolling_update, and changes it through rolling_runs.change.

def evacuation_options(mgr, data):
    """(migrate_templates, relax_anti_affinity) from a request body or a stored schedule: off
    unless set to a real true, and off on XCP-ng, which has neither the templates nor the HA
    rules meant here. Also for a node's maintenance."""
    data = data or {}
    is_pve = getattr(mgr, 'cluster_type', 'proxmox') == 'proxmox'
    return (is_pve and data.get('migrate_templates') is True,
            is_pve and data.get('relax_anti_affinity') is True)


def evacuation_options_said(migrate_templates, relax_anti_affinity, evacuation_parallel=1):
    """': what the options change' for an audit line, '' with all of them as they usually are."""
    said = [o for o, on in (('templates move with the evacuation', migrate_templates),
                            ('negative affinity rules give way until it ends', relax_anti_affinity),
                            (f'{evacuation_parallel} guests of a node move at once', evacuation_parallel > 1)) if on]
    return f": {'; '.join(said)}" if said else ''


def evacuation_at_once(mgr, data):
    """MK Dec 2026 (#1216) - how many guests of a node move at once in its evacuation, from a
    request body: a whole number from 1 to the bound of the bulk migration, and 1 unless one
    more than that is asked for. 1 on XCP-ng, whose one command moves the guests itself.
    ValueError for anything that is no such number. A schedule has no field for it."""
    from pegaprox.core import bulk_migrate
    value = (data or {}).get('evacuation_parallel')
    if value is None:
        return 1
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= bulk_migrate.PARALLEL_MAX:
        raise ValueError(f'evacuation_parallel must be a whole number from 1 to {bulk_migrate.PARALLEL_MAX}')
    return value if getattr(mgr, 'cluster_type', 'proxmox') == 'proxmox' else 1


def rolling_log(mgr, msg):
    """One line with its time in the log of the rolling update that runs."""
    from pegaprox.core import rolling_runs
    try:
        rolling_runs.change(mgr, log=msg)
    except Exception:
        pass


def rolling_options_intro(mgr):
    """What the options mean for this run, said once when it starts."""
    from pegaprox.core import rolling_runs
    state = rolling_runs.current(mgr) or {}
    if state.get('skip_evacuation'):
        return
    if state.get('migrate_templates'):
        rolling_log(mgr, "Templates: moved offline with each node's evacuation, only to a node that has every "
                         "storage they use. One that cannot move stays where it is and does not pause the run")
    if state.get('relax_anti_affinity'):
        rolling_log(mgr, "Negative affinity: guests that must run apart may share a node until the run ends. "
                         "Proxmox HA rules are switched off before the first evacuation and back on at the end; "
                         "PegaProx's own rules are enforced again by the balancer after the run")
    # MK Dec 2026 (#1216) - said when more than one guest moves at once, with what that means
    if (state.get('evacuation_parallel') or 1) > 1:
        rolling_log(mgr, f"Evacuation: {state['evacuation_parallel']} guests of a node move at once. The target of "
                         "each is picked one guest at a time, and a move that is under way is not seen by the "
                         "next pick")


def rolling_node_templates(mgr, vms_here):
    """#763 - said either way: without the option a template goes down with its node."""
    from pegaprox.core import rolling_runs
    tpls = [v for v in vms_here if v.get('template')]
    if tpls:
        names = ', '.join(f"{v.get('name') or v.get('vmid')} ({v.get('vmid')})" for v in tpls[:8])
        more = f" and {len(tpls) - 8} more" if len(tpls) > 8 else ''
        moving = (rolling_runs.current(mgr) or {}).get('migrate_templates')
        rolling_log(mgr, f"  → template(s) {'to move' if moving else 'staying here'}: {names}{more}")


def rolling_moved_templates(mgr, task):
    """#763 - what the evacuation of a node did with its templates."""
    for t in getattr(task, 'templates_moved', None) or []:
        rolling_log(mgr, f"  ✓ Template {t.get('name')} ({t.get('vmid')}) moved to {t.get('to')}")
    for t in getattr(task, 'templates_left', None) or []:
        rolling_log(mgr, f"  ⚠ Template {t.get('name')} ({t.get('vmid')}) stays on the node: {t.get('reason')}")
    # MK Oct 2026 (#811) - and the pinned guests none of their plb_pin_ nodes could take
    for o in getattr(task, 'off_pin_vms', None) or []:
        rolling_log(mgr, f"  ⚠ {o.get('name')} ({o.get('vmid')}) went to {o.get('target')}, off its pin "
                         f"({', '.join(o.get('pinned_nodes') or [])})")


def rolling_rules_give_way(mgr, who):
    """#954 - the negative affinity rules off, once, before the first evacuation of a run that
    lets them give way. From here the daemon loop keeps its hands off them."""
    from pegaprox.core import rolling_runs
    state = rolling_runs.current(mgr) or {}
    if not state.get('relax_anti_affinity') or state.get('ha_rules_held') is not None:
        return
    # in the run's row before the first rule is touched: whoever acts next keeps them off
    # for the run, or switches them on when it has ended
    rolling_runs.change(mgr, ha_rules_held=True)
    try:
        off, failed = mgr.suspend_negative_ha_rules(who=who)
    except Exception as e:
        off, failed = [], []
        rolling_log(mgr, f"⚠ Negative affinity rules could not be switched off ({e}) - evacuating with them on")
    if off:
        rolling_log(mgr, f"Negative affinity: {len(off)} Proxmox HA rule(s) switched off until the run ends: "
                         f"{', '.join(off)}")
    elif not failed:
        rolling_log(mgr, "Negative affinity: no enabled negative Proxmox HA rule to switch off")
    if failed:
        rolling_log(mgr, f"⚠ Proxmox kept these rules on, their guests may still not move: {', '.join(failed)}")
    rolling_runs.change(mgr, ha_rules_off=list(off), ha_rules_held=bool(off))


def rolling_rules_back_on(mgr, who):
    """#954 - on again when the run ends, however it ends. A rule a node's maintenance still
    holds stays off until that node leaves it. Returns the rules still off for the run."""
    from pegaprox.core import rolling_runs
    state = rolling_runs.current(mgr) or {}
    if not state.get('ha_rules_held'):
        return []
    try:
        on, left = mgr.restore_suspended_ha_rules(who=who)
        if on:
            rolling_log(mgr, f"✓ Negative affinity rules switched back on: {', '.join(on)} - Proxmox HA moves their "
                             f"guests apart again where a node is free")
        if left:
            rolling_log(mgr, f"✗ Still off: {', '.join(left)} - PegaProx keeps retrying; or run "
                             f"`ha-manager rules set resource-affinity <rule> --disable 0`")
    except Exception as e:
        left = None
        rolling_log(mgr, f"✗ Switching the negative affinity rules back on failed: {e} - PegaProx keeps retrying")
    finally:
        rolling_runs.change(mgr, ha_rules_held=False)
    if left is None:
        return list(state.get('ha_rules_off') or [])
    try:
        held = mgr.held_ha_rules()
    except Exception:
        held = None
    if not isinstance(held, dict):
        return list(left)
    for rule in sorted(r for r in (state.get('ha_rules_off') or []) if r not in left and r in held):
        nodes = sorted(str(o).split(':', 1)[1] for o in held[rule] if str(o).startswith('maintenance:'))
        if nodes:
            rolling_log(mgr, f"Negative affinity: {rule} stays off while {', '.join(nodes)} "
                             f"{'is' if len(nodes) == 1 else 'are'} in maintenance")
    return list(left)


def rolling_in_maintenance(mgr, node, node_status=None):
    """Whether a node is in maintenance as far as the manager knows: its own list, or the node
    status (an XCP-ng host stays disabled through a restart of PegaProx, its list does not)."""
    if node in (getattr(mgr, 'nodes_in_maintenance', None) or {}):
        return True
    if node_status is None:
        try:
            node_status = mgr.get_node_status() or {}
        except Exception:
            node_status = {}
    row = node_status.get(node) if isinstance(node_status, dict) else None
    return isinstance(row, dict) and row.get('maintenance_mode') is True


def rolling_moved_guests(mgr, node_name, before, task=None):
    """MK Oct 2026 - the guests the evacuation of a node took away, for the run's row: the ones
    that ran there before it, less those that failed to move. Where they went is the guest
    list as cached right now, one read for the node, never one per guest."""
    from pegaprox.core import rolling_runs
    failed = {str(v.get('vmid')) for v in (getattr(task, 'failed_vms', None) or [])}
    try:
        where = {str(r.get('vmid')): r.get('node') for r in (mgr.get_vm_resources() or [])}
    except Exception:
        where = {}
    moved = []
    for v in before:
        vmid = str(v.get('vmid'))
        if vmid in failed:
            continue
        to = where.get(vmid)
        moved.append({'vmid': v.get('vmid'), 'name': v.get('name') or '',
                      'to': to if to and to != node_name else None})
    rolling_runs.change(mgr, node=(node_name, {'moved': moved[:rolling_runs.MOVED_KEEP],
                                               'moved_count': len(moved)}))
    return moved


def rolling_guests_left_moved(mgr):
    """For the report of a cancel: the guests the evacuation of a node the run did not finish
    moved away. Nothing moves them back (a pinned one goes back with the pin reconciliation).
    An Incus member is restored, which may have brought them back: 'guests_unknown' when where
    they are now could not be read."""
    from pegaprox.core import rolling_runs
    state = rolling_runs.current(mgr) or {}
    where, kind = None, 'guests_stay'
    if is_incus(mgr):
        # read now (seen on Incus 7.0.2: alp1 was back on incus-3 and the cancel said it stayed away),
        # never from a cache of before the restore
        fresh = getattr(mgr, 'refresh_now', None)
        rows = mgr.get_vm_resources() if callable(fresh) and fresh('instances') else None
        if rows is not None and not getattr(rows, 'unavailable', False):
            where = {str(r.get('vmid')): r.get('node') for r in rows or ()}
        else:
            kind = 'guests_unknown'
    out = []
    for n, s in sorted((state.get('node_state') or {}).items()):
        count = int(s.get('moved_count') or 0)
        listed = s.get('moved') or []
        if where is not None and count <= len(listed):
            count = sum(1 for v in listed if where.get(str(v.get('vmid'))) not in (None, n))
        if s.get('result') not in ('done', 'skipped') and count > 0:
            out.append({'kind': kind, 'node': n, 'count': count})
    return out


def rolling_wind_down(mgr, who, settle=15, sleep=time.sleep):
    """MK Oct 2026 - the end of a run, however it ends: each node this run put into maintenance
    and that is still in it gets one more try, and the negative affinity rules come back on.
    A node someone else put into maintenance is left alone. Returns what stays undone, for
    the log and the answer of a cancel: [{'kind': 'maintenance', 'node'}, {'kind': 'ha_rules',
    'rules'}]; a node an OCFS2 rejoin job takes out later is there with pending and job."""
    from pegaprox.core import rolling_runs
    state = rolling_runs.current(mgr) or {}
    try:
        node_status = mgr.get_node_status() or {}
    except Exception:
        node_status = {}
    # flagged when the run put it in; a node whose flag never got written (the process ended
    # while it went in) counts by the phase it was in
    between = ('maintenance', 'evacuating', 'updating', 'rebooting', 'finishing')
    ours = [n for n, s in sorted((state.get('node_state') or {}).items())
            if s.get('in_maintenance') or (s.get('in_maintenance') is None and not s.get('result')
                                           and s.get('phase') in between)]
    stuck = [n for n in ours if rolling_in_maintenance(mgr, n, node_status)]
    for n in ours:
        if n not in stuck:
            rolling_runs.change(mgr, node=(n, {'in_maintenance': False}))
    undone = []
    if stuck:
        rolling_log(mgr, f"Cleanup: {len(stuck)} node(s) still in maintenance, retrying"
                         + (f" after {settle}s settle..." if settle else "..."))
        if settle:
            sleep(settle)
        for nn in stuck:
            try:
                # MK Dec 2026 - an Incus restore is waited for (rolling_exit_kwargs)
                ok = bool(mgr.exit_maintenance_mode(nn, **rolling_exit_kwargs(mgr, who)) if is_incus(mgr)
                          else mgr.exit_maintenance_mode(nn))
            except Exception as e:
                logging.error(f"[RollingUpdate] exit of the maintenance of {nn} failed: {e}")
                ok = False
            from pegaprox.core import ocfs2_maint
            job = None if ok else ocfs2_maint.rejoin_job_of(mgr, nn)
            if ok:
                rolling_runs.change(mgr, node=(nn, {'in_maintenance': False}),
                                    log=f"✓ {nn} maintenance cleared on retry")
            elif job:
                # the job takes it out once its datastores are mounted again
                rolling_runs.change(mgr, log=f"{nn}: maintenance ends through the OCFS2 rejoin job {job}")
                # MK Dec 2026 - still in maintenance until then, and the report of a cancel
                # is kept: a rejoin that fails later writes only its own job row
                undone.append({'kind': 'maintenance', 'node': nn, 'pending': True, 'job': job})
            else:
                # MK Dec 2026 - an Incus member is restored by Incus itself, not by ha-manager
                how = (f"run `incus cluster restore {nn}` on the cluster" if is_incus(mgr) else
                       f"run `ha-manager crm-command node-maintenance disable {nn}` manually")
                rolling_runs.change(mgr, add={'failed_nodes': {'node': nn, 'error': 'Stuck in maintenance after rolling update'}},
                                    log=f"✗ {nn} STILL stuck - {how}")
                undone.append({'kind': 'maintenance', 'node': nn})
    left = rolling_rules_back_on(mgr, who)
    if left:
        undone.append({'kind': 'ha_rules', 'rules': sorted(left)})
    return undone


# NS 2026-06-04 — shared metrics_history loader for insights/cost/power.
# The expensive part of these three endpoints isn't the SQL fetch, it's
# json.loads()'ing every snapshot blob (8.6k rows over 30d). Tier-1 moved the
# fetch off the gevent hub; this moves the PARSE off too AND caches the parsed
# result. The parse runs inside run_heavy_read's transform (worker thread), so
# even the cold-cache caller doesn't block the hub, and concurrent callers for
# the same window coalesce onto one fetch+parse (single-flight). Returns a list
# of (ts_unix, clusters_dict) for ALL clusters; callers filter for their own id.
def _history_stride(days):
    # Snapshots land ~every 5 min. Parsing thousands of them is the GIL-bound
    # ceiling (json.loads holds the GIL even in a worker thread), so for long
    # windows we decimate to a coarser cadence. All three consumers are
    # ratio/average/percentile based — sample COUNT doesn't change the result,
    # only the resolution — so this is lossless for cost/power numbers and only
    # smooths insights trends. Recent (<=2d) views keep full 5-min detail.
    if days <= 2:
        return 1     # 5-min, full resolution
    if days <= 14:
        return 3     # ~15-min
    return 12        # ~hourly for month+ windows


def load_metrics_window(days, cluster_id):
    """(ts_unix, cluster dict) of one cluster's snapshots of the last `days`, oldest first,
    as a metrics_store.ClusterWindow. MK Oct 2026 - it read and parsed every cluster of
    every snapshot and kept that for a minute (gigabytes at a few thousand guests); now
    one cluster, its heads first, and the nodes, guests or storage when a caller needs
    them (metrics_store.need). Callers still only read what they get."""
    from datetime import timedelta
    from pegaprox.background import metrics_store
    cutoff = (datetime.now() - timedelta(days=days)).isoformat()
    stride = _history_stride(days)

    # `id % stride = 0` picks ~every Nth snapshot. rowid lives in the timestamp
    # index, so SQLite evaluates the modulo without a table lookup and only
    # decrypts the `data` blob for rows it keeps — cuts BOTH decrypt and parse.
    if stride > 1:
        where, params = "WHERE timestamp >= ? AND id % ? = 0", (cutoff, stride)
    else:
        where, params = "WHERE timestamp >= ?", (cutoff,)
    return metrics_store.cluster_window(cluster_id, where, params)


# NS Oct 2026 - what the history reports (power, costs, right-sizing) work out of it: guests x
# snapshots in plain Python, about 11 s at 10k guests over a month. Run on the hub, that held
# every other request, event stream and console of the process for as long, and the renewal
# of the HA lease with them. The arithmetic now runs in gevent's thread pool, one report at a
# time (two side by side took 36 s where one after the other takes 26: the GIL). A result is
# kept: younger than _REPORT_FRESH and of the same history it is served as is, younger than
# _REPORT_KEEP it is served while a new one is worked out in the background. Only a report
# nobody has asked for yet, or one older than that, is waited for.
_REPORT_FRESH = 60
_REPORT_KEEP = 900
_REPORT_MAX = 256
_REPORT_ROWS = 100000    # guest rows kept over all reports; a row per guest is the bulk of one
_reports = {}            # key -> (value, version, monotonic when computed, wall clock, rows)
_report_running = {}     # key -> AsyncResult of the computation under way
_report_gen = [0]        # forget_reports() moves it on: what was under way then stores nothing
_report_lock = []


def history_version(snaps):
    """What a report of the history goes stale with: how many snapshots, and the newest."""
    try:
        return len(snaps), snaps[-1][0]
    except (IndexError, KeyError, TypeError):
        return len(snaps), None


def report_owner(mgr):
    """What a report key names the cluster manager by. A reconnected cluster gets a new
    manager, and the id() of a collected one can come back for the next."""
    owner = getattr(mgr, '_report_owner', None)
    if owner is None:
        owner = mgr._report_owner = object()
    return owner


def run_off_hub(fn, *args):
    """fn(*args) in gevent's thread pool, one at a time, inline where there is no hub. fn is
    plain arithmetic: no request, no session, no cluster manager (their sockets belong to
    the hub), and it only reads what it is handed. MK Oct 2026 - a metrics window handed in
    may read its parts there too, on a database connection of its own (metrics_store), and
    what a long run freed is handed back to the system when it is done (dbcrypto.trim_heap)."""
    try:
        from gevent import get_hub
        pool = get_hub().threadpool
    except Exception:
        return _trimmed(fn, *args)
    if not _report_lock:
        try:
            from gevent.lock import BoundedSemaphore
            _report_lock.append(BoundedSemaphore(1))
        except Exception:
            _report_lock.append(None)
    lock = _report_lock[0]
    if lock is None:
        return pool.apply(_trimmed, (fn,) + args)
    lock.acquire()
    try:
        task = pool.spawn(_trimmed, fn, *args)
    except BaseException:
        lock.release()
        raise
    # free once the thread is done, not when this greenlet stops waiting: a waiter that is
    # killed leaves its thread running, and the next report must not start beside it
    task.rawlink(lambda _done: lock.release())
    return task.get()


def _trimmed(fn, *args):
    from pegaprox.core.dbcrypto import trim_heap
    start = time.monotonic()
    try:
        return fn(*args)
    finally:
        trim_heap(time.monotonic() - start)


def history_report(key, version, build, rows=None):
    """(value, stamp) of build() for `key`, which names everything the result depends on
    apart from the history (cluster, window, rates); `version` is that history
    (history_version). build() runs on the hub, in a greenlet of its own that no request
    can cut off, so it may read live data, and hands its arithmetic to run_off_hub.
    rows(value): how many guest rows it holds, for the cap on what is kept. The value is
    shared: callers copy before they change it.
    stamp = {'computed_at', 'refreshing'} for the page to say how old the figures are."""
    _forget_old_reports()
    have = _reports.get(key)
    if have is not None:
        if have[1] == version and time.monotonic() - have[2] < _REPORT_FRESH:
            return have[0], _report_stamp(key, have)
        if _report_start(key, version, build, rows) is not None:
            return have[0], _report_stamp(key, have)
    done = _report_start(key, version, build, rows)
    have = done.get() if done is not None else _report_run(key, version, build, rows, None, _report_gen[0])
    return have[0], _report_stamp(key, have)


def forget_reports():
    """Every kept report, for the tests: the next test's cluster_1 is another cluster."""
    _report_gen[0] += 1
    _reports.clear()
    _report_running.clear()


def _report_stamp(key, have):
    from datetime import timezone
    return {'computed_at': datetime.fromtimestamp(have[3], timezone.utc).isoformat(timespec='seconds'),
            'refreshing': key in _report_running}


def _report_start(key, version, build, rows):
    """The AsyncResult of the run of `key`, started now unless one is under way; None
    without gevent, where the caller works it out itself."""
    done = _report_running.get(key)
    if done is not None:
        return done
    try:
        import gevent
        from gevent.event import AsyncResult
    except Exception:
        return None
    done = _report_running[key] = AsyncResult()
    # the generation as of now: the greenlet may start after a forget_reports()
    gevent.spawn(_report_run, key, version, build, rows, done, _report_gen[0])
    return done


def _report_run(key, version, build, rows, done, gen):
    try:
        value = build()
        have = (value, version, time.monotonic(), time.time(), rows(value) if rows else 1)
        if gen == _report_gen[0]:
            _reports[key] = have
            _forget_old_reports()
        if done is not None:
            done.set(have)
        return have
    except Exception as e:
        if done is None:
            raise
        logging.exception(f'[reports] the {key[0]} report was not worked out')
        done.set_exception(e)
    except BaseException:
        # the run itself killed (the process stops): whoever waits hears so, not GreenletExit
        if done is not None:
            done.set_exception(RuntimeError('the report was cut off'))
        raise
    finally:
        if done is not None and _report_running.get(key) is done:
            del _report_running[key]


def _forget_old_reports():
    """Past _REPORT_KEEP a report goes; over _REPORT_MAX reports or _REPORT_ROWS guest rows,
    the oldest go first. The newest stays whatever its size: dropping it would only mean
    working it out on every request."""
    now = time.monotonic()
    for k in [k for k, v in _reports.items() if now - v[2] >= _REPORT_KEEP]:
        del _reports[k]
    total = sum(v[4] for v in _reports.values())
    if len(_reports) <= _REPORT_MAX and total <= _REPORT_ROWS:
        return
    for k in sorted(_reports, key=lambda k: _reports[k][2])[:-1]:
        if len(_reports) <= _REPORT_MAX and total <= _REPORT_ROWS:
            break
        total -= _reports.pop(k)[4]
