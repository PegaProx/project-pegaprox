# -*- coding: utf-8 -*-
"""settings, updates, backup/restore & security routes - split from monolith dec 2025, NS/MK"""

import subprocess
import shutil
import os
import sys
import json
import time
import logging
from pegaprox.utils.sanitization import sanitize_log_message as _sl  # CWE-117 tainted-log sanitiser
import threading
import re
from datetime import datetime
from types import SimpleNamespace
from flask import Blueprint, jsonify, request, Response, make_response, send_from_directory, send_file

from pegaprox.constants import *
from pegaprox.globals import *
from pegaprox.models.permissions import *
from pegaprox.core.db import get_db, ENCRYPTION_AVAILABLE
from pegaprox.core import ha, rolling_runs, ocfs2_state

import requests
from pegaprox.utils.auth import require_auth, load_users, save_users, validate_session, TOTP_AVAILABLE, ARGON2_AVAILABLE, _check_default_password_in_use, verify_password, needs_password_rehash
from pegaprox.utils.sanitization import sanitize_identifier, sanitize_int, sanitize_csv_field, scrub_session_id
from pegaprox.utils.ssh import get_ssh_connection_stats
from pegaprox.utils.concurrent import GEVENT_AVAILABLE
from pegaprox.utils.audit import log_audit, get_client_ip, masked_rows, masked_details
from pegaprox.utils.index_page import serve_file, serve_index
from pegaprox.api.helpers import (
    load_server_settings, save_server_settings, check_cluster_access,
    get_login_settings, get_session_timeout, safe_error,
    acme_dns_config_from_settings, require_unconfined, apply_ui_lock, ui_lock,
    evacuation_options, evacuation_options_said, evacuation_at_once, rolling_options_intro, rolling_node_templates,
    rolling_moved_templates, rolling_rules_give_way, rolling_rules_back_on, rolling_in_maintenance,
    rolling_moved_guests, rolling_wind_down, rolling_guests_left_moved, UI_LANGUAGE_LOCKS,
    is_incus, unread_failure, rolling_exit_kwargs, incus_rolling_refusal, refuse_confined,
    caller_unconfined,
)
from pegaprox.api.federation import refuse_mirror_caller
from pegaprox.app import get_allowed_origins, add_allowed_origin
from pegaprox.globals import _cors_origins_env, _auto_allowed_origins

bp = Blueprint('settings', __name__)


def _live_sessions():
    """The session store as it stands right now.

    `active_sessions` is created in globals.py and pulled in here by name, but
    utils.auth.load_sessions() replaces its own global with a fresh dict once the
    database has been read at boot. Every module that grabbed the name earlier
    keeps the empty original. Resolving the attribute off the module at call time
    is what api/auth.py does for the session-listing route; do the same here.
    """
    from pegaprox.utils import auth as _authmod
    return _authmod.active_sessions


def _sanitize_acme_dns_settings(settings, data):
    dns_provider = str(data.get('acme_dns_provider', settings.get('acme_dns_provider', 'manual')) or 'manual').strip()
    settings['acme_dns_provider'] = dns_provider if dns_provider in ('manual', 'rfc2136', 'cloudflare') else 'manual'
    settings['acme_dns_rfc2136_nameserver'] = str(data.get('acme_dns_rfc2136_nameserver', settings.get('acme_dns_rfc2136_nameserver', '')) or '').strip()
    settings['acme_dns_rfc2136_zone'] = str(data.get('acme_dns_rfc2136_zone', settings.get('acme_dns_rfc2136_zone', '')) or '').strip()
    settings['acme_dns_rfc2136_key_name'] = str(data.get('acme_dns_rfc2136_key_name', settings.get('acme_dns_rfc2136_key_name', '')) or '').strip()
    settings['acme_dns_rfc2136_algorithm'] = str(data.get('acme_dns_rfc2136_algorithm', settings.get('acme_dns_rfc2136_algorithm', 'hmac-sha512')) or 'hmac-sha512').strip().lower()
    settings['acme_dns_cloudflare_zone'] = str(data.get('acme_dns_cloudflare_zone', settings.get('acme_dns_cloudflare_zone', '')) or '').strip().rstrip('.').lower()

    def _cf_id(key):
        value = str(data.get(key, settings.get(key, '')) or '').strip()
        return value if value and re.fullmatch(r'[A-Za-z0-9_-]{1,64}', value) else ''

    settings['acme_dns_cloudflare_zone_id'] = _cf_id('acme_dns_cloudflare_zone_id')
    settings['acme_dns_cloudflare_account_id'] = _cf_id('acme_dns_cloudflare_account_id')

    if 'acme_dns_rfc2136_secret' in data:
        secret = str(data.get('acme_dns_rfc2136_secret', '') or '').strip()
        if secret != '********':
            settings['acme_dns_rfc2136_secret'] = get_db()._encrypt(secret) if secret else ''

    if 'acme_dns_cloudflare_token' in data:
        token = str(data.get('acme_dns_cloudflare_token', '') or '').strip()
        if token != '********':
            settings['acme_dns_cloudflare_token'] = get_db()._encrypt(token) if token else ''

    try:
        settings['acme_dns_rfc2136_port'] = max(1, min(65535, int(data.get('acme_dns_rfc2136_port', settings.get('acme_dns_rfc2136_port', 53)) or 53)))
    except (TypeError, ValueError):
        settings['acme_dns_rfc2136_port'] = 53
    try:
        settings['acme_dns_rfc2136_ttl'] = max(1, min(86400, int(data.get('acme_dns_rfc2136_ttl', settings.get('acme_dns_rfc2136_ttl', 60)) or 60)))
    except (TypeError, ValueError):
        settings['acme_dns_rfc2136_ttl'] = 60
    try:
        settings['acme_dns_propagation_seconds'] = max(0, min(600, int(data.get('acme_dns_propagation_seconds', settings.get('acme_dns_propagation_seconds', 30)) or 30)))
    except (TypeError, ValueError):
        settings['acme_dns_propagation_seconds'] = 30
    return settings


def _acme_dns_config(settings):
    return acme_dns_config_from_settings(settings)

@bp.route('/api/pegaprox/version', methods=['GET'])
@require_auth()
def get_pegaprox_version():
    """Get current PegaProx version"""
    return jsonify({
        'version': PEGAPROX_VERSION,
        'build': PEGAPROX_BUILD,
        'python_version': sys.version.split()[0],
        'gevent_available': GEVENT_AVAILABLE,
        'encryption_available': ENCRYPTION_AVAILABLE,
    })


# MK Oct 2026 - the API reference in the user menu reads this. Built from the route
# table of the running app (cli/gen_openapi.py) instead of docs/openapi.json: the
# Docker image has no docs/, and this way it is exactly what this instance answers.
# The table is fixed once the app is up, so the document is built once per process.
_openapi_doc = {}


def _openapi_json(app):
    key = (id(app), PEGAPROX_VERSION, sum(1 for _ in app.url_map.iter_rules()))
    body = _openapi_doc.get(key)
    if body is None:
        from pegaprox.cli.gen_openapi import spec
        body = json.dumps(spec(app, PEGAPROX_VERSION), ensure_ascii=False, separators=(',', ':'))
        _openapi_doc.clear()
        _openapi_doc[key] = body
    return body


@bp.route('/api/pegaprox/openapi.json', methods=['GET'])
@require_auth()
def get_openapi_description():
    """The OpenAPI 3.1 description of this instance's API

    Generated from the live route table: every path and method, its parameters and the
    permission it demands. The same document as docs/openapi.json, for this version."""
    from flask import current_app
    return Response(_openapi_json(current_app._get_current_object()), mimetype='application/json')


# NS: Military Grade Encryption Status & Migration - Jan 2026
@bp.route('/api/pegaprox/security/status', methods=['GET'])
@require_auth(perms=['security.settings.manage'])
def get_security_status():
    """Get encryption and security status"""
    refused = _refuse_confined_settings()
    if refused:
        return refused
    db = get_db()
    
    # Count items that need migration
    users_needing_migration = 0
    clusters_needing_migration = 0
    
    try:
        users_db = load_users()
        for user in users_db.values():
            if needs_password_rehash(user.get('password_salt', ''), user.get('password_hash', '')):
                users_needing_migration += 1
    except:
        pass
    
    try:
        cursor = db.conn.cursor()
        cursor.execute('SELECT pass_encrypted, ssh_key_encrypted FROM clusters')
        for row in cursor.fetchall():
            if db._needs_reencrypt(row[0]):
                clusters_needing_migration += 1
            elif row[1] and db._needs_reencrypt(row[1]):
                clusters_needing_migration += 1
    except:
        pass
    
    # Get login rate limit settings
    login_settings = get_login_settings()
    
    return jsonify({
        'encryption': {
            'available': ENCRYPTION_AVAILABLE,
            'algorithm': 'AES-256-GCM' if ENCRYPTION_AVAILABLE else 'None',
            'key_size': '256-bit',
            'mode': 'GCM (Authenticated Encryption)',
        },
        'password_hashing': {
            'available': ARGON2_AVAILABLE,
            'algorithm': 'Argon2id' if ARGON2_AVAILABLE else 'PBKDF2-SHA256',
            'memory_cost': '64 MB' if ARGON2_AVAILABLE else 'N/A',
            'iterations': 3 if ARGON2_AVAILABLE else 600000,
        },
        'rate_limiting': {
            'login': {
                'enabled': True,
                'max_attempts': login_settings['max_attempts'],
                'lockout_time': login_settings['lockout_time'],
                'window': login_settings['attempt_window'],
            },
            'api': {
                'enabled': API_RATE_LIMIT > 0,
                'requests_per_window': API_RATE_LIMIT,
                'window_seconds': API_RATE_WINDOW,
                'active_clients': len(api_rate_window),
            }
        },
        'session_management': {
            'timeout_minutes': get_session_timeout() // 60,
            # MK: read through the module, not the star-import. load_sessions()
            # rebinds utils.auth's global at startup, so this file's imported name
            # stays pointed at the pre-boot empty dict and the panel reported 0
            # sessions on a box with a hundred people logged in.
            'active_sessions': len(_live_sessions()),
            'encrypted_storage': True,
            'secure_cookies': True,
        },
        'migration': {
            'users_pending': users_needing_migration,
            'clusters_pending': clusters_needing_migration,
            'total_pending': users_needing_migration + clusters_needing_migration,
            'auto_migration': True,
        },
        'features': {
            'aes_256_gcm': ENCRYPTION_AVAILABLE,
            'argon2id': ARGON2_AVAILABLE,
            'login_rate_limiting': True,
            'api_rate_limiting': API_RATE_LIMIT > 0,
            'secure_sessions': True,
            'csp_headers': True,
            'hsts': True,
        }
    })


@bp.route('/api/pegaprox/security/migrate-all', methods=['POST'])
@require_auth(perms=['security.settings.manage'])
def migrate_all_encryption():
    """Force migration of all data to latest encryption
    
    NS: Migrates all passwords to Argon2id and all secrets to AES-256-GCM
    """
    refused = _refuse_confined_settings()
    if refused:
        return refused
    if not ENCRYPTION_AVAILABLE:
        return jsonify({'error': 'Encryption not available'}), 400
    
    db = get_db()
    results = {
        'users_migrated': 0,
        'clusters_migrated': 0,
        'errors': []
    }
    
    # Migrate clusters
    try:
        cursor = db.conn.cursor()
        cursor.execute('SELECT id, pass_encrypted, ssh_key_encrypted FROM clusters')
        
        for row in cursor.fetchall():
            cluster_id = row[0]
            pass_encrypted = row[1]
            ssh_key_encrypted = row[2] or ''
            
            needs_update = False
            new_pass = pass_encrypted
            new_ssh_key = ssh_key_encrypted
            
            if db._needs_reencrypt(pass_encrypted):
                decrypted = db._decrypt(pass_encrypted)
                new_pass = db._encrypt(decrypted)
                needs_update = True
            
            if ssh_key_encrypted and db._needs_reencrypt(ssh_key_encrypted):
                decrypted = db._decrypt(ssh_key_encrypted)
                new_ssh_key = db._encrypt(decrypted)
                needs_update = True
            
            if needs_update:
                cursor.execute('''
                    UPDATE clusters SET pass_encrypted = ?, ssh_key_encrypted = ?, updated_at = ?
                    WHERE id = ?
                ''', (new_pass, new_ssh_key, datetime.now().isoformat(), cluster_id))
                results['clusters_migrated'] += 1
        
        db.conn.commit()
    except Exception as e:
        results['errors'].append(f"Cluster migration error: {e}")
    
    # Note: User password migration happens automatically on login
    # We can't migrate passwords without the original password
    results['users_note'] = 'User passwords will be migrated automatically on next login'
    
    user = request.session.get('user', 'unknown')
    log_audit(user, 'security.migration', f"Migrated {results['clusters_migrated']} clusters to AES-256-GCM")
    
    return jsonify({
        'success': True,
        'results': results,
        'message': f"Migrated {results['clusters_migrated']} clusters to AES-256-GCM"
    })


def _detect_install_method(install_dir):
    """How was THIS running instance installed? docker, apt or source; see
    pegaprox/utils/install_kind.py, where it lives since the HA page needs it too."""
    from pegaprox.utils import install_kind
    return install_kind.detect(install_dir)


def _managed_update_guidance(method):
    """Operator-facing 'update it the right way' message for a non-source install."""
    return {
        'apt': 'This instance is managed by APT/dpkg. Update it with the command below. '
               'For hands-off updates, enable unattended-upgrades on the PegaProx repo.',
        'docker': 'This instance runs in a container. Pull a fresh image and recreate the '
                  'container — an in-place update would be discarded on the next pull.',
    }.get(method, '')


def _managed_update_command(method):
    """The bare, copy-pasteable command for a non-source install (rendered as a code block)."""
    return {
        'apt': 'sudo apt update && sudo apt upgrade pegaprox',
        'docker': 'docker compose pull && docker compose up -d',
    }.get(method, '')


def _update_target(install_dir, rel_path):
    """Where the updater writes rel_path of the new tree, None to leave it as it is.

    MK Oct 2026 (#1134) - plugins/ goes to the directory the plugins are loaded from
    (PLUGINS_DIR), which is not always the one next to the code. And a plugin's
    config.json there holds what the admin set: the update overwrote it on every run, a
    missing one still comes from the release.
    """
    parts = rel_path.replace('\\', '/').split('/')
    # the file list comes from the update source (the tree listing, update_files): a part
    # that climbs out, or an absolute path, writes nowhere
    if not parts[0] or '..' in parts:
        return None
    if len(parts) < 2 or parts[0] != 'plugins':
        return os.path.join(install_dir, rel_path)
    dst = os.path.join(os.path.abspath(PLUGINS_DIR), *parts[1:])
    if len(parts) == 3 and parts[2] == 'config.json' and os.path.lexists(dst):
        return None
    return dst


# MK: what the updater saves of the install before it writes, and what a rollback puts back
UPDATE_BACKUP_DIRS = ('pegaprox', 'web', 'static')
UPDATE_BACKUP_FILES = ('pegaprox_multi_cluster.py', 'version.json', 'requirements.txt')


# MK Oct 2026 - the update, the rollback and the restart button hand the restart to
# `systemctl restart pegaprox` only when this process runs in that unit. A second
# PegaProx on the host (a test instance started by hand, one in a unit of another name)
# restarted the other one that way and went on as it was.
_SERVICE_UNIT = 'pegaprox.service'
_CGROUP_FILE = '/proc/self/cgroup'


def _in_service_unit():
    """Whether the kernel lists this process in the cgroup of pegaprox.service, in the
    hierarchy systemd keeps its units in (cgroup v2, or name=systemd under v1). False
    where that cannot be read."""
    try:
        with open(_CGROUP_FILE, encoding='utf-8') as fh:
            lines = fh.read().splitlines()
    except OSError:
        return False
    for line in lines:
        parts = line.split(':', 2)
        if len(parts) == 3 and parts[1] in ('', 'name=systemd') and _SERVICE_UNIT in parts[2].split('/'):
            return True
    return False


def _restart_through_systemd():
    """True once systemctl restarted the unit, False where the caller restarts in place
    (ha.leave_process): not this process's unit, not active, or no root and no
    password-less sudo (the unit of the .deb runs with NoNewPrivileges)."""
    if not _in_service_unit():
        logging.info(f"This process does not run in {_SERVICE_UNIT}, so that unit is left alone")
        return False
    is_root = os.geteuid() == 0 if hasattr(os, 'geteuid') else False
    has_sudo = shutil.which('sudo') is not None
    try:
        result = subprocess.run(['systemctl', 'is-active', 'pegaprox'],
                                capture_output=True, text=True, timeout=5)
        if result.returncode == 0:
            if is_root:
                subprocess.run(['systemctl', 'restart', 'pegaprox'], capture_output=True, timeout=30)
                return True
            if has_sudo:
                result = subprocess.run(['sudo', '-n', 'systemctl', 'restart', 'pegaprox'],
                                        capture_output=True, text=True, timeout=30)
                return result.returncode == 0
    except Exception:
        pass
    return False


def _refuse_confined_updater():
    """403 unless the caller sees every cluster, else None.

    NS Oct 2026 - the updater replaces and restarts the whole installation, every tenant's
    included. update.manage is grantable like any other permission, so a role confined to a
    tenant could hold it; the rule is the automated-installations one, reused so the two
    cannot drift apart."""
    from pegaprox.api.auto_install import _sees_every_cluster
    from pegaprox.utils.auth import build_authz_user
    try:
        session = getattr(request, 'session', None) or {}
        unconfined = _sees_every_cluster(build_authz_user(session.get('user', ''), session))
    except Exception as e:
        logging.warning(f"[update] could not resolve the caller's cluster scope: {e}")
        unconfined = False
    if not unconfined:
        return jsonify({'error': 'The updater is only available to accounts that are not '
                                 'limited to a tenant or to specific clusters'}), 403
    return None


def _refuse_restart_while_migrating(data, what):
    """409 while ESXi migrations run and the caller did not say while_migrating: the restart
    after `what` would end them, the source VM possibly stopped and the target half copied.
    MK Nov 2026"""
    if (data or {}).get('while_migrating') is True:
        return None
    try:
        from pegaprox.api.vmware import migrations_a_restart_would_end
        busy = migrations_a_restart_would_end()
    except Exception as e:
        logging.warning(f"[Settings] could not list running ESXi migrations: {e}")
        return None
    if not busy:
        return None
    return jsonify({'error': f"{len(busy)} ESXi migration(s) are running: {', '.join(busy[:5])}. "
                             f"The restart after the {what} would end them. Wait until they are done, "
                             f"or send while_migrating to {what} anyway.",
                    'migrations_running': busy}), 409


class _MirrorBetweenReleases(RuntimeError):
    """The version.json and the archive of updates.pegaprox.com are of two releases.

    MK Nov 2026 - the zone cannot switch all its files at once: during a sync, after a
    failed one, or while its pull zone still caches some files and not others, it serves
    one release's archive next to the other's version.json. The single files from it are
    then half one release and half the other, and nothing on them says which, so the
    updater stops instead of falling back to them."""


@bp.route('/api/pegaprox/check-update', methods=['GET'])
@require_auth(perms=['update.manage'])
def check_pegaprox_update():
    """Check for PegaProx updates (mirror + GitHub fallback).

    NS Apr 2026 — short-circuited when air-gap mode is enabled. Returns the
    current version with a hint flag so the UI can render "Air-gap mode active —
    update checks disabled" instead of a misleading "no updates available".
    """
    _uerr = _refuse_confined_updater()
    if _uerr:
        return _uerr
    if load_server_settings().get('air_gap_mode', False):
        return jsonify({
            'current_version': PEGAPROX_VERSION,
            'current_build': PEGAPROX_BUILD,
            'update_available': False,
            'air_gap': True,
        }), 200
    try:
        # NS: Feb 2026 - GitHub first, mirror as fallback
        response = None
        for url in [GITHUB_VERSION_URL, MIRROR_VERSION_URL]:
            try:
                response = requests.get(url, timeout=10)
                if response.status_code == 200:
                    break
            except requests.RequestException:
                continue

        if not response or response.status_code != 200:
            status = response.status_code if response else 'unreachable'
            logging.warning(f"Update check failed: {status}")
            return jsonify({
                'error': f'Update server returned {status}',
                'current_version': PEGAPROX_VERSION,
                'current_build': PEGAPROX_BUILD,
                'update_available': False,
            }), 200  # Return 200 with error message so UI can still show current version
        
        try:
            remote_version = response.json()
        except Exception as json_err:
            logging.error(f"Failed to parse GitHub response: {json_err}")
            return jsonify({
                'error': 'Invalid response from GitHub',
                'current_version': PEGAPROX_VERSION,
                'current_build': PEGAPROX_BUILD,
                'update_available': False,
            }), 200
        
        current_version = PEGAPROX_VERSION.replace('Alpha ', '').replace('Beta ', '')
        latest_version = remote_version.get('version', '0.0')
        
        # Simple version comparison (works for semver-like versions)
        def parse_version(v):
            try:
                parts = str(v).replace('Alpha ', '').replace('Beta ', '').split('.')
                return tuple(int(p) for p in parts if p.isdigit())
            except:
                return (0, 0)
        
        current_tuple = parse_version(current_version)
        latest_tuple = parse_version(latest_version)
        
        update_available = latest_tuple > current_tuple

        # NS 2026-08-11 — tell the UI how this instance was installed so it can render the
        # right update path (apt upgrade / docker pull) instead of the in-app file updater,
        # which only fits the source/deploy.sh layout.
        _install_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        _method = _detect_install_method(_install_dir)

        return jsonify({
            'current_version': PEGAPROX_VERSION,
            'current_build': PEGAPROX_BUILD,
            'latest_version': remote_version.get('version'),
            'latest_build': remote_version.get('build'),
            'release_date': remote_version.get('release_date'),
            'changelog': remote_version.get('changelog', []),
            # MK Nov 2026 - the UI links this as it comes, so only an https page gets through
            'download_url': ha.valid_https_url(remote_version.get('download_url')) or GITHUB_REPO_URL,
            'update_available': update_available,
            'install_method': _method,
            'in_app_update_supported': _method == 'source',
            'managed_update_hint': _managed_update_guidance(_method),
            'managed_update_command': _managed_update_command(_method),
            'min_python': remote_version.get('min_python', '3.8'),
            'breaking_changes': remote_version.get('breaking_changes', []),
        })
        
    except requests.exceptions.Timeout:
        logging.warning("Timeout checking for updates")
        return jsonify({
            'error': 'Timeout - GitHub not reachable',
            'current_version': PEGAPROX_VERSION,
            'current_build': PEGAPROX_BUILD,
            'update_available': False,
        }), 200
    except requests.exceptions.ConnectionError as e:
        logging.warning(f"Connection error checking updates: {e}")
        return jsonify({
            'error': 'Cannot connect to GitHub - check internet connection',
            'current_version': PEGAPROX_VERSION,
            'current_build': PEGAPROX_BUILD,
            'update_available': False,
        }), 200
    except requests.exceptions.RequestException as e:
        logging.warning(f"Request error checking updates: {e}")
        return jsonify({
            'error': f'Network error: {str(e)}',
            'current_version': PEGAPROX_VERSION,
            'current_build': PEGAPROX_BUILD,
            'update_available': False,
        }), 200
    except Exception as e:
        logging.error(f"Error checking updates: {e}")
        return jsonify({
            'error': safe_error(e, 'Update check failed'),
            'current_version': PEGAPROX_VERSION,
            'current_build': PEGAPROX_BUILD,
            'update_available': False,
        }), 200



@bp.route('/api/pegaprox/update', methods=['POST'])
@require_auth(perms=['update.manage'])
def perform_pegaprox_update():
    """PegaProx auto-update from GitHub

    NS: Rewritten feb 2026 - archive-based (no manual releases needed)
    PRIMARY: downloads GitHub source archive, extracts, copies.
    FALLBACK: expands update_files globs via GitHub API, downloads individually.

    Protected paths (NEVER overwritten):
    - config/, ssl/, certs/   (settings, encrypted data)
    - *.db, *.enc             (databases, encrypted files)
    - *.pem, *.key, *.crt    (certificates, private keys)
    - plugins/<id>/config.json once it exists (a plugin's settings, #1134)
    """
    _uerr = _refuse_confined_updater()
    if _uerr:
        return _uerr
    try:
        data = request.json or {}
        _busy = _refuse_restart_while_migrating(data, 'update')
        if _busy:
            return _busy
        force = data.get('force', False)
        allow_managed = bool(data.get('allow_managed', False))  # power-user escape hatch

        # NS 2026-08-11 — refuse the git+pip file updater on installs it doesn't fit. On an
        # apt/dpkg instance the correct path is `apt upgrade` (deps are system python3-*
        # packages; a pip run can't lift the dpkg-owned crypto libs → fail-closed TLS brick on
        # restart, and the file copy diverges from dpkg). On Docker the update is discarded at
        # the next image pull. Route the operator instead of bricking them; allow_managed lets a
        # power-user force it anyway.
        _install_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        _method = _detect_install_method(_install_dir)
        if _method in ('apt', 'docker') and not allow_managed:
            return jsonify({
                'error': 'in_app_update_not_supported',
                'install_method': _method,
                'message': _managed_update_guidance(_method),
            }), 409

        # Protected paths - NEVER overwrite
        PROTECTED = [
            'config/', 'ssl/', 'certs/', 'logs/', 'backups/', 'venv/', '.git/',
            '.db', '.enc', '.pem', '.key', '.crt', '.p12'
        ]

        def is_protected(path):
            p = path.lower()
            for pat in PROTECTED:
                if pat.endswith('/'):
                    if p.startswith(pat) or f'/{pat}' in p:
                        return True
                else:
                    if p.endswith(pat):
                        return True
            return False

        # Check for updates (GitHub first, mirror fallback)
        response = None
        for version_url in [GITHUB_VERSION_URL, MIRROR_VERSION_URL]:
            try:
                response = requests.get(version_url, timeout=10)
                if response.status_code == 200:
                    break
            except requests.RequestException:
                continue

        if not response or response.status_code != 200:
            return jsonify({
                'error': 'Cannot reach update server (tried GitHub + mirror)',
                'hint': 'Check your internet connection or try again later'
            }), 503

        try:
            remote_version = response.json()
        except:
            return jsonify({'error': 'Invalid version data from server'}), 500

        new_version = remote_version.get('version', '0.0')
        version_from_mirror = version_url == MIRROR_VERSION_URL

        # Version check
        # MK 2026-06-07: never SKIP on version-equality. A prior interrupted/partial update
        # can leave version.json bumped while some code files stayed stale — and the old
        # "Already up to date → return" path then meant the in-app updater could never heal
        # it. Always download + re-apply the FULL tree so it pulls the newest code every run
        # (mirrors update.sh + Nico's "immer die neuste Version laden"). We still note when
        # it's a re-sync (already current) vs a real upgrade for the response message.
        resync = False
        if not force:
            current = PEGAPROX_VERSION.replace('Alpha ', '').replace('Beta ', '')
            def parse_ver(v):
                try:
                    parts = str(v).replace('Alpha ', '').replace('Beta ', '').split('.')
                    return tuple(int(p) for p in parts if p.isdigit())
                except:
                    return (0, 0)

            if parse_ver(current) >= parse_ver(new_version):
                resync = True  # already on this version → re-apply the full tree anyway to heal any stale files

        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'pegaprox.update_started', f"Update to version {new_version} initiated")

        # NS: install dir = project root (3 levels up from pegaprox/api/settings.py)
        install_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

        # Backup current state
        backup_base = os.path.join(CONFIG_DIR, 'backups')
        os.makedirs(backup_base, exist_ok=True)
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        backup_path = os.path.join(backup_base, f"pegaprox_{PEGAPROX_VERSION.replace(' ', '_')}_{timestamp}")
        os.makedirs(backup_path, exist_ok=True)

        # MK: backup the stuff that matters, not everything
        for item in UPDATE_BACKUP_DIRS:
            src = os.path.join(install_dir, item)
            if os.path.isdir(src):
                try:
                    shutil.copytree(src, os.path.join(backup_path, item),
                                    ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
                except Exception as e:
                    logging.warning(f"Backup {item}/: {e}")
        for f in UPDATE_BACKUP_FILES:
            src = os.path.join(install_dir, f)
            if os.path.exists(src):
                shutil.copy2(src, os.path.join(backup_path, f))

        logging.info(f"Backup saved to {backup_path}")

        downloaded_files = []
        failed_files = []
        skipped_protected = []
        update_method = 'unknown'

        # ---- PRIMARY: Archive-based download ----
        # NS: Feb 2026 - GitHub first, mirror as fallback
        archive_urls = [
            remote_version.get('update_archive', GITHUB_ARCHIVE_URL),
            MIRROR_ARCHIVE_URL,
        ]

        try:
            import tarfile
            import tempfile

            resp = None
            archive_url = None
            for aurl in archive_urls:
                logging.info(f"Trying archive: {aurl}")
                try:
                    resp = requests.get(aurl, timeout=120, stream=True)
                    if resp.status_code == 200:
                        archive_url = aurl
                        break
                except requests.RequestException:
                    continue

            if not resp or resp.status_code != 200:
                raise RuntimeError(f"HTTP {resp.status_code}")

            with tempfile.TemporaryDirectory() as tmpdir:
                archive_path = os.path.join(tmpdir, 'repo.tar.gz')
                with open(archive_path, 'wb') as f:
                    for chunk in resp.iter_content(8192):
                        f.write(chunk)

                # MK: extractall with filter='data' to block path traversal
                with tarfile.open(archive_path, 'r:gz') as tar:
                    tar.extractall(tmpdir, filter='data')

                # GitHub archives have a subdirectory (project-pegaprox-main/)
                content_dir = None
                for item in os.listdir(tmpdir):
                    check = os.path.join(tmpdir, item)
                    if os.path.isdir(check) and os.path.exists(os.path.join(check, 'pegaprox_multi_cluster.py')):
                        content_dir = check
                        break

                if not content_dir:
                    raise RuntimeError("Archive missing pegaprox_multi_cluster.py")

                # MK 2026-06-06 (C): GitHub serves archive/refs/heads/main.tar.gz through a
                # CDN that can hand back a STALE cached tarball for a few minutes after a
                # push — a 200 quietly carrying the OLD tree. Compare the version.json
                # INSIDE the extracted archive against the version we're updating TO; if it
                # lags, bail to the per-file fallback (raw + mirror) instead of "updating"
                # to old code. (This is one of the "update didn't catch everything" causes.)
                try:
                    with open(os.path.join(content_dir, 'version.json')) as _vf:
                        _arch_ver = (json.load(_vf) or {}).get('version')
                except (OSError, ValueError) as _ve:
                    raise RuntimeError(f"archive version.json unreadable ({_ve}) — treating as stale")
                if new_version and _arch_ver and _arch_ver != new_version:
                    # a stale GitHub archive falls back to GitHub's raw files. With version.json
                    # and the archive both from the mirror, its single files are of two releases
                    if version_from_mirror and archive_url == MIRROR_ARCHIVE_URL:
                        raise _MirrorBetweenReleases(
                            f"{MIRROR_RAW_URL} is between two releases: its version.json says "
                            f"{str(new_version)[:40]!r}, its archive holds {str(_arch_ver)[:40]!r}")
                    raise RuntimeError(
                        f"stale archive: tarball is {_arch_ver}, expected {new_version}")

                # Walk archive and copy, skip protected paths + junk.
                # MK 2026-06-02: per-file try/except so one failed write
                # (permission, disk full, ENOSPC) doesn't kill the whole
                # archive copy. Real failures land in failed_files and
                # surface in the audit log + response payload.
                for root, dirs, files in os.walk(content_dir):
                    dirs[:] = [d for d in dirs if d not in ('__pycache__', '.git', 'venv', 'node_modules')]

                    rel_root = os.path.relpath(root, content_dir)
                    for fname in files:
                        if fname.endswith('.pyc'):
                            continue
                        rel_path = os.path.join(rel_root, fname) if rel_root != '.' else fname
                        rel_path = rel_path.replace('\\', '/')

                        if is_protected(rel_path):
                            skipped_protected.append(rel_path)
                            continue

                        dst = _update_target(install_dir, rel_path)
                        if dst is None:
                            skipped_protected.append(rel_path)
                            continue
                        try:
                            os.makedirs(os.path.dirname(dst), exist_ok=True)
                            shutil.copy2(os.path.join(root, fname), dst)
                            downloaded_files.append(rel_path)
                        except Exception as copy_err:
                            failed_files.append((rel_path, str(copy_err)[:200]))
                            logging.warning(f"[update] copy failed for {rel_path}: {copy_err}")

            update_method = 'archive'
            logging.info(f"Archive update: {len(downloaded_files)} files installed, {len(failed_files)} failed")

        except _MirrorBetweenReleases as between:
            # nothing of the install was touched yet, only the backup above was written.
            # MK Nov 2026 - drop it: a retry every few minutes during a sync left ~60 MB and
            # a rollback entry per try, of an install that never changed. Every other
            # failure below may have written files and keeps its backup
            try:
                shutil.rmtree(backup_path)
            except OSError as rm_err:
                logging.warning(f"[update] could not remove the unused backup {backup_path}: {rm_err}")
            logging.warning(f"[update] {between}, nothing installed")
            return jsonify({
                'error': f'{between}. Nothing was installed, try again in a few minutes.',
                'hint': 'GitHub did not answer, and the update mirror is in the middle of a '
                        'sync or its cache still holds files of the release before',
            }), 503
        except Exception as archive_err:
            logging.warning(f"Archive download failed ({archive_err}), trying individual files...")

            # ---- FALLBACK: individual file download ----
            # NS: expand globs from update_files via GitHub Trees API
            REPO_BASE = GITHUB_RAW_URL
            file_list = []

            # try GitHub API to get full file tree
            try:
                api_url = f"{GITHUB_REPO_URL.replace('github.com', 'api.github.com/repos')}/git/trees/main?recursive=1"
                api_resp = requests.get(api_url, timeout=15)
                if api_resp.status_code == 200:
                    all_repo_files = [item['path'] for item in api_resp.json().get('tree', [])
                                      if item.get('type') == 'blob']
                else:
                    all_repo_files = None
            except:
                all_repo_files = None

            patterns = remote_version.get('update_files', [])

            # MK 2026-06-06 (B): the fallback used to filter the repo tree down to
            # version.json's hand-maintained `update_files` list (which has zero globs),
            # i.e. it became "fetch exactly these 200-odd files". Any file NOT on that
            # list — most painfully a freshly-added sponsor logo under images/ — was
            # silently skipped on the fallback path. The archive path copies the WHOLE
            # tree, so this only bit installs that fell back to per-file, which is why a
            # sponsor reported their logo "never arrived". Mirror the archive: when the
            # Trees API gives us the full tree, fetch ALL of it (is_protected + .pyc skip
            # below still strips data/secrets/junk). update_files is only the degraded
            # last resort when the Trees API itself is unreachable.
            if all_repo_files:
                file_list = all_repo_files
            elif patterns:
                # Trees API down — use update_files as literal filenames (old-style compat)
                file_list = [p for p in patterns if '*' not in p and '?' not in p]
            else:
                # absolute fallback - at least get the essentials
                # MK Nov 2026 - the page asks for every language but English as a file of
                # its own (web/Dev/build.sh), by the hash of the build it came with: a new
                # page next to the old files shows their strings, or English. sw.js caches
                # them per build, so it comes along with them
                file_list = [
                    'pegaprox_multi_cluster.py', 'version.json',
                    'requirements.txt', 'deploy.sh', 'update.sh',
                    'web/index.html', 'web/index.html.original', 'web/sw.js',
                    'pegaprox/utils/index_page.py',
                    'web/i18n/de.json', 'web/i18n/es.json', 'web/i18n/fr.json', 'web/i18n/it.json',
                    'web/i18n/ko.json', 'web/i18n/pl.json', 'web/i18n/pt.json', 'web/i18n/ru.json',
                    'web/i18n/zh.json',
                ]

            for remote_path in file_list:
                if is_protected(remote_path):
                    skipped_protected.append(remote_path)
                    continue
                if remote_path.endswith('.pyc') or '/__pycache__/' in remote_path:
                    continue

                dst = _update_target(install_dir, remote_path)
                if dst is None:
                    skipped_protected.append(remote_path)
                    continue

                # try GitHub first, then mirror.
                # MK 2026-06-02: bare `except: continue` here used to swallow
                # every permission / disk-full / broken-pipe error silently.
                # Now we capture the last-error so it lands in failed_files
                # below if neither GitHub nor mirror succeeded.
                downloaded = False
                last_err = None
                got_404 = False
                for base_url in [GITHUB_RAW_URL, MIRROR_RAW_URL]:
                    try:
                        resp = requests.get(f"{base_url}/{remote_path}", timeout=60)
                        if resp.status_code == 200:
                            os.makedirs(os.path.dirname(dst), exist_ok=True)
                            tmp = dst + '.new'
                            with open(tmp, 'wb') as f:
                                f.write(resp.content)
                            os.replace(tmp, dst)
                            downloaded_files.append(remote_path)
                            downloaded = True
                            break
                        elif resp.status_code == 404:
                            got_404 = True
                            break  # file doesn't exist, skip
                        else:
                            last_err = f"HTTP {resp.status_code}"
                    except Exception as e:
                        last_err = str(e)[:200]
                        continue

                if not downloaded and not got_404:
                    # write- or network-error, not a missing-file 404 — record it
                    failed_files.append((remote_path, last_err or 'unknown'))

            update_method = 'individual'
            logging.info(f"Individual update: {len(downloaded_files)} files, {len(failed_files)} failed")

        # MK 2026-06-06 (B): one retry pass for files that failed to write the first time
        # (transient lock / momentary perm hiccup). Re-fetch each via raw GitHub then
        # mirror; whatever still fails stays in failed_files and is surfaced in the
        # response so a partial update can't masquerade as a clean one.
        if failed_files:
            _still = []
            for _rp, _err in failed_files:
                if is_protected(_rp) or _rp.endswith('.pyc'):
                    continue
                _dst = _update_target(install_dir, _rp)
                if _dst is None:
                    continue
                _ok = False
                for _bu in [GITHUB_RAW_URL, MIRROR_RAW_URL]:
                    try:
                        _r = requests.get(f"{_bu}/{_rp}", timeout=60)
                        if _r.status_code == 200:
                            os.makedirs(os.path.dirname(_dst), exist_ok=True)
                            _tmp = _dst + '.new'
                            with open(_tmp, 'wb') as _fh:
                                _fh.write(_r.content)
                            os.replace(_tmp, _dst)
                            downloaded_files.append(_rp)
                            _ok = True
                            break
                        elif _r.status_code == 404:
                            _ok = True  # gone upstream — not a failure on our side
                            break
                    except Exception as _e:
                        _err = str(_e)[:200]
                if not _ok:
                    _still.append((_rp, _err))
            if len(_still) != len(failed_files):
                logging.info(f"[update] retry recovered {len(failed_files) - len(_still)} file(s), {len(_still)} still failing")
            failed_files = _still

        # Make scripts executable
        for script in ['deploy.sh', 'update.sh', 'web/Dev/build.sh']:
            spath = os.path.join(install_dir, script)
            if os.path.exists(spath):
                try:
                    os.chmod(spath, 0o755)
                except:
                    pass

        # Install new Python packages
        pip_result = None
        requirements_path = os.path.join(install_dir, 'requirements.txt')
        if os.path.exists(requirements_path):
            try:
                logging.info("Installing Python packages...")

                # MK: try multiple pip methods - venv first, then system
                venv_pip = os.path.join(install_dir, 'venv', 'bin', 'pip')
                venv_pip_win = os.path.join(install_dir, 'venv', 'Scripts', 'pip.exe')

                is_root = os.geteuid() == 0 if hasattr(os, 'geteuid') else False
                has_sudo = shutil.which('sudo') is not None

                if os.path.exists(venv_pip):
                    result = subprocess.run(
                        [venv_pip, 'install', '-r', requirements_path, '--quiet'],
                        capture_output=True, text=True, timeout=120)
                    if result.returncode == 0:
                        pip_result = "success (venv)"

                elif os.path.exists(venv_pip_win):
                    result = subprocess.run(
                        [venv_pip_win, 'install', '-r', requirements_path, '--quiet'],
                        capture_output=True, text=True, timeout=120)
                    if result.returncode == 0:
                        pip_result = "success (venv)"

                if not pip_result:
                    system_pip = shutil.which('pip3') or shutil.which('pip')
                    if system_pip:
                        pip_args = [system_pip, 'install', '-r', requirements_path, '--quiet', '--break-system-packages']

                        if is_root:
                            result = subprocess.run(pip_args, capture_output=True, text=True, timeout=120)
                        elif has_sudo:
                            result = subprocess.run(
                                ['sudo', '-n'] + pip_args, capture_output=True, text=True, timeout=120)
                            if result.returncode != 0:
                                result = subprocess.run(
                                    [system_pip, 'install', '-r', requirements_path, '--user', '--quiet'],
                                    capture_output=True, text=True, timeout=120)
                        else:
                            result = subprocess.run(
                                [system_pip, 'install', '-r', requirements_path, '--user', '--quiet'],
                                capture_output=True, text=True, timeout=120)

                        pip_result = "success" if result.returncode == 0 else f"failed: {result.stderr[:100]}"
                    else:
                        pip_result = "skipped (pip not found)"

            except subprocess.TimeoutExpired:
                pip_result = "timeout"
            except Exception as e:
                pip_result = f"error: {str(e)}"

        # MK 2026-06-02: include real failure count in the audit line so post-
        # update reports surface "247 ok / 3 failed" instead of just "247 files"
        # while a handful silently stayed on the old version.
        audit_detail = f"Updated to {new_version} via {update_method}, {len(downloaded_files)} files"
        if failed_files:
            audit_detail += f", {len(failed_files)} failed: {', '.join(f[0] for f in failed_files[:5])}"
            if len(failed_files) > 5:
                audit_detail += f" (+{len(failed_files) - 5} more)"
        log_audit(user, 'pegaprox.update_completed', audit_detail)
        # MK Oct 2026 (#625): this updater takes main, whatever branch the install followed
        # before (deploy.sh / update.sh with PEGAPROX_BRANCH, api/ha.py update_branch)
        if downloaded_files:
            try:
                os.unlink(os.path.join(install_dir, '.pegaprox-branch'))
            except OSError:
                pass

        # MK 2026-08-11 — preflight the crypto/TLS stack in the interpreter the restarted
        # service will actually use (the venv), NOT this already-running one that still has the
        # old deps in memory. Our TLS startup is fail-closed (#633): if the just-synced
        # requirements didn't land a loadable cryptography/pyOpenSSL pair, restarting now takes
        # the service down and it won't come back. Verify a self-signed cert can be generated
        # first; if it can't, keep the current process up and let the operator fix deps.
        deps_ok, deps_reason = True, ''
        try:
            _venv_py = os.path.join(install_dir, 'venv', 'bin', 'python')
            _pf_py = _venv_py if os.path.exists(_venv_py) else sys.executable
            _pf = subprocess.run(
                [_pf_py, '-c',
                 "from OpenSSL import crypto; k=crypto.PKey(); "
                 "k.generate_key(crypto.TYPE_RSA, 2048); c=crypto.X509(); "
                 "c.set_pubkey(k); c.sign(k, 'sha256')"],
                capture_output=True, text=True, timeout=30)
            if _pf.returncode != 0:
                deps_ok = False
                _err = (_pf.stderr or _pf.stdout or 'crypto preflight failed').strip().splitlines()
                deps_reason = (_err[-1] if _err else 'crypto preflight failed')[:200]
        except Exception as _pfe:
            deps_ok = False
            deps_reason = str(_pfe)[:200]

        # Schedule restart
        restart_delay = 3

        def restart_server():
            time.sleep(restart_delay)
            logging.info("Restarting PegaProx server...")
            # the leader of an automatic group: the members hold its lease meanwhile (#625)
            ha.planned_restart(f'update to {new_version}')
            if _restart_through_systemd():
                return

            # systemctl could not do it (not our unit, no root, no sudo - the unit of the
            # .deb runs with NoNewPrivileges): the process restarts itself
            # (ha.leave_process), it never just exits 0, which a unit with
            # Restart=on-failure leaves stopped
            logging.info("Restarting in place...")
            ha.leave_process()

        if deps_ok:
            threading.Thread(target=restart_server, daemon=True).start()
        else:
            logging.error(f"[update] restart SKIPPED — dependency/crypto preflight failed: {deps_reason}")
            log_audit(user, 'pegaprox.update_restart_skipped',
                      f"Restart withheld after update to {new_version}: crypto/deps preflight failed")

        # MK 2026-06-02: surface partial-success in the response so the UI can
        # show a warning instead of a green check when N files failed to write.
        # Before this, files_failed was always [] (the variable was never
        # appended to in the fallback path and the primary path had no
        # try/except at all), so 'success: true' meant "we tried" not
        # "everything landed". Now it actually reflects reality.
        # MK 2026-06-06 (D): post-copy sanity check — read the version.json now ON DISK
        # and confirm it matches what we meant to install. A mismatch means the tree
        # didn't fully land (stale source / mid-copy failure); surface it via `partial`
        # instead of flashing a green check.
        on_disk_version = None
        try:
            with open(os.path.join(install_dir, 'version.json')) as _dvf:
                on_disk_version = (json.load(_dvf) or {}).get('version')
        except Exception as _dve:
            logging.warning(f"[update] post-copy version.json read failed: {_dve}")
        version_mismatch = bool(new_version and on_disk_version and on_disk_version != new_version)
        if version_mismatch:
            logging.warning(f"[update] post-copy version mismatch: on-disk {on_disk_version}, expected {new_version}")

        partial = len(failed_files) > 0 or version_mismatch or not deps_ok
        _verb = 'Re-synced all files for' if resync else 'Update to'
        if not deps_ok:
            _msg = (f'{_verb} {new_version} was written to disk, but the Python dependency '
                    f'upgrade did not complete — the service was NOT restarted and is still '
                    f'running the previous version (this avoids a failed start). Update the '
                    f'dependencies on the host (pip install -r requirements.txt) and restart '
                    f'the service manually. Detail: {deps_reason}')
        elif partial:
            _msg = (f'{_verb} {new_version} partially applied — '
                    f'{len(failed_files)} file(s) failed to write'
                    f'{", on-disk version mismatch" if version_mismatch else ""}. '
                    f'Restarting in {restart_delay}s...')
        else:
            _msg = f'{_verb} {new_version} complete! Restarting in {restart_delay}s...'
        return jsonify({
            'success': True,
            'partial': partial,
            'resync': resync,
            'deps_ok': deps_ok,
            'on_disk_version': on_disk_version,
            'version_mismatch': version_mismatch,
            'message': _msg,
            'updated_version': new_version,
            'update_method': update_method,
            'backup_path': backup_path,
            'files_updated': downloaded_files,
            'files_failed': failed_files,
            'files_protected': skipped_protected,
            'pip_install': pip_result,
            'restarting': deps_ok,
            'restart_delay': restart_delay
        })

    except Exception as e:
        logging.error(f"Update error: {e}")
        return jsonify({'error': safe_error(e, 'Update failed')}), 500


# every install that ran has these two, a backup without one of them is refused
_ROLLBACK_REQUIRED = ('pegaprox_multi_cluster.py', os.path.join('pegaprox', 'api', 'settings.py'))


def _raise(err):
    raise err


def _link_on_the_way(root, rel):
    """Whether root/rel, or a directory between root and it, is a symbolic link."""
    path = root
    for part in rel.split(os.sep):
        path = os.path.join(path, part)
        if os.path.islink(path):
            return True
        if not os.path.lexists(path):
            return False
    return False


def _rollback_plan(backup, install):
    """([(source, target)], None) for every file of an updater backup, or (None, why).

    The updater copies what a link points at, so a backup it wrote holds plain files and
    directories only. A link in the backup, or on the way to a target in the install,
    refuses the whole rollback, and so does a backup without the launcher or settings.py:
    nothing is read or written through a link, and nothing outside the install."""
    for rel in _ROLLBACK_REQUIRED:
        src = os.path.join(backup, rel)
        if _link_on_the_way(backup, rel) or not os.path.isfile(src):
            return None, f"The backup has no {rel.replace(os.sep, '/')}"
    rels = [f for f in UPDATE_BACKUP_FILES if os.path.lexists(os.path.join(backup, f))]
    for top in UPDATE_BACKUP_DIRS:
        src = os.path.join(backup, top)
        if not os.path.lexists(src):
            continue
        if os.path.islink(src) or not os.path.isdir(src):
            return None, f"{top} in the backup is no directory"
        # a directory that cannot be listed stops the plan, it is not left out
        for base, dirs, files in os.walk(src, onerror=_raise):
            for name in dirs + files:
                if os.path.islink(os.path.join(base, name)):
                    rel = os.path.relpath(os.path.join(base, name), backup)
                    return None, f"The backup holds a link: {rel.replace(os.sep, '/')}"
            rels += [os.path.relpath(os.path.join(base, f), backup) for f in files]
    plan = []
    for rel in rels:
        src, dst = os.path.join(backup, rel), os.path.join(install, rel)
        shown = rel.replace(os.sep, '/')
        if os.path.islink(src) or not os.path.isfile(src):
            return None, f"The backup holds something that is no file: {shown}"
        if os.path.commonpath([install, os.path.abspath(dst)]) != install:
            return None, f"{shown} is outside the install"
        if _link_on_the_way(install, rel):
            return None, f"{shown} in the install is a link"
        if os.path.isdir(dst):
            return None, f"{shown} in the install is a directory"
        plan.append((src, dst))
    return plan, None


def _restore_files(plan):
    """Copy each file of the plan next to its target, and put them in place once every
    copy is there: a copy that fails leaves the install as it was."""
    import tempfile
    staged = []
    try:
        for src, dst in plan:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix='.rollback-', dir=os.path.dirname(dst))
            os.close(fd)
            staged.append((tmp, dst))
            shutil.copy2(src, tmp)
    except Exception:
        for tmp, _dst in staged:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        raise
    for tmp, dst in staged:
        os.replace(tmp, dst)


@bp.route('/api/pegaprox/update/rollback', methods=['POST'])
@require_auth(perms=['update.manage'])
def rollback_pegaprox_update():
    """Rollback to a previous PegaProx version from backup
    
    NS: Rollback functionality - Jan 2026
    """
    _uerr = _refuse_confined_updater()
    if _uerr:
        return _uerr
    try:
        data = request.json or {}
        backup_name = data.get('backup')
        # without a backup named this only lists them
        _busy = _refuse_restart_while_migrating(data, 'rollback') if backup_name else None
        if _busy:
            return _busy
        # MK Mar 2026 - sanitize to prevent path traversal (../../../etc/passwd)
        if backup_name:
            backup_name = sanitize_identifier(backup_name, max_length=128)

        backup_dir = os.path.join(CONFIG_DIR, 'backups')
        
        if not backup_name:
            # List available backups
            backups = []
            if os.path.exists(backup_dir):
                for name in sorted(os.listdir(backup_dir), reverse=True):
                    backup_path = os.path.join(backup_dir, name)
                    if os.path.isdir(backup_path):
                        # Get backup info
                        files = os.listdir(backup_path)
                        backups.append({
                            'name': name,
                            'path': backup_path,
                            'files': files,
                            'created': datetime.fromtimestamp(os.path.getctime(backup_path)).isoformat()
                        })
            
            return jsonify({
                'backups': backups[:10],  # Last 10 backups
                'message': 'Select a backup to restore'
            })
        
        # Restore specific backup
        backup_path = os.path.join(backup_dir, backup_name)
        # MK Jul 2026 (CodeAnt CWE-22): sanitize_identifier strips '/' but keeps '.',
        # so a name of exactly '..'/'.' survives and resolves outside/at the backups
        # dir (one level up to CONFIG_DIR). Require the resolved path to sit STRICTLY
        # inside backup_dir before we os.listdir() + copy2() files out of it.
        _real_root = os.path.realpath(backup_dir)
        _real_backup = os.path.realpath(backup_path)
        if _real_backup == _real_root or os.path.commonpath([_real_backup, _real_root]) != _real_root:
            return jsonify({'error': 'Invalid backup name'}), 400
        if not os.path.exists(backup_path):
            return jsonify({'error': 'Backup not found'}), 404
        
        # MK: the backup is the tree the updater saved, each file goes back where it came from
        install_dir = os.path.realpath(
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
        plan, why = _rollback_plan(_real_backup, install_dir)
        if plan is None:
            logging.warning(f"Rollback to {backup_name} refused: {why}")
            return jsonify({'error': f'{why}, nothing was restored'}), 400
        _restore_files(plan)
        tops = {os.path.relpath(dst, install_dir).split(os.sep)[0] for _src, dst in plan}
        restored = ['backend'] + (['frontend'] if tops & {'web', 'static'} else [])
        logging.info(f"Restored {len(plan)} files from {_real_backup}")
        
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'pegaprox.rollback', f"Rolled back to backup: {backup_name}")
        
        # Schedule restart
        def restart_server():
            time.sleep(3)
            ha.planned_restart(f'rollback to {backup_name}')
            if _restart_through_systemd():
                return
            # as after an update: never a plain exit 0
            logging.info("Restarting in place...")
            ha.leave_process()
        
        import threading
        threading.Thread(target=restart_server, daemon=True).start()
        
        return jsonify({
            'success': True,
            'message': f'Rolled back to {backup_name}. Server restarting...',
            'restored': restored,
            'restarting': True
        })
        
    except Exception as e:
        logging.error(f"Rollback error: {e}")
        return jsonify({'error': safe_error(e, 'Rollback failed')}), 500


@bp.route('/api/pegaprox/changelog', methods=['GET'])
@require_auth()
def get_pegaprox_changelog():
    """Get PegaProx changelog (GitHub + mirror fallback)"""
    try:
        for url in [GITHUB_VERSION_URL, MIRROR_VERSION_URL]:
            try:
                response = requests.get(url, timeout=10)
                if response.status_code == 200:
                    data = response.json()
                    return jsonify({
                        'changelog': data.get('changelog', []),
                        'version': data.get('version'),
                        'release_date': data.get('release_date'),
                    })
            except:
                continue
        return jsonify({'error': 'Failed to fetch changelog'}), 500
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Changelog fetch failed')}), 500


# Serve static files (JS, CSS, fonts for offline mode)
STATIC_DIR = 'static'
Path(STATIC_DIR).mkdir(exist_ok=True)
Path(os.path.join(STATIC_DIR, 'js')).mkdir(exist_ok=True)
Path(os.path.join(STATIC_DIR, 'css')).mkdir(exist_ok=True)

@bp.route('/static/<path:filename>')
def serve_static(filename):
    """Serve static files (JS, CSS, logo, etc.) for offline operation
    NS: Returns 404 with matching content-type to avoid MIME errors in browser
    """
    # Determine MIME type based on extension
    mime_types = {
        '.js': 'application/javascript',
        '.mjs': 'application/javascript',
        '.css': 'text/css',
        '.woff2': 'font/woff2',
        '.woff': 'font/woff',
        '.ttf': 'font/ttf',
        '.png': 'image/png',
        '.jpg': 'image/jpeg',
        '.svg': 'image/svg+xml',
        '.ico': 'image/x-icon',
        '.json': 'application/json',
        '.map': 'application/json'
    }
    ext = os.path.splitext(filename)[1].lower()
    mimetype = mime_types.get(ext, 'application/octet-stream')
    
    # Check if file exists
    filepath = os.path.join(STATIC_DIR, filename)
    if not os.path.isfile(filepath):
        # Return 404 with correct MIME type - prevents "not executable" errors
        return Response('', status=404, mimetype=mimetype)
    
    return send_from_directory(STATIC_DIR, filename, mimetype=mimetype)

# SECURITY: Block access to config directory
@bp.route('/config/<path:filename>')
def block_config_access(filename):
    """Block any attempt to access config files via HTTP"""
    logging.warning(f"Blocked attempt to access config file: {_sl(filename)} from {request.remote_addr}")
    return jsonify({'error': 'Access denied'}), 403

@bp.route('/config')
def block_config_dir():
    """Block any attempt to access config directory"""
    logging.warning(f"Blocked attempt to list config directory from {request.remote_addr}")
    return jsonify({'error': 'Access denied'}), 403

# Serve images (logos, sponsors, etc.)
IMAGES_DIR = 'images'
Path(IMAGES_DIR).mkdir(exist_ok=True)
# MK 2026-06-01 — customer-uploaded branding lives under BRANDING_DIR (in the
# config/ volume so it survives `docker compose pull`). The /images/ route
# below now serves login_bg from there first, falls back to the static
# images/ folder for everything else (logo, sponsors, etc.).
from pegaprox.constants import BRANDING_DIR  # config/branding

@bp.route('/favicon.ico')
def serve_favicon():
    """serve favicon from images or static folder"""
    # try images first, then static
    for folder in [IMAGES_DIR, STATIC_DIR]:
        favicon_path = os.path.join(folder, 'favicon.ico')
        if os.path.exists(favicon_path):
            return send_from_directory(folder, 'favicon.ico', mimetype='image/x-icon')
    # return empty response if no favicon (prevents 404 spam in logs)
    return '', 204

# MK 2026-06-11 (Nico) — sponsor logos must ALWAYS render. A freshly-added
# sponsor asset doesn't always reach an existing install (the per-file updater
# missed it — that's how Expertize's sponsor3.png went missing on some boxes).
# So make them redundant: if a sponsors/* file is absent locally, pull it from
# the update mirror, then GitHub. We try to cache it to images/sponsors/ so it
# self-heals — but if that folder isn't writable (read-only mount, or the app
# dir owned by root while we run as a restricted user, common on bare-metal) we
# keep the bytes in memory and serve them directly, so wrong permissions can't
# break the logo. Skipped in air-gap mode (no egress). Negative-cached so a
# genuinely-absent file isn't re-fetched on every page load.
_SPONSOR_HEAL_SOURCES = (
    "https://updates.pegaprox.com/images/sponsors/{name}",
    "https://raw.githubusercontent.com/PegaProx/project-pegaprox/main/images/sponsors/{name}",
)
_sponsor_heal_misses = {}  # name -> monotonic ts of last failed remote fetch
_sponsor_mem_cache = {}    # name -> (bytes, content_type) — fallback when images/ isn't writable
# NS Oct 2026 - the route needs no login, and every new name used to cost two outbound
# fetches of up to 8 s each plus a miss entry kept forever (#1045). Only the names the
# footer asks for (SponsorSlot in web/src/ui.js, slots 1-8) are healed, one fetch at a time;
# a request that finds one running gets the usual 404 instead of waiting for it.
_SPONSOR_HEAL_NAMES = frozenset(f'sponsor{n}.png' for n in range(1, 9))
_sponsor_heal_lock = threading.Lock()

def _get_healed_sponsor(filename):
    """Return (content, content_type) for a missing sponsors/* asset pulled from
    the mirror then GitHub. Caches to images/sponsors/ when writable, otherwise
    keeps it in memory so the logo still shows on read-only installs. Returns
    (None, None) in air-gap mode, on a recent miss, while another fetch runs,
    or if it can't be fetched."""
    name = os.path.basename(filename)
    if name not in _SPONSOR_HEAL_NAMES or filename != f'sponsors/{name}':
        return None, None
    if name in _sponsor_mem_cache:          # fetched before but couldn't write to disk
        return _sponsor_mem_cache[name]
    try:
        if load_server_settings().get('air_gap_mode', False):
            return None, None
    except Exception:
        pass
    now = time.monotonic()
    if now - _sponsor_heal_misses.get(name, 0) < 600:
        return None, None
    if not _sponsor_heal_lock.acquire(blocking=False):
        return None, None
    try:
        for tmpl in _SPONSOR_HEAL_SOURCES:
            url = tmpl.format(name=name)
            try:
                r = requests.get(url, timeout=8)
                if r.status_code == 200 and 0 < len(r.content) <= 5 * 1024 * 1024:
                    ctype = r.headers.get('Content-Type') or ('image/svg+xml' if name.lower().endswith('.svg') else 'image/png')
                    try:
                        dst_dir = os.path.join(IMAGES_DIR, 'sponsors')
                        os.makedirs(dst_dir, exist_ok=True)
                        with open(os.path.join(dst_dir, name), 'wb') as fh:
                            fh.write(r.content)
                        logging.info(f"[sponsors] self-healed {name} via {url.split('/')[2]} (cached to disk)")
                    except Exception as werr:
                        # images/ not writable - keep it in memory so the logo still
                        # renders; perms must not be able to break a sponsor logo.
                        _sponsor_mem_cache[name] = (r.content, ctype)
                        logging.warning(f"[sponsors] fetched {name} via {url.split('/')[2]} but images/ not writable ({werr}); serving from memory")
                    _sponsor_heal_misses.pop(name, None)
                    return r.content, ctype
            except Exception as e:
                logging.debug(f"[sponsors] heal fetch failed ({url}): {e}")
        _sponsor_heal_misses[name] = now
        return None, None
    finally:
        _sponsor_heal_lock.release()

@bp.route('/images/<path:filename>')
def serve_images(filename):
    """Serve image files (pegaprox logo, sponsor logos, login background).

    MK 2026-06-01 (#454 anyblabla + Nico's cert-vanish report): login_bg
    files are persisted to BRANDING_DIR (config/branding/, in the volume).
    Check there first, fall back to the static images/ folder for the
    bundled assets. Path traversal still blocked by Flask's
    send_from_directory.
    """
    if filename.startswith('login_bg.'):
        branding_path = os.path.join(BRANDING_DIR, filename)
        if os.path.exists(branding_path):
            return send_from_directory(BRANDING_DIR, filename)
    # sponsor logos are redundant — self-heal a missing one from mirror/GitHub
    if filename.startswith('sponsors/') and not os.path.exists(os.path.join(IMAGES_DIR, filename)):
        _content, _ctype = _get_healed_sponsor(filename)
        # if the disk cache couldn't be written (read-only images/), serve the
        # fetched bytes straight from memory so the logo still shows
        if _content is not None and not os.path.exists(os.path.join(IMAGES_DIR, filename)):
            resp = Response(_content, mimetype=_ctype)
            resp.headers['Cache-Control'] = 'public, max-age=86400'
            return resp
    return send_from_directory(IMAGES_DIR, filename)


# MK May 2026 — bundled offline assets (currently only the world-countries SVG
# for the worldmap, but the route accepts any sub-file). Air-gap-safe: never
# fetches from a CDN, always served from disk next to the rest of the app.
@bp.route('/assets/<path:filename>')
def serve_web_assets(filename):
    web_assets_dir = os.path.join('web', 'assets')
    resp = send_from_directory(web_assets_dir, filename)
    # The SVG is huge-ish (~140 KB) but completely static; let the browser cache
    # it for a day so the worldmap reloads are cheap.
    resp.headers['Cache-Control'] = 'public, max-age=86400'
    return resp


# MK May 2026 — PWA: manifest + service worker. SW must live at root scope
# or it can only control its sub-path; same for the manifest URL.
@bp.route('/manifest.webmanifest')
def serve_manifest():
    resp = send_from_directory(WEB_DIR, 'manifest.webmanifest',
                               mimetype='application/manifest+json')
    resp.headers['Cache-Control'] = 'public, max-age=300'
    return resp


@bp.route('/sw.js')
def serve_sw():
    """Service worker — never cache aggressively or updates won't roll out."""
    resp = send_from_directory(WEB_DIR, 'sw.js',
                               mimetype='application/javascript')
    resp.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
    # MUST allow root scope; some browsers want this header explicit
    resp.headers['Service-Worker-Allowed'] = '/'
    return resp

def _at_rest_or_error():
    """The post-quantum grade at rest (pegaprox/utils/pq_at_rest.py), or why it failed."""
    try:
        from pegaprox.utils.pq_at_rest import at_rest_status
        return at_rest_status()
    except Exception as e:
        # the reason stays in the log, as for the key exchange
        logging.warning(f"[SETTINGS] at-rest status failed: {e}")
        return {'error': 'The check failed, the PegaProx log has the reason'}


# MK Dec 2026 - what GET /api/settings/server answers a caller limited to a tenant or to some
# clusters: the keys a view of its own reads there, the drift switch of the cross-cluster EVPN
# view (vm_modals.js). The rest is the form of the installation, which it does not save either
_CONFINED_SETTINGS_READ = ('multi_sdn_drift_reconcile',)


@bp.route('/api/settings/server', methods=['GET'])
@require_auth(perms=['admin.settings'])
def get_server_settings():
    """Get server settings (admin only)"""
    settings = load_server_settings()
    if not caller_unconfined():
        return jsonify({k: settings.get(k) for k in _CONFINED_SETTINGS_READ})
    # Add info about existing cert/key files
    settings['ssl_cert_exists'] = os.path.exists(SSL_CERT_FILE)
    settings['ssl_key_exists'] = os.path.exists(SSL_KEY_FILE)
    # MK: Mar 2026 - include cert info for ACME status (#96)
    try:
        from pegaprox.core.acme import get_cert_info
        from pathlib import Path
        # #725 — read cert info from the dir the TLS listener actually serves
        # from (config/ssl / SSL_DIR), not the retired <root>/ssl heuristic —
        # otherwise the UI shows a cert that isn't the one being served.
        _ssl_dir = SSL_DIR
        settings['cert_info'] = get_cert_info(_ssl_dir)
    except Exception:
        settings['cert_info'] = None
    # MK Dec 2026 - whether HTTPS here and SSH to the nodes offer a post-quantum key exchange
    try:
        from pegaprox.utils.pq_kex import key_exchange_status, behind_reverse_proxy
        settings['key_exchange'] = key_exchange_status(behind_proxy=behind_reverse_proxy(settings))
    except Exception as e:
        # the panel says the check failed instead of showing nothing. MK Dec 2026 - the
        # reason stays in the log: an exception of the config reader can quote the file
        logging.warning(f"[SETTINGS] key exchange status failed: {e}")
        settings['key_exchange'] = {'error': 'The check failed, the PegaProx log has the reason'}
    # MK Dec 2026 - and the same for what is stored here: the database, its sealed fields, the
    # keys and the legacy files (pegaprox/utils/pq_at_rest.py). Read only, like the above
    settings['at_rest'] = _at_rest_or_error()
    # Don't return actual cert/key content or sensitive passwords
    # Mask SMTP password if set
    if settings.get('smtp_password'):
        settings['smtp_password'] = '********'
    # MK: Mask LDAP bind password - frontend doesn't need the encrypted value
    if settings.get('ldap_bind_password'):
        settings['ldap_bind_password'] = '********'
    # NS: Mask OIDC client secret
    if settings.get('oidc_client_secret'):
        settings['oidc_client_secret'] = '********'
    if settings.get('acme_dns_rfc2136_secret'):
        settings['acme_dns_rfc2136_secret'] = '********'
    if settings.get('acme_dns_cloudflare_token'):
        settings['acme_dns_cloudflare_token'] = '********'
    # the alert channels have routes of their own too, and their urls and tokens are
    # masked there; the save of this form never writes them
    if settings.get('alert_webhooks'):
        from pegaprox.api.alerts import _mask_channel
        settings['alert_webhooks'] = [_mask_channel(ch) for ch in settings['alert_webhooks']
                                      if isinstance(ch, dict)]
    # MK Oct 2026 - the banners have routes of their own, which keep them from an admin
    # limited to a tenant (api/banners.py)
    from pegaprox.api.banners import BANNERS_KEY
    settings.pop(BANNERS_KEY, None)
    # nor the push keypair: the browsers take the public half from /api/push/vapid-key,
    # and the private half is sealed like the secrets masked above
    from pegaprox.api.push import _VAPID_KEY_NAME
    settings.pop(_VAPID_KEY_NAME, None)
    # MK Oct 2026 (#1189) - the lock as it is in effect. The form sends these back with every
    # save of the tab, and a stored value outside the lists would turn each one into a 400
    lock = ui_lock(settings)
    settings.update(ui_layout_lock=lock['layout'], ui_language_lock=lock['language'],
                    ui_lock_admins=lock['admins'])
    # MK Nov 2026 - what answers plain HTTP right now (app.main), for the line under the
    # redirect port. Read-only: both save paths below take named fields and leave it out
    from pegaprox import globals as _g
    settings['http_redirect_state'] = dict(_g.HTTP_REDIRECT_STATE)
    # what LDAP runs over as stored, a scheme in the server included, for the note of the
    # LDAP tab. Read-only as well
    from pegaprox.utils.ldap import ldap_transport
    _kind, _checked = ldap_transport(settings.get('ldap_server'), settings.get('ldap_use_ssl'),
                                     settings.get('ldap_use_starttls'), settings.get('ldap_verify_tls'))
    settings['ldap_transport'] = {'kind': _kind, 'checked': _checked}
    return jsonify(settings)


@bp.route('/api/password-policy', methods=['GET'])
def get_password_policy():
    """Get password policy settings (public - needed for password change forms)
    
    NS: Jan 2026 - Returns only password-related settings, no auth required
    """
    settings = load_server_settings()
    return jsonify({
        'min_length': settings.get('password_min_length', 8),
        'require_uppercase': settings.get('password_require_uppercase', True),
        'require_lowercase': settings.get('password_require_lowercase', True),
        'require_numbers': settings.get('password_require_numbers', True),
        'require_special': settings.get('password_require_special', False),
        'expiry_days': settings.get('password_expiry_days', 0)
    })


@bp.route('/api/interface/lock', methods=['GET'])
def get_interface_lock():
    """Layout and language an administrator pinned for everyone (public)

    The login page needs the language before anybody has signed in, so this takes no
    credential and answers everyone the same three values: layout and language ('' when
    users choose) and admins (false: administrators are exempt). Whether the lock binds an
    account is decided by PUT /api/user/preferences, which refuses a change with UI_LOCKED.
    """
    # MK Oct 2026 (#1189, #1167) - in PORTAL_ONLY_UNREAD, not PORTAL_ONLY_ENDPOINTS: it reads
    # no credential and says the same to anyone. A portal account opens / too before the
    # page sends it on to /portal, and asks for this on the way, cookie included
    resp = jsonify(ui_lock())
    resp.headers['Cache-Control'] = 'no-store'
    return resp


def _refuse_confined_lock():
    """403 unless the caller sees every cluster and no tenant override lowers them where
    they live. The interface lock is one for the whole installation, like the banners, and
    takes their bar (api/banners.py). Fails closed."""
    try:
        from pegaprox.api.ha import _unconfined
        from pegaprox.utils.auth import build_authz_user
        session = getattr(request, 'session', None) or {}
        if _unconfined(build_authz_user(session.get('user', ''), session)):
            return None
    except Exception as e:
        logging.warning(f"[Settings] could not resolve the caller's cluster scope: {e}")
    return jsonify({'error': 'The interface lock is set by administrators who are not limited '
                             'to a tenant or to specific clusters'}), 403


def _refuse_confined_settings():
    """403 unless the caller sees every cluster and no tenant override lowers them where
    they live, the bar of the interface lock and the banners. Fails closed.

    MK Dec 2026 - every setting of this form holds for the whole installation: the sign-in
    through LDAP and OIDC (who becomes a global admin), the password and session rules,
    the listener and its certificate. admin.settings for one tenant is no say over them."""
    try:
        from pegaprox.api.ha import _unconfined
        from pegaprox.utils.auth import build_authz_user
        session = getattr(request, 'session', None) or {}
        if _unconfined(build_authz_user(session.get('user', ''), session)):
            return None
    except Exception as e:
        logging.warning(f"[Settings] could not resolve the caller's cluster scope: {e}")
    return jsonify({'error': 'The server settings are set by administrators who are not limited '
                             'to a tenant or to specific clusters'}), 403


_OCFS2_SWITCH_LABELS = {ocfs2_state.SWITCH_ENABLED: 'OCFS2 datastores',
                        ocfs2_state.SWITCH_ONLINE_GROW: 'OCFS2 online grow',
                        ocfs2_state.SWITCH_ONLINE_REGIONS: 'OCFS2 online region changes',
                        ocfs2_state.SWITCH_FAST_CLONE: 'OCFS2 fast clone',
                        ocfs2_state.SWITCH_JOURNAL_FENCE: 'OCFS2 journal fence',
                        ocfs2_state.SWITCH_VM_START_GUARD: 'OCFS2 VM start guard'}


def _ocfs2_switch_changes(data, settings):
    """({switch: bool} of the OCFS2 switches this save turns over, None), or ({}, error body)
    when one is not a clear yes or no. bool() would read the string "false" as on, for a
    switch that lets PegaProx format LUNs."""
    from pegaprox.api.helpers import _checkbox
    changes = {}
    if not isinstance(data, dict):
        return changes, None
    for key in _OCFS2_SWITCH_LABELS:
        if key not in data:
            continue
        value = _checkbox(data[key])
        if value is None:
            return {}, {'error': f'{key} is true or false', 'code': 'INVALID_FIELD', 'field': key}
        if value != (settings.get(key) is True):
            changes[key] = value
    return changes, None


def _refuse_ocfs2_switch():
    """403 unless the caller is an admin whom no tenant or cluster list limits: the switches
    hold for every cluster of the installation. A save that turns neither over does not ask.
    Fails closed."""
    try:
        from pegaprox.api.ha import _unconfined
        from pegaprox.utils.auth import build_authz_user
        from pegaprox.utils.rbac import acts_as_admin
        session = getattr(request, 'session', None) or {}
        user = build_authz_user(session.get('user', ''), session)
        if acts_as_admin(user) and _unconfined(user):
            return None
    except Exception as e:
        logging.warning(f"[Settings] could not resolve who turns an OCFS2 switch: {e}")
    return jsonify({'error': 'The OCFS2 switches are set by administrators who are not limited '
                             'to a tenant or to specific clusters', 'code': 'OCFS2_ADMIN_ONLY'}), 403


def _port_of(value, default):
    try:
        return int(value or default)
    except (TypeError, ValueError):
        return default


def _stored_password_moves(data, settings):
    """The stored SMTP or LDAP password a save would send to another server.

    MK Nov 2026 - the save kept the stored password when the form sent the mask, also when
    the same save pointed the server somewhere else, and the next mail or login handed it
    to the new address. It goes to the server it was typed for, as with PBS and the
    clusters. A save without a user or bind DN is no different: the next save can set one
    on the server as it is then, and the stored password goes along with it."""
    def typed(key):
        return isinstance(data.get(key), str) and data[key] not in ('', '********')

    def now(key, default=''):
        return str((data[key] if key in data else settings.get(key)) or default).strip()

    def moved(host_key, port_key, default_port):
        host = now(host_key).lower().rstrip('.') != str(settings.get(host_key) or '').strip().lower().rstrip('.')
        port = _port_of(data[port_key], default_port) != _port_of(settings.get(port_key), default_port) \
            if port_key in data else False
        return host or port

    out = []
    if settings.get('smtp_password') and not typed('smtp_password') and moved('smtp_host', 'smtp_port', 587):
        out.append('smtp_password')
    # an ldap:// or ldaps:// server is compared by the host and port ldap3 takes from it, so
    # the save that takes the scheme apart (below) does not count as a move
    if settings.get('ldap_bind_password') and not typed('ldap_bind_password') \
            and _ldap_endpoint(now('ldap_server'), data['ldap_port'] if 'ldap_port' in data else settings.get('ldap_port')) \
            != _ldap_endpoint(settings.get('ldap_server'), settings.get('ldap_port')):
        out.append('ldap_bind_password')
    return out


def _ldap_endpoint(server, port):
    from pegaprox.utils.ldap import ldap_split_server
    host, _ssl, url_port = ldap_split_server(server)
    return host.lower().rstrip('.'), url_port or _port_of(port, 389)


def _ldap_referral_reach(settings):
    """Where a referral may take the LDAP bind password under these settings, told by the
    bases a login searches: None while no referral is followed (the certificate is checked,
    as in ldap_authenticate), else the base DN and the group base DN. A directory answers a
    base it does not hold with another server's name, Active Directory spells that host
    from the DC parts of the base, and ldap3 binds there with the DN and the password of
    the connection the referral came on."""
    from pegaprox.utils.ldap import ldap_transport
    if ldap_transport(settings.get('ldap_server'), settings.get('ldap_use_ssl'),
                      settings.get('ldap_use_starttls'), settings.get('ldap_verify_tls'))[1]:
        return None
    return tuple(str(settings.get(k) or '').strip().lower() for k in ('ldap_base_dn', 'ldap_group_base_dn'))


def _ldap_password_referred(after, before):
    """MK Jan 2027 - whether a referral can take the stored bind password somewhere under
    the LDAP settings `after` where it could not under `before`: `after` follows referrals,
    and `before` followed none or searched other bases. The stored password stays behind
    then, as it does when the server itself changes (_stored_password_moves)."""
    reach = _ldap_referral_reach(after)
    return reach is not None and reach != _ldap_referral_reach(before)


def _ldap_group_mappings(value):
    """ldap_group_mappings as the save stores them (group_dn and role); None for a value
    that is no list, which the save leaves alone."""
    if not isinstance(value, list):
        return None
    return [{'group_dn': str(m.get('group_dn', '')).strip(), 'role': str(m.get('role', 'viewer')).strip()}
            for m in value if isinstance(m, dict) and m.get('group_dn')]


def _oidc_group_mappings(value):
    if not isinstance(value, list):
        return None
    return [{'group_id': str(m.get('group_id') or m.get('group_dn', '')).strip(),
             'role': str(m.get('role', 'viewer')).strip()}
            for m in value if isinstance(m, dict) and (m.get('group_id') or m.get('group_dn'))]


# MK Nov 2026 - what decides the role, the tenant or the admin status an LDAP or OIDC
# sign-in gives an account here (utils/ldap.py, utils/oidc.py), each as the save below
# stores it. While the federation runs, a caller mirrored from another site changes none of
# it: mapping a directory group it is in to admin would make it a local admin. The settings
# page sends the whole form, so only a value that differs from the stored one counts
EXTERNAL_ROLE_SETTINGS = {
    'ldap_group_mappings': _ldap_group_mappings,
    'ldap_admin_group': lambda v: str(v or '').strip(),
    'ldap_user_group': lambda v: str(v or '').strip(),
    'ldap_viewer_group': lambda v: str(v or '').strip(),
    'ldap_default_role': lambda v: str(v).strip() if v else 'viewer',
    'ldap_auto_create_users': bool,
    # which groups a user is found in, and so which of the above match
    'ldap_group_base_dn': lambda v: str(v or '').strip(),
    'ldap_group_filter': lambda v: str(v or '(&(objectClass=group)(member={user_dn}))').strip(),
    # what the provider is asked for: without the group scope (Graph group read with Entra)
    # no group arrives, and a new account gets the default role in the default tenant
    'oidc_scopes': lambda v: str(v).strip(),
    'oidc_group_mappings': _oidc_group_mappings,
    'oidc_admin_group_id': lambda v: str(v).strip(),
    'oidc_user_group_id': lambda v: str(v).strip(),
    'oidc_viewer_group_id': lambda v: str(v).strip(),
    'oidc_default_role': lambda v: str(v).strip() if v else ROLE_VIEWER,
    'oidc_auto_create_users': bool,
}


def _oidc_claim(v):
    from pegaprox.utils.oidc import OIDC_USERNAME_CLAIMS
    v = str(v or '').strip()
    return v if v in OIDC_USERNAME_CLAIMS else ''


# and who signs in at all: a mirrored admin that points LDAP or OIDC at a directory or
# provider it runs (or turns off what checks it) gets the groups above for any account it
# makes up there. Compared after the save below has taken the server field apart and
# cleaned the CA, as it stores them
EXTERNAL_SOURCE_SETTINGS = {
    'ldap_enabled': bool,
    'ldap_server': lambda v: str(v or '').strip(),
    'ldap_port': lambda v: max(1, min(65535, int(v or 389))),
    'ldap_use_ssl': bool,
    'ldap_use_starttls': bool,
    'ldap_bind_dn': lambda v: str(v or '').strip(),
    'ldap_base_dn': lambda v: str(v or '').strip(),
    'ldap_user_filter': lambda v: str(v or '(&(objectClass=person)(sAMAccountName={username}))').strip(),
    'ldap_username_attribute': lambda v: str(v or 'sAMAccountName').strip(),
    'ldap_verify_tls': bool,
    'ldap_ca_cert': lambda v: str(v or ''),
    'oidc_enabled': bool,
    'oidc_provider': lambda v: str(v) if v in ('entra', 'okta', 'generic') else 'entra',
    'oidc_cloud_environment': lambda v: str(v) if v in ('commercial', 'gcc', 'gcc_high', 'dod') else 'commercial',
    'oidc_client_id': lambda v: str(v).strip(),
    'oidc_tenant_id': lambda v: str(v).strip(),
    'oidc_authority': lambda v: str(v).strip(),
    'oidc_audiences': lambda v: str(v or '').strip(),
    'oidc_username_claim': _oidc_claim,
    # #1199 - the ID-token claim that carries groups; blank keeps the 'groups' default
    'oidc_groups_claim': lambda v: str(v or '').strip(),
    'oidc_skip_jwt_verification': bool,
    'oidc_skip_ssl_verify': bool,
    'oidc_allow_private_ip': bool,
}
# stored encrypted and sent back as the mask: any other value is a new one
EXTERNAL_SOURCE_SECRETS = ('ldap_bind_password', 'oidc_client_secret')


def _external_role_changes(data, settings):
    """The keys of EXTERNAL_ROLE_SETTINGS, EXTERNAL_SOURCE_SETTINGS and
    EXTERNAL_SOURCE_SECRETS this save would change."""
    after = {}
    for key, stored_as in (*EXTERNAL_ROLE_SETTINGS.items(), *EXTERNAL_SOURCE_SETTINGS.items()):
        if key in data:
            try:
                value = stored_as(data[key])
            except (TypeError, ValueError):
                value = data[key]       # the save fails on it too; counted as a change
            if value is not None:
                after[key] = value
    # no scopes is stored as the provider's default, as the save does
    if after.get('oidc_scopes') == '':
        after['oidc_scopes'] = ('openid profile email User.Read GroupMember.Read.All'
                                if after.get('oidc_provider', settings.get('oidc_provider')) == 'entra'
                                else 'openid profile email')
    changed = [k for k in EXTERNAL_SOURCE_SECRETS
               if k in data and str(data[k] or '') not in ('', '********')]
    # mappings that are saved clear the built-in groups, as the save does
    if after.get('ldap_group_mappings'):
        after.update(ldap_admin_group='', ldap_user_group='', ldap_viewer_group='')
    if after.get('oidc_group_mappings'):
        after.update(oidc_admin_group_id='', oidc_user_group_id='', oidc_viewer_group_id='')
    return sorted(changed + [k for k, v in after.items() if v != settings.get(k)])


# (label, default role, admin group, group mappings, cleaner, group key of a mapping)
_DIRECTORY_ADMIN_SETTINGS = (
    ('LDAP', 'ldap_default_role', 'ldap_admin_group', 'ldap_group_mappings', _ldap_group_mappings, 'group_dn'),
    ('OIDC', 'oidc_default_role', 'oidc_admin_group_id', 'oidc_group_mappings', _oidc_group_mappings, 'group_id'),
)


def _directory_admin_grants(data, settings):
    """What of this save would newly make an LDAP or OIDC sign-in a global administrator:
    the default role set to admin, an admin group named, a group mapping onto admin.

    MK Dec 2026 - admin.settings can sit in a custom role, and with these three its holder
    made every directory user an admin. Compared with what is stored, as the save stores
    it: the settings page sends the whole form back. A group that makes an admin already,
    as the admin group or in a mapping onto admin, is no new grant when the save moves it
    from the one to the other. Taking a grant away is not refused."""
    grants = []
    if not isinstance(data, dict):
        return grants
    for kind, default_key, group_key, mappings_key, clean, map_key in _DIRECTORY_ADMIN_SETTINGS:
        if default_key in data and EXTERNAL_ROLE_SETTINGS[default_key](data[default_key]) == ROLE_ADMIN \
                and settings.get(default_key) != ROLE_ADMIN:
            grants.append(f'the {kind} default role admin')
        held = [str(settings.get(group_key) or '').strip()]
        held += [m[map_key] for m in clean(settings.get(mappings_key)) or [] if m['role'] == ROLE_ADMIN]
        held = {g.lower() for g in held if g}
        mappings = clean(data[mappings_key]) if mappings_key in data else None
        # mappings that are saved clear the admin group, as the save does
        group = EXTERNAL_ROLE_SETTINGS[group_key](data[group_key]) if group_key in data and not mappings else ''
        if group and group.lower() not in held:
            grants.append(f'the {kind} admin group')
        if any(m['role'] == ROLE_ADMIN and m[map_key].lower() not in held for m in mappings or []):
            grants.append(f'an {kind} group mapping onto admin')
        # MK Dec 2026 (#1199) - and the claim the OIDC groups are read from: while a group makes
        # an admin, another claim decides who is in that group
        if kind == 'OIDC' and held and 'oidc_groups_claim' in data:
            new = str(data.get('oidc_groups_claim') or '').strip() or 'groups'
            if new != (str(settings.get('oidc_groups_claim') or '').strip() or 'groups'):
                grants.append('the OIDC groups claim while a group makes an admin')
    return grants


def _refuse_directory_admin_grant(grants):
    """403 unless the caller is an administrator by the role stored on its account (an API
    token's own role for a token), whom no tenant or cluster list limits: the bar of the
    OCFS2 switches. A custom role that carries admin.settings does not pass. Fails closed."""
    try:
        from pegaprox.api.ha import _unconfined
        from pegaprox.utils.auth import build_authz_user
        from pegaprox.utils.rbac import acts_as_admin
        session = getattr(request, 'session', None) or {}
        user = build_authz_user(session.get('user', ''), session)
        if acts_as_admin(user) and _unconfined(user):
            return None
    except Exception as e:
        logging.warning(f"[Settings] could not resolve who makes sign-ins grant admin: {e}")
    return jsonify({'error': 'Only an administrator may make LDAP or OIDC sign-ins grant the admin '
                             'role (' + ', '.join(grants) + '). Ask an administrator to save it.',
                    'code': 'DIRECTORY_ADMIN_GRANT', 'grants': grants}), 403


def _smart_history_changes(fields, settings):
    """({setting: value} of the SMART history settings this save changes, None), or ({}, the
    400 to answer) when the switch is not a clear yes or no or the interval no number of
    minutes (background/smart_history.py). bool() reads the string "false" as on, which
    starts SMART reads that can wake a disk; and junk saved as the default would read a
    stored hour as fifteen minutes, four times the reads. A value as it stands is no change."""
    from pegaprox.api.helpers import _checkbox
    from pegaprox.background import smart_history
    changes = {}
    if not isinstance(fields, dict):
        return changes, None
    live_on, live_minutes = smart_history.switch(settings)
    if smart_history.SWITCH in fields:
        on = _checkbox(fields[smart_history.SWITCH])
        if on is None:
            return {}, (jsonify({'error': 'smart_history_enabled is true or false', 'code': 'INVALID_FIELD',
                                 'field': smart_history.SWITCH}), 400)
        if on != live_on:
            changes[smart_history.SWITCH] = on
    if smart_history.INTERVAL in fields:
        minutes = smart_history.clamp_interval(fields[smart_history.INTERVAL], default=None)
        if minutes is None:
            return {}, (jsonify({'error': 'smart_history_interval is a number of minutes',
                                 'code': 'INVALID_FIELD', 'field': smart_history.INTERVAL}), 400)
        if minutes != live_minutes:
            changes[smart_history.INTERVAL] = minutes
    return changes, None


def _smart_history_may_change():
    """Whether the caller is an admin whom no tenant or cluster list limits: the one a save
    or a restore needs to change the SMART history settings. Fails closed."""
    try:
        from pegaprox.api.ha import unconfined_admin
        session = getattr(request, 'session', None) or {}
        return unconfined_admin(session.get('user', ''), session) is True
    except Exception as e:
        logging.warning(f"[Settings] could not resolve who changes the SMART history: {e}")
        return False


def _refuse_confined_for_smart_history():
    """403 unless the caller is an admin whom no tenant or cluster list limits: the switch and
    the interval hold for every cluster of the installation, as the OCFS2 switches do, so
    every change of them asks, off and longer as well. A save that changes neither does not
    ask. Fails closed."""
    if _smart_history_may_change():
        return None
    return jsonify({'error': 'The SMART history is set by administrators who are not limited '
                             'to a tenant or to specific clusters',
                    'code': 'SMART_HISTORY_ADMIN_ONLY'}), 403


def _smart_history_note(key, value):
    """The audit line of one change of the SMART history settings."""
    from pegaprox.background import smart_history
    if key == smart_history.SWITCH:
        return f"SMART history switched {'on' if value else 'off'}"
    return f"SMART history interval set to {value} minutes"


def _smart_history_restored(restored, live, may_change):
    """{setting: value} a restore changes of the SMART history: the switch and the interval
    of `restored` (the server settings the restore writes) read as a save would write them,
    anything but a clear yes off and an interval that is no number the default, where they
    differ from `live`, (on, minutes) as this instance has them. Nothing for whom a save
    may not change them (may_change): they keep both as they are."""
    if not may_change or not isinstance(restored, dict):
        return {}
    # MK Dec 2026 (#1132) - a restore must not switch the collector on with a value no save
    # would take, nor change it for someone a save would refuse
    from pegaprox.api.helpers import _checkbox
    from pegaprox.background import smart_history
    on = _checkbox(restored.get(smart_history.SWITCH)) is True
    minutes = smart_history.clamp_interval(restored.get(smart_history.INTERVAL))
    changes = {}
    if on != live[0]:
        changes[smart_history.SWITCH] = on
    if minutes != live[1]:
        changes[smart_history.INTERVAL] = minutes
    return changes


@bp.route('/api/settings/server', methods=['POST'])
@require_auth(perms=['admin.settings'])
def update_server_settings():
    """Update server settings (admin only)
    
    NS: Fixed Dec 2025 - now accepts both JSON and form-data
    """
    try:
        # MK Jan 2027 - the body first, JSON or form (both are kept for the reads below): the
        # client chooses how long it takes to arrive, and settings loaded ahead of that wait
        # were saved back over whatever another admin stored meanwhile
        request.get_json() if request.is_json else request.form
        settings = load_server_settings()
        restart_required = False
        ocfs2_changes = {}
        smart_changes = {}
        
        # check if JSON or form-data
        if request.is_json:
            data = request.get_json() or {}
            # MK Nov 2026 - the OCFS2 switches, refused before anything of the save lands
            ocfs2_changes, _ocfs2_bad = _ocfs2_switch_changes(data, settings)
            if _ocfs2_bad:
                return jsonify(_ocfs2_bad), 400
            if ocfs2_changes:
                refused = _refuse_ocfs2_switch()
                if refused:
                    return refused
            # MK Dec 2026 (#1132) - the SMART history settings, refused as a whole like the OCFS2
            # switches above, and a change of either asks the same unconfined administrator
            smart_changes, _smart_bad = _smart_history_changes(data, settings)
            if _smart_bad:
                return _smart_bad
            if smart_changes:
                refused = _refuse_confined_for_smart_history()
                if refused:
                    return refused
            # NS Oct 2026 (#1149) - a username claim outside the list is refused before anything
            # is saved, rather than stored as the old order without a word
            if 'oidc_username_claim' in data:
                from pegaprox.utils.oidc import OIDC_USERNAME_CLAIMS
                _claim = str(data.get('oidc_username_claim') or '').strip()
                if _claim and _claim not in OIDC_USERNAME_CLAIMS:
                    return jsonify({'error': 'oidc_username_claim is empty or one of '
                                             + ', '.join(OIDC_USERNAME_CLAIMS)}), 400
            # MK Dec 2026 (#1199) - a groups claim that names the person or the token is refused
            # before anything is saved: a user who may set it holds the role of any group
            if 'oidc_groups_claim' in data:
                from pegaprox.utils.oidc import groups_claim_error
                _gerr = groups_claim_error(data.get('oidc_groups_claim'))
                if _gerr:
                    return jsonify({'error': _gerr}), 400
            # email from Entra is the mail attribute, which any admin of a tenant can set and
            # Entra does not verify: it never names an Entra account, whichever of the two
            # this save changes
            if 'oidc_username_claim' in data or 'oidc_provider' in data:
                _claim = (str(data.get('oidc_username_claim') or '').strip()
                          if 'oidc_username_claim' in data else settings.get('oidc_username_claim') or '')
                _provider = ((data['oidc_provider'] if data['oidc_provider'] in ('entra', 'okta', 'generic')
                              else 'entra') if 'oidc_provider' in data
                             else settings.get('oidc_provider', 'entra'))
                if _claim == 'email' and _provider == 'entra':
                    return jsonify({'error': 'email cannot name Entra accounts: it is the mail '
                                             'attribute, which Entra does not verify. Pick '
                                             'preferred_username or upn.'}), 400
            
            # MK Oct 2026 (#1189, #1167) - the interface lock, checked before anything else lands
            lock_note, lock_error = apply_ui_lock(data, settings)
            if lock_error:
                return jsonify({'error': lock_error}), 400
            # a save that changes nothing of it goes through for anyone the route lets in
            refused = _refuse_confined_lock() if lock_note else None
            if refused:
                return refused
            # the rest of the form holds for every tenant too; the refusals above keep
            # their own answer
            refused = _refuse_confined_settings()
            if refused:
                return refused
            # MK Dec 2026 - who becomes a global admin through LDAP or OIDC is an admin's say,
            # not that of any holder of admin.settings. Refused as a whole, before anything lands
            _grants = _directory_admin_grants(data, settings)
            refused = _refuse_directory_admin_grant(_grants) if _grants else None
            if refused:
                return refused
            # MK Nov 2026 - ldap3 goes by a scheme in the server field, over the LDAPS toggle
            # and the port. Taken apart here, what is stored says what runs: ldaps:// is LDAPS,
            # ldap:// is not (STARTTLS stays as chosen)
            if isinstance(data.get('ldap_server'), str):
                from pegaprox.utils.ldap import ldap_split_server
                _host, _scheme_ssl, _url_port = ldap_split_server(data['ldap_server'])
                if _scheme_ssl is not None:
                    data['ldap_server'] = _host
                    data['ldap_use_ssl'] = _scheme_ssl
                    if _scheme_ssl:
                        data['ldap_use_starttls'] = False
                    if _url_port:
                        data['ldap_port'] = _url_port
            _stale = _stored_password_moves(data, settings)
            if _stale:
                return jsonify({'error': 'Re-enter the ' + ' and the '.join(
                                    'SMTP password' if k == 'smtp_password' else 'LDAP bind password'
                                    for k in _stale) + ' to change the server or its port. A server '
                                    'without a login takes any value there, the password is not sent '
                                    'without a user or bind DN.',
                                'code': 'CREDENTIAL_REQUIRED', 'fields': _stale}), 400
            # MK Jan 2027 - the server can stay and the password still travel: with the check
            # turned off, or a base DN changed while it is off, the next login follows the
            # referral for that base and binds with the stored password wherever it points
            if settings.get('ldap_bind_password') and str(data.get('ldap_bind_password') or '') in ('', '********') \
                    and _ldap_password_referred({**settings, **data}, settings):
                return jsonify({'error': 'Re-enter the LDAP bind password to turn the certificate check off '
                                         'or to change a base DN while it is off. Referrals are followed then, '
                                         'and the bind password goes to whichever server the directory '
                                         'names for the base.',
                                'code': 'CREDENTIAL_REQUIRED', 'fields': ['ldap_bind_password']}), 400
            # MK Nov 2026 - a CA that does not load would only show at the next login, as a
            # handshake that fails for everyone. Refused here, before anything is stored, and
            # stored as the certificate blocks alone
            if 'ldap_ca_cert' in data:
                from pegaprox.utils.ldap import ldap_ca_cert_clean
                _ca, _ca_error = ldap_ca_cert_clean(data['ldap_ca_cert'])
                if _ca_error:
                    return jsonify({'error': _ca_error, 'code': 'LDAP_CA_CERT_INVALID'}), 400
                data['ldap_ca_cert'] = _ca
            # refused as a whole, before anything of it is saved
            if _external_role_changes(data, settings):
                denied = refuse_mirror_caller('Your account is mirrored from another site. Who '
                                              'signs in here through LDAP or OIDC, and with which '
                                              "role, is set by this instance's own accounts")
                if denied:
                    return denied
            
            # server config
            if 'domain' in data:
                # MK: Auto-strip port from domain if present (user might accidentally include it)
                domain_value = data['domain'].strip()
                if domain_value and ':' in domain_value and not domain_value.startswith('['):
                    domain_value = domain_value.rsplit(':', 1)[0]
                settings['domain'] = domain_value
            if 'port' in data:
                new_port = int(data['port'])
                if settings.get('port') != new_port:
                    restart_required = True
                settings['port'] = new_port
            if 'http_redirect_port' in data:
                new_http_port = int(data['http_redirect_port'])
                if settings.get('http_redirect_port') != new_http_port:
                    restart_required = True
                settings['http_redirect_port'] = new_http_port
            if 'ssl_enabled' in data:
                new_ssl = bool(data['ssl_enabled'])
                if settings.get('ssl_enabled') != new_ssl:
                    restart_required = True
                settings['ssl_enabled'] = new_ssl
            # MK: Mar 2026 - ACME settings (#96)
            if 'acme_enabled' in data:
                settings['acme_enabled'] = bool(data['acme_enabled'])
            if 'acme_email' in data:
                settings['acme_email'] = str(data['acme_email']).strip()
            if 'acme_staging' in data:
                settings['acme_staging'] = bool(data['acme_staging'])
            if 'acme_allow_private_ca' in data:
                settings['acme_allow_private_ca'] = bool(data['acme_allow_private_ca'])
            if 'acme_challenge_type' in data:
                challenge_type = str(data['acme_challenge_type'] or 'http-01').strip()
                settings['acme_challenge_type'] = challenge_type if challenge_type in ('http-01', 'dns-01') else 'http-01'
            if any(k.startswith('acme_dns_') for k in data):
                settings = _sanitize_acme_dns_settings(settings, data)
            if 'acme_provider' in data:
                provider = str(data['acme_provider'] or 'letsencrypt').strip()
                settings['acme_provider'] = provider if provider in ('letsencrypt', 'custom') else 'letsencrypt'
            if 'acme_directory_url' in data:
                url = str(data['acme_directory_url'] or '').strip()
                # only allow https for security (prevent SSRF to metadata endpoints)
                if url and not url.startswith('https://'):
                    return jsonify({'error': 'ACME directory URL must use HTTPS'}), 400
                settings['acme_directory_url'] = url
            if settings.get('acme_provider') != 'custom':
                settings['acme_directory_url'] = ''

            # security/bruteforce settings
            if 'login_max_attempts' in data:
                settings['login_max_attempts'] = max(1, min(50, int(data['login_max_attempts'])))
            if 'login_lockout_time' in data:
                settings['login_lockout_time'] = max(30, min(86400, int(data['login_lockout_time'])))
            if 'login_attempt_window' in data:
                settings['login_attempt_window'] = max(60, min(3600, int(data['login_attempt_window'])))
            
            # password policy
            if 'password_min_length' in data:
                settings['password_min_length'] = max(4, min(64, int(data['password_min_length'])))
            if 'password_require_uppercase' in data:
                settings['password_require_uppercase'] = bool(data['password_require_uppercase'])
            if 'password_require_lowercase' in data:
                settings['password_require_lowercase'] = bool(data['password_require_lowercase'])
            if 'password_require_numbers' in data:
                settings['password_require_numbers'] = bool(data['password_require_numbers'])
            if 'password_require_special' in data:
                settings['password_require_special'] = bool(data['password_require_special'])
            
            # LW: password expiry settings - Dec 2025
            if 'password_expiry_enabled' in data:
                old_val = settings.get('password_expiry_enabled')
                settings['password_expiry_enabled'] = bool(data['password_expiry_enabled'])
                if old_val != settings['password_expiry_enabled']:
                    log_audit(request.session.get('user', 'admin'), 'settings.password_expiry', 
                              f"Password expiry {'enabled' if settings['password_expiry_enabled'] else 'disabled'}")
            if 'password_expiry_days' in data:
                settings['password_expiry_days'] = max(7, min(365, int(data['password_expiry_days'])))
            if 'password_expiry_warning_days' in data:
                settings['password_expiry_warning_days'] = max(1, min(30, int(data['password_expiry_warning_days'])))
            if 'password_expiry_email_enabled' in data:
                settings['password_expiry_email_enabled'] = bool(data['password_expiry_email_enabled'])
            if 'password_expiry_include_admins' in data:
                old_val = settings.get('password_expiry_include_admins')
                settings['password_expiry_include_admins'] = bool(data['password_expiry_include_admins'])
                if old_val != settings['password_expiry_include_admins']:
                    log_audit(request.session.get('user', 'admin'), 'settings.password_expiry',
                              f"Admin password expiry {'enabled' if settings['password_expiry_include_admins'] else 'disabled'}")

            # NS Apr 2026 — audit log retention (BSI Grundschutz: ≥ 6 Monate Empfehlung)
            if 'audit_retention_days' in data:
                old_val = settings.get('audit_retention_days', 90)
                settings['audit_retention_days'] = max(30, min(3650, int(data['audit_retention_days'])))
                if old_val != settings['audit_retention_days']:
                    log_audit(request.session.get('user', 'admin'), 'settings.audit_retention',
                              f"Audit retention changed: {old_val} -> {settings['audit_retention_days']} days")

            # NS Apr 2026 — air-gap mode: disables update-mirror calls, external CVE
            # online lookups, OIDC discovery against public IdPs. OpenCollective links
            # and sponsor logos stay visible — they don't fire outbound HTTP, just hyperlinks.
            # For BSI VS-NfD / restricted networks where outbound HTTP must not happen.
            if 'air_gap_mode' in data:
                old_val = settings.get('air_gap_mode', False)
                settings['air_gap_mode'] = bool(data['air_gap_mode'])
                if old_val != settings['air_gap_mode']:
                    log_audit(request.session.get('user', 'admin'), 'settings.air_gap',
                              f"Air-gap mode {'enabled' if settings['air_gap_mode'] else 'disabled'}")

            # MK Jul 2026 — #612 Phase 2: auto-reconcile cross-cluster EVPN drift (off = detect-only)
            if 'multi_sdn_drift_reconcile' in data:
                old_val = settings.get('multi_sdn_drift_reconcile', False)
                settings['multi_sdn_drift_reconcile'] = bool(data['multi_sdn_drift_reconcile'])
                if old_val != settings['multi_sdn_drift_reconcile']:
                    log_audit(request.session.get('user', 'admin'), 'settings.multi_sdn_drift_reconcile',
                              f"Multi-SDN drift auto-reconcile {'enabled' if settings['multi_sdn_drift_reconcile'] else 'disabled'}")

            # NS Mar 2026 - reverse proxy / nginx settings
            if 'reverse_proxy_enabled' in data:
                new_rp = bool(data['reverse_proxy_enabled'])
                if settings.get('reverse_proxy_enabled') != new_rp:
                    restart_required = True
                    log_audit(request.session.get('user', 'admin'), 'settings.reverse_proxy',
                              f"Reverse proxy {'enabled' if new_rp else 'disabled'}")
                settings['reverse_proxy_enabled'] = new_rp
            if 'trusted_proxies' in data:
                tp = str(data['trusted_proxies'] or '').strip()
                settings['trusted_proxies'] = tp
                # hot-reload the trusted proxy list so it takes effect immediately
                from pegaprox.utils.audit import load_trusted_proxies
                load_trusted_proxies(tp)
            if 'proxy_bind_address' in data:
                new_bind = str(data['proxy_bind_address'] or '').strip()
                if settings.get('proxy_bind_address', '') != new_bind:
                    restart_required = True
                settings['proxy_bind_address'] = new_bind

            # NS: Feb 2026 - Force 2FA for all users
            if 'force_2fa' in data:
                old_val = settings.get('force_2fa')
                settings['force_2fa'] = bool(data['force_2fa'])
                if old_val != settings['force_2fa']:
                    log_audit(request.session.get('user', 'admin'), 'settings.force_2fa',
                              f"Force 2FA {'enabled' if settings['force_2fa'] else 'disabled'}")
            if 'force_2fa_exclude_admins' in data:
                settings['force_2fa_exclude_admins'] = bool(data['force_2fa_exclude_admins'])
            
            # session settings
            if 'session_timeout' in data:
                settings['session_timeout'] = max(300, min(604800, int(data['session_timeout'])))
            
            # NS: SMTP Settings - Jan 2026
            if 'smtp_enabled' in data:
                settings['smtp_enabled'] = bool(data['smtp_enabled'])
                logging.info(f"[Settings] Setting smtp_enabled = {settings['smtp_enabled']}")
            if 'smtp_host' in data:
                settings['smtp_host'] = str(data['smtp_host'] or '').strip()
                logging.info(f"[Settings] Setting smtp_host = {settings['smtp_host']}")
            if 'smtp_port' in data:
                settings['smtp_port'] = max(1, min(65535, int(data['smtp_port'] or 587)))
                logging.info(f"[Settings] Setting smtp_port = {settings['smtp_port']}")
            if 'smtp_user' in data:
                settings['smtp_user'] = str(data['smtp_user'] or '').strip()
            if 'smtp_password' in data:
                # Only update if not empty (don't overwrite with empty string)
                pwd = str(data['smtp_password'] or '')
                if pwd and pwd != '********':  # Don't save masked password
                    settings['smtp_password'] = get_db()._encrypt(pwd)  # NS: Feb 2026 - SECURITY: encrypt like LDAP/OIDC
                    logging.info("[Settings] SMTP password updated (encrypted)")
            if 'smtp_from_email' in data:
                settings['smtp_from_email'] = str(data['smtp_from_email'] or '').strip()
                logging.info(f"[Settings] Setting smtp_from_email = {settings['smtp_from_email']}")
            if 'smtp_from_name' in data:
                settings['smtp_from_name'] = str(data['smtp_from_name'] or '').strip()
            if 'smtp_tls' in data:
                settings['smtp_tls'] = bool(data['smtp_tls'])
            if 'smtp_ssl' in data:
                settings['smtp_ssl'] = bool(data['smtp_ssl'])
            if 'smtp_verify_tls' in data:
                old_val = settings.get('smtp_verify_tls', True)
                settings['smtp_verify_tls'] = bool(data['smtp_verify_tls'])
                if old_val != settings['smtp_verify_tls']:
                    log_audit(request.session.get('user', 'admin'), 'settings.smtp_verify_tls',
                              f"SMTP certificate check {'enabled' if settings['smtp_verify_tls'] else 'disabled'}")
            
            # NS: Alert settings
            if 'alert_email_recipients' in data:
                recipients = data['alert_email_recipients']
                if isinstance(recipients, str):
                    # Parse comma-separated string
                    recipients = [r.strip() for r in recipients.split(',') if r.strip()]
                settings['alert_email_recipients'] = recipients
            if 'alert_cooldown' in data:
                settings['alert_cooldown'] = max(60, min(86400, int(data['alert_cooldown'])))
            if 'alert_update_available' in data:
                settings['alert_update_available'] = bool(data['alert_update_available'])
            if 'metrics_public' in data:
                settings['metrics_public'] = bool(data['metrics_public'])
            if 'syslog_filter_by_selected_cluster' in data:
                old_val = settings.get('syslog_filter_by_selected_cluster', False)
                settings['syslog_filter_by_selected_cluster'] = bool(data['syslog_filter_by_selected_cluster'])
                if old_val != settings['syslog_filter_by_selected_cluster']:
                    log_audit(request.session.get('user', 'admin'), 'settings.syslog',
                              f"Syslog cluster hostname filter {'enabled' if settings['syslog_filter_by_selected_cluster'] else 'disabled'}")
            # NS 2026-06-05 — Settings → Syslog: enable/disable the receiver, applied live.
            if 'syslog_enabled' in data:
                old_se = settings.get('syslog_enabled', True)
                settings['syslog_enabled'] = bool(data['syslog_enabled'])
                if old_se != settings['syslog_enabled']:
                    # persist before (re)start so the boot gate agrees. The lock lands with this
                    # save, whatever the rest of the request does, so its audit line goes now
                    if save_server_settings(settings) and lock_note:
                        log_audit(request.session.get('user', 'admin'), 'settings.interface_lock', lock_note)
                        lock_note = ''
                    try:
                        from pegaprox.background.syslog_server import start_syslog_server, stop_syslog_server
                        start_syslog_server() if settings['syslog_enabled'] else stop_syslog_server()
                    except Exception as _se:
                        logging.warning(f"[Settings] syslog toggle apply failed: {_se}")
                    log_audit(request.session.get('user', 'admin'), 'settings.syslog',
                              f"Syslog receiver {'enabled' if settings['syslog_enabled'] else 'disabled'}")
            if 'strict_session_ip' in data:
                settings['strict_session_ip'] = bool(data['strict_session_ip'])

            # NS: Default theme for new users - Jan 2026
            if 'default_theme' in data:
                allowed_themes = [
                    'proxmoxDark', 'proxmoxLight', 'midnight', 'forest', 'rose', 'ocean',
                    'highContrast', 'dracula', 'nord', 'monokai', 'matrix', 'sunset',
                    'cyberpunk', 'github', 'solarizedDark', 'gruvbox',
                    'corporateDark', 'corporateLight', 'enterpriseBlue',  # NS: Corporate themes
                    'cloud', 'system'  # MK Sep 2026 (#743); `cloud` was missing here
                ]
                if data['default_theme'] in allowed_themes:
                    settings['default_theme'] = data['default_theme']
            
            # LW: Feb 2026 - LDAP/Active Directory settings
            ldap_keys = {
                'ldap_enabled': lambda v: bool(v),
                'ldap_server': lambda v: str(v or '').strip(),
                'ldap_port': lambda v: max(1, min(65535, int(v or 389))),
                'ldap_use_ssl': lambda v: bool(v),
                'ldap_use_starttls': lambda v: bool(v),
                'ldap_bind_dn': lambda v: str(v or '').strip(),
                'ldap_base_dn': lambda v: str(v or '').strip(),
                'ldap_user_filter': lambda v: str(v or '(&(objectClass=person)(sAMAccountName={username}))').strip(),
                'ldap_username_attribute': lambda v: str(v or 'sAMAccountName').strip(),
                'ldap_email_attribute': lambda v: str(v or 'mail').strip(),
                'ldap_display_name_attribute': lambda v: str(v or 'displayName').strip(),
                'ldap_group_base_dn': lambda v: str(v or '').strip(),
                'ldap_group_filter': lambda v: str(v or '(&(objectClass=group)(member={user_dn}))').strip(),
                'ldap_admin_group': lambda v: str(v or '').strip(),
                'ldap_user_group': lambda v: str(v or '').strip(),
                'ldap_viewer_group': lambda v: str(v or '').strip(),
                'ldap_default_role': lambda v: str(v).strip() if v else 'viewer',  # NS: Accept custom roles too
                'ldap_auto_create_users': lambda v: bool(v),
                'ldap_verify_tls': lambda v: bool(v),  # NS: Mar 2026 - persist TLS cert verification toggle (#108)
                'ldap_ca_cert': lambda v: str(v or ''),  # checked and cleaned above
            }
            
            # NS: Feb 2026 - Log incoming LDAP data for debugging save issues
            if any(k in data for k in ldap_keys):
                logging.info(f"[LDAP] Incoming save data: server='{_sl(data.get('ldap_server', '<missing>'))}', "
                           f"base_dn='{_sl(data.get('ldap_base_dn', '<missing>'))}', "
                           f"enabled={_sl(data.get('ldap_enabled', '<missing>'))}, "
                           f"bind_dn='{_sl(data.get('ldap_bind_dn', '<missing>'))}'")
            
            for key, transform in ldap_keys.items():
                if key in data:
                    settings[key] = transform(data[key])
            
            # Handle ldap_bind_password separately (not in the loop to avoid lambda issues)
            if 'ldap_bind_password' in data:
                pwd = str(data['ldap_bind_password'] or '')
                if pwd and pwd != '********':
                    settings['ldap_bind_password'] = get_db()._encrypt(pwd)  # NS: Encrypt bind credential
            
            # LW: Custom group→role mappings (JSON array)
            # NS: Feb 2026 - Simplified: just group_dn + role (including custom roles)
            # tenant/tenant_role kept for backwards compat but no longer in UI
            if 'ldap_group_mappings' in data:
                clean_mappings = _ldap_group_mappings(data['ldap_group_mappings'])
                if clean_mappings is not None:
                    settings['ldap_group_mappings'] = clean_mappings
                    # NS: Feb 2026 - Clear old built-in group fields when unified mappings are saved
                    # Prevents priority conflicts (built-in checked before custom in auth)
                    if clean_mappings:
                        settings['ldap_admin_group'] = ''
                        settings['ldap_user_group'] = ''
                        settings['ldap_viewer_group'] = ''
            
            if any(k in data for k in ldap_keys):
                log_audit(request.session.get('user', 'admin'), 'settings.ldap', 
                         f"LDAP settings updated (enabled={settings.get('ldap_enabled', False)})")
                # NS: Feb 2026 - Debug: confirm what was actually saved
                logging.info(f"[LDAP] Settings saved: enabled={settings.get('ldap_enabled')}, "
                           f"server='{settings.get('ldap_server', '')}', "
                           f"base_dn='{settings.get('ldap_base_dn', '')}', "
                           f"bind_dn='{settings.get('ldap_bind_dn', '')}', "
                           f"password_set={bool(settings.get('ldap_bind_password'))}")
                
                # NS: Feb 2026 - Verify DB actually persisted the value (catches write failures)
                try:
                    verify = load_server_settings()
                    v_server = verify.get('ldap_server', '')
                    v_base = verify.get('ldap_base_dn', '')
                    if settings.get('ldap_base_dn') and not v_base:
                        logging.error(f"[LDAP] DB WRITE VERIFICATION FAILED! Saved base_dn='{settings.get('ldap_base_dn')}' but read back '{v_base}'")
                    elif settings.get('ldap_server') and not v_server:
                        logging.error(f"[LDAP] DB WRITE VERIFICATION FAILED! Saved server='{settings.get('ldap_server')}' but read back '{v_server}'")
                except Exception as ve:
                    logging.warning(f"[LDAP] DB verification failed: {ve}")
            
            # NS: Feb 2026 - OIDC / Entra ID settings
            from pegaprox.utils.oidc import OIDC_USERNAME_CLAIMS
            oidc_keys = {
                'oidc_enabled': lambda v: bool(v),
                'oidc_provider': lambda v: str(v) if v in ('entra', 'okta', 'generic') else 'entra',
                'oidc_cloud_environment': lambda v: str(v) if v in ('commercial', 'gcc', 'gcc_high', 'dod') else 'commercial',  # NS: GCC High/DoD
                'oidc_client_id': lambda v: str(v).strip(),
                'oidc_tenant_id': lambda v: str(v).strip(),
                'oidc_authority': lambda v: str(v).strip(),
                'oidc_scopes': lambda v: str(v).strip() or ('openid profile email User.Read GroupMember.Read.All' if settings.get('oidc_provider') == 'entra' else 'openid profile email'),
                'oidc_redirect_uri': lambda v: str(v).strip(),
                'oidc_admin_group_id': lambda v: str(v).strip(),
                'oidc_user_group_id': lambda v: str(v).strip(),
                'oidc_viewer_group_id': lambda v: str(v).strip(),
                'oidc_default_role': lambda v: str(v).strip() if v else ROLE_VIEWER,  # NS: Accept custom roles too
                'oidc_auto_create_users': lambda v: bool(v),
                'oidc_button_text': lambda v: str(v).strip() or 'Sign in with Microsoft',
                'oidc_skip_jwt_verification': lambda v: bool(v),
                # NS Apr 2026 (#188) — opt-in TLS-skip for self-hosted IdPs with self-signed certs
                'oidc_skip_ssl_verify': lambda v: bool(v),
                # MK May 2026 (#412) — opt-in private-IP allowlist for OIDC discovery URL
                'oidc_allow_private_ip': lambda v: bool(v),
                # NS May 2026 (PVE 9.2 parity) — extra audiences accepted on
                # JWT verify, comma-separated. Empty = client_id only.
                'oidc_audiences': lambda v: str(v or '').strip(),
                # NS Oct 2026 (#1149) - only a claim from the list, anything else is the old order
                'oidc_username_claim': lambda v: str(v or '').strip() if str(v or '').strip() in OIDC_USERNAME_CLAIMS else '',
                # #1199 - the ID-token claim that carries groups, blank = 'groups'
                'oidc_groups_claim': lambda v: str(v or '').strip(),
            }
            
            _old_claim = settings.get('oidc_username_claim') or ''
            _old_groups_claim = settings.get('oidc_groups_claim') or ''
            for key, transform in oidc_keys.items():
                if key in data:
                    settings[key] = transform(data[key])
            
            # MK: Encrypt OIDC client secret
            if 'oidc_client_secret' in data:
                secret = str(data['oidc_client_secret'] or '')
                if secret and secret != '********':
                    settings['oidc_client_secret'] = get_db()._encrypt(secret)
            
            # LW: OIDC custom group mappings
            # NS: Feb 2026 - Simplified: just group_id + role (including custom roles)
            if 'oidc_group_mappings' in data:
                clean = _oidc_group_mappings(data['oidc_group_mappings'])
                if clean is not None:
                    settings['oidc_group_mappings'] = clean
                    # NS: Feb 2026 - Clear old built-in group fields when unified mappings are saved
                    if clean:
                        settings['oidc_admin_group_id'] = ''
                        settings['oidc_user_group_id'] = ''
                        settings['oidc_viewer_group_id'] = ''
            
            if any(k in data for k in oidc_keys):
                log_audit(request.session.get('user', 'admin'), 'settings.oidc', 
                         f"OIDC settings updated (enabled={settings.get('oidc_enabled', False)}, provider={settings.get('oidc_provider', 'entra')}, "
                         f"username_claim={_old_claim or 'auto'}->{settings.get('oidc_username_claim') or 'auto'}, "
                         f"groups_claim={_old_groups_claim or 'groups'}->{settings.get('oidc_groups_claim') or 'groups'})")
            
        else:
            # form-data (for file uploads). The lock is checked first: further down this branch
            # writes uploads and may save the settings for the syslog toggle
            lock_note, lock_error = apply_ui_lock(request.form, settings)
            if lock_error:
                return jsonify({'error': lock_error}), 400
            refused = _refuse_confined_lock() if lock_note else None
            if refused:
                return refused
            # MK Dec 2026 (#1132) - as in the JSON branch: before the uploads and the syslog
            # toggle of this branch save anything
            smart_changes, _smart_bad = _smart_history_changes(request.form, settings)
            if _smart_bad:
                return _smart_bad
            if smart_changes:
                refused = _refuse_confined_for_smart_history()
                if refused:
                    return refused
            # as in the JSON branch, before the uploads below write a file
            refused = _refuse_confined_settings()
            if refused:
                return refused
            domain = request.form.get('domain', '')
            port = request.form.get('port', '5000')
            # MK Nov 2026 - no fallback for this one: 0 opens port 80 where that is allowed, so
            # a form without the field switched that on. Without it the stored value stays.
            http_redirect_port = (request.form.get('http_redirect_port') or '').strip()
            ssl_enabled = request.form.get('ssl_enabled', 'false').lower() == 'true'
            default_theme = request.form.get('default_theme', 'proxmoxDark')
            reverse_proxy = request.form.get('reverse_proxy_enabled', 'false').lower() == 'true'
            trusted_proxies = request.form.get('trusted_proxies', '').strip()
            proxy_bind = request.form.get('proxy_bind_address', '').strip()

            if settings.get('port') != int(port):
                restart_required = True
            if http_redirect_port and settings.get('http_redirect_port') != int(http_redirect_port):
                restart_required = True
            if settings.get('ssl_enabled') != ssl_enabled:
                restart_required = True
            if settings.get('reverse_proxy_enabled') != reverse_proxy:
                restart_required = True
            if settings.get('proxy_bind_address', '') != proxy_bind:
                restart_required = True

            settings['domain'] = domain
            settings['port'] = int(port)
            if http_redirect_port:
                settings['http_redirect_port'] = int(http_redirect_port)
            settings['ssl_enabled'] = ssl_enabled
            settings['reverse_proxy_enabled'] = reverse_proxy
            settings['trusted_proxies'] = trusted_proxies
            settings['proxy_bind_address'] = proxy_bind
            # NS Apr 2026 — compliance settings from form-data branch
            if 'audit_retention_days' in request.form:
                old_ar = settings.get('audit_retention_days', 90)
                settings['audit_retention_days'] = max(30, min(3650, int(request.form.get('audit_retention_days', 90))))
                if old_ar != settings['audit_retention_days']:
                    log_audit(request.session.get('user', 'admin'), 'settings.audit_retention',
                              f"Audit retention {old_ar} -> {settings['audit_retention_days']} days")
            if 'air_gap_mode' in request.form:
                old_ag = settings.get('air_gap_mode', False)
                settings['air_gap_mode'] = request.form.get('air_gap_mode', 'false').lower() == 'true'
                if old_ag != settings['air_gap_mode']:
                    log_audit(request.session.get('user', 'admin'), 'settings.air_gap',
                              f"Air-gap mode {'enabled' if settings['air_gap_mode'] else 'disabled'}")
            # ACME settings from multipart form
            settings['acme_enabled'] = request.form.get('acme_enabled', str(settings.get('acme_enabled', 'false'))).lower() == 'true'
            settings['acme_email'] = request.form.get('acme_email', settings.get('acme_email', '')).strip()
            settings['acme_staging'] = request.form.get('acme_staging', str(settings.get('acme_staging', 'false'))).lower() == 'true'
            # NS Aug 2026 (#685) — opt-in to reach a private/internal ACME CA (StepCA on RFC1918)
            settings['acme_allow_private_ca'] = request.form.get('acme_allow_private_ca', str(settings.get('acme_allow_private_ca', 'false'))).lower() == 'true'
            acme_challenge_type = request.form.get('acme_challenge_type', settings.get('acme_challenge_type', 'http-01')).strip()
            settings['acme_challenge_type'] = acme_challenge_type if acme_challenge_type in ('http-01', 'dns-01') else 'http-01'
            settings = _sanitize_acme_dns_settings(settings, request.form)
            acme_provider = request.form.get('acme_provider', settings.get('acme_provider', 'letsencrypt')).strip()
            settings['acme_provider'] = acme_provider if acme_provider in ('letsencrypt', 'custom') else 'letsencrypt'
            settings['acme_directory_url'] = request.form.get('acme_directory_url', settings.get('acme_directory_url', '')).strip()
            if settings['acme_provider'] != 'custom':
                settings['acme_directory_url'] = ''
            # hot-reload trusted proxies
            from pegaprox.utils.audit import load_trusted_proxies
            load_trusted_proxies(trusted_proxies)
            
            # NS: Default theme for new users - Jan 2026
            allowed_themes = [
                'proxmoxDark', 'proxmoxLight', 'midnight', 'forest', 'rose', 'ocean',
                'highContrast', 'dracula', 'nord', 'monokai', 'matrix', 'sunset',
                'cyberpunk', 'github', 'solarizedDark', 'gruvbox',
                'corporateDark', 'corporateLight', 'enterpriseBlue',  # NS: Corporate themes
                'cloud', 'system'  # MK Sep 2026 (#743); `cloud` was missing here
            ]
            if default_theme in allowed_themes:
                settings['default_theme'] = default_theme
            
            # alert recipients from form-data (#131)
            if 'alert_email_recipients' in request.form:
                try:
                    recipients = json.loads(request.form['alert_email_recipients'])
                    if isinstance(recipients, list):
                        settings['alert_email_recipients'] = [r.strip() for r in recipients if r.strip()]
                except (json.JSONDecodeError, TypeError):
                    pass
            if 'alert_cooldown' in request.form:
                settings['alert_cooldown'] = max(60, min(86400, int(request.form['alert_cooldown'])))
            if 'alert_update_available' in request.form:
                settings['alert_update_available'] = request.form['alert_update_available'] in ('true', '1', 'on')
            if 'syslog_filter_by_selected_cluster' in request.form:
                old_syslog_filter = settings.get('syslog_filter_by_selected_cluster', False)
                settings['syslog_filter_by_selected_cluster'] = request.form['syslog_filter_by_selected_cluster'] in ('true', '1', 'on')
                if old_syslog_filter != settings['syslog_filter_by_selected_cluster']:
                    log_audit(request.session.get('user', 'admin'), 'settings.syslog',
                              f"Syslog cluster hostname filter {'enabled' if settings['syslog_filter_by_selected_cluster'] else 'disabled'}")
            # NS 2026-06-05 — Settings → Syslog: enable/disable the receiver (port 1514).
            # Applied live so the toggle opens/closes the port without a restart.
            if 'syslog_enabled' in request.form:
                old_syslog_enabled = settings.get('syslog_enabled', True)
                settings['syslog_enabled'] = request.form['syslog_enabled'] in ('true', '1', 'on')
                if old_syslog_enabled != settings['syslog_enabled']:
                    # persist before (re)starting so the boot-time gate agrees (#1189: with the lock)
                    if save_server_settings(settings) and lock_note:
                        log_audit(request.session.get('user', 'admin'), 'settings.interface_lock', lock_note)
                        lock_note = ''
                    try:
                        from pegaprox.background.syslog_server import start_syslog_server, stop_syslog_server
                        if settings['syslog_enabled']:
                            start_syslog_server()
                        else:
                            stop_syslog_server()
                    except Exception as _se:
                        logging.warning(f"[Settings] syslog toggle apply failed: {_se}")
                    log_audit(request.session.get('user', 'admin'), 'settings.syslog',
                              f"Syslog receiver {'enabled' if settings['syslog_enabled'] else 'disabled'}")

            # Handle certificate upload
            if 'ssl_cert' in request.files:
                cert_file = request.files['ssl_cert']
                if cert_file.filename:
                    cert_content = cert_file.read()
                    if b'-----BEGIN CERTIFICATE-----' in cert_content or b'-----BEGIN' in cert_content:
                        with open(SSL_CERT_FILE, 'wb') as f:
                            f.write(cert_content)
                        os.chmod(SSL_CERT_FILE, 0o600)
                        restart_required = True
                    else:
                        return jsonify({'error': 'Invalid certificate format'}), 400
            
            # Handle key upload
            if 'ssl_key' in request.files:
                key_file = request.files['ssl_key']
                if key_file.filename:
                    key_content = key_file.read()
                    if b'-----BEGIN' in key_content and b'KEY-----' in key_content:
                        with open(SSL_KEY_FILE, 'wb') as f:
                            f.write(key_content)
                        os.chmod(SSL_KEY_FILE, 0o600)
                        restart_required = True
                    else:
                        return jsonify({'error': 'Invalid key format'}), 400

            # Handle login background upload - NS Mar 2026
            # MK 2026-06-01: write into BRANDING_DIR (config/branding) so the
            # upload survives container recreate. The /images/login_bg.*
            # route at serve_images() checks BRANDING_DIR first.
            if 'login_background' in request.files:
                bg_file = request.files['login_background']
                if bg_file.filename:
                    bg_content = bg_file.read()
                    if len(bg_content) > 2 * 1024 * 1024:
                        return jsonify({'error': 'Login background too large (max 2MB)'}), 400
                    ext = os.path.splitext(bg_file.filename)[1].lower()
                    if ext not in ('.png', '.jpg', '.jpeg', '.webp', '.svg'):
                        return jsonify({'error': 'Invalid image format'}), 400
                    # NS: validate magic bytes to prevent disguised executables
                    _magic = {'.png': b'\x89PNG', '.jpg': b'\xff\xd8\xff', '.jpeg': b'\xff\xd8\xff', '.webp': b'RIFF'}
                    if ext in _magic and not bg_content[:4].startswith(_magic[ext]):
                        return jsonify({'error': 'File content does not match extension'}), 400
                    from pathlib import Path as _Path
                    _Path(BRANDING_DIR).mkdir(parents=True, exist_ok=True)
                    bg_path = os.path.join(BRANDING_DIR, 'login_bg' + ext)
                    # remove old bg files first — both locations (branding + legacy)
                    for old in _Path(BRANDING_DIR).glob('login_bg.*'):
                        old.unlink(missing_ok=True)
                    for old in _Path(IMAGES_DIR).glob('login_bg.*'):
                        old.unlink(missing_ok=True)
                    with open(bg_path, 'wb') as f:
                        f.write(bg_content)
                    settings['login_background'] = '/images/login_bg' + ext

        # the bulk save below leaves the OCFS2 switches out; each lands here and is audited
        # where it lands, whatever the rest of the save does
        if ocfs2_changes:
            _who = getattr(request, 'session', {}).get('user', 'admin')
            for _key, _on in ocfs2_changes.items():
                ocfs2_state.save_switch(_key, _on)
                log_audit(_who, 'settings.ocfs2', f"{_OCFS2_SWITCH_LABELS[_key]} switched "
                                                  f"{'on' if _on else 'off'}", ip_address=get_client_ip())
        # MK Dec 2026 (#1132) - and so do the SMART history settings (smart_history.save)
        if smart_changes:
            from pegaprox.background import smart_history
            _who = getattr(request, 'session', {}).get('user', 'admin')
            for _key, _value in smart_changes.items():
                smart_history.save(_key, _value)
                log_audit(_who, 'settings.smart_history', _smart_history_note(_key, _value),
                          ip_address=get_client_ip())

        # save
        logging.info(f"[Settings] Saving settings. SMTP enabled={settings.get('smtp_enabled')}, host={settings.get('smtp_host')}")
        if save_server_settings(settings):
            logging.info("[Settings] Settings saved successfully")
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'settings.server_updated', f"Settings updated (restart_required={restart_required})")
            if lock_note:
                log_audit(usr, 'settings.interface_lock', lock_note)
            
            # NS: Feb 2026 - Warn if LDAP enabled but critical fields missing
            warnings = []
            if settings.get('ldap_enabled'):
                if not settings.get('ldap_server'):
                    warnings.append('LDAP server is empty')
                if not settings.get('ldap_base_dn'):
                    warnings.append('LDAP base DN is empty - LDAP login will not work')
                if not settings.get('ldap_bind_dn'):
                    warnings.append('LDAP bind DN is empty - user search may fail')
            
            return jsonify({
                'success': True,
                'restart_required': restart_required,
                'message': 'Settings saved',
                'warnings': warnings if warnings else None
            })
        else:
            logging.error("[Settings] Failed to save settings")
            return jsonify({'error': 'Failed to save settings'}), 500
            
    except Exception as e:
        logging.error(f"Error updating server settings: {e}")
        return jsonify({'error': safe_error(e, 'Settings update failed')}), 500

@bp.route('/api/settings/login-background', methods=['DELETE'])
@require_auth(perms=['admin.settings'])
def delete_login_background():
    """Remove custom login background — clean both locations (config/branding +
    legacy images/) in case an old install still has the file in the
    pre-2026-06-01 layout."""
    refused = _refuse_confined_settings()
    if refused:
        return refused
    from pathlib import Path as _Path
    for d in (BRANDING_DIR, IMAGES_DIR):
        for old in _Path(d).glob('login_bg.*'):
            old.unlink(missing_ok=True)
    settings = load_server_settings()
    settings['login_background'] = ''
    if not save_server_settings(settings):
        return jsonify({'error': 'Failed to save settings'}), 500
    log_audit(getattr(request, 'session', {}).get('user', 'system'), 'settings.login_background_removed',
              'Custom login background removed', ip_address=get_client_ip())
    return jsonify({'success': True})

@bp.route('/api/settings/server/restart', methods=['POST'])
@require_auth(perms=['admin.settings'])
def restart_server():
    """Restart the PegaProx server (admin only)"""
    refused = _refuse_confined_settings()
    if refused:
        return refused
    _busy = _refuse_restart_while_migrating(request.get_json(silent=True), 'restart')
    if _busy:
        return _busy
    try:
        # Audit log
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'settings.server_restart', 'Server restart initiated')
        
        # Send response before restarting
        response = jsonify({'success': True, 'message': 'Server restart initiated'})
        
        # Schedule restart in a separate thread
        def do_restart():
            time.sleep(1)  # Give time for response to be sent
            logging.info("Server restart initiated by admin")
            ha.planned_restart(f'restart asked for by {user}')
            if _restart_through_systemd():
                return

            # systemctl could not do it: restart in place (never a plain exit 0, which a
            # unit with Restart=on-failure leaves stopped)
            logging.info("Restarting in place...")
            ha.leave_process()
        
        restart_thread = threading.Thread(target=do_restart)
        restart_thread.daemon = True
        restart_thread.start()
        
        return response
        
    except Exception as e:
        logging.error(f"Error restarting server: {e}")
        return jsonify({'error': safe_error(e, 'Server restart failed')}), 500

def _acme_pair_needs_restart():
    """True unless every TLS listener of this process serves the pair on disk now. No
    listener at all (plain HTTP on purpose) needs a restart for it too."""
    from pegaprox.utils.served_pair import serves
    return serves(SSL_CERT_FILE) is not True


# MK: Mar 2026 - ACME / Let's Encrypt endpoints (#96)
# MK Jan 2027 - these read and write domain, the ACME directory, the DNS-01 credentials
# and acme_allow_private_ca, keys of the server settings whose form asks for
# admin.settings. node.certificate alone let an account that form refuses rewrite them,
# so all three ask for both now.
@bp.route('/api/settings/acme/status', methods=['GET'])
@require_auth(perms=['admin.settings', 'node.certificate'])
def get_acme_status():
    """Get ACME certificate status and settings"""
    # MK Dec 2026 - the certificate and the ACME account are the listener's, one for every
    # tenant; node.certificate inside a tenant is about that tenant's nodes
    refused = refuse_confined('The certificate of PegaProx')
    if refused:
        return refused
    try:
        from pegaprox.core.acme import get_cert_info
        from pathlib import Path

        # #725 (nvaert1986) — SSL_DIR (config/ssl) is the dir the TLS listener
        # loads from; the old <root>/ssl heuristic diverged from it on 2026-06-01,
        # so ACME wrote issued certs where nothing served them.
        ssl_dir = SSL_DIR

        settings = load_server_settings()
        cert_info = get_cert_info(ssl_dir)
        # cert_info is the pair on disk, and the listeners take a new one up themselves.
        # One that kept an older pair needs a restart, unless the pair on disk does not
        # load: the start would refuse it too, and cert_error says why
        from pegaprox.utils.served_pair import serves, load_error
        stale = serves(SSL_CERT_FILE) is False
        cert_error = load_error(SSL_CERT_FILE) if stale else ''

        return jsonify({
            'acme_enabled': settings.get('acme_enabled', False),
            'acme_email': settings.get('acme_email', ''),
            'acme_staging': settings.get('acme_staging', False),
            'acme_challenge_type': settings.get('acme_challenge_type', 'http-01'),
            'acme_dns_provider': settings.get('acme_dns_provider', 'manual'),
            'acme_dns_rfc2136_nameserver': settings.get('acme_dns_rfc2136_nameserver', ''),
            'acme_dns_rfc2136_port': settings.get('acme_dns_rfc2136_port', 53),
            'acme_dns_rfc2136_zone': settings.get('acme_dns_rfc2136_zone', ''),
            'acme_dns_rfc2136_key_name': settings.get('acme_dns_rfc2136_key_name', ''),
            'acme_dns_rfc2136_secret': '********' if settings.get('acme_dns_rfc2136_secret') else '',
            'acme_dns_rfc2136_algorithm': settings.get('acme_dns_rfc2136_algorithm', 'hmac-sha512'),
            'acme_dns_rfc2136_ttl': settings.get('acme_dns_rfc2136_ttl', 60),
            'acme_dns_propagation_seconds': settings.get('acme_dns_propagation_seconds', 30),
            'acme_dns_cloudflare_token': '********' if settings.get('acme_dns_cloudflare_token') else '',
            'acme_dns_cloudflare_zone': settings.get('acme_dns_cloudflare_zone', ''),
            'acme_dns_cloudflare_zone_id': settings.get('acme_dns_cloudflare_zone_id', ''),
            'acme_dns_cloudflare_account_id': settings.get('acme_dns_cloudflare_account_id', ''),
            'acme_provider': settings.get('acme_provider', 'letsencrypt'),
            'acme_directory_url': settings.get('acme_directory_url', ''),
            'domain': settings.get('domain', ''),
            'cert': cert_info,
            'cert_served': not stale,
            'restart_required': stale and not cert_error,
            'cert_error': cert_error,
        })
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get ACME status')}), 500


@bp.route('/api/settings/acme/request', methods=['POST'])
@require_auth(perms=['admin.settings', 'node.certificate'])
def request_acme_certificate():
    """Request a new ACME certificate — supports Let's Encrypt and custom CAs"""
    refused = refuse_confined('The certificate of PegaProx')
    if refused:
        return refused
    try:
        from pegaprox.core.acme import request_certificate
        from pathlib import Path

        # #725 (nvaert1986) — SSL_DIR (config/ssl) is the dir the TLS listener
        # loads from; the old <root>/ssl heuristic diverged from it on 2026-06-01,
        # so ACME wrote issued certs where nothing served them.
        ssl_dir = SSL_DIR

        # MK Jan 2027 - the body before the settings: the client chooses how long it takes, and
        # a copy loaded ahead of that wait was saved below over what was stored since
        data = request.get_json() or {}
        settings = load_server_settings()

        domain = data.get('domain') or settings.get('domain', '')
        email = data.get('email') or settings.get('acme_email', '')
        staging = data.get('staging', settings.get('acme_staging', False))
        challenge_type = str(data.get('challenge_type') or settings.get('acme_challenge_type', 'http-01')).strip()
        acme_provider = str(data.get('provider') or settings.get('acme_provider', 'letsencrypt')).strip() or 'letsencrypt'
        directory_url = str(data.get('directory_url') or settings.get('acme_directory_url', '')).strip()
        if data.get('dns_provider') and not data.get('acme_dns_provider'):
            data['acme_dns_provider'] = data.get('dns_provider')
        settings = _sanitize_acme_dns_settings(settings, data)
        dns_provider = settings.get('acme_dns_provider', 'manual')

        if not domain:
            return jsonify({'error': 'Domain is required'}), 400
        if acme_provider not in ('letsencrypt', 'custom'):
            return jsonify({'error': 'Invalid ACME provider'}), 400
        if challenge_type not in ('http-01', 'dns-01'):
            return jsonify({'error': 'Invalid ACME challenge type'}), 400
        if dns_provider not in ('manual', 'rfc2136', 'cloudflare'):
            return jsonify({'error': 'Invalid DNS-01 provider'}), 400
        if challenge_type == 'dns-01' and dns_provider == 'rfc2136':
            missing = [
                label for label, value in (
                    ('RFC 2136 nameserver', settings.get('acme_dns_rfc2136_nameserver')),
                    ('RFC 2136 zone', settings.get('acme_dns_rfc2136_zone')),
                    ('RFC 2136 key name', settings.get('acme_dns_rfc2136_key_name')),
                    ('RFC 2136 secret', settings.get('acme_dns_rfc2136_secret')),
                ) if not value
            ]
            if missing:
                return jsonify({'error': ', '.join(missing) + ' required'}), 400
        if challenge_type == 'dns-01' and dns_provider == 'cloudflare':
            if not settings.get('acme_dns_cloudflare_token'):
                return jsonify({'error': 'Cloudflare API token required'}), 400
        if acme_provider == 'custom':
            if not directory_url:
                return jsonify({'error': 'Custom ACME directory URL is required'}), 400
            if not directory_url.startswith('https://'):
                return jsonify({'error': 'ACME directory URL must use HTTPS'}), 400
        else:
            directory_url = ''
        if acme_provider == 'letsencrypt' and not email:
            return jsonify({'error': 'Email is required for Let\'s Encrypt'}), 400

        # persist ACME settings
        settings['acme_enabled'] = True
        settings['acme_email'] = email
        settings['acme_staging'] = bool(staging)
        settings['acme_challenge_type'] = challenge_type
        settings['acme_dns_provider'] = dns_provider
        settings['acme_provider'] = acme_provider
        settings['acme_directory_url'] = directory_url
        # #730 (Flachdachs) — honour the "allow private/internal CA" checkbox sent WITH the
        # request. #685 only read it from saved settings, so ticking the box and hitting
        # "Request Certificate" without a separate settings-save left the SSRF guard blocking
        # the private directory URL. Fall back to the stored value when the body omits it.
        settings['acme_allow_private_ca'] = bool(data.get('acme_allow_private_ca', settings.get('acme_allow_private_ca', False)))
        settings['domain'] = domain
        # only what this route sets goes to the store: every other key is another route's
        save_server_settings({k: v for k, v in settings.items() if k == 'domain' or k.startswith('acme_')})

        usr = getattr(request, 'session', {}).get('user', 'admin')
        log_audit(usr, 'settings.acme_request', f"ACME certificate requested for {domain} via {acme_provider} ({challenge_type}/{dns_provider})")

        result = request_certificate(
            domain, email, ssl_dir, staging=staging, directory_url=directory_url,
            challenge_type=challenge_type, dns_provider=dns_provider,
            dns_config=_acme_dns_config(settings)
        )

        if result['success']:
            # enable SSL automatically, that one key: the CA exchange above can take minutes,
            # and the settings read before it are old by now
            save_server_settings({'ssl_enabled': True})
            log_audit(usr, 'settings.acme_issued', f"Certificate issued for {domain}, expires {result.get('expires', '?')}")
            # the new cert is on disk now and the listeners take it up themselves
            # (utils/served_pair.py), a restart is only needed when one of them did not
            result['restart_required'] = _acme_pair_needs_restart()

        return jsonify(result)

    except Exception as e:
        logging.error(f"ACME request error: {e}")
        return jsonify({'error': safe_error(e, 'Certificate request failed')}), 500


@bp.route('/api/settings/acme/dns/complete', methods=['POST'])
@require_auth(perms=['admin.settings', 'node.certificate'])
def complete_acme_dns_challenge():
    """Complete a pending ACME DNS-01 certificate request."""
    refused = refuse_confined('The certificate of PegaProx')
    if refused:
        return refused
    try:
        from pegaprox.core.acme import complete_dns01_challenge
        from pathlib import Path

        # #725 (nvaert1986) — SSL_DIR (config/ssl) is the dir the TLS listener
        # loads from; the old <root>/ssl heuristic diverged from it on 2026-06-01,
        # so ACME wrote issued certs where nothing served them.
        ssl_dir = SSL_DIR

        data = request.get_json() or {}
        challenge_id = str(data.get('challenge_id') or '').strip()
        if not challenge_id:
            return jsonify({'error': 'DNS-01 challenge ID is required'}), 400

        result = complete_dns01_challenge(challenge_id, ssl_dir)

        if result.get('success'):
            save_server_settings({'ssl_enabled': True})     # one key, as the request route does
            usr = getattr(request, 'session', {}).get('user', 'admin')
            log_audit(usr, 'settings.acme_issued', f"Certificate issued via DNS-01, expires {result.get('expires', '?')}")
            result['restart_required'] = _acme_pair_needs_restart()

        return jsonify(result)
    except Exception as e:
        logging.error(f"ACME DNS-01 completion error: {e}")
        return jsonify({'error': safe_error(e, 'DNS-01 challenge completion failed')}), 500


# ============================================
# Config Backup/Restore API Routes
# NS: Jan 2026 - encrypted backups finally
# MK: AES-256-GCM with PBKDF2 key derivation
# ============================================

# Any field whose NAME says "secret" is one. Matching by shape rather than by an
# enumerated list means a field added later is stripped by default instead of shipping
# in a backup the operator believes carries no secrets.
_SECRET_FIELD_MARKERS = ('password', 'passwd', 'secret', 'token', 'ssh_key', 'private_key',
                         'api_key', 'apikey', 'credential')
# Exact names that carry a secret but match no marker. `pass` is the important one: it is the
# key get_all_clusters() decrypts the cluster's root password into (db.py:2884) and 'password'
# is not a substring of it — the substring sweep alone shipped every cluster's root password
# in an archive labelled "secrets excluded".
_SECRET_FIELD_NAMES = ('pass', 'passphrase', 'pw', 'totp_secret', 'totp_pending_secret')
_SECRET_FIELD_KEEP = ('token_prefix', 'token_name', 'api_token_name', 'api_token_user',
                      'has_password',
                      'has_token', 'has_ssh_key', 'password_expires_at',
                      'password_changed_at', 'token_id')


def _strip_secret_fields(d):
    """Drop secret-bearing keys from a dict destined for an export."""
    if not isinstance(d, dict):
        return d
    for k in list(d.keys()):
        lk = str(k).lower()
        if lk in _SECRET_FIELD_KEEP:
            continue
        if (lk in _SECRET_FIELD_NAMES or lk.endswith('_encrypted')
                or any(m in lk for m in _SECRET_FIELD_MARKERS)):
            d.pop(k, None)
    return d


def _strip_cluster_secrets(cluster):
    """A cluster row for a backup without secrets.

    MK Oct 2026 (#625) - the sweep above looks at the keys of the row. The HA settings
    are a dict of their own inside it and went out as they were: they hold the token
    the node agents sign their leader question with, and the BMC password of each
    node's fence."""
    _strip_secret_fields(cluster)
    _strip_ha_secrets(cluster.get('ha_settings') if isinstance(cluster, dict) else None)
    return cluster


def _strip_ha_secrets(ha_settings):
    """A cluster's HA settings without the agent token and the BMC password of each fence."""
    if isinstance(ha_settings, dict):
        _strip_secret_fields(ha_settings)
        fencing = ha_settings.get('fencing')
        for fence in (fencing.values() if isinstance(fencing, dict) else ()):
            _strip_secret_fields(fence)
    return ha_settings


def _keep_guarded_ha_settings(cluster, existing):
    """A merge restore over a cluster that is there: what only the HA routes write
    stays as the cluster has it (#625). The backup's value would switch the cluster
    claim or the unsafe two-node recovery without their proof, and a backup without
    secrets, or one from before the agents had a token, would take the token away:
    every installed tiebreak agent is then answered 403."""
    from pegaprox.api.clusters import HA_SETTINGS_GUARDED
    held = existing.get('ha_settings') if isinstance(existing.get('ha_settings'), dict) else {}
    # a backup without HA settings for the cluster changes none of them
    sent = cluster.get('ha_settings') if isinstance(cluster.get('ha_settings'), dict) else held
    merged ={k: v for k, v in sent.items() if k not in HA_SETTINGS_GUARDED}
    merged.update({k: held[k] for k in HA_SETTINGS_GUARDED if k in held})
    # a row without the key reads as a setup from before the safety rules as soon as it
    # forces quorum: written out as what this row is right now
    forced_now = bool(held.get('two_node_mode') or held.get('force_quorum_on_failure'))
    merged.setdefault('unsafe_two_node_recovery', forced_now)
    if not forced_now and (merged.get('two_node_mode') or merged.get('force_quorum_on_failure')):
        # the backup turns forced quorum on where the cluster has none: a new setup under
        # the safety rules, whatever flag the row kept from an earlier one
        merged['unsafe_two_node_recovery'] = False
    cluster['ha_settings'] = merged


def _keep_ha_secrets(cluster, existing):
    """The HA secrets of a cluster whose addresses the backup leaves as they are: a blank
    in the backup keeps the key the self-fence agents sign with, and a fence's BMC password
    while the fence keeps its type and its BMC. The same rule as the cluster's password.

    An overwrite wrote the backup's HA settings as they were, and a backup without secrets
    has neither: every installed agent was answered 403 from then on, and a tiebreak node
    that hears no leader fences itself. A merge has kept them already."""
    held = existing.get('ha_settings') if isinstance(existing.get('ha_settings'), dict) else {}
    sent = cluster.get('ha_settings')
    ha = dict(sent) if isinstance(sent, dict) else {}
    kept = False
    token = held.get('agent_token')
    if not _blank_ha_secret('agent_token', token) and _blank_ha_secret('agent_token', ha.get('agent_token')):
        ha['agent_token'] = token
        kept = True
    held_fences = held.get('fencing') if isinstance(held.get('fencing'), dict) else {}
    if isinstance(ha.get('fencing'), dict):
        from pegaprox.api.clusters import _host_key
        fences = dict(ha['fencing'])
        for node, new in fences.items():
            old = held_fences.get(node)
            if not (isinstance(old, dict) and isinstance(new, dict)):
                continue
            # the password goes to the BMC the fence names
            if (str(new.get('type') or '').lower(), _host_key(new.get('host'))) != \
                    (str(old.get('type') or '').lower(), _host_key(old.get('host'))):
                continue
            secret = set(old) - set(_strip_secret_fields(dict(old)))
            keep = {k: old[k] for k in secret
                    if not _blank_ha_secret(k, old[k]) and _blank_ha_secret(k, new.get(k))}
            if keep:
                fences[node] = dict(new, **keep)
                kept = True
        ha['fencing'] = fences
    if kept:
        cluster['ha_settings'] = ha


def _drop_ha_secrets(cluster):
    """A merge over a cluster the backup moves keeps the guarded HA settings, but not the
    agent key and the fence passwords: the key would go to the nodes at the new address
    with the next agent install, and a fence would power off a machine that need not be
    a node of the cluster now."""
    if isinstance(cluster.get('ha_settings'), dict):
        # a copy, the answer compares with what the cluster holds
        cluster['ha_settings'] = _strip_ha_secrets(json.loads(json.dumps(cluster['ha_settings'])))


def _ha_secrets_left_empty(cluster, existing):
    """What of a cluster's HA secrets the restore of its row leaves empty: whether the key
    the self-fence agents sign with goes, and the nodes whose fence loses its BMC password.

    Both modes keep them while the backup leaves the cluster's addresses (above). A backup
    that moves the cluster takes none of the stored ones along, a merge either, and one
    without secrets has neither: every installed agent is then answered 403 and the fence
    has nothing to log in with. A fence the backup does not have is gone as a whole and
    needs no password. Returns (token, [node])."""
    held = existing.get('ha_settings') if isinstance(existing.get('ha_settings'), dict) else {}
    sent = cluster.get('ha_settings') if isinstance(cluster.get('ha_settings'), dict) else {}
    token = not _blank_ha_secret('agent_token', held.get('agent_token')) and \
        _blank_ha_secret('agent_token', sent.get('agent_token'))
    held_fences = held.get('fencing') if isinstance(held.get('fencing'), dict) else {}
    sent_fences = sent.get('fencing') if isinstance(sent.get('fencing'), dict) else {}
    fences = []
    for node, fence in held_fences.items():
        new = sent_fences.get(node)
        if not (isinstance(fence, dict) and isinstance(new, dict)):
            continue
        # what the export without secrets leaves out of a fence
        secret = set(fence) - set(_strip_secret_fields(dict(fence)))
        if any(not _blank_ha_secret(k, fence[k]) and _blank_ha_secret(k, new.get(k)) for k in secret):
            fences.append(str(node))
    return token, sorted(fences)


# The sealed secrets of the server settings: the settings that name the server each one is
# sent to, and whether the settings send it at all
_RESTORE_SECRETS = {
    'smtp_password': (('smtp_host', 'smtp_port'),
                      lambda s: s.get('smtp_host') and s.get('smtp_user')),
    'ldap_bind_password': (('ldap_server', 'ldap_port'),
                           lambda s: s.get('ldap_server') and s.get('ldap_bind_dn')),
    'oidc_client_secret': (('oidc_provider', 'oidc_cloud_environment', 'oidc_tenant_id',
                            'oidc_authority', 'oidc_client_id'),
                           lambda s: s.get('oidc_client_id')),
    'acme_dns_rfc2136_secret': (('acme_dns_rfc2136_nameserver', 'acme_dns_rfc2136_port'),
                                lambda s: s.get('acme_dns_provider') == 'rfc2136'),
    # always Cloudflare's API, whatever the zone
    'acme_dns_cloudflare_token': ((), lambda s: s.get('acme_dns_provider') == 'cloudflare'),
}
_CHANNEL_SECRETS = ('url', 'token', 'topic')


def _restored_ldap_ca(incoming):
    """The LDAP CA of a restore goes through the check of the settings save. Cleaned in
    `incoming`, or taken out of it when it fails, so the one held stays. Returns what to
    tell then: a CA that does not load fails every TLS login and every later save of the tab.
    MK Nov 2026"""
    if not isinstance(incoming, dict) or 'ldap_ca_cert' not in incoming:
        return None
    from pegaprox.utils.ldap import ldap_ca_cert_clean
    pem, error = ldap_ca_cert_clean(incoming['ldap_ca_cert'])
    if error:
        incoming.pop('ldap_ca_cert')
        return f'Server settings: the LDAP CA certificate was not restored, the one held stays. {error}'
    incoming['ldap_ca_cert'] = pem
    return None


def _blank_secret(value):
    # a sealed secret is a string; a list or a number in its place carries none either
    return not isinstance(value, str) or value in ('', '********')


_AGENT_KEY = re.compile(r'[0-9a-f]{64}')


def _blank_ha_secret(key, value):
    # the manager makes a new agent key for whatever is not one (core/manager.py _ha_agent_token),
    # and a BMC password of blanks only is none either
    if key == 'agent_token':
        return not (isinstance(value, str) and _AGENT_KEY.fullmatch(value))
    return _blank_secret(value) or not value.strip()


def _restored_secrets(incoming, current, mode):
    """The secrets a restore of `incoming` stores, and the ones to enter again.

    MK Nov 2026 - a backup without secrets carries them blank. The restore wrote that blank
    over the stored secret (overwrite), or kept the stored one whatever server the backup
    pointed it at (merge). A blank now keeps the stored secret while the server it was typed
    for stays the same, as the settings save does. Once the backup moves the server it goes
    empty, and the answer names it. An alert channel is kept by its id, one this instance
    does not know comes back turned off. A push keypair without its private key is not
    written. Adjusts `incoming` for those two; returns ({setting: value}, to_enter)."""
    current = current or {}
    after = dict(current)
    after.update({k: v for k, v in incoming.items()
                  if mode != 'merge' or v not in (None, '', [])})

    def server(s, keys):
        return [str(s.get(k) if s.get(k) is not None else '').strip().lower().rstrip('.') for k in keys]

    secrets, to_enter = {}, []
    for key, (keys, sent) in _RESTORE_SECRETS.items():
        if not _blank_secret(incoming.get(key)):
            continue
        held = current.get(key)
        same = server(after, keys) == server(current, keys)
        # MK Jan 2027 - the bind password goes as well when the restore opens or moves a
        # referral for it, the line the settings save draws
        if key == 'ldap_bind_password' and _ldap_password_referred(after, current):
            same = False
        secrets[key] = held if held and same else ''
        if not secrets[key] and sent(after):
            to_enter.append({'setting': key})

    channels = incoming.get('alert_webhooks')
    if isinstance(channels, list):
        live = {ch.get('id'): ch for ch in (current.get('alert_webhooks') or [])
                if isinstance(ch, dict) and ch.get('id')}
        out = []
        for ch in channels:
            if isinstance(ch, dict) and _blank_secret(ch.get('url')):
                ch, held = dict(ch), live.get(ch.get('id')) or {}
                if held.get('url'):
                    ch.update({k: held[k] for k in _CHANNEL_SECRETS if k in held and _blank_secret(ch.get(k))})
                else:
                    # every alert would log a failed send to it until somebody gives it a url
                    ch.update(url='', enabled=False)
                    to_enter.append({'channel': str(ch.get('name') or ch.get('id') or '')})
            out.append(ch)
        incoming['alert_webhooks'] = out

    from pegaprox.api.push import _VAPID_KEY_NAME
    kp = incoming.get(_VAPID_KEY_NAME)
    if _VAPID_KEY_NAME in incoming and not (isinstance(kp, dict) and kp.get('private_pem')):
        # the browsers subscribed to this instance keep getting their pushes
        incoming.pop(_VAPID_KEY_NAME)
    return secrets, to_enter


def _cluster_moves(cluster, existing):
    """What in a backup's row of a cluster that is here takes its stored credential to an
    address it was not typed for, counted as the cluster edit counts it (api/clusters.py
    _config_edit_checks): a host or fallback host the cluster does not have, another SSH
    port, the certificate check turned off. And a node address in the HA settings that the
    cluster does not have: no route writes those, only a restore."""
    from pegaprox.api.clusters import _host_key
    known = {_host_key(existing.get('host'))} | {_host_key(h) for h in existing.get('fallback_hosts') or []}
    fallback = cluster.get('fallback_hosts') if isinstance(cluster.get('fallback_hosts'), list) else []
    moved = []
    if _host_key(cluster.get('host')) not in known:
        moved.append('host')
    if any(_host_key(h) not in known for h in fallback):
        moved.append('fallback_hosts')
    if _port_of(cluster.get('ssh_port'), 22) != _port_of(existing.get('ssh_port'), 22):
        moved.append('ssh_port')
    if existing.get('ssl_verification') and not cluster.get('ssl_verification', True):
        moved.append('ssl_verification')
    # the HA node checks log in there with the cluster's root password, and the agent
    # install may pick one (core/manager.py _ha_get_all_node_ips)
    if _typed_node_ips(cluster.get('ha_settings')) - _typed_node_ips(existing.get('ha_settings')) - known:
        moved.append('node_ips')
    return moved


def _typed_node_ips(ha_settings):
    """The node addresses typed into a cluster's HA settings, as _host_key writes them."""
    from pegaprox.api.clusters import _host_key
    typed = ha_settings.get('node_ips') if isinstance(ha_settings, dict) else None
    out = set()
    for ips in (typed.values() if isinstance(typed, dict) else ()):
        out.update(_host_key(ip) for ip in (ips if isinstance(ips, list) else [ips]))
    # the manager skips an empty one
    out.discard('')
    return out


@bp.route('/api/config/backup', methods=['POST'])

@require_auth(roles=[ROLE_ADMIN])
def backup_config():
    """Export full PegaProx configuration as encrypted backup (admin only)
    
    SECURITY: Requires user password confirmation and backup encryption password.
    MK: Double password = prevents stolen sessions from exporting data
    
    Body:
    - user_password: Current user's password for confirmation
    - backup_password: Password to encrypt the backup file (min 8 chars)
    - include_secrets: Include encrypted passwords/keys (default: false)
    - include_users: Include user accounts (default: true)
    - include_audit: Include audit log (default: false)
    """
    # MK Dec 2026 - the export carries every local account with its hash and second factor,
    # and the secrets of the directory and the provider: not a mirrored admin's to take,
    # as the restore is not (none while the federation is off)
    denied = refuse_mirror_caller('Your account is mirrored from another site. A configuration '
                                  "backup of this instance is made by this instance's own accounts")
    if denied:
        return denied
    try:
        logging.info("[Backup] Starting config backup...")
        data = request.json or {}
        
        # 1. Verify user password first
        # NS: prevents session hijacking from exporting everything
        user_password = data.get('user_password', '')
        if not user_password:
            logging.warning("[Backup] No user password provided")
            return jsonify({'error': 'User password required for security verification'}), 400
        
        username = getattr(request, 'session', {}).get('user')
        logging.info(f"[Backup] User from session: {username}")
        if not username:
            logging.warning("[Backup] No user in session")
            return jsonify({'error': 'Not authenticated', 'code': 'AUTH_REQUIRED'}), 401
        
        users = load_users()
        
        # LW: these type checks saved us hours of debugging
        logging.debug(f"[Backup] Users type: {type(users)}, count: {len(users) if isinstance(users, dict) else 'N/A'}")
        
        if not isinstance(users, dict):
            logging.error(f"[Backup] Users is not a dict: {type(users)}")
            return jsonify({'error': 'User database error'}), 500
        
        user = users.get(username)
        
        logging.debug(f"[Backup] User data type: {type(user)}")
        
        if not user:
            logging.warning(f"[Backup] User {username} not found in database")
            return jsonify({'error': 'User not found'}), 404
        
        # MK: happened once after a botched migration, better safe than sorry
        if isinstance(user, str):
            logging.error(f"[Backup] User data is string, not dict")
            return jsonify({'error': 'User data format error - please re-login'}), 500
        
        # Verify password.
        # MK Apr 2026 (#355) — LDAP/OIDC users have no local password_hash; they
        # authenticate against the upstream IdP each time. The old code only
        # checked the local hash, so AD-mapped admins always got "Incorrect
        # password" when creating a config backup. Branch on auth_source.
        # MK Sep 2026 (#625) - that branch lives in recheck_account_password now, shared
        # with the standby pairing routes; it audits the failure the same way.
        # MK Jan 2027 - recheck_account_password counts nothing, the tries go into the
        # shared budget of the password prompts first
        from pegaprox.utils.auth import recheck_account_password, reauth_attempts
        if not reauth_attempts.allow(username):
            logging.warning(f"[Backup] Too many password attempts for {username}")
            return jsonify({'error': 'Too many attempts. Try again in 5 minutes.'}), 429
        password_ok, auth_source = recheck_account_password(
            username, user_password, user, audit_action='config.backup_failed')

        if not password_ok:
            logging.warning(f"[Backup] Password verification failed for {username} (auth_source={auth_source})")
            return jsonify({'error': 'Incorrect password'}), 401
        reauth_attempts.reset(username)

        logging.debug(f"[Backup] Password verified for {username} via {auth_source}")
        
        # 2. Validate backup password
        backup_password = data.get('backup_password', '')
        if not backup_password or len(backup_password) < 8:
            logging.warning("[Backup] Backup password too short")
            return jsonify({'error': 'Backup password must be at least 8 characters'}), 400
        
        # MK Nov 2026 - read as checkboxes: the string "false" was true, and with it the
        # export carried every secret and the audit log
        from pegaprox.api.helpers import _checkbox
        flags = {}
        for name, default in (('include_secrets', False), ('include_users', True), ('include_audit', False)):
            flags[name] = default if data.get(name) is None else _checkbox(data.get(name))
            if flags[name] is None:
                return jsonify({'error': f'{name} is true or false', 'code': 'INVALID_FIELD', 'field': name}), 400
        include_secrets = flags['include_secrets']
        include_users = flags['include_users']
        include_audit = flags['include_audit']
        
        database = get_db()
        
        backup_data = {
            'version': PEGAPROX_VERSION,
            'build': PEGAPROX_BUILD,
            'export_date': datetime.now().isoformat(),
            'exported_by': username,
            'encrypted': True,  # Mark as encrypted backup
        }
        
        # Server settings
        backup_data['server_settings'] = load_server_settings()
        # MK Oct 2026 (#625) - whether this instance is in an HA group is its own fact: a
        # standalone that restored it came up passive at its next start
        from pegaprox.core import ha
        backup_data['server_settings'].pop(ha.MEMBER_SETTING, None)
        # Remove sensitive data if not requested
        if not include_secrets:
            if 'smtp_password' in backup_data['server_settings']:
                backup_data['server_settings']['smtp_password'] = ''
            if 'acme_dns_rfc2136_secret' in backup_data['server_settings']:
                backup_data['server_settings']['acme_dns_rfc2136_secret'] = ''
            if 'acme_dns_cloudflare_token' in backup_data['server_settings']:
                backup_data['server_settings']['acme_dns_cloudflare_token'] = ''
            # MK Nov 2026 - the others went out sealed as stored, and the alert channels as
            # they are: a hook url carries its token, an ntfy topic is the feed. Blank, not
            # left out, so a restore knows they were there (_restored_secrets)
            _ss = backup_data['server_settings']
            for _k in _RESTORE_SECRETS:
                if _k in _ss:
                    _ss[_k] = ''
            from pegaprox.api.push import _VAPID_KEY_NAME
            if isinstance(_ss.get(_VAPID_KEY_NAME), dict):
                _ss[_VAPID_KEY_NAME] = dict(_ss[_VAPID_KEY_NAME], private_pem='')
            _hooks = _ss.get('alert_webhooks')
            if _hooks:
                # a row that is no object is a bare url, and no channel anything sends to
                _ss['alert_webhooks'] = [dict(ch, **{k: '' for k in _CHANNEL_SECRETS if k in ch})
                                         for ch in (_hooks if isinstance(_hooks, list) else [])
                                         if isinstance(ch, dict)]
        
        # Clusters
        clusters = database.get_all_clusters()
        if not include_secrets:
            # Remove passwords and keys - clusters is a dict: {'id': {data}}
            # sec (audit): this popped GUESSED key names and get_all_clusters returns DECRYPTED
            # values, so 'api_token_secret' (the name it actually uses) shipped in a backup
            # labelled "secrets excluded" — the two api_token* pops matched nothing. Sweep by
            # shape as well as by name so a newly added secret field can't slip through again.
            for cluster_id, cluster_data in clusters.items():
                if isinstance(cluster_data, dict):
                    _strip_cluster_secrets(cluster_data)
        backup_data['clusters'] = clusters
        # MK Oct 2026 - a node's own root password (#1136) goes where the cluster's goes: in
        # a backup with the secrets only, sealed again with this instance's key on restore
        if include_secrets:
            from pegaprox.core import node_creds
            backup_data['node_credentials'] = {cid: creds for cid in clusters
                                               if (creds := node_creds.secrets_of(cid))}
        
        # Users (optional)
        if include_users:
            users_data = database.get_all_users()
            if not include_secrets:
                # users_data is a dict: {'username': {data}}
                for _uname, user_data in users_data.items():
                    if isinstance(user_data, dict):
                        # same sweep — 'totp_pending_secret' (a live enrolment seed) was missed
                        _strip_secret_fields(user_data)
                        user_data.pop('password_hash', None)
                        user_data.pop('password_salt', None)
            backup_data['users'] = users_data
        
        # Tenants
        backup_data['tenants'] = database.get_all_tenants()
        
        # VM ACLs
        backup_data['vm_acls'] = database.get_all_vm_acls()
        
        # Affinity Rules
        backup_data['affinity_rules'] = database.get_affinity_rules()
        
        # Cluster Groups
        try:
            cursor = database.conn.cursor()
            cursor.execute('SELECT * FROM cluster_groups')
            backup_data['cluster_groups'] = [dict(row) for row in cursor.fetchall()]
        except:
            backup_data['cluster_groups'] = []
        
        # Custom Scripts
        try:
            cursor = database.conn.cursor()
            cursor.execute('SELECT * FROM custom_scripts WHERE deleted_at IS NULL')
            scripts = [dict(row) for row in cursor.fetchall()]
            # Don't include output in backup
            for script in scripts:
                script.pop('last_output', None)
            backup_data['custom_scripts'] = scripts
        except:
            backup_data['custom_scripts'] = []

        # MK Oct 2026 - the custom node hardening profiles (api/reports.py)
        try:
            from pegaprox.api.reports import backup_hardening_profiles
            backup_data['hardening_profiles'] = backup_hardening_profiles()
        except Exception as e:
            logging.warning(f"[Backup] could not read the hardening profiles: {e}")
            backup_data['hardening_profiles'] = []

        # MK Dec 2026 - the compensating controls with every version (#728). Unreadable, the
        # key stays out: an empty list would say there were none
        try:
            from pegaprox.core.compliance_compensations import backup_rows as _cc_backup_rows
            backup_data['compliance_compensations'] = _cc_backup_rows()
        except Exception as e:
            logging.warning(f"[Backup] could not read the compensating controls: {e}")
        
        # MK Nov 2026 - the OCFS2 domains with their nodes and datastores, and the jobs. No
        # secret in any of it, so secrets or not. Unreadable, the key stays out: an empty
        # list would say there were none
        try:
            backup_data['ocfs2'] = ocfs2_state.backup_rows()
        except Exception as e:
            logging.warning(f"[Backup] could not read the OCFS2 domains: {e}")
        
        # Audit Log (optional, can be large)
        if include_audit:
            backup_data['audit_log'] = database.get_audit_log(limit=10000)
        
        logging.debug(f"[Backup] Encrypting backup data...")
        # 3. Encrypt the backup with AES-256-GCM
        encrypted_backup = _encrypt_backup(json.dumps(backup_data, default=str), backup_password)
        logging.debug(f"[Backup] Encryption complete, size: {len(encrypted_backup)} bytes")
        
        # Log the backup action
        log_audit(username, 'config.backup', f"Configuration exported (secrets={'included' if include_secrets else 'excluded'}, encrypted=True)")
        
        # Return as downloadable encrypted file
        response = make_response(encrypted_backup)
        response.headers['Content-Type'] = 'application/octet-stream'
        response.headers['Content-Disposition'] = f'attachment; filename=pegaprox-backup-{datetime.now().strftime("%Y%m%d-%H%M%S")}.pegabackup'
        
        logging.debug(f"[Backup] Sending response with {len(encrypted_backup)} bytes")
        return response
        
    except Exception as e:
        logging.exception(f"Config backup failed: {e}")
        return jsonify({'error': safe_error(e, 'Backup creation failed')}), 500

def _encrypt_backup(data: str, password: str) -> bytes:
    """Encrypt backup data with password using AES-256-GCM
    
    Uses PBKDF2 to derive key from password.
    Format: salt (16 bytes) + nonce (12 bytes) + ciphertext
    
    MK: Same format as our cluster password encryption
    """
    import hashlib
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    
    # Generate random salt
    salt = os.urandom(16)
    
    # Derive key from password using PBKDF2
    # MK: 100k iterations is OWASP minimum, good enough for backups
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # 256 bits
        salt=salt,
        iterations=100000,  # OWASP recommended minimum
        backend=default_backend()
    )
    key = kdf.derive(password.encode('utf-8'))
    
    # Encrypt with AES-256-GCM
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)  # NS: 12 bytes is standard for GCM
    ciphertext = aesgcm.encrypt(nonce, data.encode('utf-8'), None)
    
    # Combine: salt + nonce + ciphertext
    return salt + nonce + ciphertext

def _decrypt_backup(encrypted_data: bytes, password: str) -> str:
    """Decrypt backup data with password
    
    Returns decrypted JSON string or raises exception on failure.
    NS: Wrong password will throw InvalidTag exception
    """
    import hashlib
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    
    logging.debug(f"[Decrypt] Input data size: {len(encrypted_data)} bytes")
    
    if len(encrypted_data) < 28:  # salt (16) + nonce (12)
        logging.error(f"[Decrypt] Data too short: {len(encrypted_data)} bytes (need at least 28)")
        raise ValueError("Invalid backup file format - file too short")
    
    # Extract components - format is: salt + nonce + ciphertext
    # MK: same format as our cluster password encryption
    salt = encrypted_data[:16]
    nonce = encrypted_data[16:28]
    ciphertext = encrypted_data[28:]
    
    logging.debug(f"[Decrypt] Salt: {len(salt)} bytes, Nonce: {len(nonce)} bytes, Ciphertext: {len(ciphertext)} bytes")
    
    # Derive key from password using PBKDF2
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    key = kdf.derive(password.encode('utf-8'))
    
    # Decrypt with AES-256-GCM
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        logging.debug(f"[Decrypt] Decryption successful, plaintext size: {len(plaintext)} bytes")
        return plaintext.decode('utf-8')
    except Exception as e:
        # NS: InvalidTag means wrong password, dont log the actual error (security)
        logging.error(f"[Decrypt] Decryption failed")
        raise ValueError("Incorrect backup password or corrupted file")

@bp.route('/api/config/restore', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def restore_config():
    """Import PegaProx configuration from encrypted backup (admin only)
    
    SECURITY: Requires user password confirmation and backup decryption password.
    NS: merge mode is default because overwrite is scary
    
    Accepts multipart form with:
    - user_password: Current user's password for confirmation
    - backup_password: Password to decrypt the backup file
    - backup_file: The encrypted .pegabackup file
    - mode: 'merge' (default) or 'overwrite'
    - restore_users: Restore user accounts (default: false for safety)
    - dry_run: Validate only, don't apply (default: false)
    """
    # a backup carries the server settings and, with restore_users, accounts of any role:
    # not a mirrored admin's to bring in (none while the federation is off)
    denied = refuse_mirror_caller()
    if denied:
        return denied
    try:
        logging.info("[Restore] Starting config restore...")
        # NS: these help when debugging upload issues
        logging.debug(f"[Restore] Content-Type: {request.content_type}")
        logging.debug(f"[Restore] Form keys: {list(request.form.keys())}")
        logging.debug(f"[Restore] Files keys: {list(request.files.keys())}")
        
        # Get form data
        user_password = request.form.get('user_password', '')
        backup_password = request.form.get('backup_password', '')
        mode = request.form.get('mode', 'merge')
        restore_users_str = request.form.get('restore_users', 'false')
        dry_run_str = request.form.get('dry_run', 'false')
        
        # LW: form data comes as strings, need to convert
        restore_users = str(restore_users_str).lower() in ('true', '1', 'yes')
        dry_run = str(dry_run_str).lower() in ('true', '1', 'yes')
        
        logging.info(f"[Restore] Mode: {mode}, dry_run: {dry_run}, restore_users: {restore_users}")
        
        # 1. Verify user password first
        if not user_password:
            logging.warning("[Restore] No user password provided")
            return jsonify({'error': 'User password required for security verification'}), 400
        
        username = getattr(request, 'session', {}).get('user')
        logging.debug(f"[Restore] User from session: {username}")
        if not username:
            return jsonify({'error': 'Not authenticated', 'code': 'AUTH_REQUIRED'}), 401
        
        users = load_users()
        
        # NS: copy-paste from backup_config, same validation
        logging.debug(f"[Restore] Users type: {type(users)}, count: {len(users) if isinstance(users, dict) else 'N/A'}")
        
        if not isinstance(users, dict):
            logging.error(f"[Restore] Users is not a dict: {type(users)}")
            return jsonify({'error': 'User database error'}), 500
        
        user = users.get(username)
        
        logging.debug(f"[Restore] User data type: {type(user)}")
        if user:
            logging.debug(f"[Restore] User keys: {user.keys() if isinstance(user, dict) else 'NOT A DICT'}")
        
        if not user:
            return jsonify({'error': 'User not found'}), 404
        
        # same legacy check as backup
        if isinstance(user, str):
            logging.error(f"[Restore] User data is string, not dict: {user[:50]}...")
            return jsonify({'error': 'User data format error - please re-login'}), 500
        
        # same budget as the export, counted before the comparison
        from pegaprox.utils.auth import reauth_attempts
        if not reauth_attempts.allow(username):
            logging.warning(f"[Restore] Too many password attempts for {username}")
            return jsonify({'error': 'Too many attempts. Try again in 5 minutes.'}), 429

        # Verify password (mirror of #355 fix in backup endpoint — LDAP users
        # have no local hash, so re-bind to the IdP for them).
        auth_source = (user.get('auth_source') if isinstance(user, dict) else None) or 'local'
        password_ok = False
        if auth_source == 'ldap':
            try:
                from pegaprox.utils.ldap import ldap_authenticate
                ldap_res = ldap_authenticate(username, user_password)
                password_ok = bool(ldap_res and ldap_res.get('success'))
            except Exception as _ldap_err:
                logging.warning(f"[Restore] LDAP password verification failed for {username}: {_ldap_err}")
                password_ok = False
        else:
            password_salt = user.get('password_salt', '') if isinstance(user, dict) else ''
            password_hash = user.get('password_hash', '') if isinstance(user, dict) else ''
            password_ok = verify_password(user_password, password_salt, password_hash)

        if not password_ok:
            log_audit(username, 'config.restore_failed', f'Password verification failed (auth_source={auth_source})')
            logging.warning(f"[Restore] Password verification failed for {username} (auth_source={auth_source})")
            return jsonify({'error': 'Incorrect password'}), 401
        reauth_attempts.reset(username)

        logging.debug(f"[Restore] Password verified for {username} via {auth_source}")
        
        # 2. Validate backup password
        if not backup_password:
            return jsonify({'error': 'Backup password required to decrypt file'}), 400
        
        # 3. Get backup file
        if 'backup_file' not in request.files:
            logging.warning("[Restore] No backup_file in request.files")
            return jsonify({'error': 'No backup file provided'}), 400
        
        backup_file = request.files['backup_file']
        if not backup_file.filename:
            return jsonify({'error': 'No backup file selected'}), 400
        
        logging.debug(f"[Restore] Processing file: {_sl(backup_file.filename)}")
        
        # Read and decrypt
        encrypted_data = backup_file.read()
        logging.debug(f"[Restore] Read {len(encrypted_data)} bytes from file")
        
        try:
            decrypted_json = _decrypt_backup(encrypted_data, backup_password)
            data = json.loads(decrypted_json)
        except ValueError as e:
            log_audit(username, 'config.restore_failed', f'Decryption failed: {str(e)}')
            return jsonify({'error': safe_error(e, 'Backup decryption failed')}), 400
        except json.JSONDecodeError:
            return jsonify({'error': 'Invalid backup file format'}), 400
        
        # Validate backup format
        if 'version' not in data or 'export_date' not in data:
            return jsonify({'error': 'Invalid backup format - missing required fields'}), 400
        
        database = get_db()
        results = {
            'mode': mode,
            'dry_run': dry_run,
            'backup_version': data.get('version'),
            'backup_date': data.get('export_date'),
            'backup_by': data.get('exported_by'),
            'restored': {},
            'skipped': {},
            'errors': []
        }
        
        # Server Settings
        if 'server_settings' in data:
            try:
                landed = True
                if not dry_run:
                    current = load_server_settings()
                    # #609: hardware-monitoring consent (in-band + out-of-band Redfish)
                    # is a versioned, audit-logged toggle that must ONLY move through the
                    # set_*_consent routes (which record the acknowledgement — "dann heißt
                    # es nicht 'Ich hab es nie bekommen'"). A generic config-restore must
                    # neither enable nor disable it, so we drop the backup's values and
                    # preserve the live consent state for BOTH keys.
                    _PROTECTED_CONSENT = ('hardware_monitoring', 'hardware_monitoring_redfish')
                    # MK Oct 2026 (#625) - nor the HA member marker, which says whether this
                    # instance is in a group. The export leaves it out; an older backup
                    # still carries it.
                    from pegaprox.core import ha
                    incoming_ss = {k: v for k, v in (data['server_settings'] or {}).items()
                                   if k not in _PROTECTED_CONSENT and k != ha.MEMBER_SETTING}
                    _ca_error = _restored_ldap_ca(incoming_ss)
                    if _ca_error:
                        results['errors'].append(_ca_error)
                    _secrets, _to_enter = _restored_secrets(incoming_ss, current, mode)
                    # MK Dec 2026 (#1132) - the SMART history settings as this instance has them:
                    # the bulk save leaves them out, and a restore changes them only for whom a
                    # save may
                    from pegaprox.background import smart_history
                    _smart_live = smart_history.switch(current)
                    if mode == 'merge':
                        # Only update non-empty values
                        for key, value in incoming_ss.items():
                            if value not in [None, '', []]:
                                current[key] = value
                        current.update(_secrets)
                        saved = current
                    else:
                        for _k in _PROTECTED_CONSENT:
                            if (current or {}).get(_k) is not None:
                                incoming_ss[_k] = current[_k]
                        incoming_ss.update(_secrets)
                        saved = incoming_ss
                    if save_server_settings(saved):
                        # written on their own once the rest landed, each change audited as
                        # the one of a save
                        for _key, _value in _smart_history_restored(saved, _smart_live,
                                                                    _smart_history_may_change()).items():
                            smart_history.save(_key, _value)
                            log_audit(username, 'settings.smart_history',
                                      _smart_history_note(_key, _value) + ' by a restore')
                    else:
                        landed = False
                        results['errors'].append('Server settings: could not be saved')
                else:
                    # the dry run names them as well, it is what the restore dialog shows first
                    _ca_error = _restored_ldap_ca(dict(data['server_settings'] or {}))
                    if _ca_error:
                        results['errors'].append(_ca_error)
                    _to_enter = _restored_secrets(dict(data['server_settings'] or {}),
                                                  load_server_settings(), mode)[1]
                    # MK Dec 2026 (#1132) - and what it would do to the switch of the SMART history,
                    # which is what the dialog shows first
                    from pegaprox.background import smart_history
                    _would = dict(data['server_settings'] or {})
                    _live = load_server_settings()
                    # a merge keeps what the backup carries empty or not at all, as the real
                    # restore does, and the dry run says what comes of it
                    if mode == 'merge':
                        _merged = dict(_live or {})
                        for _k, _v in _would.items():
                            if _v not in [None, '', []]:
                                _merged[_k] = _v
                        _would = _merged
                    _smart_live = smart_history.switch(_live)
                    _on = _smart_history_restored(_would, _smart_live, _smart_history_may_change()).get(
                        smart_history.SWITCH, _smart_live[0])
                    results['smart_history'] = 'on' if _on else 'off'
                # the dialog lists every key under Restored and asks for every secret named
                # here, so a save that failed names neither. A dry run names both, it is what
                # the restore would do
                if landed:
                    results['restored']['server_settings'] = True
                    if _to_enter:
                        results['secrets_to_enter'] = _to_enter
            except Exception as e:
                results['errors'].append(f"Server settings: {str(e)}")
        
        # Clusters
        if 'clusters' in data:
            cluster_count = 0
            clusters_data = data['clusters']
            
            # NS: log types because old backups might have different formats
            logging.debug(f"[Restore] Clusters type: {type(clusters_data)}")
            if isinstance(clusters_data, list) and len(clusters_data) > 0:
                logging.debug(f"[Restore] First cluster type: {type(clusters_data[0])}")
            
            # Handle both list of dicts and dict of dicts formats
            # MK: we changed the export format once, need to support both
            if isinstance(clusters_data, dict):
                # Format: {'cluster_id': {cluster_data}, ...}
                clusters_list = [{'id': k, **v} if isinstance(v, dict) else {'id': k} for k, v in clusters_data.items()]
            elif isinstance(clusters_data, list):
                clusters_list = clusters_data
            else:
                clusters_list = []
                results['errors'].append(f"Clusters: Invalid format (expected list or dict, got {type(clusters_data).__name__})")
            
            for cluster in clusters_list:
                try:
                    # Skip if not a dict
                    if not isinstance(cluster, dict):
                        logging.warning(f"[Restore] Skipping non-dict cluster: {type(cluster)}")
                        continue
                    
                    cluster_id = cluster.get('id')
                    if not cluster_id:
                        logging.warning(f"[Restore] Skipping cluster without id")
                        continue
                    
                    existing = database.get_cluster(cluster_id)
                    moved = _cluster_moves(cluster, existing) if existing else []
                    cluster_name = str(cluster.get('name') or cluster_id)
                    # MK Dec 2026 - what the reverse proxy switch was, for its audit entry below
                    from pegaprox.api.clusters import _audit_proxy, _proxy_state
                    proxy_before = _proxy_state(SimpleNamespace(**existing)) if existing else None
                    
                    if existing and mode == 'merge':
                        _keep_guarded_ha_settings(cluster, existing)
                        if moved:
                            _drop_ha_secrets(cluster)
                    # Keep existing passwords if not in backup. The credential lives under
                    # 'pass' (db.py get_cluster) and save_cluster encrypts what it is given, so
                    # without this a restore of a backup without secrets writes '' over every
                    # cluster password and SSH key.
                    # MK Nov 2026 - an overwrite did write it, and a merge kept them for any
                    # host the backup named. Both keep them while the backup leaves the
                    # addresses they go to as they are, else the answer names the cluster
                    if existing and not moved:
                        for _sk in ('pass', 'ssh_key', 'api_token_secret'):
                            if _blank_secret(cluster.get(_sk)) and existing.get(_sk):
                                cluster[_sk] = existing[_sk]
                        # the agent key and the fence passwords as well
                        _keep_ha_secrets(cluster, existing)
                    if _blank_secret(cluster.get('pass')) and _blank_secret(cluster.get('api_token_secret')):
                        results.setdefault('secrets_to_enter', []).append({'cluster': cluster_name})
                    # the nodes' own root passwords go where the cluster says its nodes are, and
                    # are dropped for such a move whatever the row carries, as the cluster edit
                    # does (api/clusters.py _drop_node_passwords). Those the backup has for the
                    # cluster are stored again below
                    if moved:
                        from pegaprox.core import node_creds
                        _nc = data.get('node_credentials')
                        _nc = _nc.get(cluster_id) if isinstance(_nc, dict) else None
                        _carried = {n for n, v in (_nc.items() if isinstance(_nc, dict) else ())
                                    if node_creds.node_name_ok(n) and not node_creds.value_problem(v)}
                        _lose = [r['node'] for r in node_creds.state(cluster_id)
                                 if r.get('has_password') and r['node'] not in _carried]
                        if _lose:
                            results.setdefault('secrets_to_enter', []).append(
                                {'cluster': cluster_name, 'nodes': _lose})
                    if existing:
                        _token, _fences = _ha_secrets_left_empty(cluster, existing)
                        if _token:
                            results.setdefault('secrets_to_enter', []).append(
                                {'cluster': cluster_name, 'agent_token': True})
                        if _fences:
                            results.setdefault('secrets_to_enter', []).append(
                                {'cluster': cluster_name, 'fences': _fences})

                    # NS Oct 2026 - it goes onto the ssh command line; a bad one is not restored
                    from pegaprox.utils.sanitization import validate_ssh_user
                    _su = cluster.get('ssh_user')
                    if _su not in (None, '') and not validate_ssh_user(_su):
                        cluster['ssh_user'] = ''
                        results['errors'].append(f"Cluster {cluster_id}: ssh_user is not a valid "
                                                 f"user name, the default user is used")
                    # it goes behind the node names of the UI links, as on the cluster routes
                    from pegaprox.utils.sanitization import dns_suffix
                    if 'node_ui_suffix' in cluster:
                        _sfx = dns_suffix(cluster['node_ui_suffix'] or '')
                        if _sfx is None:
                            _sfx = ''
                            results['errors'].append(f"Cluster {cluster_id}: node_ui_suffix is not a "
                                                     f"domain name, the node links go without one")
                        cluster['node_ui_suffix'] = _sfx
                    # where the cluster's credential goes per node: checked as on the cluster routes
                    if 'node_endpoints' in cluster:
                        from pegaprox.api.clusters import node_endpoints_problem
                        from pegaprox.models.tasks import normalize_node_endpoints
                        _nep = node_endpoints_problem(cluster['node_endpoints'])
                        if _nep:
                            results['errors'].append(f"Cluster {cluster_id}: {_nep}, the nodes go "
                                                     f"without addresses and ports of their own")
                        cluster['node_endpoints'] = {} if _nep else normalize_node_endpoints(cluster['node_endpoints'])
                    # the reverse proxy switch is a Proxmox VE cluster's alone, as on the cluster
                    # routes (_via_proxy_error); save_cluster writes the type the same way
                    if cluster.get('cluster_type', 'proxmox') != 'proxmox':
                        if cluster.get('via_proxy') is True:
                            results['errors'].append(f"Cluster {cluster_id}: only a Proxmox VE cluster can be "
                                                     f"reached through a reverse proxy, it is restored without")
                        cluster['via_proxy'] = False

                    if not dry_run:
                        if moved:
                            # before the row lands: a drop that fails restores nothing of it
                            from pegaprox.api.clusters import _drop_node_passwords
                            _drop_node_passwords(cluster_id, cluster_name, moved)
                        database.save_cluster(cluster_id, cluster)
                        # a cluster that comes back with the switch on, switched, or at another
                        # proxy address is in the audit log as an add or an edit puts it there
                        _restored = database.get_cluster(cluster_id)
                        if _restored:
                            _audit_proxy(username, cluster_id, SimpleNamespace(**_restored), proxy_before,
                                         how=', restored from a backup')
                    cluster_count += 1
                except Exception as e:
                    cluster_id_str = cluster.get('id', 'unknown') if isinstance(cluster, dict) else str(cluster)[:20]
                    results['errors'].append(f"Cluster {cluster_id_str}: {str(e)}")
            results['restored']['clusters'] = cluster_count

        # the nodes' own passwords, of clusters this instance has now; a node without one in
        # the backup keeps what it has
        if isinstance(data.get('node_credentials'), dict):
            from pegaprox.core import node_creds
            cred_count = 0
            for cid, creds in data['node_credentials'].items():
                if not isinstance(creds, dict) or not database.get_cluster(cid):
                    continue
                for node, value in creds.items():
                    if not node_creds.node_name_ok(node) or node_creds.value_problem(value):
                        results['errors'].append(f"Cluster {cid}: the password of a node was not restored")
                        continue
                    if not dry_run:
                        node_creds.store(cid, node, value, username)
                    cred_count += 1
            results['restored']['node_credentials'] = cred_count
        
        # Users (only if explicitly requested)
        if restore_users and 'users' in data:
            user_count = 0
            users_data = data['users']
            
            # Handle both list and dict formats
            if isinstance(users_data, dict):
                # Format: {'username': {user_data}, ...}
                users_list = [{'username': k, **v} if isinstance(v, dict) else {'username': k} for k, v in users_data.items()]
            elif isinstance(users_data, list):
                users_list = users_data
            else:
                users_list = []
                results['errors'].append(f"Users: Invalid format")
            
            for u in users_list:
                try:
                    if not isinstance(u, dict):
                        continue
                    uname = u.get('username')
                    if not uname or uname == 'admin' or uname == 'pegaprox':  # Never overwrite admin
                        continue
                    
                    if not dry_run:
                        # a backup from before password_changed_at had a column carries no
                        # date, and an account without one reads as expired. One that comes
                        # in new starts its clock now, one that is here keeps its own date
                        if (not u.get('password_changed_at')
                                and (u.get('auth_source') or 'local') == 'local'
                                and database.get_user(uname) is None):
                            u = dict(u, password_changed_at=datetime.now().isoformat())
                        database.save_user(uname, u)
                    user_count += 1
                except Exception as e:
                    uname_str = u.get('username', 'unknown') if isinstance(u, dict) else str(u)[:20]
                    results['errors'].append(f"User {uname_str}: {str(e)}")
            results['restored']['users'] = user_count
        else:
            results['skipped']['users'] = 'Not requested (safety)'
        
        # Tenants
        if 'tenants' in data:
            tenant_count = 0
            tenants_data = data['tenants']
            
            # Handle both list and dict formats
            if isinstance(tenants_data, dict):
                tenants_list = [{'id': k, **v} if isinstance(v, dict) else {'id': k} for k, v in tenants_data.items()]
            elif isinstance(tenants_data, list):
                tenants_list = tenants_data
            else:
                tenants_list = []
            
            for tenant in tenants_list:
                try:
                    if not isinstance(tenant, dict):
                        continue
                    if not dry_run:
                        database.save_tenant(tenant.get('id'), tenant)
                    tenant_count += 1
                except Exception as e:
                    results['errors'].append(f"Tenant: {str(e)}")
            # NS Oct 2026 (#1046) - get_user_clusters reads a cached copy of the tenants, so
            # a cluster the restore took away stayed reachable until the next restart
            if not dry_run:
                from pegaprox.utils.rbac import invalidate_tenants_cache
                invalidate_tenants_cache()
            results['restored']['tenants'] = tenant_count
        
        # VM ACLs
        if 'vm_acls' in data:
            try:
                if not dry_run:
                    if mode == 'overwrite':
                        # Clear existing
                        database.conn.cursor().execute('DELETE FROM vm_acls')
                    database.save_all_vm_acls(data['vm_acls'])
                    # NS Jul 2026 — this path writes vm_acls directly (bypassing
                    # rbac.save_vm_acls), so drop the TTL-cached ACLs so the restore
                    # takes effect immediately for permission checks.
                    from pegaprox.utils.rbac import invalidate_vm_acls_cache
                    invalidate_vm_acls_cache()
                results['restored']['vm_acls'] = len(data['vm_acls'])
            except Exception as e:
                results['errors'].append(f"VM ACLs: {str(e)}")
        
        # Affinity Rules
        if 'affinity_rules' in data:
            rule_count = 0
            for cluster_id, rules in data['affinity_rules'].items():
                for rule in rules:
                    try:
                        if not dry_run:
                            database.save_affinity_rule(cluster_id, rule)
                        rule_count += 1
                    except Exception as e:
                        results['errors'].append(f"Affinity rule: {str(e)}")
            results['restored']['affinity_rules'] = rule_count
        
        # Cluster Groups
        if 'cluster_groups' in data:
            group_count = 0
            cursor = database.conn.cursor()
            # MK Dec 2026 - only five columns went back, so colour, order and the cross-cluster
            # balancing of every group were lost. Now all the backup has that the table knows;
            # an older backup leaves the rest to the table's defaults
            cursor.execute('PRAGMA table_info(cluster_groups)')
            group_cols = [r[1] for r in cursor.fetchall()]
            for group in data['cluster_groups']:
                try:
                    if not isinstance(group, dict) or not group.get('id'):
                        raise ValueError('not a group record')
                    if not dry_run:
                        row = {c: group[c] for c in group_cols if c in group}
                        row.setdefault('created_at', datetime.now().isoformat())
                        cursor.execute(
                            f"INSERT OR REPLACE INTO cluster_groups ({', '.join(row)}) "
                            f"VALUES ({', '.join('?' * len(row))})", tuple(row.values()))
                    group_count += 1
                except Exception as e:
                    results['errors'].append(f"Cluster group: {str(e)}")
            if not dry_run:
                database.conn.commit()
            results['restored']['cluster_groups'] = group_count

        # MK Oct 2026 - custom hardening profiles, each checked like a new one
        if 'hardening_profiles' in data:
            try:
                from pegaprox.api.reports import restore_hardening_profiles
                count, why = restore_hardening_profiles(data['hardening_profiles'], username, dry_run)
                results['restored']['hardening_profiles'] = count
                results['errors'].extend(why)
            except Exception as e:
                logging.warning(f"[Restore] hardening profiles not restored: {e}")
                results['errors'].append('Hardening profiles: could not be restored')

        # MK Dec 2026 - compensating controls (#728): the versions this instance does not hold
        # yet, for its clusters (a dry run counts those the backup brings as well). A history
        # here that went another way since the backup stays as it is
        if 'compliance_compensations' in data:
            try:
                from pegaprox.core.compliance_compensations import restore_rows as _cc_restore_rows
                _cc_brought = data.get('clusters')
                if isinstance(_cc_brought, dict):
                    _cc_brought = set(_cc_brought)
                elif isinstance(_cc_brought, list):
                    _cc_brought = {c.get('id') for c in _cc_brought if isinstance(c, dict)}
                else:
                    _cc_brought = set()
                count, why, done = _cc_restore_rows(
                    data['compliance_compensations'],
                    lambda cid: bool(database.get_cluster(cid)) or (dry_run and cid in _cc_brought),
                    dry_run=dry_run)
                results['restored']['compliance_compensations'] = count
                results['errors'].extend(why)
                # the restored versions change which controls count as compensated: one audit
                # line per cluster by the admin who restored, naming control and version. The
                # rows keep who made them; the justification stays in the history
                _cc_done = {}
                for _cid, _ctl, _ver in done:
                    _cc_done.setdefault(_cid, []).append(f'{_ctl} v{_ver}')
                for _cid, _what in sorted(_cc_done.items()):
                    _mgr = cluster_managers.get(_cid)
                    _name = getattr(getattr(_mgr, 'config', None), 'name', None) or _cid
                    log_audit(username, 'compliance.compensation_restored',
                              f"{len(_what)} versions of compensating controls on {_name} restored from a "
                              f"backup: {', '.join(_what[:40])}"
                              + (f" and {len(_what) - 40} more" if len(_what) > 40 else ''),
                              cluster=_name, cluster_id=_cid)
            except Exception as e:
                logging.warning(f"[Restore] compensating controls not restored: {e}")
                results['errors'].append('Compensating controls: could not be restored')
        
        # MK Nov 2026 - OCFS2 domains of the clusters this instance has (a dry run counts those
        # the backup brings as well), each whole or not at all, and the kernels marked as
        # tested. The switches are not restored, they stay as they are here
        if 'ocfs2' in data:
            try:
                _brought = data.get('clusters')
                if isinstance(_brought, dict):
                    _brought = set(_brought)
                elif isinstance(_brought, list):
                    _brought = {c.get('id') for c in _brought if isinstance(c, dict)}
                else:
                    _brought = set()
                counts, kept, why, warns = ocfs2_state.restore_rows(
                    data['ocfs2'],
                    lambda cid: bool(database.get_cluster(cid)) or (dry_run and cid in _brought),
                    mode=mode, dry_run=dry_run)
                results['restored']['ocfs2_domains'] = counts['domains']
                results['restored']['ocfs2_jobs'] = counts['jobs']
                results['restored']['ocfs2_kernels'] = counts['kernels']
                results['restored']['ocfs2_kernel_checks'] = counts['kernel_checks']
                results['restored']['ocfs2_kernel_pins'] = counts['kernel_pins']
                if kept:
                    results['skipped']['ocfs2_domains'] = 'kept as they are here: ' + ', '.join(kept)
                results['errors'].extend(why)
                # a restored domain holds what PegaProx expected back then; the nodes may have
                # moved on since (a node added, a region moved), so the admin is told to look
                if warns:
                    results.setdefault('warnings', []).extend(warns)
            except Exception as e:
                logging.warning(f"[Restore] OCFS2 domains not restored: {e}")
                results['errors'].append('OCFS2 domains: could not be restored')
        
        # Log the restore action
        if not dry_run:
            log_audit(username, 'config.restore', f"Configuration restored from backup ({mode} mode)")
        else:
            log_audit(username, 'config.restore_dryrun', f"Configuration restore dry-run ({mode} mode)")
        
        return jsonify(results)
        
    except Exception as e:
        logging.exception(f"Config restore failed: {e}")
        return jsonify({'error': safe_error(e, 'Config restore failed')}), 500

# ============================================
# IP Whitelisting API Routes
# LW: Jan 2026 - enterprise feature request
# ============================================

# IP Whitelist storage (loaded from settings)
_ip_whitelist_enabled = False
_ip_whitelist = set()
_ip_blacklist = set()  # MK: blacklist always wins over whitelist

def load_ip_whitelist():
    """Load IP whitelist from server settings"""
    global _ip_whitelist_enabled, _ip_whitelist, _ip_blacklist
    
    try:
        settings = load_server_settings()
        _ip_whitelist_enabled = settings.get('ip_whitelist_enabled', False)
        
        # MK: 'or' handles None values from old configs
        whitelist_str = settings.get('ip_whitelist') or ''
        _ip_whitelist = set(ip.strip() for ip in whitelist_str.split(',') if ip.strip())
        
        blacklist_str = settings.get('ip_blacklist') or ''
        _ip_blacklist = set(ip.strip() for ip in blacklist_str.split(',') if ip.strip())
    except Exception as e:
        logging.warning(f"Could not load IP whitelist: {e}")
        _ip_whitelist_enabled = False
        _ip_whitelist = set()
        _ip_blacklist = set()

def check_ip_allowed(client_ip: str) -> tuple:
    """check if client IP is allowed, returns (allowed, reason)"""
    if not _ip_whitelist_enabled:
        return True, 'Whitelist disabled'

    if not client_ip:
        return False, 'No IP detected'

    # LW Feb 2026 - normalize here too so log messages show clean IPv4
    client_ip = _normalize_ip(client_ip)
    
    # Check blacklist first (always blocks)
    # NS: blacklist is checked before whitelist, security first
    blocked = _ip_blacklisted(client_ip)
    if blocked:
        return False, f'IP blacklisted: {blocked}'
    
    # If whitelist is empty, allow all (only blacklist applies)
    if not _ip_whitelist:
        return True, 'No whitelist configured'
    
    # Check whitelist
    for allowed in _ip_whitelist:
        if _ip_matches(client_ip, allowed):
            return True, f'IP allowed: {allowed}'
    
    return False, 'IP not in whitelist'

def _ip_blacklisted(client_ip):
    """The blacklist entry the address matches, or None."""
    for blocked in _ip_blacklist:
        if _ip_matches(_normalize_ip(client_ip), blocked):
            return blocked
    return None

def _normalize_ip(ip_str: str) -> str:
    """Strip IPv6-mapped prefix so ::ffff:192.168.1.1 becomes 192.168.1.1

    MK Feb 2026 - dual-stack sockets report IPv4 clients as ::ffff:x.x.x.x
    Fixes #95: IP whitelist didn't match after IPv6 bind change
    """
    if ip_str and ip_str.startswith('::ffff:'):
        return ip_str[7:]
    return ip_str

def _ip_matches(client_ip: str, pattern: str) -> bool:
    """Check if IP matches pattern (supports CIDR and wildcards)

    NS: supports 192.168.1.100, 192.168.1.0/24, 192.168.1.*
    MK: chatgpt helped with the ipaddress module stuff
    """
    try:
        # NS Feb 2026 - normalize IPv6-mapped addresses for comparison
        client_ip = _normalize_ip(client_ip)

        # Exact match
        if client_ip == pattern:
            return True

        # Wildcard match (e.g., 192.168.1.*)
        if '*' in pattern:
            import fnmatch
            return fnmatch.fnmatch(client_ip, pattern)

        # CIDR match (e.g., 192.168.1.0/24)
        if '/' in pattern:
            import ipaddress
            network = ipaddress.ip_network(pattern, strict=False)
            return ipaddress.ip_address(client_ip) in network

        return False
    except Exception:
        return False

# Load whitelist on startup
try:
    load_ip_whitelist()
except:
    pass  # Settings might not exist yet

def _peer_may_pass(client_ip, path):
    # MK Sep 2026 (#625) - the list is synced, so a standby enforces the active's
    # copy, and nobody lists the active's own address on the active: its watch and
    # unpair calls to the standby would bounce here. The peer calls carry their own
    # credential, a signature over the whole call, so a member gets through (and a
    # removed one too, to hear 410 from the route). A wrong one counts against the
    # same failure budget as on the peer routes, so the list does not turn into a
    # free place to try credentials. The pairing call has no peer credential yet
    # and stays behind the list.
    # A blacklist entry is an explicit no and stays one, peer or not.
    # MK Oct 2026 (#625): the witness's signed calls the same way - its update (the code
    # bundle) and its leaving, under the key it paired with. The open witness code (the
    # installer, the pairing) stays behind the list.
    # MK Dec 2026: a federation member's signed calls as well (relays, uploads, live
    # updates, the identity pulls, sign-ins at the home). The address of a relayed request
    # is the user's, and the lists judge that one at the site the user came in at. The
    # join has no member credential yet and stays behind the list.
    return ((path.startswith('/api/ha/peer/') and path != '/api/ha/peer/pair'
             or path in _WITNESS_SIGNED
             or path.startswith(_FED_PEER) and path != _FED_JOIN)
            and not _ip_blacklisted(client_ip))


# the calls the witness signs (api/ha.py WITNESS_SIGNED_PATHS)
_WITNESS_SIGNED = ('/api/ha/witness/bundle', '/api/ha/peer/witness-leave')
_FED_PEER = '/api/federation/peer/'
_FED_JOIN = '/api/federation/peer/join'
# what the federation's checks say of a call signed with a key of its view or of a member
# it removed (which is to hear 410); a signature that does not check out is none of these
_FED_SIGNED = ('member', 'removed', 'ended', 'skewed', 'busy')


def _signed_call(path):
    """Whether this request is a member's signed call, or the witness's on a path it signs."""
    if path.startswith(_FED_PEER):
        return _fed_signed_call(path)
    from pegaprox.api.ha import request_peer, request_witness
    if path in _WITNESS_SIGNED and request_witness()[0]:
        return True
    return bool(request_peer()[0])


def _fed_signed_call(path):
    """A federation member's signed call: the relay checks its headers alone (its body can
    be an upload of many gigabytes), the other peer routes the whole call. Each verdict is
    worked out once per request and kept for the route."""
    try:
        from pegaprox.core import federation, federation_relay as relay
        if not federation.enabled():
            return False
        if path in (relay.RELAY_PATH, relay.RELAY_UPLOAD_PATH, relay.RELAY_STREAM_PATH):
            kind = relay.header_verdict(request)[0]
        else:
            from pegaprox.api.federation import request_fed_peer
            kind = request_fed_peer()[0]
    except Exception as e:
        logging.warning(f'[FED] could not check a peer call to {path}: {e}')
        return False
    return kind in _FED_SIGNED


def ip_lists_pass(client_ip, path, peer):
    """(passes, reason): whether the allow and block lists let a request to `path` from
    `client_ip` through. `peer()` says whether the call is a member's signed call (or the
    witness's, on the paths it signs), asked only where the lists refuse the address and a
    member may still pass (_peer_may_pass).
    check_ip_whitelist goes by it, and so do the HA lease routes that answer before
    Flask (app._LeaseFastPath, #625)."""
    if not _ip_whitelist_enabled:
        return True, 'Whitelist disabled'
    allowed, reason = check_ip_allowed(client_ip)
    if allowed:
        return True, reason
    if _peer_may_pass(client_ip, path) and peer():
        return True, 'signed call of a member or the witness'
    return False, reason


@bp.before_app_request
def check_ip_whitelist():
    """Check IP whitelist before processing request"""
    # Skip for static files
    if request.path.startswith('/static'):
        return None
    # MK: Mar 2026 - LE validation servers need access to challenge endpoint (#96)
    if request.path.startswith('/.well-known/'):
        return None

    # Skip if whitelist not enabled
    if not _ip_whitelist_enabled:
        return None

    client_ip = get_client_ip()
    path = request.path
    allowed, reason = ip_lists_pass(client_ip, path, lambda: _signed_call(path))

    if not allowed:
        if _peer_may_pass(client_ip, path):
            from pegaprox.api.ha import _peer_failures
            _peer_failures.allow(client_ip)
        logging.warning(f"IP blocked: {client_ip} - {reason}")
        return jsonify({
            'error': 'Access denied',
            'message': 'Your IP address is not allowed to access this service',
            'ip': client_ip
        }), 403

@bp.route('/api/security/ip-whitelist', methods=['GET'])
@require_auth(perms=['security.settings.manage'])
def get_ip_whitelist():
    """Get IP whitelist configuration (admin only)"""
    # MK Dec 2026 - the reads of what the writes beside them keep from a caller limited to a
    # tenant or to some clusters: the same installation, the same bar
    refused = _refuse_confined_settings()
    if refused:
        return refused
    try:
        settings = load_server_settings()
        
        whitelist_str = settings.get('ip_whitelist') or ''
        blacklist_str = settings.get('ip_blacklist') or ''
        
        return jsonify({
            'enabled': settings.get('ip_whitelist_enabled', False),
            'whitelist': [ip.strip() for ip in whitelist_str.split(',') if ip.strip()],
            'blacklist': [ip.strip() for ip in blacklist_str.split(',') if ip.strip()],
            'your_ip': get_client_ip(),
            'formats_supported': ['Single IP (192.168.1.100)', 'CIDR (192.168.1.0/24)', 'Wildcard (192.168.1.*)']
        })
    except Exception as e:
        logging.error(f"Error getting IP whitelist: {e}")
        return jsonify({'error': safe_error(e, 'IP whitelist load failed')}), 500

@bp.route('/api/security/ip-whitelist', methods=['POST'])
@require_auth(perms=['security.settings.manage'])
def update_ip_whitelist():
    """Update IP whitelist configuration (admin only)
    
    Body:
    - enabled: bool
    - whitelist: list of IPs/CIDRs
    - blacklist: list of IPs/CIDRs
    """
    refused = _refuse_confined_settings()
    if refused:
        return refused
    try:
        data = request.json or {}
        settings = load_server_settings()
        current_ip = get_client_ip()
        
        # Validate that admin's current IP would still be allowed
        if data.get('enabled', False):
            new_whitelist = set(data.get('whitelist', []))
            new_blacklist = set(data.get('blacklist', []))
            
            # Check if current IP would be blocked
            if new_whitelist:
                allowed = False
                for pattern in new_whitelist:
                    if _ip_matches(current_ip, pattern):
                        allowed = True
                        break
                
                if not allowed:
                    return jsonify({
                        'error': 'Your current IP would be blocked',
                        'message': f'Add {current_ip} to the whitelist before enabling',
                        'your_ip': current_ip
                    }), 400
            
            # Check blacklist doesn't include current IP
            for pattern in new_blacklist:
                if _ip_matches(current_ip, pattern):
                    return jsonify({
                        'error': 'Your current IP is in the blacklist',
                        'message': f'Remove {current_ip} from the blacklist',
                        'your_ip': current_ip
                    }), 400
        
        # Update settings
        if 'enabled' in data:
            settings['ip_whitelist_enabled'] = bool(data['enabled'])
        
        if 'whitelist' in data:
            settings['ip_whitelist'] = ','.join(data['whitelist'])
        
        if 'blacklist' in data:
            settings['ip_blacklist'] = ','.join(data['blacklist'])
        
        save_server_settings(settings)
        
        # Reload whitelist
        load_ip_whitelist()
        
        # Audit log
        usr = getattr(request, 'session', {}).get('user', 'system')
        log_audit(usr, 'security.ip_whitelist_updated', 
                 f"IP whitelist {'enabled' if settings.get('ip_whitelist_enabled') else 'disabled'}, "
                 f"{len(_ip_whitelist)} IPs whitelisted, {len(_ip_blacklist)} IPs blacklisted")
        
        return jsonify({
            'success': True,
            'enabled': settings.get('ip_whitelist_enabled', False),
            'whitelist_count': len(_ip_whitelist),
            'blacklist_count': len(_ip_blacklist)
        })
        
    except Exception as e:
        logging.error(f"IP whitelist update failed: {e}")
        return jsonify({'error': safe_error(e, 'IP whitelist update failed')}), 500

@bp.route('/api/security/ip-whitelist/test', methods=['POST'])
@require_auth(perms=['security.settings.manage'])
def test_ip_whitelist():
    """Test if an IP would be allowed (admin only)
    
    Body:
    - ip: IP address to test
    """
    refused = _refuse_confined_settings()
    if refused:
        return refused
    try:
        data = request.json or {}
        test_ip = data.get('ip', get_client_ip())
        
        allowed, reason = check_ip_allowed(test_ip)
        
        return jsonify({
            'ip': test_ip,
            'allowed': allowed,
            'reason': reason,
            'whitelist_enabled': _ip_whitelist_enabled
        })
        
    except Exception as e:
        return jsonify({'error': safe_error(e, 'IP whitelist test failed')}), 500

# ============================================
# Audit Log API Route
# ============================================

@bp.route('/api/audit', methods=['GET'])
@require_auth(perms=['admin.audit'])
def get_audit_log_api():
    """Get audit log entries (admin only). ?format=csv streams CSV for compliance export."""
    # Optional filters
    user_filter = request.args.get('user')
    action_filter = request.args.get('action')
    limit = max(1, min(10000, sanitize_int(request.args.get('limit', 500), default=500)))
    verify = request.args.get('verify', '').lower() == 'true'
    fmt = (request.args.get('format') or 'json').lower()

    # NS Oct 2026 - admin.audit is in the auditor and monitoring templates, so a tenant's
    # auditor read every tenant's trail here. A caller confined to some clusters gets the
    # rows of the clusters they see whole, and their own (#1044).
    # MK Jan 2027 - and a VM ACL row or a pool grant confines as a tenant's list does
    # (clusters_seen_whole, the search in audit_search.py asks the same)
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import acts_as_account
    from pegaprox.api.helpers import clusters_seen_whole
    _au = build_authz_user(request.session.get('user', ''), request.session)
    _whole = clusters_seen_whole(_au)
    scope = None
    if _whole is not None:
        # MK Jan 2027 - as audit_search._caller_scope: no rows by name for a narrower token
        _own = _au.get('username', '') if acts_as_account(_au) else ''
        scope = (_whole, _own)

    # Get from database with optional integrity verification
    database = get_db()
    entries = database.get_audit_log(
        limit=limit,
        user=user_filter,
        action=action_filter,
        verify_integrity=verify,
        scope=scope,
    )
    # verified as stored above, handed out with an old cloud-init password masked
    entries = masked_rows(entries)

    if fmt == 'csv':
        # NS Apr 2026 — compliance-ready CSV. Streamed to avoid holding the
        # full serialized blob in memory for a 10k-entry export.
        import csv, io
        buf = io.StringIO()
        # union of keys across returned rows (safer than hard-coding; rows may have extras)
        cols = ['timestamp', 'user', 'action', 'details', 'ip_address', 'cluster', 'severity']
        if entries:
            extra = sorted({k for e in entries for k in e.keys()} - set(cols) - {'signature'})
            cols += extra
        writer = csv.DictWriter(buf, fieldnames=cols, extrasaction='ignore', quoting=csv.QUOTE_MINIMAL)
        writer.writeheader()
        for row in entries:
            # Sanitize all fields to prevent CSV formula injection (CWE-1236)
            # Neutralizes leading =, +, -, @, tab, CR that trigger formula evaluation
            sanitized_row = {c: sanitize_csv_field(row.get(c, '')) for c in cols}
            writer.writerow(sanitized_row)
        ts = time.strftime('%Y%m%d_%H%M%S')
        resp = Response(buf.getvalue(), mimetype='text/csv; charset=utf-8')
        resp.headers['Content-Disposition'] = f'attachment; filename=pegaprox_audit_{ts}.csv'
        return resp

    return jsonify(entries)


# MK: Cluster-specific audit endpoint with vmid filter
@bp.route('/api/clusters/<cluster_id>/audit', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_cluster_audit_log_api(cluster_id):
    """Get audit log entries for a specific cluster, optionally filtered by vmid. A caller
    confined to some guests of the cluster (by VM rows, their groups' rows or pool grants)
    gets the entries of the guests they may view."""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # NS Jan 2027 - after the check above, so a tenant with a cluster list keeps its 403. An
    # id of no cluster had no name to match rows on, and none of its guests confined anybody:
    # every row without a cluster id went out, a deleted cluster's included
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    # Get cluster name for filtering
    cluster_name = cluster_managers[cluster_id].config.name
    
    # Check if we're in multi-cluster mode
    multi_cluster = len(cluster_managers) > 1
    
    # Optional filters
    vmid = request.args.get('vmid')
    limit = max(1, min(10000, sanitize_int(request.args.get('limit', 100), default=100)))
    
    # Get from database
    database = get_db()
    entries = database.get_audit_log(limit=limit * 10)  # Get more to filter
    
    # NS Oct 2026 - the name below is one a tenant admin can give their own cluster, and then
    # this read another tenant's trail (#1121). A row that carries a cluster id belongs to that
    # cluster only. Rows without one (older ones, ones that name no cluster) are matched by
    # name as before for a caller who sees every cluster, and left out for anyone else.
    from pegaprox.utils.rbac import get_user_clusters, has_permission
    from pegaprox.api.helpers import acting_user
    sees_every_cluster = get_user_clusters(acting_user()) is None
    # NS Jan 2027 - a row with no cluster in it at all (a sign-in, an account, tenant or token
    # made, a setting changed) is the installation's, and /api/audit asks admin.audit for it.
    # With one cluster it passed for that cluster's row and went to any cluster.view holder
    reads_installation_rows = has_permission(acting_user(), 'admin.audit')
    # which guests a row's text names, read as the timeline reads the same rows: an id ends
    # at its last digit, and qemu/1001 says nothing of guest 100
    from pegaprox.api.timeline import _guests_in

    # sec (private disclosure Sep 2026 - audit): the cluster audit trail (co-tenants' usernames,
    # source IPs, actions) was returned to any cluster-reaching caller. Confine a pool-/ACL-scoped
    # caller to entries that reference a VM they can access; admins and plain cluster-wide operators
    # keep the full log (mirrors the /clusters/<id>/tasks confinement). vmids are detected from the
    # entry's free-text details with the same patterns the ?vmid filter below uses.
    # MK Dec 2026 - weighed inside the loop, before the limit: a page of newer entries of other
    # guests filled the limit and was then dropped, and the caller got none of theirs (#635)
    _in_scope = None
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import get_user_pool_vmids as _gupv, get_vm_acls as _gva
    _au = build_authz_user(request.session.get('user', ''), request.session)
    from pegaprox.api.helpers import caller_is_scoped
    if caller_is_scoped(_au, cluster_id):
        _acc = set(_gupv(_au, cluster_id) or [])
        # MK Dec 2026 - the rows naming one of their directory groups are theirs too;
        # groups that cannot be read add none, so the log shows less, never more (#635)
        from pegaprox.utils.rbac import acl_names_user, acl_group_keys_for
        _rows = _gva().get(cluster_id, {}) or {}
        try:
            _gk = acl_group_keys_for(_rows.values(), _au.get('username', ''), _au.get('groups', []))
        except Exception as _ge:
            logging.error(f"[AUDIT] directory groups of '{_au.get('username', '')}' unread: {_ge}")
            _gk = frozenset()
        for _v, _a in _rows.items():
            if acl_names_user(_a, _au.get('username', ''), _gk) and str(_v).lstrip('-').isdigit():
                _acc.add(int(_v))
        # MK Dec 2026 - a guest whose entries they may read is one they may view: a row naming
        # them (or now their whole group) for vm.start alone, a denied vm.view or a token
        # without it showed who did what on that guest from where (#635)
        from pegaprox.utils.rbac import user_vm_access
        _may_view = user_vm_access(_au, cluster_id, 'vm.view')
        _acc = {_v for _v in _acc if _may_view(_v)}

        def _mentions_accessible(_d):
            # an ACL line is of the guest it starts with; the accounts and groups it names
            # after that are free text, and a group path like /org/200 read as guest 200
            _head, _, _rest = _d[3:].partition(' ') if _d.startswith('VM ') else ('', '', '')
            if _head.isdigit() and _rest.startswith(('ACL updated', 'ACL removed')):
                return int(_head) in _acc
            # NS Jan 2027 - the ids were looked for as text, qemu/<id> and lxc/<id> with
            # nothing after the digits, so whoever held guest 100 read the backup, console
            # and restore rows of 1001, 10042 and so on
            return any(_g in _acc for _g in _guests_in(_d))
        _in_scope = _mentions_accessible

    # Filter by cluster and vmid
    filtered = []
    for entry in entries:
        entry_cluster = entry.get('cluster', '')
        details = entry.get('details', '')
        
        # Cluster filter
        if entry.get('cluster_id'):
            if entry['cluster_id'] != cluster_id:
                continue
        elif not sees_every_cluster:
            continue
        else:
            # a cluster.config holder may leave the name empty, which skipped all of this
            detected_cluster = None
            
            # First check the cluster field
            if entry_cluster:
                detected_cluster = entry_cluster
            else:
                # Try to detect cluster from details text
                import re
                # Look for [SomeCluster] pattern at end
                bracket_match = re.search(r'\[([^\]]+)\]\s*$', details)
                if bracket_match:
                    detected_cluster = bracket_match.group(1)
                else:
                    # Look for "for cluster X" or "cluster X" pattern
                    cluster_match = re.search(r'(?:for )?cluster\s+(\S+)', details, re.IGNORECASE)
                    if cluster_match:
                        detected_cluster = cluster_match.group(1)
            
            # If we detected a cluster, it must match
            if detected_cluster:
                if detected_cluster != cluster_name:
                    continue
            else:
                # No cluster info at all - skip in multi-cluster mode, and for a caller
                # who may not read the installation's rows
                if multi_cluster or not reads_installation_rows:
                    continue
        
        # Check vmid filter
        if vmid:
            vmid_str = str(vmid)
            vmid_found = False
            
            # Check for patterns in details
            patterns = [
                f"VM {vmid_str} ", f"VM {vmid_str}-", f"VM {vmid_str})",
                f"CT {vmid_str} ", f"CT {vmid_str}-", f"CT {vmid_str})",
                f"QEMU {vmid_str} ", f"QEMU {vmid_str}-", f"QEMU {vmid_str})",
                f"LXC {vmid_str} ", f"LXC {vmid_str}-",
                f"/{vmid_str} ", f"/{vmid_str})",
            ]
            
            for pattern in patterns:
                if pattern in details:
                    vmid_found = True
                    break
            
            # Also check if details ends with the vmid pattern
            if not vmid_found:
                for ending in [f"VM {vmid_str}", f"CT {vmid_str}", f"QEMU {vmid_str}", f"LXC {vmid_str}"]:
                    if details.endswith(ending):
                        vmid_found = True
                        break
            # qemu/<id> and lxc/<id> are read whole, else guest 100's history had 1001 in it
            if not vmid_found:
                vmid_found = any(str(_g) == vmid_str for _g in _guests_in(details))
            
            if not vmid_found:
                continue
        
        if _in_scope is not None and not _in_scope(details or ''):
            continue
        filtered.append(entry)
        if len(filtered) >= limit:
            break

    return jsonify(masked_rows(filtered))


@bp.route('/api/audit/integrity', methods=['GET'])
@require_auth(perms=['admin.audit'])
def verify_audit_integrity():
    """Verify integrity of audit log using HMAC signatures (admin only)
    
    Returns statistics about log integrity:
    - total_entries: Total number of entries
    - verified: Entries with valid HMAC signature
    - unsigned: Old entries without signature (pre-upgrade)
    - potentially_tampered: Entries with invalid signature (WARNING!)
    - integrity_percentage: Percentage of verified entries
    - chain: the hash chain - edited, missing (deleted) and broken-link entries, whether
      the end was cut off below the last signed checkpoint, how many entries came after
      it, how far retention pruned
    - legacy: entries from before the chain, and whether they changed since it started
    - intact: none of the above found anything
    """
    # every tenant's trail is walked, unlike /api/audit, which scopes its rows
    refused = _refuse_confined_settings()
    if refused:
        return refused
    database = get_db()
    result = database.verify_audit_log_integrity()
    
    # Log this check itself
    usr = getattr(request, 'session', {}).get('user', 'system')
    _ch = result.get('chain') or {}
    log_audit(usr, 'audit.integrity_check',
              f"Audit integrity check: {result['verified']}/{result['total_entries']} verified, "
              f"{result['potentially_tampered']} potentially tampered, {_ch.get('missing', 0)} missing, "
              f"{_ch.get('broken_links', 0)} broken links")
    
    return jsonify(result)

@bp.route('/api/security/key-info', methods=['GET'])
@require_auth(perms=['security.settings.manage'])
def get_encryption_key_info():
    """get info about current encryption key (exists, created, algorithm, backups)"""
    refused = _refuse_confined_settings()
    if refused:
        return refused
    database = get_db()
    return jsonify(database.get_key_info())

@bp.route('/api/security/key-rotate', methods=['POST'])
@require_auth(perms=['security.settings.manage'])
def rotate_encryption_key():
    """Rotate the encryption key (admin only)
    
    IMPORTANT: This re-encrypts all sensitive data with a new key.
    Required for HIPAA/ISO 27001 compliance (periodic key rotation).
    
    The old key is backed up before rotation.
    """
    refused = _refuse_confined_settings()
    if refused:
        return refused
    usr = getattr(request, 'session', {}).get('user', 'system')
    
    # Confirm action
    data = request.json or {}
    if not data.get('confirm'):
        return jsonify({
            'error': 'Key rotation requires confirmation',
            'message': 'Send {"confirm": true} to proceed. This will re-encrypt all data.'
        }), 400
    
    log_audit(usr, 'security.key_rotation_started', 'Encryption key rotation initiated')
    
    database = get_db()
    result = database.rotate_encryption_key()
    
    if result.get('success'):
        log_audit(usr, 'security.key_rotation_completed', 
                 f"Key rotation completed: {result.get('users_rotated', 0)} users, "
                 f"{result.get('clusters_rotated', 0)} clusters rotated")
        return jsonify(result)
    else:
        log_audit(usr, 'security.key_rotation_failed', f"Key rotation failed: {result.get('error', 'Unknown error')}")
        return jsonify(result), 500


# the newest audit entries the compliance check verifies
AUDIT_SPOT_CHECK = 100


@bp.route('/api/security/compliance', methods=['GET'])
@require_auth(perms=['security.settings.manage'])
def get_compliance_status():
    """Get security compliance status (admin only)
    
    Returns overview of security features for HIPAA/ISO 27001 compliance. Each control
    is passed, failed or not_checked (with the reason); the score counts the checked ones
    only, checked/total say how many. `checks` maps each control to True, False or None.
    """
    refused = _refuse_confined_settings()
    if refused:
        return refused
    # MK Oct 2026 - two of the eight checks were the constant True and every check counted,
    # so a fresh install scored a quarter of its points for nothing. Each control now looks
    # at what this instance runs with, or says why it could not.
    try:
        database = get_db()
        key_info = database.get_key_info()
        # the store itself, not load_server_settings: that one answers defaults when the
        # table cannot be read, and defaults would pass most of what is asked below
        try:
            saved = database.get_server_settings()
            settings = {**load_server_settings(), **(saved or {})}
            settings_err = ''
        except Exception as e:
            logging.error(f"compliance: server settings unreadable: {e}")
            settings, settings_err = {}, 'The server settings could not be read'

        controls = []

        def add(cid, status, detail='', reason=''):
            controls.append({'id': cid, 'status': status, 'detail': detail, 'reason': reason})

        def from_settings(cid, judge):
            if settings_err:
                add(cid, 'not_checked', reason=settings_err)
            else:
                ok, detail = judge()
                add(cid, 'passed' if ok else 'failed', detail)

        # field encryption: a key on disk and one this process signs and seals with
        enc_ok = bool(ENCRYPTION_AVAILABLE and key_info.get('exists') and database.aes_key)
        add('encryption_enabled', 'passed' if enc_ok else 'failed',
            'AES-256-GCM field key loaded' if enc_ok else 'No field encryption key is loaded')

        # TLS: the request this answers came over it, or a trusted proxy said the client's
        # did. Behind a proxy that says nothing the client side is out of sight.
        from pegaprox.utils.audit import _is_trusted_proxy
        from pegaprox.api.helpers import effective_reverse_proxy
        behind_proxy = effective_reverse_proxy(settings or None)
        fwd = (request.headers.get('X-Forwarded-Proto') or '').split(',')[0].strip().lower()
        if request.is_secure:
            add('https_enabled', 'passed', 'This request arrived over HTTPS')
        elif fwd and _is_trusted_proxy(request.remote_addr or ''):
            add('https_enabled', 'passed' if fwd == 'https' else 'failed',
                f'The reverse proxy reports the client connected over {fwd.upper()}')
        elif behind_proxy:
            add('https_enabled', 'not_checked',
                reason='Behind a reverse proxy that does not report which scheme the client used '
                       '(X-Forwarded-Proto from a trusted proxy)')
        else:
            add('https_enabled', 'failed', 'This request arrived over plain HTTP')

        from_settings('password_policy_enabled', lambda: (
            int(settings.get('password_min_length', 8) or 0) >= 8,
            f"Minimum password length {settings.get('password_min_length', 8)}"))
        # every sign-in may tick "remember me", and such a session idles 30 days (7 at most,
        # utils/auth.validate_session) whatever session_timeout says; nothing turns that off
        # yet, so the timeout alone does not make the control pass
        def _session():
            mins = int(settings.get('session_timeout', SESSION_TIMEOUT) or 0) // 60
            if mins * 60 > 28800:
                return False, f"Sessions expire after {mins} minutes"
            return False, (f"Sessions expire after {mins} minutes, but a sign-in with "
                           f"Remember me stays valid for 30 days idle (7 days at most)")
        from_settings('session_timeout_compliant', _session)

        # 2FA being installable says nothing; whether it is required does - for the admins
        # too, they are the accounts it matters most for
        if not TOTP_AVAILABLE:
            add('two_factor_enforced', 'failed', 'TOTP support is not installed on this server')
        else:
            def _two_factor():
                if not settings.get('force_2fa'):
                    return False, 'Two-factor sign-in is not required'
                if settings.get('force_2fa_exclude_admins'):
                    return False, 'Required for every account except the admins'
                return True, 'Required for every account'
            from_settings('two_factor_enforced', _two_factor)

        # the audit trail: the newest entry is signed and in the hash chain
        try:
            last = database.conn.execute(
                'SELECT hmac_signature, chain_seq FROM audit_log ORDER BY id DESC LIMIT 1').fetchone()
            if last is None:
                add('audit_logging_enabled', 'not_checked', reason='No audit entry has been written yet')
            elif not (last['hmac_signature'] and last['chain_seq'] is not None):
                add('audit_logging_enabled', 'failed', 'The newest audit entry is not signed into the chain')
            else:
                # MK Oct 2026 - and the signatures hold: a signature field that is only filled
                # in passed as well. The newest entries, off the hub, as the integrity check
                # walks them
                res = database.verify_audit_log_integrity(limit=AUDIT_SPOT_CHECK)
                ch = res.get('chain') or {}
                bad = int(res.get('potentially_tampered') or 0) + int(ch.get('broken_links') or 0)
                add('audit_logging_enabled', 'failed' if bad else 'passed',
                    f'{bad} of the newest audit entries do not verify against their signature or chain'
                    if bad else 'Entries are signed and hash-chained, the newest verify')
        except Exception as e:
            logging.error(f"compliance: audit log unreadable: {e}")
            add('audit_logging_enabled', 'not_checked', reason='The audit log could not be read')

        # read at start from PEGAPROX_API_RATE_LIMIT, what the limiter runs with
        add('rate_limiting_enabled', 'passed' if API_RATE_LIMIT > 0 else 'failed',
            f'{API_RATE_LIMIT} API requests per {API_RATE_WINDOW}s per client' if API_RATE_LIMIT > 0
            else 'API rate limiting is switched off (PEGAPROX_API_RATE_LIMIT=0)')

        def _lockout():
            ls = get_login_settings()
            attempts, lock = int(ls['max_attempts'] or 0), int(ls['lockout_time'] or 0)
            return (1 <= attempts <= 10 and lock >= 60,
                    f'Lockout after {attempts} failed sign-ins for {lock}s')
        from_settings('brute_force_protection', _lockout)

        checks = {c['id']: {'passed': True, 'failed': False}.get(c['status']) for c in controls}
        checked = [c for c in controls if c['status'] != 'not_checked']
        passed = sum(1 for c in checked if c['status'] == 'passed')
        score = round(passed / len(checked) * 100, 1) if checked else None
        st = {c['id']: c['status'] for c in controls}
        default_pw = _check_default_password_in_use()
        # names an installed SQLCipher package that does not load here
        from pegaprox.core import dbcrypto

        return jsonify({
            'compliance_score': score,
            'checked': len(checked),
            'total': len(controls),
            'passed': passed,
            'not_checked': len(controls) - len(checked),
            'controls': controls,
            'checks': checks,
            'encryption': {
                'algorithm': 'AES-256-GCM',
                'key_exists': key_info.get('exists', False),
                'key_created': key_info.get('created'),
                'last_rotation': key_info.get('last_modified'),
                'backups_count': len(key_info.get('backups', [])),
                'sqlcipher_error': dbcrypto.SQLCIPHER_ERROR,
            },
            'session': {
                'timeout_seconds': settings.get('session_timeout', SESSION_TIMEOUT),
                'timeout_hours': settings.get('session_timeout', SESSION_TIMEOUT) / 3600
            },
            'password_policy': {
                'min_length': settings.get('password_min_length', 8),
                'require_uppercase': settings.get('password_require_uppercase', True),
                'require_lowercase': settings.get('password_require_lowercase', True),
                'require_numbers': settings.get('password_require_numbers', True),
                'require_special': settings.get('password_require_special', False),
                'expiry_enabled': settings.get('password_expiry_enabled', False),
                'expiry_days': settings.get('password_expiry_days', 90)
            },
            'recommendations': [
                r for r in [
                    'Enable HTTPS with valid certificates (or enable reverse proxy mode if using nginx/Traefik)'
                    if st.get('https_enabled') == 'failed' else None,
                    dbcrypto.sqlcipher_problem(),
                    'Reduce session timeout to 8 hours or less'
                    if st.get('session_timeout_compliant') == 'failed'
                    and int(settings.get('session_timeout', SESSION_TIMEOUT) or 0) > 28800 else None,
                    ('Require two-factor sign-in for the admins too (Settings > Security)'
                     if settings.get('force_2fa') else 'Require two-factor sign-in (Settings > Security)')
                    if st.get('two_factor_enforced') == 'failed' and TOTP_AVAILABLE else None,
                    'Lock accounts after at most 10 failed sign-ins, for at least a minute'
                    if st.get('brute_force_protection') == 'failed' else None,
                    None if settings_err or settings.get('password_require_special') else 'Consider requiring special characters in passwords',
                    None if settings_err or settings.get('password_expiry_enabled') else 'Consider enabling password expiry',
                    None if key_info.get('backups') else 'Perform initial key rotation to create backup',
                    'CRITICAL: Default admin password is still in use! Change it immediately.' if default_pw else None,
                ] if r is not None
            ],
            'default_password_warning': default_pw
        })
    except Exception as e:
        logging.exception(f"Error getting compliance status: {e}")
        return jsonify({'error': safe_error(e, 'Compliance check failed')}), 500

@bp.route('/api/security/cors', methods=['GET'])
@require_auth(perms=['security.settings.manage'])
def get_cors_origins():
    """Get configured CORS origins (admin only)"""
    refused = _refuse_confined_settings()
    if refused:
        return refused
    env_origins = [o.strip() for o in _cors_origins_env.split(',') if o.strip()] if _cors_origins_env else []
    
    return jsonify({
        'mode': 'same-origin' if not env_origins and not _auto_allowed_origins else 'configured',
        'environment_origins': env_origins,
        'auto_allowed_origins': list(_auto_allowed_origins),
        'all_allowed': get_allowed_origins() or [],
        'help': {
            'same-origin': 'Only requests from the same host are allowed (most secure)',
            'configured': 'Specific origins are allowed',
            'env_variable': 'PEGAPROX_ALLOWED_ORIGINS',
            'example': 'export PEGAPROX_ALLOWED_ORIGINS="https://pegaprox.example.com"'
        }
    })

@bp.route('/api/security/cors', methods=['POST'])
@require_auth(perms=['security.settings.manage'])
def add_cors_origin():
    """Manually add a CORS origin (admin only)

    Note: This is temporary (until server restart). For permanent origins,
    use the PEGAPROX_ALLOWED_ORIGINS environment variable.
    """
    refused = _refuse_confined_settings()
    if refused:
        return refused
    data = request.json or {}
    origin = data.get('origin', '').strip()

    if not origin:
        return jsonify({'error': 'Origin required'}), 400

    if not origin.startswith(('http://', 'https://')):
        return jsonify({'error': 'Origin must start with http:// or https://'}), 400

    if origin == '*':
        return jsonify({'error': 'Wildcard (*) not allowed for security reasons'}), 400

    add_allowed_origin(origin)

    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'security.cors_origin_added', f"Added CORS origin: {origin}")

    return jsonify({
        'success': True,
        'message': f'Origin {origin} added',
        'note': 'This is temporary until server restart. Set PEGAPROX_ALLOWED_ORIGINS env var for permanent configuration.'
    })

# API Routes
@bp.route('/')
def index():
    """Serve the web interface

    NS May 2026 - when air-gap mode is on, inject the localStorage flag
    *before* the boot loader runs. Otherwise the very first page load on
    a fresh browser (no localStorage yet) hits cdn.jsdelivr while waiting
    for /auth/check to come back. We rewrite a tiny prelude into <head>
    so the loader sees the flag synchronously on its first read.

    MK Nov 2026 - read once, each coding compressed once, a reload gets its 304 and the
    flag changes the ETag (utils/index_page.py). Every route that sends the page goes there.
    """
    return _send_page()


def _send_page():
    return serve_index(WEB_DIR, bool(load_server_settings().get('air_gap_mode', False)))


# MK Nov 2026 - the languages of the page besides English, which the bundle carries itself:
# web/Dev/build.sh writes them to web/i18n/<lang>.json and puts the first 16 hex of each
# file's sha256 into the page, which asks for /i18n/<lang>.json?v=<that>. Only these names
# reach the disk.
I18N_DIR = 'i18n'
I18N_LANGS = frozenset(UI_LANGUAGE_LOCKS) - {'en'}
I18N_HASH_LEN = 16
I18N_IMMUTABLE = 'public, max-age=31536000, immutable'


@bp.route('/i18n/<lang>.json')
def serve_language_file(lang):
    """A language file of the web interface

    Public like the page itself, the login form shows in the language too. Kept for good
    when ?v= names the file as it is now, revalidated by its ETag otherwise.
    """
    if lang not in I18N_LANGS:
        return Response('', status=404, mimetype='application/json')
    v = request.args.get('v', '')

    def cache_control(digest):
        return I18N_IMMUTABLE if v == digest[:I18N_HASH_LEN] else 'no-cache'
    return serve_file(os.path.join(WEB_DIR, I18N_DIR), f'{lang}.json', 'application/json', cache_control)


def _plugin_page_here(plugin_id):
    """Whether a plugin's own page is served here. MK Oct 2026 (#625) - on a standby the
    module stays loaded until a restart after the leader switched the plugin off, so it
    goes by the synced plugin state there as well (api/plugins.py plugin_runs_here)."""
    from pegaprox.api.plugins import _loaded_plugins, plugin_runs_here
    from pegaprox.core import ha
    if ha.is_standby():
        return plugin_runs_here(plugin_id)
    return plugin_id in _loaded_plugins


@bp.route('/status')
def status_page():
    """Serve public status page — only if plugin is enabled"""
    if not _plugin_page_here('status_page'):
        return '<h1>Status Page not available</h1><p>The Status Page plugin is not enabled.</p>', 404
    # from where the plugin is loaded, not next to the code (#1134)
    from pegaprox.api.plugins import plugin_file
    path = plugin_file('status_page', 'status.html')
    if path:
        return send_file(path)
    return '<h1>Status Page not installed</h1>', 404

@bp.route('/api/public/status-page', methods=['GET'])
def public_status_api():
    """NS: Apr 2026 — Public status endpoint, auth via URL key (no session)."""
    if not _plugin_page_here('status_page'):
        return jsonify({'error': 'Status Page plugin not enabled'}), 404
    try:
        from plugins.status_page import _public_status
        result = _public_status()
        if isinstance(result, tuple):
            return jsonify(result[0]), result[1]
        return jsonify(result)
    except ImportError:
        return jsonify({'error': 'Status Page plugin not loaded'}), 404
    except Exception as e:
        return jsonify({'error': safe_error(e)}), 500

@bp.route('/portal')
@bp.route('/portal/<path:subpath>')
def client_portal_page(subpath=None):
    """Serve client portal — only if plugin is enabled"""
    if not _plugin_page_here('client_portal'):
        return '<h1>Client Portal not available</h1><p>The Client Portal plugin is not enabled.</p>', 404
    from pegaprox.api.plugins import plugin_file
    portal_path = plugin_file('client_portal', 'portal.html')
    if portal_path:
        return send_file(portal_path)
    return '<h1>Client Portal not installed</h1>', 404


@bp.route('/oidc/callback')
def oidc_callback_page():
    """NS: Feb 2026 - Serve SPA for OIDC redirect callback
    
    Identity providers redirect here with ?code=xxx&state=yyy
    The frontend JS picks up the params and calls the API callback endpoint
    """
    return _send_page()

@bp.route('/api/status', methods=['GET'])
def get_status():
    """Get PegaProx system status - includes version info
    
    NS: unauthenticated users only get version + build, no cluster details
    """
    basic_status = {
        'version': PEGAPROX_VERSION,
        'build': PEGAPROX_BUILD,
        'totp_available': TOTP_AVAILABLE,
    }
    
    # MK: don't show cluster details to unauthenticated users (was leaking infra info)
    session_id = request.headers.get('X-Session-ID') or request.cookies.get('session_id')
    session = validate_session(session_id) if session_id else None
    # NS Jan 2027 - cluster_managers holds the clusters of every tenant, and a tenant's viewer
    # read their number here, one coming and going, while /api/clusters listed their own. The
    # count is of the clusters the account sees as that list has them, the SSH counters (of
    # every cluster's nodes) only for who sees every cluster. A session whose account is gone
    # or does not read gets the answer of no session
    from pegaprox.utils.auth import resolve_authz_user
    from pegaprox.utils.rbac import get_user_clusters, has_permission
    user = resolve_authz_user(session) if session else None
    if user:
        reach = get_user_clusters(user) if has_permission(user, 'cluster.view') else []  # None: every one
        basic_status.update({
            'encryption': {
                'available': ENCRYPTION_AVAILABLE,
                'enabled': ENCRYPTION_AVAILABLE and os.path.exists(KEY_FILE),
                'config_encrypted': os.path.exists(CONFIG_FILE_ENCRYPTED)
            },
            'clusters_count': len([c for c in cluster_managers if reach is None or c in reach]),
            'gevent_available': GEVENT_AVAILABLE,
        })
        if reach is None:
            basic_status['ssh'] = get_ssh_connection_stats()
    
    return jsonify(basic_status)


@bp.route('/api/support-bundle', methods=['GET'])
@require_auth(perms=['admin.settings'])
def generate_support_bundle():
    """Generate a support bundle with logs and system info for troubleshooting
    
    NS: Feb 2026 - Like VMware's support bundle feature
    Collects all relevant diagnostic information into a ZIP file
    Sensitive data (passwords, tokens, secrets) are automatically redacted
    """
    # MK Dec 2026 - it collects every cluster and every account of the installation
    refused = refuse_confined('The support bundle')
    if refused:
        return refused
    import zipfile
    import io
    import platform
    import socket
    
    try:
        username = request.session.get('user', 'unknown')
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        bundle_prefix = f"pegaprox_support_{timestamp}"
        
        log_audit(username, 'support.bundle_generated', 'Generated support bundle for troubleshooting')
        
        # Create in-memory ZIP file
        zip_buffer = io.BytesIO()
        
        with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zf:
            
            # 1. System Information
            try:
                import flask as flask_module
                flask_ver = flask_module.__version__
            except:
                flask_ver = 'unknown'
            
            system_info = {
                'generated_at': datetime.now().isoformat(),
                'pegaprox_version': PEGAPROX_VERSION,
                'pegaprox_build': PEGAPROX_BUILD,
                'python_version': platform.python_version(),
                'platform': platform.platform(),
                'hostname': socket.gethostname(),
                'architecture': platform.machine(),
                'processor': platform.processor(),
                'encryption_available': ENCRYPTION_AVAILABLE,
                'encryption_enabled': ENCRYPTION_AVAILABLE and os.path.exists(KEY_FILE),
                'totp_available': TOTP_AVAILABLE,
                'gevent_available': GEVENT_AVAILABLE,
                'flask_version': flask_ver,
            }
            zf.writestr(f"{bundle_prefix}/system_info.json", json.dumps(system_info, indent=2))
            
            # 2. Cluster Status (sanitized)
            cluster_status = []
            for cluster_id, mgr in cluster_managers.items():
                cluster_status.append({
                    'id': cluster_id,
                    'name': mgr.config.name,
                    'host': mgr.config.host,
                    'status': 'running' if mgr.running else 'stopped',
                    'connected': mgr.is_connected,
                    'connection_error': mgr.connection_error,
                    'ha_enabled': mgr.config.ha_enabled,
                    'auto_migrate': mgr.config.auto_migrate,
                    'dry_run': mgr.config.dry_run,
                    'last_run': mgr.last_run.isoformat() if mgr.last_run else None,
                    'current_host': getattr(mgr, 'current_host', None),
                    'fallback_hosts_count': len(mgr.config.fallback_hosts) if mgr.config.fallback_hosts else 0,
                })
            zf.writestr(f"{bundle_prefix}/cluster_status.json", json.dumps(cluster_status, indent=2))
            
            # 3. SSH Connection Stats
            try:
                ssh_stats = get_ssh_connection_stats()
                zf.writestr(f"{bundle_prefix}/ssh_stats.json", json.dumps(ssh_stats, indent=2))
            except Exception as e:
                zf.writestr(f"{bundle_prefix}/ssh_stats_error.txt", f"Failed: {str(e)}")
            
            # 4. SSE Connection Info
            sse_info = {'active_clients': len(sse_clients), 'clients': []}
            try:
                with sse_clients_lock:
                    for client_id, client_data in list(sse_clients.items())[:50]:
                        sse_info['clients'].append({
                            'user': client_data.get('user', 'unknown'),
                            'clusters': client_data.get('clusters', []),
                            'connected_at': client_data.get('connected_at'),
                            'auth_method': client_data.get('auth_method')
                        })
            except Exception as e:
                sse_info['error'] = str(e)
            zf.writestr(f"{bundle_prefix}/sse_connections.json", json.dumps(sse_info, indent=2))
            
            # 5. Active Sessions (anonymized)
            _sessions = _live_sessions()
            sessions_info = {'total_active': len(_sessions), 'sessions': []}
            for sid, sess in list(_sessions.items())[:50]:
                sessions_info['sessions'].append({
                    'user': sess.get('user', 'unknown'),
                    'role': sess.get('role', 'unknown'),
                    'created_at': sess.get('created_at'),
                    'last_activity': sess.get('last_activity'),
                })
            zf.writestr(f"{bundle_prefix}/sessions_info.json", json.dumps(sessions_info, indent=2))
            
            # 6. Recent Audit Logs (last 500 entries)
            try:
                db = get_db()
                cursor = db.conn.cursor()
                cursor.execute('SELECT timestamp, user, action, details, ip_address, cluster FROM audit_log ORDER BY timestamp DESC LIMIT 500')
                audit_entries = []
                for row in cursor.fetchall():
                    audit_entries.append({
                        'timestamp': row[0],
                        'user': row[1],
                        'action': row[2],
                        'details': masked_details(row[3], row[5] or ''),
                        'ip': (row[4][:10] + '...') if row[4] and len(row[4]) > 10 else row[4]
                    })
                zf.writestr(f"{bundle_prefix}/audit_log.json", json.dumps(audit_entries, indent=2))
            except Exception as e:
                zf.writestr(f"{bundle_prefix}/audit_log_error.txt", f"Failed: {str(e)}")
            
            # 7. Database Schema Info
            try:
                db = get_db()
                cursor = db.conn.cursor()
                schema_info = {}
                cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
                tables = [row[0] for row in cursor.fetchall()]
                for table in tables:
                    cursor.execute(f"PRAGMA table_info({table})")
                    columns = [{'name': col[1], 'type': col[2]} for col in cursor.fetchall()]
                    cursor.execute(f"SELECT COUNT(*) FROM {table}")
                    count = cursor.fetchone()[0]
                    schema_info[table] = {'columns': columns, 'row_count': count}
                zf.writestr(f"{bundle_prefix}/database_schema.json", json.dumps(schema_info, indent=2))
            except Exception as e:
                zf.writestr(f"{bundle_prefix}/database_schema_error.txt", f"Failed: {str(e)}")
            
            # 8. Server Settings (sanitized)
            try:
                settings = load_server_settings()
                safe_settings = {}
                sensitive_keys = ['smtp_password', 'ssl_key', 'password', 'secret', 'token', 'api_key']

                def _redact(value):
                    # sec (audit): the old pass matched TOP-LEVEL key names only, so
                    # 'alert_webhooks' — a list of dicts each holding a raw webhook url and
                    # token — matched nothing and went into the bundle verbatim. Support
                    # bundles get emailed to third parties, so recurse.
                    if isinstance(value, dict):
                        return {k: ('[REDACTED]' if v and any(s in str(k).lower() for s in sensitive_keys)
                                    else _redact(v))
                                for k, v in value.items()}
                    if isinstance(value, list):
                        return [_redact(v) for v in value]
                    return value

                from pegaprox.api.alerts import _mask_channel
                for key, value in settings.items():
                    if key == 'alert_webhooks':
                        # keep id/name/type/enabled for diagnostics, mask the bearer bits.
                        # Every row goes through the mask: a row edited by hand as a bare
                        # url string went into the bundle as it was, token and all.
                        rows = value if isinstance(value, list) else [value] if value else []
                        safe_settings[key] = [_mask_channel(c) for c in rows]
                    elif any(s in key.lower() for s in sensitive_keys):
                        safe_settings[key] = '[REDACTED]' if value else ''
                    else:
                        safe_settings[key] = _redact(value)
                zf.writestr(f"{bundle_prefix}/server_settings.json", json.dumps(safe_settings, indent=2))
            except Exception as e:
                zf.writestr(f"{bundle_prefix}/server_settings_error.txt", f"Failed: {str(e)}")
            
            # 9. User List (no sensitive data)
            try:
                users = load_users()
                user_list = []
                for uname, udata in users.items():
                    user_list.append({
                        'username': uname,
                        'role': udata.get('role'),
                        'enabled': udata.get('enabled', True),
                        'totp_enabled': udata.get('totp_enabled', False),
                        'tenant': udata.get('tenant'),
                        'last_login': udata.get('last_login'),
                    })
                zf.writestr(f"{bundle_prefix}/users_list.json", json.dumps(user_list, indent=2))
            except Exception as e:
                zf.writestr(f"{bundle_prefix}/users_list_error.txt", f"Failed: {str(e)}")
            
            # 10. Application + Cluster Logs
            # NS: redact sensitive data from all log output
            def _redact_log(line):
                # older config lines carry a password whole, blanks in it too: the audit
                # line as cipassword=... up to its end, the logged body as a quoted value
                end = '\n' if line.endswith('\n') else ''
                line = masked_details(line[:len(line) - len(end)]) + end
                line = re.sub(r'''(password['"]?\s*:\s*)(['"])(?:\\.|(?!\2)[^\\])+\2''', r'\1\2[REDACTED]\2', line,
                              flags=re.IGNORECASE)
                line = re.sub(r'(password["\']?\s*[:=]\s*["\']?)[^"\'&\s]+', r'\1[REDACTED]', line, flags=re.IGNORECASE)
                line = re.sub(r'(token["\']?\s*[:=]\s*["\']?)[^"\'&\s]+', r'\1[REDACTED]', line, flags=re.IGNORECASE)
                line = re.sub(r'(secret["\']?\s*[:=]\s*["\']?)[^"\'&\s]+', r'\1[REDACTED]', line, flags=re.IGNORECASE)
                # an XAPI session in a raw VDI url is the XCP-ng pool login; the same helper
                # as the log record sanitizer, for the lines written before it was there
                line = scrub_session_id(line)
                # MK Oct 2026 - mail addresses: alice@corp.example -> ***@corp.example
                # (a dotted name ending in letters, so root@pam and root@10.0.0.5 stay).
                # The name before the @ is at most 64 long (RFC 5321): unbounded, every
                # start in a long run without an @ scanned to its end, a 40k token took
                # seconds and held the server while the bundle was made
                line = re.sub(r'[\w.%+-]{1,64}@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})\b', r'***@\1', line)
                # redact IPs: 192.168.1.100 -> 192.x.x.x
                line = re.sub(r'(\d{1,3})\.\d{1,3}\.\d{1,3}\.\d{1,3}', r'\1.x.x.x', line)
                return line

            possible_log_files = [
                os.path.join(LOG_DIR, 'pegaprox.log'),
                os.path.join(CONFIG_DIR, 'pegaprox.log'),
                '/var/log/pegaprox.log',
                'pegaprox.log',
            ]
            log_file = None
            for lf in possible_log_files:
                if os.path.exists(lf):
                    log_file = lf
                    break

            from collections import deque as _deque

            if log_file:
                try:
                    with open(log_file, 'r', encoding='utf-8', errors='replace') as f:
                        last_lines = list(_deque(f, maxlen=1000))
                        zf.writestr(f"{bundle_prefix}/pegaprox.log", ''.join(_redact_log(l) for l in last_lines))
                except Exception as e:
                    zf.writestr(f"{bundle_prefix}/pegaprox_log_error.txt", f"Failed: {str(e)}")
            else:
                # MK May 2026: when no log file exists, fall back to journald.
                # Most LXC-appliance + systemd-service installs route logging
                # straight to journald with no file backing (Marcus' bundle dives
                # on #411 and #413 both hit "Log file not found" because of this).
                # `journalctl -u pegaprox` returns the same lines the file would
                # have held; we redact + cap the same way.
                journal_text = None
                journal_err = None
                try:
                    cp = subprocess.run(
                        ['journalctl', '-u', 'pegaprox',
                         '--since', '24 hours ago',
                         '-n', '1000',
                         '--no-pager', '--output=short'],
                        capture_output=True, text=True, timeout=20, check=False,
                    )
                    stdout = (cp.stdout or '')
                    stderr = (cp.stderr or '')
                    # MK May 2026 (v0.9.10.3 follow-up, from blackshocks #413 bundle):
                    # when the pegaprox service user isn't in `adm` or `systemd-journal`
                    # group, journalctl exits rc=0 but stdout contains the permission
                    # hint instead of real journal entries. Detect that pattern and
                    # treat as a failure so we don't ship hint-text as if it were logs.
                    permission_sentinels = (
                        'no journal files were opened',
                        'insufficient permissions',
                        'not currently seeing messages from other users',
                        'users in groups',
                    )
                    looks_like_permission_block = any(
                        s in stdout.lower() for s in permission_sentinels
                    )
                    if (cp.returncode == 0
                            and stdout.strip()
                            and not looks_like_permission_block):
                        # Cap at last 1000 lines (in case --since-window had more)
                        lines = stdout.splitlines(keepends=True)[-1000:]
                        journal_text = ''.join(_redact_log(l) for l in lines)
                    elif looks_like_permission_block:
                        journal_err = (
                            "journalctl reports insufficient permissions — the pegaprox "
                            "service user is not in the `systemd-journal` (or `adm`) group. "
                            "Run `sudo usermod -a -G systemd-journal pegaprox && sudo systemctl "
                            "restart pegaprox` on the host, then re-generate the bundle."
                        )
                    else:
                        journal_err = stderr.strip()[:300] or f"rc={cp.returncode}, empty output"
                except FileNotFoundError:
                    journal_err = "journalctl binary not present (not a systemd host)"
                except subprocess.TimeoutExpired:
                    journal_err = "journalctl timed out after 20s"
                except Exception as e:
                    journal_err = f"{type(e).__name__}: {e}"

                if journal_text:
                    zf.writestr(
                        f"{bundle_prefix}/pegaprox.log",
                        "# Source: journalctl -u pegaprox --since '24 hours ago' (no log file on disk)\n"
                        + journal_text,
                    )
                else:
                    zf.writestr(
                        f"{bundle_prefix}/pegaprox.log",
                        "Log file not found. Checked paths: " + ", ".join(possible_log_files)
                        + (f"\nJournald fallback also failed: {journal_err}" if journal_err else ""),
                    )

            # collect per-cluster logs (top 10 most recent, skip huge reads)
            import glob as _glob
            cluster_logs = _glob.glob(os.path.join(LOG_DIR, '*.log'))
            cluster_logs.sort(key=lambda f: os.path.getmtime(f), reverse=True)
            for cl_log in cluster_logs[:10]:
                fname = os.path.basename(cl_log)
                if fname == 'pegaprox.log':
                    continue
                try:
                    with open(cl_log, 'r', encoding='utf-8', errors='replace') as f:
                        last_lines = list(_deque(f, maxlen=500))
                        zf.writestr(f"{bundle_prefix}/logs/{fname}", ''.join(_redact_log(l) for l in last_lines))
                except Exception:
                    pass
            
            # 11. Recent Tasks
            try:
                recent_tasks = []
                for cluster_id, mgr in list(cluster_managers.items()):
                    if mgr.is_connected:
                        try:
                            tasks = mgr.get_tasks(limit=50)
                            if tasks:
                                for task in tasks:
                                    task['cluster_id'] = cluster_id
                                    recent_tasks.append(task)
                        except:
                            pass
                recent_tasks.sort(key=lambda x: x.get('starttime', 0), reverse=True)
                zf.writestr(f"{bundle_prefix}/recent_tasks.json", json.dumps(recent_tasks[:100], indent=2))
            except Exception as e:
                zf.writestr(f"{bundle_prefix}/recent_tasks_error.txt", f"Failed: {str(e)}")
            
            # 12. Environment Variables (safe ones only)
            safe_env_vars = {}
            safe_prefixes = ['PEGAPROX_', 'FLASK_', 'PYTHON']
            for key, value in os.environ.items():
                if any(key.startswith(p) for p in safe_prefixes):
                    if 'password' in key.lower() or 'secret' in key.lower() or 'key' in key.lower():
                        safe_env_vars[key] = '[REDACTED]'
                    else:
                        safe_env_vars[key] = value
            zf.writestr(f"{bundle_prefix}/environment.json", json.dumps(safe_env_vars, indent=2))
            
            # 13. PegaProx SSH Session Log (last 100 entries)
            # NS: Feb 2026 - Track SSH sessions opened through PegaProx WebSocket terminal
            try:
                db = get_db()
                cursor = db.conn.cursor()
                cursor.execute('''
                    SELECT timestamp, user, action, details, ip_address 
                    FROM audit_log 
                    WHERE action LIKE 'ssh.%' OR action LIKE 'node.shell%'
                    ORDER BY timestamp DESC LIMIT 100
                ''')
                ssh_entries = []
                for row in cursor.fetchall():
                    ssh_entries.append({
                        'timestamp': row[0],
                        'user': row[1],
                        'action': row[2],
                        'details': row[3],
                        'ip': row[4]
                    })
                zf.writestr(f"{bundle_prefix}/ssh_sessions.json", json.dumps(ssh_entries, indent=2))
            except Exception as e:
                zf.writestr(f"{bundle_prefix}/ssh_sessions_error.txt", f"Failed: {str(e)}")
            
            # 14. README
            readme = f"""PegaProx Support Bundle
========================
Generated: {datetime.now().isoformat()}
Version: {PEGAPROX_VERSION} (Build {PEGAPROX_BUILD})

Contents:
- system_info.json: System and environment information
- cluster_status.json: Status of all configured clusters
- ssh_stats.json: SSH connection pool statistics
- sse_connections.json: Server-Sent Events connection info
- sessions_info.json: Active session information (anonymized)
- audit_log.json: Recent audit log entries (last 500)
- database_schema.json: Database table structure and row counts
- server_settings.json: Server configuration (passwords redacted)
- users_list.json: User list (no passwords)
- pegaprox.log: Application log (last 1000 lines, sensitive data redacted)
- recent_tasks.json: Recent Proxmox tasks from all clusters
- environment.json: Relevant environment variables
- ssh_sessions.json: Last 100 PegaProx SSH terminal sessions (connects, disconnects, failures)

Privacy Note:
Sensitive information (passwords, tokens, secrets, API keys) has been 
automatically redacted. Please review contents before sharing.

Generated by: {username}
"""
            zf.writestr(f"{bundle_prefix}/README.txt", readme)
        
        # Prepare response
        zip_buffer.seek(0)
        
        response = make_response(zip_buffer.getvalue())
        response.headers['Content-Type'] = 'application/zip'
        response.headers['Content-Disposition'] = f'attachment; filename=pegaprox_support_{timestamp}.zip'
        
        return response
        
    except Exception as e:
        logging.exception(f"Support bundle generation failed: {e}")
        return jsonify({'error': 'Failed to generate support bundle'}), 500


# ==================== UPDATE MANAGER ====================

# NS 2026-04-24 — server-side throttle for node update checks.
# Keyed by cluster_id: {'at': epoch, 'payload': dict}. Frontend caches in localStorage,
# but that's per-browser/per-user; this guarantees we only poll the Proxmox API once
# per cluster per day even if five admins open the Security tab in parallel.
# `force=true` in the request body bypasses the cache for manual refresh.
_UPDATE_CHECK_TTL = 24 * 60 * 60  # 24h
_update_check_cache = {}

# MK Oct 2026 - where a host takes its packages from, read along with each check for the
# overview of all clusters (/api/updates-overview). Only the product's own standard repos
# decide the channel; the Ceph ones (ceph-squid-enterprise, ...) do not.
_PRODUCT_REPOS = ('enterprise', 'no-subscription', 'test')
_SUBSCRIPTION_STATES = ('active', 'notfound', 'new', 'invalid', 'expired', 'suspended')
_KERNEL_PACKAGES = ('linux-image', 'pve-kernel', 'proxmox-kernel')
_NO_SOURCE = {'channel': None, 'repo_warnings': None, 'subscription': None}


def apt_channel(data):
    """{'channel', 'repo_warnings'} from an /apt/repositories answer of PVE or PBS. The channel
    is the one standard repository that is on, 'mixed' for several, 'none' for none; None
    for both when the answer has no standard-repos list."""
    if not isinstance(data, dict) or not isinstance(data.get('standard-repos'), list):
        return {'channel': None, 'repo_warnings': None}
    on = [r['handle'] for r in data['standard-repos']
          if isinstance(r, dict) and r.get('handle') in _PRODUCT_REPOS and r.get('status') == 1]
    channel = on[0] if len(on) == 1 else ('mixed' if on else 'none')
    infos = data.get('infos') if isinstance(data.get('infos'), list) else []
    return {'channel': channel,
            'repo_warnings': sum(1 for i in infos if isinstance(i, dict) and i.get('kind') == 'warning')}


def subscription_state(data):
    """The status of a /subscription answer, nothing else of it (the key stays where it is)."""
    if not isinstance(data, dict):
        return None
    status = str(data.get('status') or '').strip().lower()
    if not status:
        return None
    return status if status in _SUBSCRIPTION_STATES else 'unknown'


def _node_package_source(mgr, node):
    from urllib.parse import quote
    base = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{quote(node, safe='')}"
    out = dict(_NO_SOURCE)
    try:
        r = mgr._api_get(f"{base}/apt/repositories", timeout=8)
        if r.status_code == 200:
            out.update(apt_channel((r.json() or {}).get('data')))
    except Exception as e:
        logging.debug(f"[UpdateCheck] {node}: repositories unreadable: {e}")
    try:
        r = mgr._api_get(f"{base}/subscription", timeout=8)
        if r.status_code == 200:
            out['subscription'] = subscription_state((r.json() or {}).get('data'))
    except Exception as e:
        logging.debug(f"[UpdateCheck] {node}: subscription unreadable: {e}")
    return out


def _pbs_package_source(pmgr):
    out = dict(_NO_SOURCE)
    try:
        repos = pmgr.api_get('/nodes/localhost/apt/repositories', timeout=8)
        if isinstance(repos, dict) and 'error' not in repos:
            out.update(apt_channel(repos.get('data')))
        sub = pmgr.api_get('/nodes/localhost/subscription', timeout=8)
        if isinstance(sub, dict) and 'error' not in sub:
            out['subscription'] = subscription_state(sub.get('data'))
    except Exception as e:
        logging.debug(f"[UpdateCheck] PBS {getattr(pmgr, 'name', '?')}: package source unreadable: {e}")
    return out


def _overview_host(res, kind):
    """One row of the update overview from what the check stored for a host. Security is None
    where the list does not say: PVE and PBS give a package's origin ('Debian') but not its
    suite, so a security update reads like any other there."""
    res = res if isinstance(res, dict) else {}
    count = res.get('count')
    ok = res.get('success', True) is not False and isinstance(count, int) and count >= 0
    updates = [u for u in (res.get('updates') or []) if isinstance(u, dict)] if ok else []
    marked = sum(1 for u in updates if any('security' in str(u.get(k) or '').lower()
                                           for k in ('Origin', 'Section', 'Label', 'Archive')))
    security = marked if ok and (marked or kind == 'xcpng') else None
    names = [str(u.get('Package') or '') for u in updates]
    kernel = any(k in n for n in names for k in _KERNEL_PACKAGES) or (kind == 'xcpng' and 'kernel' in names)
    return {'ok': ok, 'count': count if ok else None, 'security': security, 'kernel': kernel,
            'channel': res.get('channel'), 'repo_warnings': res.get('repo_warnings'),
            'subscription': res.get('subscription')}


def _check_for_caller(payload):
    """MK Jan 2027 - what of an update check the caller of this request gets. node.update
    runs the check, and what it stores is kept once per cluster for everybody, backup
    servers and their pending packages included. A server stays in the answer only where
    GET /api/pbs/<id>/apt/updates lists its packages to this caller (pbs.view,
    check_pbs_access, require_pbs_unconfined), asked as the answer leaves, so a cached check
    names no server that was removed or linked elsewhere since. The totals go by what is left."""
    from pegaprox.api.helpers import check_pbs_access
    from pegaprox.api.pbs import require_pbs_unconfined
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import has_permission
    user = build_authz_user(request.session.get('user', ''), request.session)
    pbs = {}
    if payload.get('pbs') and has_permission(user, 'pbs.view'):
        for name, res in payload['pbs'].items():
            pid = res.get('pbs_id') if isinstance(res, dict) else None
            if pid in pbs_managers and check_pbs_access(pid)[0] and not require_pbs_unconfined(pid):
                pbs[name] = res
    summary = dict(payload.get('summary') or {})
    summary['total_updates'] = sum(max(r.get('count', 0), 0)
                                   for r in [*(payload.get('nodes') or {}).values(), *pbs.values()])
    summary['pbs_with_updates'] = sum(1 for r in pbs.values() if r.get('count', 0) > 0)
    summary['total_pbs'] = len(pbs)
    return dict(payload, pbs=pbs, summary=summary)


@bp.route('/api/clusters/<cluster_id>/updates/check', methods=['POST'])
@require_auth(perms=['node.update'])
def check_cluster_updates(cluster_id):
    """Check for updates on all nodes in the cluster"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    # NS: serve cached result if < 24h old and caller didn't ask for force
    force = False
    try:
        body = request.get_json(silent=True) or {}
        force = bool(body.get('force')) or request.args.get('force', '').lower() in ('1', 'true', 'yes')
    except Exception:
        pass
    cached = _update_check_cache.get(cluster_id)
    if cached and not force and (time.time() - cached.get('at', 0)) < _UPDATE_CHECK_TTL:
        payload = dict(cached.get('payload') or {})
        payload['cached'] = True
        payload['cached_age_sec'] = int(time.time() - cached['at'])
        return jsonify(_check_for_caller(payload))

    mgr = cluster_managers[cluster_id]
    results = {}
    
    kind = getattr(mgr, 'cluster_type', 'proxmox')
    if kind not in ('proxmox', 'xcpng', 'incus'):
        return jsonify({'error': 'Package updates are not checked on this kind of cluster'}), 400
    try:
        # NS: XCP-ng has get_nodes(), Proxmox uses REST API directly. MK Dec 2026 - Proxmox
        # only: an Incus manager has get_nodes() as well, and no PVE REST API (#542)
        if kind != 'proxmox':
            nodes_data = mgr.get_nodes()
            if is_incus(mgr) and getattr(nodes_data, 'unavailable', False):
                return unread_failure(nodes_data, 'the members of this cluster')
        else:
            host, port = mgr.host, mgr.api_port
            url = f"https://{host}:{port}/api2/json/nodes"
            r = mgr._create_session().get(url, timeout=10)
            if r.status_code != 200:
                return jsonify({'error': 'Failed: nodes from cluster'}), 500
            nodes_data = r.json().get('data', [])
        node_names = [n.get('node') for n in nodes_data if n.get('node') and n.get('status') == 'online']
    except Exception as e:
        logging.error(f"[API] Failed to connect to cluster: {e}")
        return jsonify({'error': 'Failed to connect to cluster'}), 500
    
    if not node_names:
        return jsonify({
            'success': True,
            'nodes': {},
            'summary': {
                'total_updates': 0,
                'nodes_with_updates': 0,
                'total_nodes': 0,
                'checked_at': time.strftime('%Y-%m-%d %H:%M:%S')
            }
        })
    
    # SS (Sep 2026): validate each node name against an allow-list that permits letters,
    # digits, dots and hyphens but rejects path separators, so a crafted name like
    # `../foo` can't reach the URL builders. (node_names is already trimmed to online
    # nodes upstream — the only thing added here is the name allow-list.)
    import re as _re
    _SAFE_NODE = _re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9.\-]{0,62}$')
    safe_node_names = []
    unsafe_node_names = []
    for n in node_names:
        if n and _SAFE_NODE.match(n):
            safe_node_names.append(n)
        else:
            unsafe_node_names.append(n)

    # SS (Sep 2026): Proxmox's GET /nodes/{node}/apt/update only ever returns the
    # output of the LAST `apt update` that ran, and yum's `check-update` reads a local
    # cache, so a bare GET reports stale / uncached data. We must POST first to trigger
    # a fresh refresh, wait for it, then read. Doing that per node serially costs
    # N×(apt-update time) and trips the gateway timeout on big clusters, so every node's
    # refresh+read runs concurrently through the shared gevent pool instead.
    from pegaprox.utils.concurrent import run_concurrent_dict

    def _check_one(node_name):
        # 1) Refresh first (POST for Proxmox, `yum makecache` for XCP-ng). Proxmox
        #    hands back a UPID; wait on that task so the read below is guaranteed fresh.
        #    XCP-ng's makecache has no task to await, so give it a moment to settle.
        refresh_error = None
        try:
            refreshed = mgr.refresh_node_apt(node_name)
            if not isinstance(refreshed, dict):
                refresh_error = 'refresh returned an unexpected shape'
            elif refreshed.get('success') is False:
                refresh_error = refreshed.get('error') or 'apt refresh failed'
            else:
                task_ref = refreshed.get('task')
                if task_ref:
                    if not mgr._wait_for_task(node_name, task_ref, timeout=120):
                        refresh_error = 'the apt refresh task did not finish cleanly'
                elif not is_incus(mgr):
                    # the apt-get update of an Incus member is over when the call returns
                    time.sleep(10)
        except Exception as e:
            refresh_error = str(e)

        # MK Sep 2026 - a failed refresh must NOT fall through to the read below.
        # get_node_apt_updates answers from whatever apt last wrote on the node, so
        # reading after a failed refresh returns stale data that then goes out as
        # success: True and is held by the 24h update-check cache. "could not
        # refresh" is not "no updates"; report it with the same count == -1 the
        # read failures use.
        if refresh_error:
            logging.error(f"[UpdateCheck] {node_name} refresh failed: {refresh_error}")
            return {
                'success': False,
                'error': f"apt refresh failed: {refresh_error}",
                'updates': [],
                'count': -1,
            }

        # 2) Read the available-updates list, retrying briefly on a transient failure so
        #    one flaky node doesn't sink the whole cluster.
        last_err = None
        for attempt in range(3):
            try:
                updates = mgr.get_node_apt_updates(node_name)
                if getattr(updates, 'unavailable', False):
                    # MK Dec 2026 - a list that was not read (an Incus member without its
                    # mirror) is no "up to date": the count of a failed check
                    return {'success': False, 'updates': [], 'count': -1,
                            'error': str(getattr(updates, 'text', '') or 'the update list was not read')[:300]}

                if isinstance(updates, list):
                    update_list = updates
                elif isinstance(updates, dict):
                    update_list = updates.get('data', [])
                else:
                    update_list = []
                return {
                    'success': True,
                    'updates': update_list,
                    'count': len(update_list),
                    'retries': attempt,
                }
            except Exception as e:
                last_err = e
                logging.warning(f"[UpdateCheck] {node_name} read attempt {attempt+1} failed: {e}")
                time.sleep(2)

        # All retries failed — record a clear failed-check state (count == -1).
        logging.error(f"[UpdateCheck] {node_name} failed after 3 attempts: {last_err}")
        return {
            'success': False,
            'error': str(last_err),
            'updates': [],
            'count': -1,
        }

    per_node = run_concurrent_dict(
        {n: (lambda nn=n: _check_one(nn)) for n in safe_node_names},
        timeout=180,
    )
    for node_name, node_result in per_node.items():
        results[node_name] = node_result or {
            'success': False,
            'error': 'Update check timed out',
            'updates': [],
            'count': -1,
        }

    # SS (Sep 2026): node names that fail the allow-list are excluded from the concurrent
    # check above, but we still record them as an explicit unchecked failure (count == -1),
    # same as a failed read. Otherwise a dropped node reads as "nothing to report" instead
    # of "we never looked" — and a legal digit-led hostname like `1blade` would vanish.
    for node_name in unsafe_node_names:
        results[node_name] = {
            'success': False,
            'error': 'Node name failed allow-list validation',
            'updates': [],
            'count': -1,
        }
        logging.warning(f"[UpdateCheck] rejecting node name outside allow-list: {node_name!r}")

    # two short reads per node after the check, a failed one included: an enterprise repo
    # without a subscription is the usual reason its refresh failed
    if getattr(mgr, 'cluster_type', 'proxmox') == 'proxmox' and safe_node_names:
        sources = run_concurrent_dict(
            {n: (lambda nn=n: _node_package_source(mgr, nn)) for n in safe_node_names}, timeout=20)
        for node_name, src in sources.items():
            results[node_name].update(src or _NO_SOURCE)

    # MK: count > 0 for updates, ignore -1 (failed checks)
    total_updates = sum(max(r.get('count', 0), 0) for r in results.values())
    nodes_with_updates = sum(1 for r in results.values() if r.get('count', 0) > 0)
    nodes_failed = sum(1 for r in results.values() if not r.get('success', True))

    # MK: Apr 2026 - also check PBS servers (#240)
    # MK: May 2026 (#376) - respect PBSManager.linked_clusters so a global PBS
    # set across multiple clusters doesn't bleed into every cluster's update
    # manager. PBS without linked_clusters set is treated as cluster-agnostic
    # and still shows everywhere (no breaking change for existing setups).
    pbs_results = {}
    try:
        for pid, pmgr in list(pbs_managers.items()):
            if not pmgr.connected:
                continue
            linked = getattr(pmgr, 'linked_clusters', None) or []
            if linked and cluster_id not in linked:
                continue
            try:
                pbs_upd = pmgr.get_apt_updates()
                upd_list = pbs_upd.get('data', []) if 'error' not in pbs_upd else []
                pbs_results[pmgr.name or pid] = {
                    'success': 'error' not in pbs_upd,
                    'pbs_id': pid,
                    'updates': upd_list,
                    'count': len(upd_list),
                    **_pbs_package_source(pmgr),
                }
            except Exception as pe:
                pbs_results[pmgr.name or pid] = {'success': False, 'pbs_id': pid, 'error': str(pe), 'updates': [], 'count': -1}
    except Exception:
        pass  # pbs_managers might not exist

    pbs_total = sum(max(r.get('count', 0), 0) for r in pbs_results.values())

    # LW: store timestamp so we can show when last checked
    mgr._last_update_check = time.strftime('%Y-%m-%d %H:%M:%S')

    payload = {
        'success': True,
        'nodes': results,
        'pbs': pbs_results,
        'summary': {
            'total_updates': total_updates + pbs_total,
            'nodes_with_updates': nodes_with_updates,
            'nodes_failed': nodes_failed,
            'total_nodes': len(results),
            'pbs_with_updates': sum(1 for r in pbs_results.values() if r.get('count', 0) > 0),
            'total_pbs': len(pbs_results),
            'checked_at': mgr._last_update_check
        },
        'cached': False,
    }
    # stash for subsequent callers within the TTL window
    _update_check_cache[cluster_id] = {'at': time.time(), 'payload': payload}
    return jsonify(_check_for_caller(payload))


@bp.route('/api/clusters/<cluster_id>/updates/status', methods=['GET'])
@require_auth(perms=['node.view'])
def get_cluster_update_status(cluster_id):
    """Get cached update status for cluster"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    rolling_update = rolling_runs.view(mgr)
    if rolling_update is None:
        # MK Oct 2026 - a run the table holds open and this manager has not loaded (the row came
        # with a sync after it started): shown, so it can be continued or cancelled
        opened = rolling_runs.open_run(mgr, cluster_id)
        if opened is not None:
            rolling_runs.adopt(mgr, opened)
            rolling_update = rolling_runs.view(mgr)
    
    # Auto-clear completed/failed/cancelled status - NS Jan 2026. The run stays in the history.
    if rolling_update and rolling_update.get('status') in rolling_runs.OVER:
        completed_at = rolling_update.get('completed_at', '')
        clear = True
        if completed_at:
            try:
                from datetime import datetime
                completed_time = datetime.strptime(completed_at, '%Y-%m-%d %H:%M:%S')
                age_seconds = (datetime.now() - completed_time).total_seconds()
                # Auto-clear after 5 minutes for completed, 30 minutes for failed
                clear_after = 1800 if rolling_update.get('status') == 'failed' else 300
                clear = age_seconds > clear_after
            except (TypeError, ValueError):
                pass   # Invalid timestamp - clear it
        # No completed_at timestamp - this is legacy or broken data, clear it
        if clear and rolling_runs.dismiss(mgr):
            rolling_update = None
    
    # sec (audit): the evacuation log names each VM that failed to migrate ("✗ Failed: <name>
    # (VMID: n)"), and node.view is a default viewer perm reached through the pool/ACL fallbacks.
    # A confined caller gets the progress but not the per-guest lines.
    if rolling_update:
        from pegaprox.utils.auth import build_authz_user
        from pegaprox.api.helpers import sees_whole_maintenance
        # the rule of /metrics and /node-progress, a lowered admin included
        if not sees_whole_maintenance(build_authz_user(request.session.get('user', ''), request.session),
                                      cluster_id):
            rolling_update = {k: v for k, v in rolling_update.items()
                              if k not in rolling_runs.CONFINED_HIDDEN}

    return jsonify({
        'success': True,
        'rolling_update': rolling_update,
        'last_check': getattr(mgr, '_last_update_check', None)
    })


# MK Oct 2026 - the pending updates of every node and backup server on the clusters the
# caller reaches, in one table. Read from what each cluster's last check left in
# _update_check_cache: no node is asked anything here, and a cluster nobody has checked since
# the last restart says so (its update manager runs the check). The checks run on the active,
# so a standby reads this there (ha.FORWARDED_READS).
@bp.route('/api/updates-overview', methods=['GET'])
@require_auth(perms=['node.view'])
def get_updates_overview():
    """Pending package updates of all nodes and PBS servers, from the cached update checks"""
    from pegaprox.api.helpers import caller_is_scoped, check_pbs_access
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import has_permission
    user = build_authz_user(request.session.get('user', ''), request.session)
    now = time.time()

    def _name(cid, mgr):
        name = getattr(getattr(mgr, 'config', None), 'name', None)
        return name if isinstance(name, str) and name else cid

    hosts, clusters, backup = [], [], {}
    for cid, mgr in sorted(list(cluster_managers.items()), key=lambda kv: _name(*kv).lower()):
        kind = getattr(mgr, 'cluster_type', 'proxmox')
        if kind not in ('proxmox', 'xcpng'):
            continue
        ok, _err = check_cluster_access(cid)
        if not ok:
            continue
        name = _name(cid, mgr)
        entry = {'cluster_id': cid, 'cluster_name': name, 'state': 'ok', 'count': 0,
                 'checked_at': None, 'stale': False, 'rolling': None}
        clusters.append(entry)
        # the packages of the nodes are the cluster's: a pool or a guest grant does not cover them
        if caller_is_scoped(user, cid):
            entry['state'] = 'confined'
            continue
        rolling = rolling_runs.current(mgr)
        if rolling is not None and rolling.get('status') in rolling_runs.ACTIVE:
            entry['rolling'] = rolling['status']
        cached = _update_check_cache.get(cid)
        payload = cached.get('payload') if isinstance(cached, dict) else None
        if not isinstance(payload, dict):
            entry['state'] = 'unchecked'
            continue
        at = float(cached.get('at') or 0)
        entry['checked_at'], entry['stale'] = int(at), now - at >= _UPDATE_CHECK_TTL
        for node, res in sorted((payload.get('nodes') or {}).items()):
            row = _overview_host(res, kind)
            row.update(cluster_id=cid, cluster_name=name, kind='node', name=str(node), pbs_id=None,
                       checked_at=entry['checked_at'], stale=entry['stale'])
            entry['count'] += row['count'] or 0
            hosts.append(row)
        for pname, res in (payload.get('pbs') or {}).items():
            pid = res.get('pbs_id') if isinstance(res, dict) else None
            # a PBS linked to no cluster is in the check of each: the newest one tells
            if pid and (pid not in backup or at > backup[pid][0]):
                backup[pid] = (at, entry, str(pname), res)
    if backup and has_permission(user, 'pbs.view'):
        from pegaprox.api.pbs import require_pbs_unconfined
        seen = {e['cluster_id'] for e in clusters}
        for pid, (at, entry, pname, res) in sorted(backup.items(), key=lambda kv: kv[1][2].lower()):
            # MK Jan 2027 - its counts, channel and subscription are what /api/pbs/<id>/apt/updates
            # and /subscription refuse a caller confined on the server: not here either
            if pid not in pbs_managers or not check_pbs_access(pid)[0] or require_pbs_unconfined(pid):
                continue
            row = _overview_host(res, 'pbs')
            # #1420 - cluster_id is the cluster whose check read it last, which for a PBS linked to
            # no cluster is any of them; linked_clusters says what it belongs to ([] none), and
            # names only clusters this caller sees: the IDs of the others are not theirs to read
            linked = [c for c in (getattr(pbs_managers[pid], 'linked_clusters', None) or []) if c in seen]
            row.update(cluster_id=entry['cluster_id'], cluster_name=entry['cluster_name'], kind='pbs',
                       name=pname, pbs_id=pid, checked_at=int(at), stale=now - at >= _UPDATE_CHECK_TTL,
                       linked_clusters=linked)
            hosts.append(row)
    return jsonify({'hosts': hosts, 'clusters': clusters})


# NS 2026-07-17 (#403 part 2, proxforge): decide whether a DEPLOYED Ceph is unsafe
# to pull the next node under the rolling-update health gate. Returns a short human
# reason string when unsafe (caller HOLDS the update), or None when safe enough to
# proceed. `summary` is get_ceph_health_summary()'s dict (None = ceph not deployed,
# handled by the caller before this is reached).
def _ceph_gate_unsafe(summary, gate):
    if not summary:
        return None
    status = summary.get('status', 'unknown')
    if status == 'HEALTH_OK':
        return None
    if status == 'HEALTH_ERR':
        return 'HEALTH_ERR'
    if status == 'unknown':
        return 'health unknown — cluster may be unreachable'
    # HEALTH_WARN from here down.
    if gate == 'strict':
        return 'HEALTH_WARN (strict gate)'
    # gate == 'degraded': hold ONLY on genuine data-at-risk, tolerate benign warnings
    # (clock skew, a leftover flag, a recently-crashed daemon, etc.).
    try:
        osd_up = int(summary.get('osd_up') or 0)
        osd_in = int(summary.get('osd_in') or 0)
    except (TypeError, ValueError):
        osd_up = osd_in = 0
    if osd_in and osd_up < osd_in:
        return f'{osd_in - osd_up} OSD(s) down'
    pgs = str(summary.get('pgs', '')).lower()
    # under-replicated / unavailable PG states — NOT the benign misplaced/backfill ones.
    risky = ('degraded', 'undersized', 'incomplete', 'stale', 'inactive', 'down', 'unfound', 'inconsistent')
    hit = [tok for tok in risky if tok in pgs]
    if hit:
        return 'PGs ' + '+'.join(hit)
    # JB Nov 2026 - `warnings` holds Ceph's check codes, the sentences below never matched one of them
    warns = ' '.join(str(w) for w in (summary.get('warnings') or [])).upper()
    for code in ('PG_DEGRADED', 'PG_AVAILABILITY', 'PG_DAMAGED', 'OSD_DOWN', 'OSD_HOST_DOWN', 'OSD_ROOT_DOWN',
                 'OSD_FULL', 'OBJECT_UNFOUND', 'MON_DOWN', 'FS_DEGRADED', 'MDS_INSUFFICIENT_STANDBY',
                 'PG_RECOVERY_FULL', 'PG_BACKFILL_FULL'):
        if code in warns:
            return 'warning: ' + code
    return None


def _ceph_recovery_pending(summary):
    """True while Ceph is still recovering / rebalancing (or has data at risk) — so waiting for it to
    settle before pulling the next node is meaningful. False for a cluster that has SETTLED but is
    sitting on a benign steady-state HEALTH_WARN — e.g. OSD_SLOW_OPS (slow ops in BlueStore), clock
    skew, a leftover flag — which never clears by waiting (#747, robertdahlem: the old `!= HEALTH_OK`
    wait burned the full 120s per node in that case).

    Deliberately STRICTER than _ceph_gate_unsafe(): that gate tolerates data-safe backfill/misplaced
    movement, but the rolling-update WAIT must hold right through it — pulling the next node mid-
    rebalance is how a rolling update becomes a rolling outage on HCI."""
    if not summary:
        return False
    status = summary.get('status')
    if status == 'HEALTH_OK':
        return False
    if status in ('HEALTH_ERR', 'unknown'):
        return True  # be conservative — keep waiting
    # HEALTH_WARN — wait only while data is actually moving or under-replicated.
    pgs = str(summary.get('pgs', '')).lower()
    moving = ('degraded', 'undersized', 'backfill', 'recover', 'remap', 'misplaced', 'peering',
              'activating', 'incomplete', 'stale', 'inactive', 'down', 'unfound', 'inconsistent')
    if any(tok in pgs for tok in moving):
        return True
    checks = ' '.join(str(w) for w in (summary.get('warnings') or [])).upper()
    if any(rc in checks for rc in ('PG_DEGRADED', 'PG_AVAILABILITY', 'PG_BACKFILL', 'PG_RECOVERY',
                                   'OSD_DOWN', 'OBJECT_UNFOUND', 'PG_DAMAGED', 'OSD_FULL', 'PG_NOT')):
        return True
    try:
        osd_up, osd_in = int(summary.get('osd_up') or 0), int(summary.get('osd_in') or 0)
    except (TypeError, ValueError):
        osd_up = osd_in = 0
    if osd_in and osd_up < osd_in:
        return True
    return False


def _rolling_flag(data, key, default):
    """A switch of the start body: true or false (0 and 1 too), the default when it is absent."""
    value = data.get(key, default)
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    raise ValueError(f'{key} must be true or false')


def _rolling_seconds(data, key, default):
    """A timeout of the start body in seconds, held to 60 s .. 2 h."""
    value = data.get(key, default)
    if value is None:
        value = default
    if isinstance(value, bool):
        raise ValueError(f'{key} must be a number of seconds')
    try:
        value = int(value)
    except (TypeError, ValueError):
        raise ValueError(f'{key} must be a number of seconds')
    return max(60, min(7200, value))


@bp.route('/api/clusters/<cluster_id>/updates/rolling', methods=['POST'])
@require_auth(perms=['node.update'])
def start_rolling_update(cluster_id):
    """Start a rolling update across all cluster nodes
    
    MK: Fixed GitHub Issue - skip up-to-date nodes and configurable timeout
    
    Parameters (via JSON body):
    - include_reboot: bool - Whether to reboot nodes after update (default: False), needs node.reboot
    - node_order: list - Custom order of nodes to update
    - skip_up_to_date: bool - Skip nodes that have no updates available (default: True)
    - force_all: bool - Force update all nodes even if up-to-date (default: False)
    - skip_evacuation: bool - Update without moving the guests off first (default: False, not recommended)
    - wait_for_reboot: bool - Wait until a rebooted node is back before the next one (default: True)
    - pause_on_evacuation_error: bool - Pause the run when a guest cannot be moved (default: True)
    - allow_local_disks: bool - Live-migrate guests on local storage with --with-local-disks
      instead of skipping them (default: False); the disks are copied over the network
    - migrate_templates: bool - Move the node's templates with it, offline (default: False, Proxmox only)
    - relax_anti_affinity: bool - Let negative affinity rules give way during the run (default: False, Proxmox only)
    - evacuation_parallel: int - How many guests of a node move at once while it is evacuated, a
      whole number from 1 to 5 (default: 1, one after another; Proxmox only; a schedule has no field for it)
    - ocfs2_packages: bool - Update the held OCFS2 packages of a node while it is out of its domain
      (default: False, Proxmox only)
    - ceph_health_gate: str - 'off', 'degraded' or 'strict': hold the run when Ceph does not
      come back healthy after a node (default: 'off')
    - evacuation_timeout: int - Timeout in seconds for VM evacuation (default: 1800 = 30 min)
    - update_timeout: int - Timeout in seconds for apt upgrade (default: 900 = 15 min)
    - reboot_timeout: int - Timeout in seconds for node reboot (default: 600 = 10 min)
      (the three timeouts are clamped to 60-7200)
    - notify_channels: list - Alert channel ids (GET /api/alert-channels) that get
      rolling_update.started, rolling_update.paused, rolling_update.interrupted and
      rolling_update.finished (default: none)

    MK Oct 2026 - the run is kept in rolling_update_runs (core/rolling_runs.py) and refused
    while another one of the cluster is running or paused, across restarts too.
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    from pegaprox.utils.auth import build_authz_user as _bau
    refused = incus_rolling_refusal(mgr, _bau(request.session.get('user', ''), request.session))
    if refused:
        return refused
    data = request.get_json(silent=True)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        return jsonify({'error': 'The body must be a JSON object'}), 400

    # MK Sep 2026 (#716) - alert channels to tell about this run, so the
    # on-call monitoring can be muted for its actual duration instead of a guessed
    # maintenance window. Opt-in: no ids, no traffic.
    notify_channels = data.get('notify_channels', [])
    if notify_channels is None:
        notify_channels = []
    if (not isinstance(notify_channels, list) or len(notify_channels) > 100
            or not all(isinstance(c, str) and len(c) <= 128 for c in notify_channels)):
        return jsonify({'error': 'notify_channels must be a list of channel ids'}), 400
    
    # Configuration options
    try:
        include_reboot = _rolling_flag(data, 'include_reboot', False)
        skip_up_to_date = _rolling_flag(data, 'skip_up_to_date', True)
        force_all = _rolling_flag(data, 'force_all', False)
        skip_evacuation = _rolling_flag(data, 'skip_evacuation', False)  # MK: Issue #22 - skip VM evacuation (NOT RECOMMENDED)
        wait_for_reboot = _rolling_flag(data, 'wait_for_reboot', True)  # NS: GitHub #40
        pause_on_evacuation_error = _rolling_flag(data, 'pause_on_evacuation_error', True)  # NS: GitHub #40
        # NS Apr 2026 (#330): lets evacuation migrate local-disk VMs via --with-local-disks
        # instead of skipping them outright. Off by default - it copies blocks over the
        # cluster network and can take ages on bigger VMs.
        allow_local_disks = _rolling_flag(data, 'allow_local_disks', False)
        # MK Dec 2026 - opt-in: the held OCFS2 packages go along while the node is out of its domain
        ocfs2_packages = _rolling_flag(data, 'ocfs2_packages', False)
        # MK: Configurable timeouts (GitHub Issue fix), 30 min / 15 min / 10 min by default
        evacuation_timeout = _rolling_seconds(data, 'evacuation_timeout', 1800)
        update_timeout = _rolling_seconds(data, 'update_timeout', 900)
        reboot_timeout = _rolling_seconds(data, 'reboot_timeout', 600)
        # MK Dec 2026 (#1216) - how many guests of a node move at once while it is evacuated
        evacuation_parallel = evacuation_at_once(mgr, data)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    # MK Dec 2026 (#1216) - a run that moves nobody says no number and hands none over, as the
    # maintenance route does
    if skip_evacuation:
        evacuation_parallel = 1
    # MK Sep 2026 - node.reboot is a permission this product defines, ships in the
    # tenant-admin template and enforced in exactly no route, so an operator who built a
    # role with node.update and deliberately withheld node.reboot still got their nodes
    # rebooted. Asked for only when the run will actually reboot one, so an update-only
    # rolling pass keeps working on node.update alone.
    if include_reboot:
        from pegaprox.utils.rbac import has_permission as _hasp
        from pegaprox.utils.auth import build_authz_user as _bau
        if not _hasp(_bau(request.session.get('user', ''), request.session), 'node.reboot'):
            return jsonify({'error': 'Rebooting nodes needs the node.reboot permission'}), 403
    node_order = data.get('node_order', None)
    if node_order is not None and (not isinstance(node_order, list) or len(node_order) > 1000 or not all(
            isinstance(n, str) and 0 < len(n) <= 255 for n in node_order)):
        return jsonify({'error': 'node_order must be a list of node names'}), 400
    # NS 2026-07-17 (#403 part 2, proxforge): opt-in Ceph-health gate. When a
    # DEPLOYED Ceph doesn't return to a safe state after a node, HOLD the rolling
    # update instead of pulling the next node (which can drop copies below
    # min_size and take data offline). 'off' = old behaviour (warn + continue),
    # 'degraded' = hold only on genuine data-at-risk (HEALTH_ERR / unknown / down
    # OSDs / degraded/undersized/incomplete/inactive PGs; a benign HEALTH_WARN is
    # tolerated), 'strict' = hold on anything that isn't HEALTH_OK.
    ceph_health_gate = str(data.get('ceph_health_gate', 'off')).lower()
    if ceph_health_gate not in ('off', 'degraded', 'strict'):
        ceph_health_gate = 'off'
    # MK Oct 2026 - both off by default, which is how a run behaved before. #763: move the
    # templates of a node with its evacuation (offline). #954: let negative affinity rules
    # give way for the run, so guests that must run apart may share a node until it ends.
    # Proxmox only - XCP-ng has neither the templates nor the HA rules meant here.
    migrate_templates, relax_anti_affinity = evacuation_options(mgr, data)

    # a run of this cluster running or paused, here or in the table: one at a time
    why = rolling_runs.busy(mgr, cluster_id)
    if why:
        return jsonify({'error': why}), 400
    
    # Get nodes from cluster status
    try:
        node_status = mgr.get_node_status()
        available_nodes = list(node_status.keys()) if node_status else []
    except Exception as e:
        logging.error(f"[API] Failed to get cluster nodes: {e}")
        return jsonify({'error': 'Failed to get cluster nodes'}), 500
    # MK Dec 2026 - members that were not read are no cluster without members (#542)
    if is_incus(mgr) and getattr(node_status, 'unavailable', False):
        return unread_failure(node_status, 'the members of this cluster')
    
    if not available_nodes:
        return jsonify({'error': 'No nodes available for update'}), 400
    
    # Get nodes to update (use custom order or default)
    if node_order:
        nodes_to_update = [n for n in node_order if n in available_nodes]
    else:
        nodes_to_update = available_nodes
    
    if not nodes_to_update:
        return jsonify({'error': 'No nodes available for update'}), 400
    
    usr = request.session.get('user', 'system')
    # init rolling update state, in the table before the first step
    try:
        state = rolling_runs.begin(mgr, cluster_id, {
            'status': 'running',
            'started_at': time.strftime('%Y-%m-%d %H:%M:%S'),
            'include_reboot': include_reboot,
            'skip_up_to_date': skip_up_to_date,
            'skip_evacuation': skip_evacuation,  # MK: Issue #22
            'wait_for_reboot': wait_for_reboot,  # NS: GitHub #40
            'pause_on_evacuation_error': pause_on_evacuation_error,  # NS: GitHub #40
            'allow_local_disks': allow_local_disks,  # NS #330
            'ceph_health_gate': ceph_health_gate,  # NS #403 part 2
            'migrate_templates': migrate_templates,  # #763
            'relax_anti_affinity': relax_anti_affinity,  # #954
            'ocfs2_packages': ocfs2_packages,
            'force_all': force_all,
            'evacuation_timeout': evacuation_timeout,
            'update_timeout': update_timeout,
            'reboot_timeout': reboot_timeout,
            'evacuation_parallel': evacuation_parallel,
            'notify_channels': notify_channels,  # #716, for the end of a run that outlived a restart
            'nodes': nodes_to_update,
            'current_index': 0,
            'current_node': nodes_to_update[0],
            'current_step': 'starting',
            'completed_nodes': [],
            'skipped_nodes': [],  # MK: Track skipped nodes
            'failed_nodes': [],
            'rebooting_nodes': [],
            'paused_reason': None,
            'paused_details': None,
            'logs': []
        }, usr)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Could not record the rolling update')}), 500
    if state is None:
        return jsonify({'error': rolling_runs.busy(mgr, cluster_id) or 'Rolling update already in progress'}), 400
    
    log_audit(usr, 'node.rolling_update_started',
              f"Rolling update of {len(nodes_to_update)} node(s) started"
              + evacuation_options_said(migrate_templates, relax_anti_affinity, evacuation_parallel),
              cluster=mgr.config.name)

    _launch_rolling_update(mgr, cluster_id, usr)

    return jsonify({
        'success': True,
        'message': 'Rolling update started',
        'nodes': nodes_to_update,
        'include_reboot': include_reboot,
        'skip_up_to_date': skip_up_to_date,
        'evacuation_timeout': evacuation_timeout,
        'update_timeout': update_timeout,
        'reboot_timeout': reboot_timeout
    })


def _scheduled_end(mgr, cluster_id, how):
    """The end of a run a schedule started, in the audit log as the scheduler, whoever
    continued it in between: by its worker, or by a cancel that took the run down without
    one. Nothing for a run started by hand. Never raises."""
    try:
        done = rolling_runs.current(mgr) or {}
        if not done.get('scheduled'):
            return
        log_audit('scheduler', 'scheduled.rolling_update',
                  f"Scheduled rolling update {how}: {len(done.get('completed_nodes') or [])} updated, "
                  f"{len(done.get('skipped_nodes') or [])} skipped, {len(done.get('failed_nodes') or [])} failed",
                  cluster=getattr(getattr(mgr, 'config', None), 'name', None) or cluster_id, cluster_id=cluster_id)
    except Exception as e:
        logging.error(f"[RollingUpdate] audit of the end of the scheduled run of {cluster_id} failed: {e}")


# MK Oct 2026 - the worker of a rolling update started by hand, and of every run that goes on
# after a pause no worker here waited out (a restart, or another instance took over, #625):
# Continue starts it again with resume = {'index', 'phase'} of the node to go on with, and that
# node is looked at again first. All the run needs is in its state, and every change goes
# through rolling_runs.change, so the run's row says at any moment which node is in which phase.
def run_rolling_update(mgr, cluster_id, who, resume=None):
    from pegaprox.utils.webhooks import notify_lifecycle   # #716
    state = rolling_runs.current(mgr) or {}
    nodes_to_update = list(state.get('nodes') or [])
    total = len(nodes_to_update)
    include_reboot = bool(state.get('include_reboot'))
    skip_up_to_date = state.get('skip_up_to_date', True) is not False
    force_all = bool(state.get('force_all'))
    skip_evacuation = bool(state.get('skip_evacuation'))
    wait_for_reboot = state.get('wait_for_reboot', True) is not False
    pause_on_evacuation_error = state.get('pause_on_evacuation_error', True) is not False
    allow_local_disks = bool(state.get('allow_local_disks'))
    ceph_health_gate = state.get('ceph_health_gate') or 'off'
    migrate_templates = bool(state.get('migrate_templates'))
    relax_anti_affinity = bool(state.get('relax_anti_affinity'))
    ocfs2_packages = bool(state.get('ocfs2_packages'))
    evacuation_timeout = int(state.get('evacuation_timeout') or 1800)
    update_timeout = int(state.get('update_timeout') or 900)
    reboot_timeout = int(state.get('reboot_timeout') or 600)
    # MK Dec 2026 (#1216) - as the run was started; a schedule, or a run from before, says 1
    evacuation_parallel = int(state.get('evacuation_parallel') or 1)
    notify_channels = list(state.get('notify_channels') or [])
    is_xcpng = getattr(mgr, 'cluster_type', 'proxmox') == 'xcpng'
    # MK Dec 2026 - what only Proxmox VE has (OCFS2 domains, its HA stack) asks is_pve: "not
    # XCP-ng" took an Incus cluster in as well (#542)
    is_pve = getattr(mgr, 'cluster_type', 'proxmox') == 'proxmox'

    def _set(**kw):
        return rolling_runs.change(mgr, **kw)

    def _log(msg):
        rolling_runs.change(mgr, log=msg)

    def _status():
        return (rolling_runs.current(mgr) or {}).get('status')

    def _phase(node_name, phase, line=None):
        # in the run's row, and in an automatic group with the members, before its step goes out
        _set(current_step=phase, node=(node_name, {'phase': phase}), log=line)

    def _hold(reason, step, details, resume_at, line):
        """Paused until Continue or Cancel; the status then. resume_at is where a Continue goes
        on that comes when no worker waits here any more."""
        _set(status='paused', current_step=step, paused_reason=reason, paused_details=details,
             resume_at=resume_at, log=line)
        # once per hold, not per look below: the channels that muted their monitoring on the
        # start hear that the run now waits for a human
        try:
            node = (details or {}).get('node') or ''
            notify_lifecycle('rolling_update.paused',
                             f"Rolling update paused on {getattr(mgr.config, 'name', None) or cluster_id}",
                             f"Paused at {node or 'the cluster'} ({reason}): "
                             f"{(details or {}).get('message') or line}",
                             cluster_id=cluster_id, severity='warning', channel_ids=notify_channels)
        except Exception as e:
            logging.debug(f"[RollingUpdate] paused event of {cluster_id} not sent: {e}")
        while _status() == 'paused':
            time.sleep(2)
        status = _status()
        if status == 'running':
            at = resume_at['index']
            _set(paused_reason=None, paused_details=None, resume_at=None, current_index=at,
                 current_node=nodes_to_update[at] if at < total else '', current_step=resume_at['phase'])
        return status

    def _lease_holds(idx, node_name, phase):
        """MK Nov 2026 - a cluster enrolled in the federation takes a step of a rolling
        update only while this instance holds a live lease on it: every phase of a node
        writes on the cluster. The run waits, paused, and each Continue looks again, so a
        Continue never gets past the fence. False when the run was cancelled meanwhile.
        Nothing is asked while the federation is off."""
        from pegaprox.core import federation as _fed
        while _fed.enabled() and not _fed.worker_takes_writes_for(cluster_id):
            status = _hold('federation_lease', 'paused_lease',
                           {'node': node_name,
                            'message': 'This instance holds no live federation lease on the '
                                       'cluster - the run waits for it.'},
                           {'index': idx, 'phase': phase},
                           f"⏸ PAUSED - no live federation lease on {cluster_id}. "
                           f"Continue once this instance holds it, or Cancel.")
            if status != 'running':
                return False
        return True

    def _quorum_holds(idx, node_name, phase):
        """MK Oct 2026 - before node_name goes into maintenance and before its update: the
        cluster keeps its quorum with it down, or the run waits (paused, reason 'quorum'), and
        each Continue looks again. A node an admin let go anyway (Continue anyway) goes on with a
        warning. False when the run was cancelled meanwhile."""
        while True:
            verdict = rolling_runs.quorum_gate(mgr, node_name, sleep=time.sleep,
                                               stop=lambda: _status() != 'running')
            if verdict['ok'] and _status() != 'running':
                return False
            if verdict['ok']:
                if not verdict.get('skipped'):
                    _log(rolling_runs.quorum_said(verdict))
                return True
            if _status() != 'running':
                return False
            accepted = (rolling_runs.current(mgr) or {}).get('quorum_risk_accepted') or []
            if node_name in accepted:
                _log(f"⚠ {rolling_runs.quorum_said(verdict)} - going on, the risk was accepted for {node_name}")
                return True
            details, line = rolling_runs.quorum_hold(verdict, phase)
            logging.warning(f"[RollingUpdate] Paused before {node_name} ({phase}): quorum {verdict.get('reason')}")
            status = _hold(rolling_runs.QUORUM, 'paused_quorum', details, {'index': idx, 'phase': phase}, line)
            if status != 'running':
                return False
            _log(f"▶ Continued - looking at the quorum again before {node_name} goes on")

    def _ocfs2_holds(idx, node_name, phase):
        """MK Dec 2026 - a node of an OCFS2 domain goes into maintenance and gets its update only
        while its domain can spare it (core/ocfs2_maint.py): the run waits, paused with reason
        'ocfs2', and each Continue looks again. A risk the admin accepted for this node goes on.
        False when the run was cancelled meanwhile."""
        if not is_pve:
            return True
        from pegaprox.core import ocfs2_maint
        while True:
            accepted = [a.split(':', 1)[1] for a in (rolling_runs.current(mgr) or {}).get('ocfs2_risk_accepted') or ()
                        if isinstance(a, str) and a.startswith(f'{node_name}:')]
            verdict = ocfs2_maint.rolling_gate(mgr, node_name, phase, sleep=time.sleep,
                                               stop=lambda: _status() != 'running', accepted=accepted,
                                               include_reboot=include_reboot)
            # MK Dec 2026 - the gate waits and looks again for a while: a Cancel that came
            # meanwhile is not overtaken by the OK it ends with
            if verdict.get('ok') and _status() != 'running':
                return False
            if verdict.get('ok'):
                if not verdict.get('skipped'):
                    _log(f"OCFS2 domain of {node_name}: it can spare the node ({phase})")
                return True
            if _status() != 'running':
                return False
            details, line = ocfs2_maint.rolling_hold(verdict, phase)
            logging.warning(f"[RollingUpdate] Paused before {node_name} ({phase}): OCFS2 {verdict.get('code')}")
            status = _hold(ocfs2_maint.PAUSE_REASON, 'paused_ocfs2', details, {'index': idx, 'phase': phase}, line)
            if status != 'running':
                return False
            _log(f"▶ Continued - looking at the OCFS2 domain again before {node_name} goes on")

    def _refresh(node_name):
        """The package lists of the node refreshed; a refresh that fails is logged, never raised."""
        # MK Oct 2026 (#1135) - Proxmox answers with the UPID of its
        # apt update and the list is read once that task is through. A fixed 3s was too short for
        # a slow mirror: the read got the list of the apt update before, and a node with updates
        # waiting was skipped as up-to-date. A refresh that fails or outlasts the wait does not
        # stop the run, it goes on with the cached list
        stale = None
        try:
            refreshed = mgr.refresh_node_apt(node_name)
            if isinstance(refreshed, dict) and refreshed.get('success') is False:
                stale = refreshed.get('error') or 'the refresh failed'
            elif isinstance(refreshed, dict) and refreshed.get('task'):
                if not mgr._wait_for_task(node_name, refreshed['task'], timeout=180):
                    stale = 'the apt update task failed or took longer than 180s'
            elif not is_incus(mgr):
                # NS: yum makecache takes way longer than apt update. An Incus member's
                # apt-get update is over when the call returns
                time.sleep(10 if is_xcpng else 3)
        except Exception as e:
            stale = str(e) or type(e).__name__
        if stale:
            _log(f"⚠ Package lists of {node_name} not refreshed ({str(stale)[:200]}) - "
                 f"reading the cached list, it may be stale")
            logging.warning(f"[RollingUpdate] Package refresh on {node_name} failed, reading the cached list: {str(stale)[:200]}")

    def _pending(node_name):
        """How many updates the node has, None when that could not be read."""
        _refresh(node_name)
        try:
            available_updates = mgr.get_node_apt_updates(node_name)
        except Exception as e:
            _log(f"⚠ Failed to check updates on {node_name}: {e}")
            logging.warning(f"[RollingUpdate] Update check failed for {node_name}: {e}")
            return None
        if getattr(available_updates, 'unavailable', False):
            # MK Dec 2026 - a list that was not read is no node that is up to date
            _log(f"⚠ The updates of {node_name} could not be read: "
                 f"{str(getattr(available_updates, 'text', '') or 'no answer')[:200]}")
            return None
        return len(available_updates) if available_updates else 0

    def _held_ocfs2_packages(node_name):
        """Whether the run updates held OCFS2 packages on `node_name`: asked for, and its
        managed domain holds some. Unreadable counts as yes, the package step decides."""
        if not ocfs2_packages or not is_pve:
            return False
        from pegaprox.core import ocfs2_maint
        try:
            d = ocfs2_maint.domain_of(cluster_id, node_name)
        except Exception:
            return True
        return bool(d and d.get('held'))

    def _booted_since(row, since):
        try:
            up, since = float(row.get('uptime') or 0), float(since or 0)
            return bool(up and since and time.time() - up > since)
        except (TypeError, ValueError):
            return False

    def _reboot_look(node_name, since):
        """A node after its reboot was sent: 'down', 'booted' (up, and started after since), 'up'
        (which proves nothing yet) or None when nothing answered."""
        try:
            if not is_pve:
                # MK Dec 2026 - the look of the manager itself (XCP-ng, Incus): a cached node
                # status proves no reboot. A manager without one has nothing to show
                look = getattr(mgr, 'node_reboot_look', None)
                row = look(node_name) if callable(look) else None
            else:
                # no row says nothing: its details ran out of time, or the read failed
                row = (mgr.get_node_status() or {}).get(node_name)
        except Exception:
            return None
        if not row:
            return None
        if row.get('status') == 'offline':
            return 'down'
        if row.get('status') != 'online':
            return None
        if isinstance(row.get('booted'), bool):
            # the manager's own proof (an Incus member: a boot_id other than the one before
            # the reboot was sent) outweighs the uptime
            return 'booted' if row['booted'] else 'up'
        return 'booted' if _booted_since(row, since) else 'up'

    def _recheck(node_name, phase, info):
        """A node no worker followed through its phase (a restart came in between): what it
        looks like now decides where the run goes on. Returns (phase, in maintenance)."""
        try:
            ns = mgr.get_node_status() or {}
        except Exception:
            ns = {}
        row = ns.get(node_name) if isinstance(ns, dict) else None
        row = row if isinstance(row, dict) else {}
        online = row.get('status') == 'online'
        held = rolling_in_maintenance(mgr, node_name, ns)
        # booted after the phase began: the reboot happened while nobody watched
        rebooted = _booted_since(row, info.get('phase_at'))
        _log(f"Re-check of {node_name}: {'online' if online else 'not online'}, "
             f"{'in' if held else 'not in'} maintenance" + (', rebooted since' if rebooted else ''))
        if not online:
            if phase in ('updating', 'rebooting') and include_reboot:
                _log(f"{node_name} is down, most likely in its reboot - waiting for it to come back")
                return 'rebooting', held
            raise Exception(f"{node_name} is not online")
        if phase in ('maintenance', 'evacuating'):
            return 'maintenance', held
        if phase in ('updating', 'rebooting'):
            if phase == 'rebooting' and rebooted:
                _log(f"✓ {node_name} rebooted and is back online")
                return 'finishing', held
            pending = _pending(node_name)
            if pending == 0 and (rebooted or not include_reboot):
                _log(f"{node_name} has no update left - going on with taking it out of maintenance")
                return 'finishing', held
            if pending:
                _log(f"{node_name} still has {pending} update(s) pending - the update runs again")
            elif pending is None:
                _log(f"Pending updates of {node_name} unknown - the update runs again")
            else:
                _log(f"{node_name} has no update left - the update runs once more so the node says "
                     f"whether it needs its reboot")
            # the update wants the node empty: back through maintenance when it left it
            return ('updating' if held or skip_evacuation else 'maintenance'), held
        return phase, held

    def run_node(idx, node_name, from_phase, recheck):
        """One node from from_phase on: 'done', 'skipped' or 'stop'. Raises when it failed."""
        info = ((rolling_runs.current(mgr) or {}).get('node_state') or {}).get(node_name) or {}
        held = False
        if recheck:
            from_phase, held = _recheck(node_name, from_phase, info)
        start = rolling_runs.PHASES.index(from_phase)

        def todo(phase):
            return rolling_runs.PHASES.index(phase) >= start

        node_rebooted = from_phase == 'rebooting' or bool(info.get('rebooted'))
        back_online = False
        reboot_waited = 0

        # MK: Step 0 - Check if node has updates available (GitHub Issue fix)
        if todo('checking') and skip_up_to_date and not force_all:
            _log(f"Checking for available updates on {node_name}...")
            update_count = _pending(node_name)
            if update_count == 0 and _held_ocfs2_packages(node_name):
                # MK Dec 2026 - Proxmox VE leaves held packages out of the list read above, so
                # an empty list says nothing of the OCFS2 packages the run was asked to update
                _log(f"{node_name} has no other updates; its held OCFS2 packages are looked at "
                     f"once it is out of its domain")
            elif update_count == 0:
                _set(add={'skipped_nodes': node_name}, node=(node_name, {'phase': 'done', 'result': 'skipped'}),
                     log=f"⏭ {node_name} is already up-to-date - SKIPPING")
                logging.info(f"[RollingUpdate] Node {node_name} is up-to-date, skipping")
                return 'skipped'
            elif update_count is None:
                _log("Check failed, proceeding with update anyway")
            else:
                _log(f"Found {update_count} updates available on {node_name}")
                logging.info(f"[RollingUpdate] Node {node_name} has {update_count} updates available")

        if todo('maintenance'):
            if not _lease_holds(idx, node_name, 'maintenance'):
                return 'stop'
            if not _quorum_holds(idx, node_name, 'maintenance'):
                return 'stop'
            if not _ocfs2_holds(idx, node_name, 'maintenance'):
                return 'stop'
            # NS: force-refresh maintenance state from PVE before each node (#141)
            refresh = getattr(mgr, 'refresh_maintenance_status', None)
            if callable(refresh):
                refresh()
            # MK #181 - list the VMs about to move. Nothing is more reassuring to an admin
            # at 02:00 than seeing the names roll past before evacuation kicks off.
            running = []
            if not skip_evacuation:
                # MK Oct 2026 - no manager has get_node_vms or get_cluster_resources, so
                # this always read "0 guests present"
                try:
                    vms_here = [r for r in (mgr.get_vm_resources() or [])
                                if r.get('node') == node_name and r.get('type') in ('qemu', 'lxc')]
                except Exception:
                    vms_here = []
                running = [v for v in vms_here if (v.get('status') or '').lower() == 'running']
                _log(f"{node_name}: {len(vms_here)} guests present ({len(running)} running, {len(vms_here) - len(running)} stopped)")
                lines = [f"  → will evacuate: {vm.get('name') or (vm.get('type', 'vm') + ' ' + str(vm.get('vmid', '?')))} "
                         f"(VMID {vm.get('vmid', '?')}, {vm.get('type', '?')})" for vm in running[:8]]
                if len(running) > 8:
                    lines.append(f"  → …and {len(running) - 8} more")
                if lines:
                    _set(log=lines)
                rolling_node_templates(mgr, vms_here)   # #763

            # Step 1: Enable maintenance mode (evacuate VMs unless skip_evacuation is set)
            # enter_maintenance_mode() internally calls _set_ceph_maintenance_flags()
            # - we only log the intent here so the user sees it in the task view.
            if skip_evacuation:
                _phase(node_name, 'maintenance', f"Enabling maintenance mode on {node_name} (SKIP EVACUATION)")
                logging.info(f"[RollingUpdate] Enabling maintenance mode on {node_name} (skip_evacuation=True)")
            else:
                # MK Dec 2026 - the Ceph flags are Proxmox VE's: no such line in the run of another cluster (#542)
                _phase(node_name, 'maintenance', [f"Enabling maintenance mode on {node_name}"] + (
                    [f"  → Ceph (if present): noout + norebalance will be set on {node_name} to prevent rebalancing"]
                    if is_pve else []))
                logging.info(f"[RollingUpdate] Enabling maintenance mode on {node_name}")
            if recheck and held:
                # still in maintenance from before: its evacuation ended with the process, so it
                # runs again for whatever is left on the node
                with mgr.maintenance_lock:
                    old = mgr.nodes_in_maintenance.get(node_name)
                    if old is not None and getattr(old, 'status', '') in ('completed', 'completed_with_errors', 'failed'):
                        mgr.nodes_in_maintenance.pop(node_name, None)
                _log(f"{node_name} is still in maintenance - its evacuation runs again for what is left on it")
            if not skip_evacuation:
                rolling_rules_give_way(mgr, who)   # #954, once, before the first evacuation
            # whatever happens next, the end of the run takes this node out of maintenance again
            _set(node=(node_name, {'in_maintenance': True}))
            # before each node's evacuation and its update (design 5.2, #625)
            if not ha.confirm_step(f'rolling update of {node_name}'):
                raise Exception('this instance does not hold the lease of its group')
            from pegaprox.core import ocfs2_maint
            while True:
                # MK Dec 2026 - the OCFS2 domain is held from here until the node is registered;
                # another node of it that went into maintenance since the gate above sends the
                # run back to that gate, which waits until the domain can spare this one again
                with ocfs2_maint.entering(mgr, node_name) as second:
                    if not second:
                        maintenance_task = mgr.enter_maintenance_mode(
                            node_name,
                            skip_evacuation=skip_evacuation,
                            allow_local_disks=allow_local_disks,  # NS #330
                            # MK Dec 2026 - an Incus evacuation names who it was for (#542)
                            **({'who': who} if is_incus(mgr) else {}),
                            **({'migrate_templates': True} if migrate_templates else {}),  # #763
                            # MK Dec 2026 (#1216) - handed over only when more than one was asked for
                            **({'evacuation_parallel': evacuation_parallel} if evacuation_parallel > 1 else {}),
                        )
                        break
                _log(f"OCFS2 domain of {node_name}: {second['message']}")
                if not _ocfs2_holds(idx, node_name, 'maintenance'):
                    return 'stop'
                if not ha.confirm_step(f'rolling update of {node_name}'):
                    raise Exception('this instance does not hold the lease of its group')

            if not maintenance_task:
                logging.error(f"[RollingUpdate] Failed to start maintenance mode on {node_name}")
                raise Exception(f"Failed to start maintenance mode")
            # MK Dec 2026 - phase 3a (#542): an Incus member refused before anything went out
            # (backups, the last online member) is not registered, and the wait below would sit
            # out its whole timeout for it
            if is_incus(mgr) and getattr(maintenance_task, 'status', None) == 'failed' \
                    and mgr.nodes_in_maintenance.get(node_name) is not maintenance_task:
                raise Exception(f"Evacuation refused: {getattr(maintenance_task, 'error', None) or 'no reason given'}")
            refused = getattr(maintenance_task, 'native_ha_refused', None)
            # a node HA does not track (a cluster without HA guests) has nothing for HA to do
            if isinstance(refused, str) and refused and 'not tracked by HA' not in refused:
                _log(f"Proxmox HA did not set its maintenance flag: {refused} - PegaProx moves the guests itself")

            # Wait for evacuation to complete (unless skipped)
            if skip_evacuation:
                _log("⚠️ Skipping VM evacuation - VMs remain on node")
            else:
                _phase(node_name, 'evacuating', f"Waiting for VM evacuation (timeout: {evacuation_timeout}s)...")
                waited = 0
                evacuation_completed = False
                last_progress_log = 0

                while waited < evacuation_timeout:
                    if _status() not in ['running', 'paused']:
                        break
                    if node_name in mgr.nodes_in_maintenance:
                        maintenance_task = mgr.nodes_in_maintenance[node_name]
                        if maintenance_task.status == 'completed':
                            _log("✓ Evacuation completed - all VMs migrated")
                            rolling_moved_templates(mgr, maintenance_task)
                            evacuation_completed = True
                            break
                        elif maintenance_task.status == 'completed_with_errors':
                            rolling_moved_templates(mgr, maintenance_task)
                            failed_vm_list = getattr(maintenance_task, 'failed_vms', [])
                            failed_names = [f"{v.get('name', 'VM')} (VMID: {v.get('vmid', '?')})" for v in failed_vm_list]
                            migrated = getattr(maintenance_task, 'migrated_vms', 0)
                            total_vms = getattr(maintenance_task, 'total_vms', 0)
                            _set(log=[f"⚠️ Evacuation: {migrated}/{total_vms} migrated, {len(failed_vm_list)} failed"]
                                 + [f"  ✗ Failed: {fn}" for fn in failed_names])

                            if pause_on_evacuation_error:
                                logging.warning(f"[RollingUpdate] Paused on {node_name}: {len(failed_vm_list)} VMs failed to migrate")
                                status = _hold('evacuation_failures', 'paused_evacuation', {
                                    'node': node_name, 'migrated': migrated, 'total': total_vms,
                                    'failed_vms': [{'vmid': v.get('vmid'), 'name': v.get('name', 'VM'), 'error': v.get('error', '')} for v in failed_vm_list],
                                    'message': f"{len(failed_vm_list)} VM(s) failed to migrate from {node_name}. Manually migrate/shutdown these VMs, then click Continue or Cancel."
                                }, {'index': idx, 'phase': 'updating'}, "⏸ PAUSED - Waiting for user action.")
                                if status == 'cancelled':
                                    _log("Rolling update cancelled by user during pause")
                                elif status == 'running':
                                    _log(f"▶ Resumed by user - continuing update on {node_name}")
                                    evacuation_completed = True
                                break
                            _log("⚠️ Continuing despite failures (pause_on_evacuation_error=False)")
                            evacuation_completed = True
                            break
                        elif maintenance_task.status == 'failed':
                            error_msg = getattr(maintenance_task, 'error', 'Unknown error')
                            _log(f"✗ Evacuation failed: {error_msg}")
                            raise Exception(f"Evacuation failed: {error_msg}")
                        else:
                            if waited - last_progress_log >= 30:
                                if hasattr(maintenance_task, 'migrated_vms') and hasattr(maintenance_task, 'total_vms'):
                                    _log(f"Evacuating: {maintenance_task.migrated_vms}/{maintenance_task.total_vms} VMs ({waited}s)")
                                else:
                                    _log(f"Evacuation in progress... ({waited}s)")
                                last_progress_log = waited
                    time.sleep(5)
                    waited += 5
                if _status() == 'cancelled':
                    return 'stop'
                if not evacuation_completed:
                    raise Exception(f"Evacuation timed out after {evacuation_timeout}s")
                rolling_moved_guests(mgr, node_name, running, maintenance_task)

        if todo('updating'):
            if not _lease_holds(idx, node_name, 'updating'):
                return 'stop'
            if not _quorum_holds(idx, node_name, 'updating'):
                return 'stop'
            if not _ocfs2_holds(idx, node_name, 'updating'):
                return 'stop'
            # Step 2: Run apt update/upgrade
            _phase(node_name, 'updating', f"Installing updates on {node_name}")
            logging.info(f"[RollingUpdate] Installing updates on {node_name}")

            if not ha.confirm_step(f'update of {node_name}'):
                raise Exception('this instance does not hold the lease of its group')
            if ocfs2_packages and is_pve:
                from pegaprox.core import ocfs2_maint
                # the package plan asks apt what is newer: without the check above, or after
                # the evacuation, the lists of the node may be days old
                _refresh(node_name)
                got = ocfs2_maint.update_packages(mgr, node_name, who)
                if got is not None:
                    _log(f"OCFS2 packages on {node_name}: {got.get('state')}"
                         + (f" - {got.get('message')}" if got.get('message') else ''))
                # MK Dec 2026 - asked for and not done is a failed node, not a quiet log line:
                # the summary counted it as updated. None is a node of no managed domain
                if got is not None and got.get('state') not in ('current', 'updated'):
                    raise Exception(f"OCFS2 packages {got.get('state') or 'failed'}"
                                    + (f": {got.get('message')}" if got.get('message') else ''))
                if _status() == 'cancelled':
                    _log(f"Cancelled before the update of {node_name} started")
                    return 'stop'
            update_task = mgr.start_node_update(node_name, reboot=include_reboot)

            if not update_task:
                logging.error(f"[RollingUpdate] start_node_update returned None for {node_name}")
                raise Exception(f"Update failed: Could not start update task")

            # Step 3: Wait for update task to complete
            _log(f"Waiting for update task (timeout: {update_timeout}s)...")
            update_waited = 0
            last_phase = None
            while update_waited < update_timeout:
                if update_task.status in ['completed', 'failed'] or _status() == 'cancelled':
                    break
                # Log phase changes
                if hasattr(update_task, 'phase') and update_task.phase != last_phase:
                    last_phase = update_task.phase
                    # the 'reboot' phase is over in seconds and rarely seen by this poll (#953)
                    _note = ' (reboot sent)' if last_phase == 'wait_online' and getattr(update_task, 'reboot_issued', False) else ''
                    _log(f"Update phase: {last_phase}{_note}")
                time.sleep(10)
                # the reboot has its own timeout, which the task keeps; this one is for the install
                if getattr(update_task, 'phase', '') != 'wait_online':
                    update_waited += 10

            if _status() == 'cancelled' and update_task.status not in ('completed', 'failed'):
                if is_incus(mgr):
                    # MK Dec 2026 - the exit of the wind-down has it send nothing after the command that runs
                    _log(f"Cancelled while {node_name} updates - the command that runs ends, nothing is sent after "
                         f"it, then {node_name} is restored")
                else:
                    _log(f"Cancelled while {node_name} updates - the update goes on on the node until it is done")
                return 'stop'

            if update_task.status == 'failed':
                raise Exception(f"Update failed: {update_task.error or 'Unknown error'}")

            if update_task.status != 'completed':
                raise Exception(f"Update timed out after {update_timeout}s (status: {update_task.status})")

            # MK Dec 2026 - the OCFS2 domain held the reboot: the node stays in maintenance and the
            # run waits; Continue installs again (apt does nothing twice) and asks once more
            held = getattr(update_task, 'reboot_held', None)
            if held:
                from pegaprox.core import ocfs2_maint
                details, line = ocfs2_maint.rolling_hold(held, 'updating')
                _set(node=(node_name, {'updated': True}), log="✓ Updates installed, the reboot is held")
                status = _hold(ocfs2_maint.PAUSE_REASON, 'paused_ocfs2', details, {'index': idx, 'phase': 'updating'},
                               line)
                if status != 'running':
                    return 'stop'
                _log(f"▶ Continued - {node_name} is updated and asked for its reboot again")
                return run_node(idx, node_name, 'updating', False)

            # Step 4: only wait for a reboot if one was ACTUALLY issued for THIS node.
            # #715 (robertdahlem) - include_reboot is the global toggle; the per-node needrestart
            # check inside start_node_update decides whether the node actually rebooted and
            # records it on the task. A node that needs no reboot must NOT enter the offline-wait,
            # or it logs a phantom "rebooting", sits 120s waiting for an offline that never comes,
            # then "back online (0s)".
            node_rebooted = include_reboot and getattr(update_task, 'reboot_issued', False)
            back_online = bool(getattr(update_task, 'back_online', False))
            reboot_waited = getattr(update_task, 'reboot_waited', 0)
            _set(node=(node_name, {'updated': True, 'rebooted': bool(node_rebooted)}), log="✓ Updates installed")
            if include_reboot and not node_rebooted:
                _log(f"Node {node_name} did not require a reboot - skipping reboot wait")
            elif node_rebooted and back_online:
                # MK Oct 2026 (#953) - the update task rebooted the node and waited for it
                # itself; waiting again looked for an offline that ended minutes ago
                _log(f"✓ {node_name} rebooted during the update and is back online")

        if todo('rebooting') and node_rebooted and not back_online:
            # the phase before this one began before the reboot was sent
            reboot_since = (((rolling_runs.current(mgr) or {}).get('node_state') or {}).get(node_name) or {}).get('phase_at')
            if from_phase == 'rebooting' and recheck:
                _phase(node_name, 'rebooting', f"Waiting for {node_name} to come back from its reboot (timeout: {reboot_timeout}s)...")
            else:
                _phase(node_name, 'rebooting', f"Node {node_name} requires a reboot - rebooting (timeout: {reboot_timeout}s)...")
            _set(add={'rebooting_nodes': node_name})

            # Phase 1: Wait for offline - not for one that went down while nobody watched, or that
            # the update task already waited for
            node_went_offline = (from_phase == 'rebooting' and recheck) or reboot_waited > 0
            seen_down = False
            offline_waited = 0
            while not node_went_offline and offline_waited < 120 and _status() != 'cancelled':
                look = _reboot_look(node_name, reboot_since)
                if look in ('down', 'booted'):
                    node_went_offline = True
                    seen_down = look == 'down'
                    _log(f"{node_name} is now offline" if seen_down else f"{node_name} has already restarted")
                    break
                time.sleep(5)
                offline_waited += 5

            if not node_went_offline and _status() != 'cancelled':
                _log(f"⚠️ {node_name} did not go offline within 120s")

            if wait_for_reboot:
                # Phase 2: Wait for online
                _log(f"Waiting for {node_name} to come back online...")
                waited = reboot_waited
                node_back_online = False
                while waited < reboot_timeout:
                    if _status() == 'cancelled':
                        break
                    # JB Nov 2026 - online alone is no proof: a node that has not gone down yet says it,
                    # and on XCP-ng every host does, and the next node was then pulled
                    look = _reboot_look(node_name, reboot_since)
                    if look == 'down':
                        seen_down = True
                    elif look == 'booted' or (look == 'up' and seen_down):
                        node_back_online = True
                        _set(drop={'rebooting_nodes': node_name}, log=f"✓ {node_name} back online ({waited}s)")
                        time.sleep(10)
                        break
                    time.sleep(10)
                    waited += 10
                    if waited % 60 == 0:
                        _log(f"Still waiting for {node_name} ({waited}s/{reboot_timeout}s)...")

                if not node_back_online and _status() != 'cancelled':
                    status = _hold('reboot_timeout', 'paused_reboot', {
                        'node': node_name, 'timeout': reboot_timeout,
                        'message': f"{node_name} was not seen restarting and back online within {reboot_timeout}s. Check manually, then Continue or Cancel."
                    }, {'index': idx, 'phase': 'finishing'}, f"✗ {node_name} reboot timeout ({reboot_timeout}s). Pausing.")
                    if status == 'running':
                        _set(drop={'rebooting_nodes': node_name}, log="▶ Resumed after reboot timeout")
            else:
                _log(f"Not waiting for {node_name} (wait_for_reboot=False)")

        if _status() == 'cancelled':
            return 'stop'

        if todo('finishing'):
            if not _lease_holds(idx, node_name, 'finishing'):
                return 'stop'
            # Step 5: Disable maintenance mode. A node that came back while nobody watched is a
            # target for migrations again as well
            _set(current_step='finishing', node=(node_name, {'phase': 'finishing'}), drop={'rebooting_nodes': node_name},
                 log=f"Disabling maintenance mode on {node_name}")
            # NS May 2026 - give HA services 30s to come back after reboot
            # before we try to disable maintenance. Otherwise ha-manager
            # rejects the call and the node stays stuck.
            # #715 - only sleep when the node actually rebooted; a no-reboot node's HA services
            # never went down, so the 30s wait is pointless and delays the maintenance exit.
            # #953 - the update task exits maintenance itself once the node is back;
            # a node it already took out is not a failed exit
            _still_in_maint = node_name in mgr.nodes_in_maintenance or (recheck and held)
            if node_rebooted and _still_in_maint:
                time.sleep(30)
            # MK Dec 2026 - an OCFS2 node mounts its datastores again before HA lets go of it
            from pegaprox.core import ocfs2_maint
            sync = ocfs2_maint.exit_kwargs(mgr, 'sync')
            if not is_pve:
                # MK Dec 2026 - an Incus member's restore is waited for (rolling_exit_kwargs)
                sync = rolling_exit_kwargs(mgr, who)
            exited = not _still_in_maint or mgr.exit_maintenance_mode(node_name, **sync)
            if not exited:
                # the task mostly takes it out during the wait above, or while this exit runs, and
                # then this one finds nothing to do. Only a node still in maintenance after it gets
                # the warning and the retry at the end of the run. The manager's list is what counts
                # for a Proxmox node (its node status is a cached copy of it); an XCP-ng host stays
                # disabled through a restart of PegaProx, its list does not
                exited = not (rolling_in_maintenance(mgr, node_name) if not is_pve
                              else node_name in mgr.nodes_in_maintenance)
            if not exited and is_incus(mgr):
                # MK Dec 2026 - an Incus member that was not restored keeps its guests away: the next
                # one is not evacuated before someone looked (the pause of a failed node below)
                try:
                    said = (mgr.get_maintenance_status(node_name) or {}).get('error')
                except Exception:
                    said = None
                raise RuntimeError(f"{node_name} was not restored: {said or 'the restore did not go through'}")
            if exited:
                _set(node=(node_name, {'in_maintenance': False}))
            else:
                _log(f"⚠ {node_name} maintenance exit failed (will retry at end of run)")
            if exited and is_pve and idx < total - 1:
                # #1387 - Proxmox HA lets go of the node a little after the exit, and until then
                # it takes no guests: the next node's evacuation would have nowhere to send them
                ha_waited = 0
                while ha_waited < 120 and _status() == 'running':
                    try:
                        held_by_ha = node_name in mgr._get_native_ha_maintenance_nodes()
                    except Exception:
                        held_by_ha = False
                    if not held_by_ha:
                        break
                    if ha_waited == 0:
                        _log(f"  → waiting for Proxmox HA to take {node_name} out of maintenance")
                    time.sleep(5)
                    ha_waited += 5
            if is_pve:
                _log(f"  → Ceph (if present): noout + norebalance cleared for {node_name}")

        if todo('ceph'):
            # MK #181 - wait for Ceph to finish rebalancing/peering before we pull the
            # next node. This is the bit that stops a rolling update from becoming a
            # rolling outage on HCI clusters.
            _phase(node_name, 'ceph')
            try:
                ceph_after = mgr.get_ceph_health_summary()
            except Exception:
                ceph_after = None
            if ceph_after is not None:
                status = ceph_after.get('status', 'unknown')
                badge = '✓' if status == 'HEALTH_OK' else ('⚠' if status == 'HEALTH_WARN' else '✗')
                _log(f"Ceph after {node_name}: {badge} {status} · {ceph_after.get('osd_up', 0)}/{ceph_after.get('osd_in', 0)} OSDs up")
                if status != 'HEALTH_OK' and idx < total - 1:
                    # #747 (robertdahlem) - only spin here while Ceph is actually recovering
                    # or has data at risk. A settled cluster on a benign HEALTH_WARN (slow ops
                    # in BlueStore, clock skew, a leftover flag) never returns to HEALTH_OK, so
                    # the old `!= HEALTH_OK` wait burned the full 120s per node. The opt-in gate
                    # below still evaluates whatever status remains, either way.
                    ceph_waited = 0
                    if _ceph_recovery_pending(ceph_after):
                        _log(f"Ceph is {status} and still settling - waiting up to 120s for recovery to finish before next node…")
                        while ceph_waited < 120 and _ceph_recovery_pending(ceph_after) and _status() != 'cancelled':
                            time.sleep(10); ceph_waited += 10
                            try:
                                ceph_after = mgr.get_ceph_health_summary() or {}
                                status = ceph_after.get('status', 'unknown')
                            except Exception:
                                break
                        _log(f"Ceph {'still recovering' if _ceph_recovery_pending(ceph_after) else 'settled'} ({status}) after {ceph_waited}s")
                    else:
                        _log(f"Ceph is {status} but settled (no recovery in progress) - continuing without the HEALTH_OK wait")
                    if _status() == 'cancelled':
                        return 'stop'
                    if status != 'HEALTH_OK':
                        # NS 2026-07-17 (#403 part 2, proxforge): opt-in gate - don't pull
                        # the next node while a deployed Ceph is still at risk.
                        gate_reason = _ceph_gate_unsafe(ceph_after, ceph_health_gate) if ceph_health_gate != 'off' else None
                        if gate_reason:
                            status_after = _hold('ceph_unhealthy', 'paused_ceph', {
                                'node': node_name,
                                'ceph_status': status,
                                'pgs': ceph_after.get('pgs', ''),
                                'reason': gate_reason,
                                'message': (f"Ceph is {status} ({gate_reason}) after updating {node_name}. Pulling the "
                                            f"next node now could drop data below min_size and take it offline. Restore "
                                            f"Ceph health, then Continue - or Cancel.")
                            }, {'index': idx, 'phase': 'ceph'},
                                f"⛔ Ceph is {status} ({gate_reason}) - HOLDING the rolling update before the next node "
                                f"(ceph_health_gate={ceph_health_gate}). Fix Ceph, then Continue or Cancel.")
                            if status_after == 'cancelled':
                                return 'stop'
                            try:
                                _c = mgr.get_ceph_health_summary() or {}
                                _log(f"▶ Resumed after Ceph-health hold - Ceph now {_c.get('status', 'unknown')} · "
                                     f"{_c.get('osd_up', 0)}/{_c.get('osd_in', 0)} OSDs up")
                            except Exception:
                                _log("▶ Resumed after Ceph-health hold")
                        elif ceph_health_gate != 'off':
                            _log(f"⚠ Ceph still {status} after {ceph_waited}s but data redundancy looks intact - "
                                 f"continuing (ceph_health_gate={ceph_health_gate})")
                        else:
                            _log(f"⚠ Ceph still {status} after {ceph_waited}s - continuing, but verify cluster health after completion")

        # the guests of a finished node are counted, not named: the row stays small at 100 nodes
        _set(add={'completed_nodes': node_name}, node=(node_name, {'phase': 'done', 'result': 'done', 'moved': []}),
             log=f"✓ {node_name} updated successfully")
        logging.info(f"[RollingUpdate] Node {node_name} updated successfully")
        return 'done'

    try:
        if resume is None:
            logging.info(f"[RollingUpdate] Starting rolling update for cluster, nodes: {nodes_to_update}")
            _log("Rolling update started")
            # #716 - the signal the monitoring mutes on
            notify_lifecycle('rolling_update.started',
                             f"Rolling update started on {mgr.config.name}",
                             f"{total} node(s) queued: {', '.join(nodes_to_update)}"
                             + (" · reboots included" if include_reboot else ""),
                             cluster_id=cluster_id, channel_ids=notify_channels)
            _log(f"Settings: skip_up_to_date={skip_up_to_date}, skip_evacuation={skip_evacuation}, evacuation_timeout={evacuation_timeout}s, reboot_timeout={reboot_timeout}s, allow_local_disks={allow_local_disks}, ceph_health_gate={ceph_health_gate}, migrate_templates={migrate_templates}, relax_anti_affinity={relax_anti_affinity}")

            if skip_evacuation:
                _log("⚠️ WARNING: VM evacuation disabled - VMs may be affected if update fails!")
            rolling_options_intro(mgr)   # #763, #954

            # MK #181 - pre-flight summary so admins see cluster-wide safety state up front,
            # not just per-node ticks.
            try:
                ns = mgr.get_node_status() or {}
                online_nodes = [n for n, i in ns.items() if i.get('status') == 'online']
                total_nodes = len(ns)
                quorum_ok = len(online_nodes) * 2 > total_nodes if total_nodes else True
                _log(f"Cluster state: {len(online_nodes)}/{total_nodes} nodes online · quorum { 'HELD' if quorum_ok else 'AT RISK' }")
            except Exception as e:
                _log(f"Cluster state check skipped: {e}")

            # Ceph snapshot up front. MK Dec 2026 - not on Incus, whose manager reads no Ceph health
            try:
                ceph = None if is_incus(mgr) else mgr.get_ceph_health_summary()
                if ceph is None and not is_incus(mgr):
                    _log("Ceph: not deployed on this cluster")
                elif ceph is not None:
                    status = ceph.get('status', 'unknown')
                    badge = '✓' if status == 'HEALTH_OK' else ('⚠' if status == 'HEALTH_WARN' else '✗')
                    _log(f"Ceph: {badge} {status} · {ceph.get('osd_up', 0)}/{ceph.get('osd_in', 0)} OSDs up"
                         + (f" · {ceph['pgs']}" if ceph.get('pgs') else ''))
                    if ceph.get('warnings'):
                        _log(f"Ceph warnings: {', '.join(ceph['warnings'])}")
                    if status == 'HEALTH_ERR':
                        _log("⚠️ Ceph is in HEALTH_ERR. Proceeding may put replicas at further risk - consider aborting.")
            except Exception as e:
                _log(f"Ceph health check skipped: {e}")
            start_index, start_phase = 0, rolling_runs.PHASES[0]
        else:
            start_index = int(resume.get('index') or 0)
            start_phase = resume.get('phase') or rolling_runs.PHASES[0]
            logging.info(f"[RollingUpdate] Continuing the rolling update of {cluster_id} at node "
                         f"{start_index + 1}/{total}, phase {start_phase}")
            
        for idx in range(start_index, total):
            node_name = nodes_to_update[idx]
            if _status() != 'running':
                logging.info(f"[RollingUpdate] Update cancelled or stopped")
                break
            resuming = resume is not None and idx == start_index and start_phase in rolling_runs.PHASES
            from_phase = start_phase if resuming else rolling_runs.PHASES[0]
            _set(current_index=idx, current_node=node_name, current_step=from_phase,
                 node=(node_name, {'phase': from_phase}),
                 log=(f"=== Continuing {node_name} ({idx+1}/{total}) from phase {from_phase} ===" if resuming
                      else f"=== Processing {node_name} ({idx+1}/{total}) ==="))
            logging.info(f"[RollingUpdate] Processing node: {node_name}")

            # the federation lease before the node, and again before each of its phases
            if not _lease_holds(idx, node_name, from_phase):
                break

            try:
                if run_node(idx, node_name, from_phase, resuming and resume.get('recheck', True)) == 'stop':
                    break
            except Exception as e:
                logging.error(f"[RollingUpdate] Error updating {node_name}: {e}")
                _set(add={'failed_nodes': {'node': node_name, 'error': safe_error(e, 'Node update failed')}},
                     node=(node_name, {'result': 'failed'}), log=f"✗ ERROR on {node_name}: {e}")
                # always try to exit maintenance + clear ceph flags on failure (#141)
                try:
                    if is_incus(mgr):
                        # MK Dec 2026 - its restore is waited for, the run pauses after it
                        exited = mgr.exit_maintenance_mode(node_name, **rolling_exit_kwargs(mgr, who))
                    else:
                        exited = mgr.exit_maintenance_mode(node_name)
                    from pegaprox.core import ocfs2_maint
                    job = None if exited or not is_pve else ocfs2_maint.rejoin_job_of(mgr, node_name)
                    if exited:
                        _set(node=(node_name, {'in_maintenance': False}),
                             log=f"Maintenance mode disabled for {node_name} after failure")
                    elif job:
                        _log(f"{node_name}: maintenance ends through the OCFS2 rejoin job {job}")
                    else:
                        _log(f"⚠ Could not disable maintenance for {node_name} - check manually")
                except Exception as maint_err:
                    logging.error(f"[RollingUpdate] Failed to exit maintenance on {node_name}: {maint_err}")
                    _log(f"⚠ Failed to exit maintenance on {node_name}: {maint_err}")
                
                # NS Mar 2026 - #141: STOP the rolling update on node failure.
                # continuing to the next node is dangerous for HCI (Ceph, etc.)
                # because we'd pull a second node out while the first may still be down
                logging.warning(f"[RollingUpdate] Paused after failure on {node_name} - waiting for user")
                status = _hold('node_failure', 'paused_failure', {
                    'node': node_name,
                    'error': safe_error(e, 'Node update failed'),
                    'message': f"Update failed on {node_name}. Verify the node is healthy before continuing. For HCI clusters, proceeding with a degraded node can cause data loss."
                }, {'index': idx + 1, 'phase': rolling_runs.PHASES[0]},
                    f"⏸ PAUSED - node failure is unsafe to continue. Check {node_name} manually, then Continue or Cancel.")
                if status == 'cancelled':
                    _log(f"Rolling update cancelled by user after failure on {node_name}")
                    break
                elif status == 'running':
                    _log(f"▶ Resumed by user after failure on {node_name}")
                
        # NS May 2026 - final sweep: every node this run put into maintenance and that is still
        # in it gets one more attempt with extra settle time. Catches the slow-reboot case
        # where ha-manager wasn't ready when we tried to disable. And the negative affinity
        # rules come back on (#954), every node is out of maintenance by now.
        cancelled = _status() == 'cancelled'
        if not cancelled:
            _set(current_step=rolling_runs.CLEANUP)
        undone = rolling_wind_down(mgr, who, settle=15, sleep=time.sleep)

        # Final summary
        done = rolling_runs.current(mgr) or {}
        completed = len(done.get('completed_nodes') or [])
        skipped = len(done.get('skipped_nodes') or [])
        failed = len(done.get('failed_nodes') or [])
        summary = f"Summary: {completed} updated, {skipped} skipped (up-to-date), {failed} failed"
        if cancelled:
            report = undone + rolling_guests_left_moved(mgr)
            _set(cancel_report=report, rebooting_nodes=[],
                 log=["=== Rolling update cancelled ===", summary] + _rolling_report_lines(report))
        else:
            _set(status='completed', completed_at=time.strftime('%Y-%m-%d %H:%M:%S'),
                 log=["=== Rolling update completed ===", summary])
        logging.info(f"[RollingUpdate] Rolling update {'cancelled' if cancelled else 'completed'}: "
                     f"{completed} updated, {skipped} skipped, {failed} failed")
        _scheduled_end(mgr, cluster_id, 'cancelled' if cancelled else 'completed')
        # #716 - un-mute, and say whether anyone needs to look
        notify_lifecycle('rolling_update.finished',
                         f"Rolling update {'cancelled' if cancelled else 'finished'} on {mgr.config.name}",
                         f"{completed} updated, {skipped} skipped (up-to-date), {failed} failed",
                         cluster_id=cluster_id,
                         severity='warning' if failed or cancelled else 'info',
                         channel_ids=notify_channels)

    except Exception as e:
        logging.error(f"[RollingUpdate] Rolling update failed with exception: {e}")
        rolling_rules_back_on(mgr, who)   # #954, before the status says the run is over
        _set(status='failed', completed_at=time.strftime('%Y-%m-%d %H:%M:%S'), error=str(e),
             log=f"Rolling update failed: {e}")
        _scheduled_end(mgr, cluster_id, 'failed')
        # #716 - a run that died is exactly when the on-call wants to be un-muted
        notify_lifecycle('rolling_update.finished',
                         f"Rolling update FAILED on {mgr.config.name}",
                         f"The run stopped with an error: {e}",
                         cluster_id=cluster_id, severity='critical',
                         channel_ids=notify_channels)

                    
def _rolling_report_lines(report):
    """The log lines of what a cancel left undone."""
    lines = []
    for item in report:
        if item.get('kind') == 'maintenance' and item.get('pending') and item.get('job'):
            # MK Dec 2026 - nothing to do by hand: its rejoin job takes it out
            lines.append(f"Not undone yet: {item.get('node')} is still in maintenance and leaves it through the "
                         f"OCFS2 rejoin job {item.get('job')} once its datastores are mounted again")
        elif item.get('kind') == 'maintenance':
            lines.append(f"Not undone: {item.get('node')} is still in maintenance")
        elif item.get('kind') == 'ha_rules':
            lines.append(f"Not undone: negative affinity rules still off: {', '.join(item.get('rules') or [])}")
        elif item.get('kind') == 'guests_stay':
            lines.append(f"Not undone: {item.get('count')} guest(s) moved off {item.get('node')} stay on the "
                         f"nodes they were moved to")
        elif item.get('kind') == 'guests_unknown':
            lines.append(f"Not known: where the {item.get('count')} guest(s) moved off {item.get('node')} are now "
                         f"could not be read - look at them before you go on")
        elif item.get('kind') == 'error':
            lines.append(f"Cleanup stopped: {item.get('error')} - check the nodes and the HA rules by hand")
    return lines


def _launch_rolling_update(mgr, cluster_id, who, resume=None):
    """The worker of the run on mgr, in a thread of its own."""
    import threading
    run_id = (rolling_runs.current(mgr) or {}).get('run_id')
                    
    def work():
        try:
            run_rolling_update(mgr, cluster_id, who, resume)
        finally:
            rolling_runs.detach(cluster_id, run_id)
                    
    # a user job: what goes out between the confirms asks at its exit (#625)
    worker = threading.Thread(target=ha.as_job(work, f'rolling update of {cluster_id}'), daemon=True)
    rolling_runs.attach(mgr, cluster_id, worker)
    worker.start()
    return worker


@bp.route('/api/clusters/<cluster_id>/updates/rolling', methods=['DELETE'])
@require_auth(perms=['node.update'])
def cancel_rolling_update(cluster_id):
    """Cancel a running or paused rolling update

    MK Oct 2026 - with its worker in this process the worker stops at its next look and winds
    the run down itself. A run no worker follows here (interrupted by a restart, or paused
    before one) is wound down right here: the nodes it put into maintenance come out, the
    negative affinity rules go back on, and the answer says what could not be undone."""
    # NS Jul 2026 (CodeAnt re-scan auth-bypass/IDOR) - cluster-scoped route was missing the tenant gate
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    # MK Dec 2026 - the wind-down of an Incus run restores the members it evacuated, which the
    # maintenance routes give only with node.maintenance: the cancel asks it as the start does
    from pegaprox.utils.auth import build_authz_user as _bau
    refused = incus_rolling_refusal(manager, _bau(request.session.get('user', ''), request.session))
    if refused:
        return refused
    opened = rolling_runs.open_run(manager, cluster_id)
    if opened is None:
        return jsonify({'error': 'No rolling update in progress'}), 400
    usr = request.session.get('user', 'system')
    with rolling_runs.claim(cluster_id) as got:
        if not got:
            return jsonify({'error': 'This rolling update is being continued or cancelled right now'}), 409
        state = rolling_runs.adopt(manager, opened)
        if state.get('status') not in rolling_runs.ACTIVE:
            return jsonify({'error': 'No rolling update in progress'}), 400
        name = getattr(manager.config, 'name', cluster_id)
        log_audit(usr, 'node.rolling_update_cancelled',
                  f"Rolling update cancelled at {state.get('current_node') or 'its start'} "
                  f"({state.get('status')}{', ' + state['paused_reason'] if state.get('paused_reason') else ''})",
                  cluster=name)
        if rolling_runs.worker_here(cluster_id, manager):
            rolling_runs.change(manager, status='cancelled', cancelled_by=usr,
                                log=f"Rolling update cancelled by {usr}")
            return jsonify({'success': True, 'message': 'Rolling update cancelled', 'cleanup': 'running'})
        # nobody else winds this one down: the paused state holds off a new start meanwhile
        rolling_runs.change(manager, cancelled_by=usr, current_step='cancelling',
                            log=f"Rolling update cancelled by {usr} - taking the run down")
        try:
            undone = rolling_wind_down(manager, usr, settle=0) + rolling_guests_left_moved(manager)
        except Exception as e:
            logging.error(f"[RollingUpdate] winding down the cancelled run of {cluster_id}: {e}")
            undone = [{'kind': 'error', 'error': safe_error(e, 'Cleanup failed')}]
        rolling_runs.change(manager, status='cancelled', cancel_report=undone, rebooting_nodes=[],
                            log=['=== Rolling update cancelled ==='] + _rolling_report_lines(undone))
        _scheduled_end(manager, cluster_id, 'cancelled')
    try:
        from pegaprox.utils.webhooks import notify_lifecycle
        notify_lifecycle('rolling_update.finished', f"Rolling update cancelled on {name}",
                         f"Cancelled by {usr} while paused", cluster_id=cluster_id, severity='warning',
                         channel_ids=state.get('notify_channels') or [])
    except Exception:
        pass
    return jsonify({'success': True, 'message': 'Rolling update cancelled', 'not_undone': undone})


@bp.route('/api/clusters/<cluster_id>/updates/rolling/resume', methods=['POST'])
@require_auth(perms=['node.update'])
def resume_rolling_update(cluster_id):
    """Continue a paused rolling update

    MK Oct 2026 - one that no worker waits for here (interrupted by a restart or a switch to
    another instance, or paused before one) gets a worker that looks at its node again and
    goes on from the phase it was in. A run paused for its quorum looks at it again on a
    Continue; {"accept_quorum_risk": true} takes that one node down all the same. One paused
    by its OCFS2 domain goes on past a busy mount with {"accept_ocfs2_risk": true}, past a domain
    below three nodes only with the node name in "typed"; nothing else of the domain is
    accepted. With accept_ocfs2_risk, "hold" ({node, code}) names the hold the admin was shown:
    one that differs from the pause of the moment is refused (409 OCFS2_HOLD_CHANGED, with the
    hold of now), so a yes given for one node never lets the run past another."""
    # NS Jul 2026 (CodeAnt re-scan auth-bypass/IDOR) - cluster-scoped route was missing the tenant gate
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    data = request.get_json(silent=True)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        return jsonify({'error': 'The body must be a JSON object'}), 400
    accept_risk = data.get('accept_quorum_risk', False)
    if not isinstance(accept_risk, bool):
        return jsonify({'error': 'accept_quorum_risk must be true or false'}), 400
    accept_ocfs2 = data.get('accept_ocfs2_risk', False)
    if not isinstance(accept_ocfs2, bool):
        return jsonify({'error': 'accept_ocfs2_risk must be true or false'}), 400
    from pegaprox.core import ocfs2_maint
    typed = ocfs2_maint.typed_text(data.get('typed'))
    if typed is False:
        return jsonify({'error': 'typed: the node name, as text or as a list of one'}), 400
    manager = cluster_managers[cluster_id]
    from pegaprox.utils.auth import build_authz_user as _bau
    refused = incus_rolling_refusal(manager, _bau(request.session.get('user', ''), request.session))
    if refused:
        return refused
    opened = rolling_runs.open_run(manager, cluster_id)
    if opened is None:
        return jsonify({'error': 'No rolling update in progress'}), 400
    if opened.get('status') != 'paused':
        return jsonify({'error': f"Not paused (status: {opened.get('status')})"}), 400
    if opened.get('include_reboot'):
        # going on reboots nodes: the permission the start asked for (see start_rolling_update)
        from pegaprox.utils.rbac import has_permission as _hasp
        from pegaprox.utils.auth import build_authz_user as _bau
        if not _hasp(_bau(request.session.get('user', ''), request.session), 'node.reboot'):
            return jsonify({'error': 'This rolling update reboots nodes: going on needs the node.reboot permission'}), 403
    usr = request.session.get('user', 'system')
    with rolling_runs.claim(cluster_id) as got:
        if not got:
            return jsonify({'error': 'This rolling update is being continued or cancelled right now'}), 409
        state = rolling_runs.adopt(manager, opened)
        if state.get('status') != 'paused':
            return jsonify({'error': f"Not paused (status: {state.get('status')})"}), 400
        if state.get('current_step') == 'cancelling':
            return jsonify({'error': 'This rolling update is being cancelled'}), 409
        paused_reason = state.get('paused_reason') or 'unknown'
        name = getattr(manager.config, 'name', cluster_id)
        risk, said = {}, paused_reason
        if accept_risk:
            if paused_reason != rolling_runs.QUORUM:
                return jsonify({'error': 'Only a run paused for its quorum can go on anyway'}), 400
            risk_node = (state.get('paused_details') or {}).get('node') or state.get('current_node') or ''
            risk = {'add': {'quorum_risk_accepted': risk_node}}
            said = f"{paused_reason}, the quorum risk accepted for {risk_node}"
        elif accept_ocfs2:
            # MK Dec 2026 - only what ocfs2_maint lets an admin accept, a small domain with its node typed
            details = state.get('paused_details') or {}
            code, risk_node = details.get('code'), details.get('node') or state.get('current_node') or ''
            if paused_reason != ocfs2_maint.PAUSE_REASON or code not in ocfs2_maint.ACCEPTABLE:
                return jsonify({'error': 'Only a run paused for an OCFS2 risk an admin may accept can go on anyway'}), 400
            # MK Dec 2026 - the yes is for the hold the dialog showed: the run may have moved on to
            # another node or another hold since, and that one nobody has seen yet
            shown = data.get('hold')
            if not (isinstance(shown, dict) and shown.get('node') == risk_node and shown.get('code') == code):
                return jsonify({'error': f'The run is held for {code} on {risk_node} now, not for what was '
                                         f'accepted: look at it and accept again',
                                'code': 'OCFS2_HOLD_CHANGED', 'hold': {'node': risk_node, 'code': code}}), 409
            if code in ocfs2_maint.TYPED and typed != risk_node:
                return jsonify({'error': f'Type the node name to accept {code}', 'code': 'typed'}), 400
            risk = {'add': {'ocfs2_risk_accepted': f'{risk_node}:{code}'}}
            said = f"{paused_reason}, the OCFS2 risk {code} accepted for {risk_node}"
        if rolling_runs.worker_here(cluster_id, manager):
            log_audit(usr, 'node.rolling_update_resumed', f"Rolling update continued (was paused: {said})",
                      cluster=name)
            rolling_runs.change(manager, status='running', log=f"▶ Resumed (was: {said})", **risk)
            return jsonify({'success': True, 'message': 'Resumed', 'was_paused_for': paused_reason})
        nodes = list(state.get('nodes') or [])
        resume = dict(state.get('resume_at') or {})
        if 'index' not in resume:
            resume = {'index': int(state.get('current_index') or 0), 'phase': rolling_runs.resume_phase(state)}
        resume['recheck'] = True
        at = int(resume['index'])
        node = nodes[at] if 0 <= at < len(nodes) else ''
        log_audit(usr, 'node.rolling_update_resumed',
                  f"Rolling update continued at {node or 'its end'} (was paused: {said})", cluster=name)
        rolling_runs.change(manager, status='running', paused_reason=None, paused_details=None, resume_at=None,
                            current_index=at, current_node=node, current_step=resume['phase'],
                            log=f"▶ Continued by {usr} (was: {said})"
                                + (f" - {node} is looked at again before the run goes on" if node else ''),
                            **risk)
        _launch_rolling_update(manager, cluster_id, usr, resume)
    return jsonify({'success': True, 'message': 'Resumed', 'was_paused_for': paused_reason})


@bp.route('/api/clusters/<cluster_id>/updates/rolling/clear', methods=['POST'])
@require_auth(perms=['node.update'])
def clear_rolling_update_status(cluster_id):
    """Clear completed/cancelled rolling update status (dismiss notification)

    The run stays in the history."""
    # NS Jul 2026 (CodeAnt re-scan auth-bypass/IDOR) - cluster-scoped route was missing the tenant gate
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    state = rolling_runs.current(manager)
    if state:
        # Only clear if not currently running
        if state.get('status') in rolling_runs.OVER and rolling_runs.dismiss(manager):
            return jsonify({'success': True, 'message': 'Status cleared'})
        return jsonify({'error': 'Cannot clear running update'}), 400
    
    return jsonify({'success': True, 'message': 'Nothing to clear'})


@bp.route('/api/clusters/<cluster_id>/updates/rolling/history', methods=['GET'])
@require_auth(perms=['node.view'])
def get_rolling_update_history(cluster_id):
    """The last rolling updates of a cluster, newest first, with how each ended

    MK Oct 2026 - their logs name guests and the run is the whole cluster's: a caller confined
    to part of it gets nothing, as for the run itself."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    try:
        return jsonify({'runs': rolling_runs.history(cluster_id)})
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to read the rolling update history')}), 500


@bp.route('/api/clusters/<cluster_id>/updates/rolling/plan', methods=['GET'])
@require_auth(perms=['node.update'])
def get_rolling_update_plan(cluster_id):
    """MK Oct 2026 (#763, #954) - what moving the templates and letting negative affinity
    rules give way would change, for the dialog before a rolling update starts. Reads only.
    The whole cluster's templates and HA rules: confined callers get nothing, as for the
    run itself."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    mgr = cluster_managers[cluster_id]
    if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
        return jsonify({'supported': False})
    try:
        return jsonify(mgr.evacuation_plan())
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to read the rolling update plan')}), 500



# ============================================
# APT Repository Management
# APT repo management per node
# ============================================

# Standard Proxmox repositories
# Note: Proxmox 8.x uses .sources files (DEB822 format) instead of .list
# The API handles both formats, we match by URI
PROXMOX_REPOS = {
    'pve-enterprise': {
        'name': 'Proxmox VE Enterprise',
        'file': '/etc/apt/sources.list.d/pve-enterprise.list',  # Legacy
        'sources_file': '/etc/apt/sources.list.d/pve-enterprise.sources',  # New format
        'line': 'deb https://enterprise.proxmox.com/debian/pve bookworm pve-enterprise',
        'description': 'Stable enterprise repository (requires subscription)',
        'requires_subscription': True,
        'match_uri': 'enterprise.proxmox.com/debian/pve'
    },
    'pve-no-subscription': {
        'name': 'Proxmox VE No-Subscription',
        'file': '/etc/apt/sources.list.d/pve-no-subscription.list',
        'sources_file': '/etc/apt/sources.list.d/pve-no-subscription.sources',
        'line': 'deb http://download.proxmox.com/debian/pve bookworm pve-no-subscription',
        'description': 'Testing/community repository (no subscription required)',
        'requires_subscription': False,
        'match_uri': 'download.proxmox.com/debian/pve'
    },
    'ceph-squid': {
        'name': 'Ceph Squid (19.x)',
        'file': '/etc/apt/sources.list.d/ceph.list',
        'sources_file': '/etc/apt/sources.list.d/ceph.sources',
        'line': 'deb http://download.proxmox.com/debian/ceph-squid bookworm no-subscription',
        'description': 'Ceph Squid storage repository (newest)',
        'requires_subscription': False,
        'match_uri': 'ceph-squid'
    },
    'ceph-reef': {
        'name': 'Ceph Reef (18.x)',
        'file': '/etc/apt/sources.list.d/ceph.list',
        'sources_file': '/etc/apt/sources.list.d/ceph.sources',
        'line': 'deb http://download.proxmox.com/debian/ceph-reef bookworm no-subscription',
        'description': 'Ceph Reef storage repository',
        'requires_subscription': False,
        'match_uri': 'ceph-reef'
    },
    'ceph-quincy': {
        'name': 'Ceph Quincy (17.x)',
        'file': '/etc/apt/sources.list.d/ceph.list',
        'sources_file': '/etc/apt/sources.list.d/ceph.sources',
        'line': 'deb http://download.proxmox.com/debian/ceph-quincy bookworm no-subscription',
        'description': 'Ceph Quincy storage repository (older)',
        'requires_subscription': False,
        'match_uri': 'ceph-quincy'
    },
    'ceph-enterprise': {
        'name': 'Ceph Enterprise',
        'file': '/etc/apt/sources.list.d/ceph.list',
        'sources_file': '/etc/apt/sources.list.d/ceph.sources',
        'line': 'deb https://enterprise.proxmox.com/debian/ceph-squid bookworm enterprise',
        'description': 'Ceph Enterprise repository (requires subscription)',
        'requires_subscription': True,
        'match_uri': 'enterprise.proxmox.com/debian/ceph'
    }
}


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/repos', methods=['GET'])
@require_auth(perms=['node.view'])
def get_node_repos(cluster_id, node):
    """Get APT repository configuration for a node
    
    MK: Fixed to match by full URI path, not just domain
    e.g. /debian/pve vs /debian/ceph-reef
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # the host's package sources, read like they are changed
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]

    # XCP-ng uses yum, not apt - repo management not supported via this endpoint
    if getattr(mgr, 'cluster_type', 'proxmox') == 'xcpng':
        return jsonify({'error': 'Repository management not available for XCP-ng clusters'}), 400

    try:
        host, port = mgr.host, mgr.api_port

        # Get all repos via Proxmox API
        file_url = f"https://{host}:{port}/api2/json/nodes/{node}/apt/repositories"
        r = mgr._create_session().get(file_url, timeout=10)
        
        if r.status_code != 200:
            return jsonify({'error': 'Failed to get repositories from Proxmox API'}), 500
        
        api_data = r.json().get('data', {})
        api_files = api_data.get('files', [])
        
        logging.debug(f"[REPOS] Got {len(api_files)} files from Proxmox API for node {node}")
        for f in api_files:
            logging.debug(f"[REPOS] File: {f.get('path')} with {len(f.get('repositories', []))} repos")
        
        repos = []
        
        # Check each known repo
        for repo_id, repo_info in PROXMOX_REPOS.items():
            repo_data = {
                'id': repo_id,
                'name': repo_info['name'],
                'description': repo_info['description'],
                'file': repo_info['file'],  # Expected file (may differ from actual)
                'actual_file': None,  # Where we actually found it
                'expected_line': repo_info['line'],
                'requires_subscription': repo_info.get('requires_subscription', False),
                'enabled': False,
                'exists': False,
                'content': None,
                'index': None  # Index within the file for toggle
            }
            
            # Use the match_uri if defined, otherwise parse from line
            match_uri = repo_info.get('match_uri', '')
            if not match_uri:
                expected_parts = repo_info['line'].split()
                expected_url = expected_parts[1] if len(expected_parts) > 1 else ''
                url_without_proto = expected_url.replace('https://', '').replace('http://', '')
                url_parts = url_without_proto.split('/')
                match_uri = '/'.join(url_parts[:3]) if len(url_parts) >= 3 else url_without_proto
            
            logging.debug(f"[REPOS] Looking for {repo_id}: match_uri={match_uri}")
            
            # Search in ALL files
            for file_info in api_files:
                file_path = file_info.get('path', '')
                
                for idx, repo_entry in enumerate(file_info.get('repositories', [])):
                    repo_uris = repo_entry.get('URIs', [])
                    
                    for uri in repo_uris:
                        uri_clean = uri.replace('https://', '').replace('http://', '')
                        
                        # Match by the match_uri string
                        if match_uri in uri_clean:
                            repo_data['exists'] = True
                            repo_data['actual_file'] = file_path
                            repo_data['index'] = idx
                            
                            # Proxmox API: Enabled is 1 for enabled, 0 for disabled
                            enabled_val = repo_entry.get('Enabled')
                            if enabled_val is None:
                                repo_data['enabled'] = True
                            else:
                                repo_data['enabled'] = (enabled_val == 1)
                            
                            repo_data['content'] = repo_entry
                            repo_data['file'] = file_path
                            logging.info(f"[REPOS] Found {repo_id} in {file_path}[{idx}]: enabled={repo_data['enabled']}, uri={uri}")
                            break
                    
                    if repo_data['exists']:
                        break
                
                if repo_data['exists']:
                    break
            
            repos.append(repo_data)
        
        # Also add any other Proxmox-related repos found that we don't have defined
        # This helps when Proxmox adds new repos
        known_uris = set()
        for repo_info in PROXMOX_REPOS.values():
            known_uris.add(repo_info.get('match_uri', ''))
        
        for file_info in api_files:
            file_path = file_info.get('path', '')
            
            for idx, repo_entry in enumerate(file_info.get('repositories', [])):
                repo_uris = repo_entry.get('URIs', [])
                
                for uri in repo_uris:
                    uri_clean = uri.replace('https://', '').replace('http://', '')
                    
                    # Only show Proxmox-related repos that aren't already in our list
                    if ('proxmox.com' in uri_clean or 'download.proxmox' in uri_clean):
                        # Check if this is already covered by known repos
                        already_known = any(known_uri in uri_clean for known_uri in known_uris if known_uri)
                        
                        if not already_known:
                            # This is an unknown Proxmox repo - show it
                            enabled_val = repo_entry.get('Enabled')
                            is_enabled = enabled_val == 1 if enabled_val is not None else True
                            
                            # Generate a unique ID
                            repo_id_other = f"other-{hash(uri) % 10000}"
                            
                            repos.append({
                                'id': repo_id_other,
                                'name': uri_clean.split('/')[0],  # Domain as name
                                'description': f'Found in {file_path}',
                                'file': file_path,
                                'actual_file': file_path,
                                'expected_line': f"deb {uri}",
                                'requires_subscription': 'enterprise' in uri_clean.lower(),
                                'enabled': is_enabled,
                                'exists': True,
                                'content': repo_entry,
                                'index': idx,
                                'uri': uri,
                                'is_other': True  # Flag for UI
                            })
        
        return jsonify({
            'success': True,
            'node': node,
            'repositories': repos
        })
        
    except Exception as e:
        logging.error(f"Failed to get repositories: {e}")
        return jsonify({'error': 'Failed to get repositories'}), 500


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/repos/<repo_id>', methods=['PUT'])
@require_auth(perms=['node.update'])
def update_node_repo(cluster_id, node, repo_id):
    """Enable or disable a repository on a node
    
    MK: Fixed to match by full URI path, not just domain
    NS: Extended to support "other" repos by file path and index
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]

    if getattr(mgr, 'cluster_type', 'proxmox') == 'xcpng':
        return jsonify({'error': 'Repository management not available for XCP-ng clusters'}), 400

    data = request.get_json() or {}
    enabled = data.get('enabled', True)

    # Check if this is a known repo or an "other" repo
    if repo_id.startswith('other-'):
        # For "other" repos, we need the file path and index from the request
        file_path = data.get('file')
        repo_index = data.get('index')
        
        if file_path is None or repo_index is None:
            return jsonify({'error': 'file and index required for custom repository toggle'}), 400
        
        repo_name = data.get('name', repo_id)
    elif repo_id not in PROXMOX_REPOS:
        return jsonify({'error': f'Unknown repository: {repo_id}'}), 400
    else:
        repo_info = PROXMOX_REPOS[repo_id]
        repo_name = repo_info['name']
    
    try:
        host, port = mgr.host, mgr.api_port
        
        # Use Proxmox API to modify repository
        url = f"https://{host}:{port}/api2/json/nodes/{node}/apt/repositories"
        
        # For known repos, we need to find them first
        if not repo_id.startswith('other-'):
            # First get current repos to find the index
            r = mgr._create_session().get(url, timeout=10)
            if r.status_code != 200:
                return jsonify({'error': 'Failed to get current repositories'}), 500
            
            api_repos = r.json().get('data', {})
            
            # Use match_uri for consistent matching
            match_uri = repo_info.get('match_uri', '')
            if not match_uri:
                expected_parts = repo_info['line'].split()
                expected_url = expected_parts[1] if len(expected_parts) > 1 else ''
                url_without_proto = expected_url.replace('https://', '').replace('http://', '')
                url_parts = url_without_proto.split('/')
                match_uri = '/'.join(url_parts[:3]) if len(url_parts) >= 3 else url_without_proto
            
            # Find the repo in ANY file
            repo_index = None
            found_file_path = None
            
            for file_info in api_repos.get('files', []):
                current_path = file_info.get('path', '')
                
                for idx, repo_entry in enumerate(file_info.get('repositories', [])):
                    repo_uris = repo_entry.get('URIs', [])
                    for uri in repo_uris:
                        uri_clean = uri.replace('https://', '').replace('http://', '')
                        # Match by match_uri
                        if match_uri in uri_clean:
                            repo_index = idx
                            found_file_path = current_path
                            logging.info(f"[REPOS] Found {repo_id} at index {idx} in {current_path}")
                            break
                    if repo_index is not None:
                        break
                if repo_index is not None:
                    break
            
            if repo_index is None:
                return jsonify({
                    'error': 'Repository not found. Manual setup required.',
                    'hint': f'Add the repository to /etc/apt/sources.list or create {repo_info["file"]}'
                }), 400
        else:
            # For "other" repos, we already have file_path and repo_index from the request
            found_file_path = file_path
        
        # Toggle the repo
        toggle_url = f"https://{host}:{port}/api2/json/nodes/{node}/apt/repositories"
        payload = {
            'path': found_file_path,
            'index': repo_index,
            'enabled': 1 if enabled else 0
        }
        
        logging.info(f"[REPOS] Toggling {repo_id}: path={found_file_path}, index={repo_index}, enabled={enabled}")
        
        r = mgr._create_session().post(toggle_url, data=payload, timeout=10)
        
        if r.status_code in [200, 204]:
            action = 'enabled' if enabled else 'disabled'
            log_audit(request.session['user'], 'node.repo.updated', 
                     f"Repository {repo_name} {action} on {node}")
            
            return jsonify({
                'success': True,
                'message': f"Repository {repo_name} {action}",
                'repo': repo_id,
                'enabled': enabled
            })
        else:
            return jsonify({
                'error': f'Failed to update repository: {r.status_code}',
                'details': r.text
            }), 500
        
    except Exception as e:
        logging.error(f"[API] Failed to update repository: {e}")
        return jsonify({'error': 'Failed to update repository'}), 500


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/repos/refresh', methods=['POST'])
@require_auth(perms=['node.update'])
def refresh_node_repos(cluster_id, node):
    """Run apt update on a node to refresh package lists"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]

    # XCP-ng uses yum - use refresh_node_apt which handles both
    if getattr(mgr, 'cluster_type', 'proxmox') == 'xcpng':
        try:
            # JB Nov 2026 - it answers a failed yum or SSH login, it does not raise
            result = mgr.refresh_node_apt(node)
            if not result.get('success'):
                return jsonify({'error': result.get('error') or 'Failed to refresh package list'}), 500
            return jsonify({'success': True, 'message': 'Package list refresh started'})
        except Exception as e:
            logging.error(f"[API] Failed to refresh packages: {e}")
            return jsonify({'error': 'Failed to refresh package list'}), 500

    try:
        host, port = mgr.host, mgr.api_port
        url = f"https://{host}:{port}/api2/json/nodes/{node}/apt/update"

        r = mgr._create_session().post(url, timeout=30)
        
        if r.status_code == 200:
            task_id = r.json().get('data')
            return jsonify({
                'success': True,
                'message': 'Package list refresh started',
                'task_id': task_id
            })
        else:
            return jsonify({'error': f'Failed to refresh: {r.status_code}'}), 500
            
    except Exception as e:
        logging.error(f"[API] Failed to refresh repositories: {e}")
        return jsonify({'error': 'Failed to refresh repositories'}), 500


@bp.route('/api/timezones', methods=['GET'])
def get_timezones_api():
    """Get list of available timezones"""
    # Return a static list - works for any cluster
    return jsonify([
        'UTC', 'Europe/Berlin', 'Europe/Vienna', 'Europe/Zurich', 'Europe/London',
        'Europe/Paris', 'Europe/Amsterdam', 'Europe/Brussels', 'Europe/Rome',
        'Europe/Madrid', 'Europe/Warsaw', 'Europe/Prague', 'Europe/Budapest',
        'America/New_York', 'America/Chicago', 'America/Los_Angeles',
        'Asia/Tokyo', 'Asia/Shanghai', 'Asia/Singapore',
        'Australia/Sydney', 'Pacific/Auckland',
    ])


# ==================== END NODE MANAGEMENT API ENDPOINTS ====================

# ============================================
# WebSocket Live Updates
# ============================================

# =====================================================
# MK: Feb 2026 - LDAP Test Connection
# =====================================================

@bp.route('/api/settings/ldap/test', methods=['POST'])
@require_auth(perms=['admin.settings'])
def test_ldap():
    """Test LDAP connection and optionally test user authentication"""
    refused = _refuse_confined_settings()
    if refused:
        return refused
    data = request.json or {}
    
    # NS: Build config from request data (for testing before save)
    saved = load_server_settings()
    
    config = {
        'enabled': True,  # Force enabled for test
        'server': str(data.get('ldap_server', saved.get('ldap_server', '')) or '').strip(),
        'port': sanitize_int(data.get('ldap_port', saved.get('ldap_port', 389)), default=389, min_val=1, max_val=65535),
        'use_ssl': data.get('ldap_use_ssl', saved.get('ldap_use_ssl', False)),
        'use_starttls': data.get('ldap_use_starttls', saved.get('ldap_use_starttls', False)),
        'bind_dn': data.get('ldap_bind_dn', saved.get('ldap_bind_dn', '')),
        'bind_password': data.get('ldap_bind_password', ''),
        'base_dn': data.get('ldap_base_dn', saved.get('ldap_base_dn', '')),
        'user_filter': data.get('ldap_user_filter', saved.get('ldap_user_filter', '(&(objectClass=person)(sAMAccountName={username}))')),
        'username_attribute': data.get('ldap_username_attribute', saved.get('ldap_username_attribute', 'sAMAccountName')),
        'email_attribute': data.get('ldap_email_attribute', saved.get('ldap_email_attribute', 'mail')),
        'display_name_attribute': data.get('ldap_display_name_attribute', saved.get('ldap_display_name_attribute', 'displayName')),
        'verify_tls': data.get('ldap_verify_tls', saved.get('ldap_verify_tls', False)),
        'ca_cert': data.get('ldap_ca_cert', saved.get('ldap_ca_cert', '')),
    }

    from pegaprox.utils.ldap import (LDAP_REFERRAL_HINT, ldap_bind_answer, ldap_ca_cert_clean,
                                     ldap_referrals, ldap_split_server, ldap_tls, ldap_tls_hint,
                                     ldap_transport)
    config['ca_cert'], _ca_error = ldap_ca_cert_clean(config['ca_cert'])
    if _ca_error:
        return jsonify({'error': _ca_error, 'code': 'LDAP_CA_CERT_INVALID'}), 400
    # MK Nov 2026 - a scheme in the server taken apart the way the save does it, so the test
    # runs what a save of this form stores
    _host, _scheme_ssl, _url_port = ldap_split_server(config['server'])
    if _scheme_ssl is not None:
        config['server'], config['use_ssl'] = _host, _scheme_ssl
        if _scheme_ssl:
            config['use_starttls'] = False
        if _url_port:
            config['port'] = _url_port

    # MK Nov 2026 - read as text above (a null or a number had no .strip() below), and an
    # empty or blank one is turned down before anything is done with the stored password
    if not config['server']:
        return jsonify({'error': 'LDAP server is required'}), 400

    # Use saved password if masked
    stored_password = False
    if not config['bind_password'] or config['bind_password'] == '********':
        # MK Nov 2026 - only for the saved server: a test against another one would hand it
        # the stored bind password. The SMTP test draws the same line.
        same = _ldap_endpoint(config['server'], config['port']) == _ldap_endpoint(saved.get('ldap_server'),
                                                                                 saved.get('ldap_port'))
        if config['bind_dn'] and saved.get('ldap_bind_password') and not same:
            return jsonify({'error': 'A bind password is required to test a server other than the saved one',
                            'code': 'CREDENTIAL_REQUIRED'}), 400
        config['bind_password'] = get_db()._decrypt(saved.get('ldap_bind_password', '')) if same else ''  # MK: Decrypt stored credential
        stored_password = bool(config['bind_dn'] and config['bind_password'])

    try:
        import ldap3
        from ldap3 import Server, Connection, ALL, SUBTREE
        from ldap3.utils.conv import escape_filter_chars
    except ImportError:
        return jsonify({'error': 'ldap3 module not installed. Run: pip install ldap3'}), 500

    results = {'steps': []}

    try:
        # Step 1: Connect to server
        # MK: Mar 2026 - use verify_tls from config instead of hardcoded CERT_NONE (#108)
        # MK Nov 2026 - and the pasted CA, built by the same helper the login uses
        tls_config = ldap_tls(bool(config['use_ssl'] or config['use_starttls']),
                              config['verify_tls'], config['ca_cert'])
        
        server = Server(config['server'], port=config['port'], 
                       use_ssl=config['use_ssl'], tls=tls_config, 
                       get_info=ALL, connect_timeout=10)
        
        # Step 2: Bind with service account
        # NS: same fix as ldap_authenticate - starttls before bind!!
        use_starttls = config['use_starttls'] and not config['use_ssl']
        # no referrals followed with the check on, as in ldap_authenticate; without it they
        # are, also from LDAPS to a plain ldap:// one, as the login does
        follow = not ldap_transport(config['server'], config['use_ssl'], config['use_starttls'],
                                    config['verify_tls'])[1]
        # MK Jan 2027 - the request picks the base DN and the check, and a directory answers
        # a base it does not hold with a server named after it, where ldap3 binds with the DN
        # and password it holds. So the stored password follows a referral here only where a
        # login with the saved settings takes it too
        withheld = follow and stored_password and _ldap_password_referred(
            dict(saved, ldap_server=config['server'], ldap_use_ssl=config['use_ssl'],
                 ldap_use_starttls=config['use_starttls'], ldap_verify_tls=config['verify_tls'],
                 ldap_base_dn=config['base_dn']), saved)
        follow = follow and not withheld
        referral_hint = LDAP_REFERRAL_HINT if not withheld else (
            'The directory referred the search to another server. The stored bind password does not go '
            'there for a base DN or a certificate check other than the saved ones: enter the bind '
            'password to test these settings.')
        
        if config['bind_dn'] and config['bind_password']:
            conn = Connection(server, user=config['bind_dn'], password=config['bind_password'],
                            raise_exceptions=True, auto_referrals=follow)
        else:
            conn = Connection(server, raise_exceptions=True, auto_referrals=follow)
        
        try:
            conn.open()
            # Issue #70: Report "Server connection" AFTER conn.open() -- Server() doesn't actually connect
            results['steps'].append({'step': 'Server connection', 'status': 'ok', 'detail': f"{config['server']}:{config['port']}"})
            
            if use_starttls:
                conn.start_tls()
                results['steps'].append({'step': 'STARTTLS', 'status': 'ok'})
            # MK Nov 2026 - what the passwords of the binds below travel over, once it is up,
            # read off the connection: a check that failed has raised by now
            kind = 'ldaps' if getattr(server, 'ssl', False) else \
                'starttls' if getattr(conn, 'tls_started', False) else 'plain'
            results['steps'].append(_ldap_transport_step(
                kind, kind != 'plain' and tls_config is not None and bool(config['verify_tls']),
                config['ca_cert']))
            
            # the login counts a bind only when it says so (ldap_authenticate), and so does this
            if not conn.bind():
                raise RuntimeError(f'The directory did not accept the bind, it answered {ldap_bind_answer(conn)}')
            
            if config['bind_dn'] and config['bind_password']:
                results['steps'].append({'step': 'Service account bind', 'status': 'ok', 'detail': config['bind_dn']})
            else:
                results['steps'].append({'step': 'Anonymous bind', 'status': 'ok'})
            
            # Step 3: Search base DN
            if config['base_dn']:
                conn.search(config['base_dn'], '(objectClass=*)', search_scope='BASE', attributes=['objectClass'])  # Issue #70: 'dn' is not a valid attribute
                refs = ldap_referrals(conn)
                if refs:
                    # another server holds it; with the check on that referral is not followed
                    results['steps'].append({'step': 'Base DN accessible', 'status': 'warning',
                                             'detail': f"{config['base_dn']} - referred to {', '.join(refs)}"})
                    results['hint'] = referral_hint
                else:
                    results['steps'].append({'step': 'Base DN accessible', 'status': 'ok', 'detail': config['base_dn']})
            
            # Step 4: Optional - test user search
            test_username = data.get('test_username', '')
            if test_username and config['base_dn']:
                user_filter = config['user_filter'].replace('{username}', escape_filter_chars(test_username))
                conn.search(config['base_dn'], user_filter, search_scope=SUBTREE,
                           attributes=[config['username_attribute'], config['email_attribute'], 
                                      config['display_name_attribute'], 'memberOf'])
                
                if conn.entries:
                    entry = conn.entries[0]
                    user_info = {
                        'dn': str(entry.entry_dn),
                        'email': str(entry[config['email_attribute']]) if config['email_attribute'] in entry else '',
                        'display_name': str(entry[config['display_name_attribute']]) if config['display_name_attribute'] in entry else '',
                        'groups': len(entry['memberOf']) if 'memberOf' in entry else 0
                    }
                    results['steps'].append({'step': f'User search: {test_username}', 'status': 'ok', 'detail': user_info})
                else:
                    refs = ldap_referrals(conn)
                    results['steps'].append({'step': f'User search: {test_username}', 'status': 'warning',
                                             'detail': 'User not found' + (f" - referred to {', '.join(refs)}" if refs else '')})
                    if refs:
                        results['hint'] = referral_hint
            
            # LW: Get server info
            results['server_info'] = {
                'vendor': str(server.info.vendor_name) if server.info and server.info.vendor_name else 'Unknown',
                'naming_contexts': [str(nc) for nc in (server.info.naming_contexts or [])] if server.info else [],
            }
            
            results['success'] = True
            results['message'] = 'LDAP connection successful'
            
        finally:
            # Issue #70: Always clean up connection, even on error
            try:
                conn.unbind()
            except Exception:
                pass
        
    except Exception as e:
        results['success'] = False
        results['error'] = str(e)
        # Issue #70: Identify which step failed based on what succeeded so far
        completed = [s['step'] for s in results['steps']]
        if 'Server connection' not in completed:
            failed_step = 'Server connection'
        elif config['use_starttls'] and not config['use_ssl'] and 'STARTTLS' not in completed:
            failed_step = 'STARTTLS'
        elif not any('bind' in s.lower() for s in completed):
            failed_step = 'Bind'
        elif 'Base DN accessible' not in completed and config.get('base_dn'):
            failed_step = 'Base DN search'
        else:
            failed_step = 'Connection'
        results['steps'].append({'step': failed_step, 'status': 'error', 'detail': str(e)})
        # until the Transport step a failure is the connection or its TLS. What to do about a
        # certificate the check refused is the CA field, not switching the check off
        if 'Transport' not in completed and (config['use_ssl'] or config['use_starttls']):
            hint = ldap_tls_hint(e, config['server'])
            if hint:
                results['hint'] = hint
    
    return jsonify(results)


def _ldap_transport_step(kind, checked, ca_cert):
    """The Transport step of the LDAP test for what the connection runs over ('ldaps',
    'starttls' or 'plain'): plain text and an unchecked certificate are warnings, a checked
    one is ok."""
    if kind == 'plain':
        return {'step': 'Transport', 'status': 'warning',
                'detail': 'plain text - passwords cross the network readable'}
    name = 'LDAPS' if kind == 'ldaps' else 'STARTTLS'
    if not checked:
        return {'step': 'Transport', 'status': 'warning',
                'detail': f'{name} without certificate check - anyone on the path can pose as the directory'}
    return {'step': 'Transport', 'status': 'ok',
            'detail': f"{name}, certificate checked against "
                      + ('the CA certificate in the settings' if ca_cert else 'the system trust store')}
