# -*- coding: utf-8 -*-
"""
PegaProx Config Management - Layer 3
Encryption key management and config load/save.
"""

import os
import json
import logging
import base64
from pathlib import Path

from pegaprox.constants import CONFIG_DIR, KEY_FILE, CONFIG_FILE, CONFIG_FILE_ENCRYPTED
from pegaprox.core.db import get_db, ENCRYPTION_AVAILABLE
from pegaprox.core import ha
from pegaprox.globals import cluster_managers

try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.backends import default_backend
except ImportError:
    pass

def get_or_create_encryption_key():
    """Get the master key — now resolved by `pegaprox.core.keystore`.

    Kept as a back-compat shim so older imports (audit.py, plugins) keep
    working.  The actual resolution logic moved to keystore.load_master_key()
    which supports systemd LoadCredentialEncrypted, env vars, /etc/pegaprox/,
    user-config and the legacy CONFIG_DIR location (in priority order).

    MK May 2026 (Stufe 1+2 of the security-review response).
    """
    if not ENCRYPTION_AVAILABLE:
        return None
    try:
        from pegaprox.core.keystore import load_master_key
        return load_master_key().key_b64
    except Exception as e:
        logging.error(f"[CONFIG] keystore.load_master_key() failed: {e}")
        return None

def get_fernet():
    """Get Fernet encryption instance

    MK Dec 2026 - for reading only, what the versions before AES-256 sealed with it: nothing in
    PegaProx seals with Fernet (AES-128) any more. The legacy files are read through
    pegaprox/utils/pq_at_rest.py, which opens this seal and the AES-256-GCM one alike."""
    if not ENCRYPTION_AVAILABLE:
        return None

    key = get_or_create_encryption_key()
    if key:
        return Fernet(key)
    return None

def load_config():
    """Load configuration from SQLite database
    
    refactored to use SQLite
    Automatically migrates existing JSON/encrypted files on first run
    """
    logging.info("=== Loading config from SQLite ===")
    
    try:
        db = get_db()
        config = db.get_all_clusters()
        
        if config:
            logging.info(f"✓ Loaded {len(config)} clusters from SQLite: {list(config.keys())}")
            return config
        else:
            logging.info("No clusters in database yet")
            return {}
    except Exception as e:
        logging.error(f"Failed to load config from database: {e}")
        import traceback
        logging.error(traceback.format_exc())
        
        # Emergency fallback to legacy files
        logging.info("Attempting legacy fallback...")
        return _load_config_legacy()


def _load_config_legacy():
    """Legacy config loader - used as fallback if database fails

    NS May 2026 - plain-JSON CONFIG_FILE (clusters.json) fallback dropped. The
    only legacy path still trusted here is the Fernet-encrypted .enc file (which
    was already encrypted-at-rest). A plain-text spill would defeat the whole
    SQLCipher migration done in v0.9.10. If both DB load and the .enc fallback
    fail, return empty and let the caller deal with it — operator has to fix the
    DB, not bring back a JSON file.
    """
    # Encrypted-only legacy fallback
    # AES-256-GCM once a start has sealed it again, the old Fernet seal before
    if os.path.exists(CONFIG_FILE_ENCRYPTED):
        try:
            from pegaprox.utils.pq_at_rest import open_legacy_file, key_file_fernet
            # the key file's Fernet too, as db.py passes it: the master key may sit elsewhere now
            config = json.loads(open_legacy_file(CONFIG_FILE_ENCRYPTED, (key_file_fernet(),)).decode('utf-8'))
            if config:
                logging.info(f"✓ Loaded {len(config)} clusters from legacy encrypted file")
                return config
        except Exception as e:
            logging.error(f"Failed to load legacy encrypted config: {e}")

    return {}


def save_config(only=None):
    """Save configuration to SQLite database
    
    SQLite instead of JSON now

    MK Dec 2026 - `only`: one cluster id, whose row alone is written, and a row that cannot
    be written raises instead of being logged (save_cluster_row)
    """
    # MK Sep 2026 (#625) - on a standby the clusters rows are the active's, and this
    # writes every running manager's in-memory config back over them. The fallback
    # discovery on each reconnect gets here, so would a cluster the active deleted.
    # Nothing heals such a write: the standby asks with If-None-Match, and the active
    # answers 304 until it changes something itself.
    if not ha.is_active():
        logging.debug("save_config on a standby - the clusters rows are the active instance's")
        if only is not None:
            raise RuntimeError("the clusters rows are the active instance's")
        return False
    if only is not None and only not in cluster_managers:
        raise LookupError(f'no cluster {only}')
    if not cluster_managers:
        logging.warning("save_config called with no clusters - skipping")
        return False

    try:
        db = get_db()

        for cluster_id, manager in cluster_managers.items():
            if only is not None and cluster_id != only:
                continue
            # an ESXi host registered for XHM lives in vmware_servers. Saved here it would
            # come back at the next start as a Proxmox manager pointed at the ESXi host.
            if getattr(manager, 'cluster_type', None) == 'esxi':
                continue
            try:
                # Sanitize fallback_hosts
                fallback_hosts = getattr(manager.config, 'fallback_hosts', []) or []
                if not isinstance(fallback_hosts, list):
                    fallback_hosts = []
                fallback_hosts = [str(h) for h in fallback_hosts if h]

                cluster_data = {
                    'name': manager.config.name,
                    'host': manager.config.host,
                    'user': manager.config.user,
                    'pass': manager.config.pass_,
                    'ssl_verification': getattr(manager.config, 'ssl_verification', False),
                    'migration_threshold': getattr(manager.config, 'migration_threshold', 30),
                    'migration_tolerance': getattr(manager.config, 'migration_tolerance', 10),
                    'migration_cooldown': getattr(manager.config, 'migration_cooldown', 900),
                    'check_interval': getattr(manager.config, 'check_interval', 300),
                    'auto_migrate': getattr(manager.config, 'auto_migrate', False),
                    'balance_containers': getattr(manager.config, 'balance_containers', False),
                    'balance_local_disks': getattr(manager.config, 'balance_local_disks', False),
                    'proxlb_tags_enabled': bool(getattr(manager.config, 'proxlb_tags_enabled', False)),
                    'proxlb_pins_auto_migrate': bool(getattr(manager.config, 'proxlb_pins_auto_migrate', False)),
                    'proxlb_pins_strict': bool(getattr(manager.config, 'proxlb_pins_strict', False)),
                    'dry_run': getattr(manager.config, 'dry_run', False),
                    'enabled': getattr(manager.config, 'enabled', True),
                    'ha_enabled': getattr(manager.config, 'ha_enabled', False),
                    'fallback_hosts': fallback_hosts,
                    'ssh_user': getattr(manager.config, 'ssh_user', ''),
                    'ssh_key': getattr(manager.config, 'ssh_key', ''),
                    'ssh_port': getattr(manager.config, 'ssh_port', 22),
                    'ha_settings': getattr(manager.config, 'ha_settings', {}),
                    'excluded_nodes': getattr(manager.config, 'excluded_nodes', []),
                    'api_token_user': getattr(manager.config, 'api_token_user', ''),
                    'api_token_secret': getattr(manager.config, 'api_token_secret', ''),
                    'cluster_type': getattr(manager, 'cluster_type', 'proxmox'),
                    'vnc_tunnel': bool(getattr(manager.config, 'vnc_tunnel', False)),  # MK Apr 2026
                    'ssh_disabled': bool(getattr(manager.config, 'ssh_disabled', False)),  # MK Sep 2026 (#941)
                    'node_ui_suffix': getattr(manager.config, 'node_ui_suffix', '') or '',  # MK Aug 2026 (#689)
                    'transfer_network': getattr(manager.config, 'transfer_network', '') or '',
                    # NS May 2026 (#364) — load-balancer settings used to be set
                    # on the in-memory config object but never made it into the
                    # save dict, so they reverted on the next reload.
                    'predictive_balancing': bool(getattr(manager.config, 'predictive_balancing', False)),
                    'predictive_threshold': float(getattr(manager.config, 'predictive_threshold', 0.0) or 0.0),
                    'balance_cpu_weight': float(getattr(manager.config, 'balance_cpu_weight', 1.0) or 1.0),
                    'balance_mem_weight': float(getattr(manager.config, 'balance_mem_weight', 1.0) or 1.0),
                    'balance_io_weight': float(getattr(manager.config, 'balance_io_weight', 1.0) or 1.0),
                    'cpu_baseline': getattr(manager.config, 'cpu_baseline', '') or '',
                    'backup_sla_max_age_hours': int(getattr(manager.config, 'backup_sla_max_age_hours', 0) or 0),
                    # MK May 2026 — Proxmox API port override (default 8006). Direct-TLS only.
                    'api_port': int(getattr(manager.config, 'api_port', 8006) or 8006),
                    # MK Dec 2026 - unless the admin said host and api_port are a reverse proxy
                    'via_proxy': getattr(manager.config, 'via_proxy', False) is True,
                    'node_endpoints': getattr(manager.config, 'node_endpoints', {}) or {},
                    # MK Dec 2026 - a pause has to survive the next save and a restart
                    'paused': getattr(manager.config, 'paused', False) is True,
                    'paused_by': getattr(manager.config, 'paused_by', '') or '',
                    'paused_at': getattr(manager.config, 'paused_at', '') or '',
                    'paused_note': getattr(manager.config, 'paused_note', '') or '',
                    'pve_cluster_id': getattr(manager.config, 'pve_cluster_id', '') or '',
                }

                db.save_cluster(cluster_id, cluster_data)
            except Exception as e:
                logging.error(f"Error saving cluster {cluster_id}: {e}")
                if only is not None:
                    raise
                continue
        
        logging.debug(f"Saved {len(cluster_managers)} clusters to SQLite")
        return True
        
    except Exception as e:
        logging.error(f"Failed to save config to database: {e}")
        if only is not None:
            raise
        return False


def save_cluster_row(cluster_id):
    """MK Dec 2026 - the row of one cluster as its manager holds it now, written or raised.
    save_config logs a row that fails and goes on with the others: a pause or a resume has
    to know its own row was stored, or the next start undoes what the answer said."""
    save_config(only=cluster_id)


# old version, keep for reference
# def save_config_v1(config):
#     with open(CONFIG_FILE, 'w') as f:
#         json.dump(config, f, indent=2)



