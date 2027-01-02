# -*- coding: utf-8 -*-
"""storage management & ESXi import routes - split from monolith dec 2025, NS"""

import os
import json
import time
import logging
from pegaprox.utils.sanitization import sanitize_log_message as _sl  # CWE-117 tainted-log sanitiser
from pegaprox.utils.sanitization import redact_url, redact_secrets, url_without_login
from pegaprox.models.tasks import ssh_port_of
import threading
import uuid
import hashlib
import re
import shlex  # NS 2026-05-06: für storage-resize ssh commands, semgrep finding
from datetime import datetime
from flask import Blueprint, jsonify, request

from pegaprox.constants import *
from pegaprox.globals import *
from pegaprox.models.permissions import *
from pegaprox.core.db import get_db
from pegaprox.core import ha

from pegaprox.utils.auth import require_auth, load_users
from pegaprox.utils.audit import log_audit
from pegaprox.utils.rbac import user_can_access_vm
from pegaprox.core.cache import APIRateLimiter, StorageDataCache
from pegaprox.api.helpers import get_connected_manager, check_cluster_access, safe_error, parse_pve_error, scope_vm_rows, require_unconfined
from pegaprox.api.helpers import upstream_failure, require_guest_node
from pegaprox.api.helpers import is_incus, incus_read, incus_method, incus_missing, incus_failed, incus_caller, IncusMissing
from pegaprox.utils.ssh import get_paramiko, _ssh_track_connection, ssh_password_to, ssh_blocked_for, bare_host, node_login
from pegaprox import globals as _g
from pegaprox.utils.ssh import read_capped as _read_capped

bp = Blueprint('storage', __name__)

# ============================================
# NS: ESXi Integration - Dec 2025
# Uses native Proxmox ESXi storage import feature (PVE 8+)
# Much better than custom implementation - lets proxmox handle the heavy lifting
# ============================================

# Track ESXi storages we've added to proxmox clusters
# format: { cluster_id: { storage_id: { host, username, storage_name } } }
esxi_storages = {}

ESXI_CONFIG_FILE = os.path.join(CONFIG_DIR, 'esxi_storages.json')

def load_esxi_config():
    """Load ESXi storage config from SQLite database
    
    LW: this was added for vmware migration support
    useful for vmware to proxmox migrations
    NS: migrated to sqlite jan 2026
    """
    global esxi_storages
    try:
        db = get_db()
        cursor = db.conn.cursor()
        cursor.execute('SELECT * FROM esxi_storages WHERE enabled = 1')
        
        esxi_storages = {}
        for row in cursor.fetchall():
            try:
                config = json.loads(row['config'] or '{}')
                cluster_id = config.get('cluster_id', 'default')
                storage_id = row['name']
                
                if cluster_id not in esxi_storages:
                    esxi_storages[cluster_id] = {}
                
                esxi_storages[cluster_id][storage_id] = {
                    'host': row['host'],
                    'username': row['username'],
                    'datastore': row['datastore'],
                    'storage_name': storage_id,
                    **config
                }
            except:
                pass  # corrupted entries happen sometimes
        
    except Exception as e:
        logging.debug(f"Loading ESXi config from DB: {e}")
        # NS May 2026 - plain-JSON ESXI_CONFIG_FILE fallback removed (encrypted DB only).

def save_esxi_config():
    """Save ESXi storage config to SQLite database
    
    NS: no passwords stored here, those are handled separately with encryption
    """
    try:
        db = get_db()
        cursor = db.conn.cursor()
        
        for cluster_id, storages in esxi_storages.items():
            for storage_id, info in storages.items():
                cursor.execute('''
                    INSERT OR REPLACE INTO esxi_storages 
                    (name, host, username, datastore, enabled, config)
                    VALUES (?, ?, ?, ?, 1, ?)
                ''', (
                    storage_id,
                    info.get('host', ''),
                    info.get('username', ''),
                    info.get('datastore', ''),
                    json.dumps({'cluster_id': cluster_id, **{k:v for k,v in info.items() if k not in ['host', 'username', 'datastore']}})
                ))
        
        db.conn.commit()
    except Exception as e:
        logging.error(f"Couldn't save ESXi config to DB: {e}")

load_esxi_config()


@bp.route('/api/clusters/<cluster_id>/esxi-hosts', methods=['GET'])
@require_auth(perms=['storage.view'])
def get_esxi_hosts(cluster_id):
    """Get all ESXi storages configured for this cluster

    MK: Returns the esxi storages we've added to proxmox, not direct connections
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # MK Sep 2026 (audit) — the registered ESXi endpoints are infrastructure inventory:
    # hostnames, storage ids, their connection state. Nothing here is per-object, so a
    # caller confined to a pool or a single VM has no standing on it.
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    hosts = esxi_storages.get(cluster_id, {})
    
    result = []
    for storage_id, info in hosts.items():
        # check if storage is actualy online in proxmox
        connected = False
        try:
            # LW: query proxmox to see if the esxi storage is working
            storage_status = mgr._api_get(
                f"https://{mgr.host}:{mgr.api_port}/api2/json/storage/{storage_id}"
            )
            if storage_status and storage_status.status_code == 200:
                connected = True
        except:
            pass
        
        result.append({
            'id': storage_id,
            'host': info.get('host', ''),
            'connected': connected,
            'storage_name': info.get('storage_name', storage_id)
        })
    
    return jsonify(result)


@bp.route('/api/clusters/<cluster_id>/esxi-hosts', methods=['POST'])
@require_auth(perms=['cluster.admin'])
def connect_esxi_host(cluster_id):
    """Add ESXi host as Proxmox storage

    NS: This registers the ESXi as a storage in Proxmox using the native import feature
    Way more reliable than trying to do it ourselves with pyvmomi
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    data = request.json or {}
    
    host = data.get('host', '').strip()
    username = data.get('username', 'root')
    password = data.get('password', '')
    # NS Sep 2026 (Aikido 469089274) — this defaulted to True, so an omitted field turned OFF
    # certificate checking on the storage PVE creates. The UI's own checkbox renders unchecked
    # and does not send the key until it is touched, i.e. the dialog said "verify" while the
    # storage was created with skip-cert-verification=1. Default to verifying; a self-signed
    # ESXi still works, the operator just has to tick the box they are already being shown.
    # The bool() that stood here read like it sanitised the value and did not: bool("false") is
    # True, so a client sending the JSON *string* "false" would have turned verification off.
    # Only a real true / 1 / "true" counts as opt-out; anything else verifies.
    _skip_raw = data.get('skip_cert_verification', False)
    skip_verify = _skip_raw is True or _skip_raw == 1 or \
        (isinstance(_skip_raw, str) and _skip_raw.strip().lower() in ('true', '1', 'yes', 'on'))
    
    if not host or not password:
        return jsonify({'error': 'Host and password required'}), 400
    
    # generate storage name from host
    # MK: proxmox storage names can't have dots so we replace them
    storage_name = 'esxi-' + host.replace('.', '-').replace(':', '-')[:20]
    
    try:
        # Add ESXi as storage via Proxmox API
        # this is what the GUI does when you add an ESXi storage
        storage_data = {
            'storage': storage_name,
            'type': 'esxi',
            'server': host,
            'username': username,
            'password': password,
            'content': 'import',  # only for importing VMs
        }
        
        if skip_verify:
            storage_data['skip-cert-verification'] = 1
        
        response = mgr._api_post(
            f"https://{mgr.host}:{mgr.api_port}/api2/json/storage",
            data=storage_data
        )
        
        if response.status_code not in [200, 201]:
            # might already exist or other error
            err_text = response.text
            if 'already exists' in err_text.lower():
                logging.info(f"[ESXI] Storage {storage_name} already exists, reusing")
            else:
                logging.error(f"[ESXI] Failed to add storage: {err_text}")
                return jsonify({'error': f'Failed to add ESXi storage: {err_text}'}), 500
        
        # store in our config
        if cluster_id not in esxi_storages:
            esxi_storages[cluster_id] = {}
        
        # MK Jan 2027 - the id is the row's name in esxi_storages, unique across every cluster, and
        # save_esxi_config upserts by it. From the host alone, a second cluster registering the same
        # address (or a name hashing alike) replaced the first cluster's row, and at the next
        # start that cluster had lost the host. The id starts with the cluster now; a host this
        # cluster holds already keeps its id, an earlier host-only one too, and is updated in place
        storage_id = next((sid for sid, info in esxi_storages[cluster_id].items() if info.get('host') == host),
                          None) or f"{cluster_id}-{hashlib.md5(host.encode()).hexdigest()[:8]}"
        esxi_storages[cluster_id][storage_id] = {
            'host': host,
            'username': username,
            'storage_name': storage_name
            # no password stored
        }
        save_esxi_config()
        
        usr = request.session.get('user', 'system')
        log_audit(usr, 'esxi.storage_added', f"Added ESXi storage: {host} as {storage_name}")
        
        logging.info(f"[ESXI] Successfully added ESXi storage {storage_name} for {host}")
        
        return jsonify({
            'success': True,
            'id': storage_id,
            'storage_name': storage_name
        })
        
    except Exception as e:
        logging.error(f"[ESXI] Error adding storage: {e}")
        return jsonify({'error': safe_error(e, 'Failed to add ESXi storage')}), 500


@bp.route('/api/clusters/<cluster_id>/esxi-hosts/<host_id>', methods=['DELETE'])
@require_auth(perms=['cluster.admin'])
def disconnect_esxi_host(cluster_id, host_id):
    """Remove ESXi storage from Proxmox"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    hosts = esxi_storages.get(cluster_id, {})
    
    if host_id not in hosts:
        return jsonify({'error': 'ESXi storage not found'}), 404
    
    storage_name = hosts[host_id].get('storage_name', '')
    host = hosts[host_id].get('host', '')
    
    try:
        # remove storage from proxmox
        if storage_name:
            response = mgr._api_delete(
                f"https://{mgr.host}:{mgr.api_port}/api2/json/storage/{storage_name}"
            )
            # dont care too much if it fails, maybe already removed
            if response.status_code not in [200, 404]:
                logging.warning(f"[ESXI] Storage removal returned {response.status_code}")
    except Exception as e:
        logging.warning(f"[ESXI] Error removing storage: {e}")
    
    # the row goes too: save_esxi_config only upserts, so a row left behind is loaded again at restart
    db = None
    try:
        db = get_db()
        db.conn.execute('DELETE FROM esxi_storages WHERE name = ?', (host_id,))
        db.conn.commit()
    except Exception as e:
        logging.warning(f"[ESXI] Could not delete {host} from the database: {e}")
        # a DELETE left open on this connection would go through with the next commit
        if db is not None:
            try:
                db.conn.rollback()
            except Exception as rb:
                logging.warning(f"[ESXI] Could not roll the removal of {host} back: {rb}")
        return jsonify({'error': 'Failed to remove the ESXi host from the database'}), 500

    # remove from our config either way
    del esxi_storages[cluster_id][host_id]
    save_esxi_config()
    
    usr = request.session.get('user', 'system')
    log_audit(usr, 'esxi.storage_removed', f"Removed ESXi storage: {host}")
    
    return jsonify({'success': True})


@bp.route('/api/clusters/<cluster_id>/esxi-hosts/<host_id>/vms', methods=['GET'])
@require_auth(perms=['storage.view'])
def get_esxi_vms(cluster_id, host_id):
    """Get VMs from ESXi host via Proxmox storage API

    LW: This queries proxmox which queries esxi - we dont talk to esxi directly
    Much cleaner and handles auth/rate limiting for us
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # MK Sep 2026 (audit) — this enumerates every guest on a foreign ESXi host. They are
    # not PegaProx-managed VMs, so there is no ACL to consult and scope_vm_rows has
    # nothing to match on; the honest gate is that a confined caller has no business
    # reading another platform's inventory at all.
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    hosts = esxi_storages.get(cluster_id, {})
    
    if host_id not in hosts:
        return jsonify({'error': 'ESXi storage not found'}), 404
    
    storage_name = hosts[host_id].get('storage_name', '')
    if not storage_name:
        return jsonify({'error': 'Storage name not configured'}), 400
    
    try:
        # get a node to query from (any node works for shared storage queries)
        host, port = mgr.host, mgr.api_port
        nodes_resp = mgr._api_get(f"https://{host}:{port}/api2/json/nodes")
        nodes = []
        if nodes_resp.status_code == 200:
            nodes = [n['node'] for n in nodes_resp.json().get('data', [])]
        
        if not nodes:
            return jsonify({'error': 'No nodes available'}), 500
        
        node = nodes[0]
        
        # query storage content from proxmox
        # NS: this returns the VMs available for import
        response = mgr._api_get(
            f"https://{host}:{port}/api2/json/nodes/{node}/storage/{storage_name}/content"
        )
        
        if response.status_code != 200:
            logging.error(f"[ESXI] Failed to get storage content: {response.text}")
            return jsonify({'error': 'Failed to get VM list from ESXi'}), 500
        
        content = response.json().get('data', [])
        
        vms = []
        for item in content:
            # each item is a VM that can be imported
            volid = item.get('volid', '')
            
            # try to get more details via import-metadata
            vm_info = {
                'id': volid,
                'name': item.get('name', volid.split('/')[-1] if '/' in volid else volid),
                'volid': volid,
                'power_state': 'unknown',  # proxmox doesnt tell us this directly
                'guest_os': 'Unknown',
                'num_cpu': 0,
                'memory_mb': 0
            }
            
            # MK: try to get import metadata for more details
            try:
                meta_resp = mgr._api_get(
                    f"https://{host}:{port}/api2/json/nodes/{node}/storage/{storage_name}/import-metadata",
                    params={'volume': volid}
                )
                if meta_resp.status_code == 200:
                    meta = meta_resp.json().get('data', {})
                    
                    # parse the create-args for hardware info
                    create_args = meta.get('create-args', {})
                    vm_info['num_cpu'] = create_args.get('cores', create_args.get('sockets', 1))
                    vm_info['memory_mb'] = create_args.get('memory', 0)
                    vm_info['guest_os'] = create_args.get('ostype', 'Unknown')
                    
                    # use the proper name if available
                    if create_args.get('name'):
                        vm_info['name'] = create_args['name']
            except:
                pass  # metadata is optional, dont fail if we cant get it
            
            vms.append(vm_info)
        
        return jsonify(vms)
        
    except Exception as e:
        logging.error(f"[ESXI] Error listing VMs: {e}")
        return jsonify({'error': f'Failed to list VMs: {e}'}), 500



# ============================================
# Storage Balancing with Storage Clusters
# ============================================
# LW: Refactored Dec 2025 for enterprise scale (2000+ VMs, multiple clusters)
# NS: Added threading locks, rate limiting, caching - we had issues with race conditions

# Storage clusters configuration - saved per proxmox cluster
# Format: { cluster_id: { 'clusters': [ { id, name, storages: [], threshold, enabled, auto_balance, max_concurrent } ] } }
storage_clusters_config = {}
STORAGE_CLUSTERS_FILE = 'storage_clusters.json'
# MK Oct 2026 - save may only drop rows when memory holds what the table holds, so a load
# that failed must not turn the next save into a delete of every group it did not read
_storage_clusters_loaded = False

# Thread safety locks - MK: learned this the hard way with concurrent migrations
_storage_config_lock = threading.RLock()  # RLock allows same thread to acquire multiple times
_migration_lock = threading.Lock()
_cache_lock = threading.Lock()

# Track active auto-balance migrations to prevent duplicates
active_auto_migrations = {}
# groups the worker found it cannot compare, so it says so once
_unbalanceable_groups = set()

from pegaprox.core.cache import APIRateLimiter, StorageDataCache

# Global rate limiter instance
_api_rate_limiter = APIRateLimiter(calls_per_second=10, burst_limit=20)

# Global cache instance
_storage_cache = StorageDataCache()


def load_storage_clusters():
    """load storage cluster config from sqlite

    NS: storage clusters = ceph/gluster/etc pooled across nodes
    MK: migrated to sqlite jan 2026
    """
    global storage_clusters_config, _storage_clusters_loaded
    with _storage_config_lock:
        # until this load went through, memory may not be what the table holds
        _storage_clusters_loaded = False
        try:
            db = get_db()
            cursor = db.conn.cursor()
            # MK Oct 2026 - oldest row first: a rename before the fix left the old row next to
            # the renamed one, both with the same group id. The renamed row is newer (every
            # save re-inserts it), so it takes the old one's place and the next save drops the
            # old row instead of a PUT or DELETE landing on it.
            cursor.execute('SELECT * FROM storage_clusters WHERE enabled = 1 ORDER BY id')
            
            storage_clusters_config = {}
            for row in cursor.fetchall():
                cluster_id = row['cluster_id']
                if cluster_id not in storage_clusters_config:
                    storage_clusters_config[cluster_id] = {'clusters': []}
                
                sc = {
                    'name': row['name'],
                    'type': row['storage_type'],
                    'nodes': json.loads(row['nodes'] or '[]'),
                    **json.loads(row['config'] or '{}')
                }
                groups = storage_clusters_config[cluster_id]['clusters']
                same = [i for i, o in enumerate(groups) if sc.get('id') and o.get('id') == sc['id']]
                if same:
                    groups[same[0]] = sc
                else:
                    groups.append(sc)
            _storage_clusters_loaded = True
        except Exception as e:
            logging.warning(f"Loading storage clusters from DB: {e}")
            # NS May 2026 - plain-JSON STORAGE_CLUSTERS_FILE fallback removed (encrypted DB only).

def _storage_cluster_name(value):
    """A group name as the table can keep it, or None."""
    if not isinstance(value, str):
        return None
    name = value.strip()
    try:
        name.encode('utf-8')
    except UnicodeEncodeError:
        # a lone surrogate gets in through JSON and then fails every later save
        return None
    return name if 0 < len(name) <= 128 else None


def _storage_cluster_flag(value):
    """A switch of a request body, or None when it is none. "false" as a string was truthy
    and armed the userless auto-balance worker."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    return None


def _storage_cluster_members(value):
    """The member storage names of a body, or None when that is no list of names."""
    if not isinstance(value, list) or len(value) > 64:
        return None
    names = [v.strip() for v in value if isinstance(v, str) and v.strip()]
    return names if len(names) == len(value) else None


def save_storage_clusters():
    """save storage cluster config to sqlite

    MK Oct 2026 - the table now follows memory. This only ran INSERT OR REPLACE, so a deleted
    group, and the old name of a renamed one, stayed in the table and came back on the next
    load (restart, HA sync) with its auto_balance flag, and the worker moved disks again.
    """
    db = None
    with _storage_config_lock:
        try:
            db = get_db()
            cursor = db.conn.cursor()
            
            for cluster_id, config in storage_clusters_config.items():
                clusters = config.get('clusters', [])
                if _storage_clusters_loaded:
                    names = [sc.get('name', '') for sc in clusters]
                    if names:
                        cursor.execute(
                            'DELETE FROM storage_clusters WHERE cluster_id = ? AND enabled = 1 '
                            f'AND name NOT IN ({",".join("?" * len(names))})', (cluster_id, *names))
                    else:
                        cursor.execute('DELETE FROM storage_clusters WHERE cluster_id = ? AND enabled = 1',
                                       (cluster_id,))
                for sc in clusters:
                    cursor.execute('''
                        INSERT OR REPLACE INTO storage_clusters 
                        (cluster_id, name, storage_type, nodes, config, enabled)
                        VALUES (?, ?, ?, ?, ?, 1)
                    ''', (
                        cluster_id,
                        sc.get('name', ''),
                        sc.get('type', 'ceph'),
                        json.dumps(sc.get('nodes', [])),
                        json.dumps({k:v for k,v in sc.items() if k not in ['name', 'type', 'nodes']})
                    ))
            
            db.conn.commit()
        except Exception as e:
            if db is not None:
                try:
                    db.conn.rollback()
                except Exception:
                    pass
            logging.error(f"Error saving storage clusters to DB: {e}")

# Load on startup
load_storage_clusters()


def _bounded_worker_int(value, default, lo, hi):
    """Clamp a value the shared auto-balance worker will later compare against.

    MK Sep 2026 (audit) — max_concurrent and check_interval came straight off the request
    body and were stored as given. The worker does `len(still_active) >= sc.get(
    'max_concurrent', 1)` and `time.sleep(...)` on them, so a string or a negative from
    one storage.config holder raised inside the shared background thread and took
    auto-balance down for every cluster in the installation, not just theirs.
    """
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def _member_stats(members, rows, node):
    """One entry per member storage of a group, from the storage list `rows` of `node`
    (None when that read failed or there was no node to read from).

    NS Nov 2026 - a member that is not active, switched off, gone or without a size used to
    count as 0 % used. That made it the emptiest member of its group, and the status route
    and the worker both sent disks to it; a failed read gave an empty list that read as
    balanced. Only the usable members are compared now, the rest say what they are.
    """
    by_name = {r.get('storage'): r for r in (rows or []) if isinstance(r, dict)}
    out = []
    for name in members:
        row = by_name.get(name)
        entry = {'storage': name, 'type': (row or {}).get('type'), 'total': None, 'used': None,
                 'avail': None, 'usage_percent': None, 'usable': False, 'node': node,
                 'shared': bool(row['shared']) if row and 'shared' in row else None}
        total, used = (row or {}).get('total'), (row or {}).get('used')
        if rows is None:
            entry['state'] = 'unreadable'
        elif row is None:
            entry['state'] = 'missing'
        elif not row.get('enabled', 1):
            entry['state'] = 'disabled'
        elif not row.get('active', 1):
            entry['state'] = 'inactive'
        elif not isinstance(total, (int, float)) or total <= 0 or not isinstance(used, (int, float)):
            entry['state'] = 'no_size'
        else:
            entry.update(state='ok', usable=True, total=total, used=used, avail=row.get('avail', 0),
                         usage_percent=round(used / total * 100, 1))
        out.append(entry)
    return out


def _spread(stats):
    """(imbalance, fullest, emptiest) over the usable members; (None, None, None) with fewer
    than two of them, which is no figure at all rather than 0 points. MK Dec 2026 - an OCFS2
    member at its fill limit, of unknown level or kept from taking disks by its domain is no
    target (core/ocfs2_fill.py); it may still be the one disks leave."""
    from pegaprox.core import ocfs2_fill
    usable = sorted((s for s in stats if s.get('usable')), key=lambda s: s['usage_percent'], reverse=True)
    if len(usable) < 2:
        return None, None, None
    targets = [s for s in usable[1:] if ocfs2_fill.target_ok(s)]
    if not targets:
        return None, None, None
    return usable[0]['usage_percent'] - targets[-1]['usage_percent'], usable[0], targets[-1]


def _ocfs2_members(cluster_id, stats):
    """The members with what OCFS2 adds to them: the fill level counting the local alloc
    windows, the limit and whether they take disks. Members on no OCFS2 datastore stay as they
    are; nothing is read for a cluster without one."""
    from pegaprox.core import ocfs2_fill
    from pegaprox.background import ocfs2_aio
    if not stats or not ocfs2_aio.ocfs2_storages(cluster_id):
        return stats
    lv = ocfs2_fill.levels(None, cluster_id)
    return [ocfs2_fill.member_view(cluster_id, m, lv) for m in stats]


def _over_limit(stats):
    """(source, target): the fullest usable OCFS2 member at its fill limit and the emptiest
    member that takes disks and is emptier than it, else (None, None). A member as full as the
    locked one or fuller gets nothing from it: that only moves the shortage, past any threshold
    of the group. Such a locked member stays as it is; the status item fill_locked names it."""
    from pegaprox.core import ocfs2_fill
    full = sorted((s for s in stats if s.get('usable') and (s.get('ocfs2') or {}).get('locked')),
                  key=lambda s: s['usage_percent'], reverse=True)
    for src in full:
        others = _shed_targets(stats, src)
        if others:
            return src, others[0]
    return None, None


def _shed_targets(stats, src, like=None):
    """The members a disk off `src`, a member over its OCFS2 fill limit, may go to: usable,
    taking disks and emptier than it, the emptiest first. With `like` (the target _over_limit
    gave) only those whose guests are the same as for that one (_local_node)."""
    from pegaprox.core import ocfs2_fill
    out = sorted((s for s in stats if s.get('usable') and ocfs2_fill.target_ok(s)
                  and s['usage_percent'] < src['usage_percent']), key=lambda s: s['usage_percent'])
    if like is not None:
        out = [s for s in out if _local_node(src, s) == _local_node(src, like)]
    return out


def _shed_target(source, targets, disk_size):
    """MK Dec 2026 - the emptiest of `targets` that a disk of disk_size bytes off `source`
    fits on and leaves emptier than the source (_sheds_to), and that its own OCFS2 limit lets
    take it; None when none does. The emptiest member may have less room than a fuller but
    larger one: only trying that one left the disk where it was."""
    from pegaprox.core import ocfs2_fill
    for t in targets:
        if ocfs2_fill.balance_allows(t, max(int(disk_size or 0), 0)) and _sheds_to(source, t, disk_size):
            return t
    return None


def _level_after(member, adds):
    """The level in percent `member` would have with `adds` bytes more (fewer when negative),
    counted as its usage_percent is: on OCFS2 with what its nodes hold back. None without
    figures."""
    o = member.get('ocfs2') or {}
    if isinstance(o.get('size'), int) and o['size'] > 0 and isinstance(o.get('used'), int):
        return 100.0 * (o['used'] + (o.get('reserve') or 0) + adds) / o['size']
    total, used = member.get('total'), member.get('used')
    if isinstance(total, (int, float)) and total > 0 and isinstance(used, (int, float)):
        return 100.0 * (used + adds) / total
    return None


def _sheds_to(source, target, disk_size):
    """Whether a disk of disk_size bytes leaving `source`, a member over its OCFS2 fill limit,
    may go to `target`: it fits in what is free there, and the target with it stays emptier
    than the source without it. ocfs2_fill.balance_allows still holds an OCFS2 target to its
    own limit. A disk whose size cannot be read (None) stays: as 0 bytes it would fit anywhere."""
    if disk_size is None:
        return False
    size = max(int(disk_size), 0)
    free = target.get('avail')
    if not isinstance(free, (int, float)) or size >= free:
        return False
    to, left = _level_after(target, size), _level_after(source, -size)
    return to is not None and left is not None and to < left


def _shared_member(name, rows, online):
    """A shared member from its /cluster/resources rows, one per node that has it enabled.

    It is usable when a node that is up reports it available, and the figure is that node's.
    The rows carry no active flag: a status other than 'available' is a node that has no
    current figure for it, an inactive or unreachable mount for instance.
    """
    by_node = {r.get('node'): r for r in rows}
    up = [by_node[n] for n in online if by_node.get(n, {}).get('status') == 'available']
    sized = [r for r in up if isinstance(r.get('maxdisk'), (int, float)) and r['maxdisk'] > 0
             and isinstance(r.get('disk'), (int, float))]
    entry = {'storage': name, 'type': rows[0].get('plugintype'), 'total': None, 'used': None,
             'avail': None, 'usage_percent': None, 'usable': False, 'node': None, 'shared': True}
    if sized:
        r = sized[0]
        entry.update(state='ok', usable=True, node=r['node'], total=r['maxdisk'], used=r['disk'],
                     avail=max(r['maxdisk'] - r['disk'], 0),
                     usage_percent=round(r['disk'] / r['maxdisk'] * 100, 1))
    elif up:
        entry.update(state='no_size', node=up[0].get('node'))
    else:
        entry['state'] = 'unavailable'
    return entry


def _read_members(manager, host, port, members, acquire):
    """(stats, read_error) for the members of a group, or None when `acquire` (the rate
    limiter) said no.

    The shared members come from one /cluster/resources?type=storage read, which holds every
    node's view of them, so a node with a bad mount or one that is down no longer decides the
    group. A local member, and one that read does not list, still comes from the storage list
    of the first node that is up. read_error says why when no member could be read at all.
    """
    base = f"https://{host}:{port}/api2/json"
    nodes_response = manager._create_session().get(f"{base}/nodes", timeout=10)
    if nodes_response.status_code != 200:
        return (_member_stats(members, None, None),
                f"The node list could not be read (HTTP {nodes_response.status_code})")
    online = [n['node'] for n in nodes_response.json().get('data', []) or []
              if n.get('status', 'online') == 'online']
    if not online:
        return _member_stats(members, None, None), 'No node of the cluster is online'

    if not acquire():
        return None
    listed = {}
    resources = manager._create_session().get(f"{base}/cluster/resources?type=storage", timeout=10)
    if resources.status_code == 200:
        for r in resources.json().get('data', []) or []:
            if isinstance(r, dict) and r.get('type') == 'storage' and r.get('storage') in members:
                listed.setdefault(r['storage'], []).append(r)
    shared = {name: rows for name, rows in listed.items() if all(r.get('shared') for r in rows)}

    per_node, read_error = {}, None
    rest = [m for m in members if m not in shared]
    if rest:
        if not acquire():
            return None
        node = online[0]
        storage_response = manager._create_session().get(f"{base}/nodes/{node}/storage", timeout=10)
        rows = None
        if storage_response.status_code == 200:
            rows = storage_response.json().get('data', [])
        else:
            read_error = f"The storage list of {node} could not be read (HTTP {storage_response.status_code})"
        per_node = {s['storage']: s for s in _member_stats(rest, rows, node)}

    stats = [_shared_member(m, shared[m], online) if m in shared else per_node[m] for m in members]
    if not all(s['state'] == 'unreadable' for s in stats):
        read_error = None
    return stats, read_error


def _local_node(source, target):
    """The node whose guests may move between these two members, None for every node.

    A member that is not shared has one figure per node, and the one in hand is that of the
    node it was read on: only guests there may be moved on it.
    """
    for s in (source, target):
        if s.get('shared') is False:
            return s.get('node')
    return None


def _is_cdrom(value):
    # an ISO or a cloud-init drive sits on a storage too, and PVE moves neither
    return 'media=cdrom' in value.split(',')[1:]


def _guest_word(vm_type, vmid):
    return f"container {vmid}" if vm_type == 'lxc' else f"VM {vmid}"


def _move_call(vm_type, node, vmid, disk, storage):
    """(path, form) of the call that moves one disk of a guest to `storage` and drops the
    source. A container has no move_disk (PVE answers 501): its volumes (rootfs, mpN) move
    with move_volume, and only while it is stopped."""
    if vm_type == 'lxc':
        return f"/nodes/{node}/lxc/{vmid}/move_volume", {'volume': disk, 'storage': storage, 'delete': 1}
    return f"/nodes/{node}/qemu/{vmid}/move_disk", {'disk': disk, 'storage': storage, 'delete': 1}


CT_RUNNING_REASON = 'Proxmox VE moves the volume of a container only while the container is stopped'


def _pve_refusal(response):
    """What PVE said when it refused a call. It often puts the reason into the status line
    and sends {"data":null}, which is what the user was shown before."""
    import html
    text = response.text or ''
    try:
        # a message with a raw newline in it, as PVE sends them, is no valid JSON otherwise
        body = json.loads(text.replace('\n', ' ').replace('\r', '')) if text else None
    except ValueError:
        body = None
    reason = ' '.join(str(getattr(response, 'reason', '') or '').split())
    if isinstance(body, dict) and (body.get('message') or body.get('errors')):
        said = html.unescape(parse_pve_error(text))
    elif reason:
        said = reason[:300]
    elif text.strip() and body is None:
        said = html.unescape(parse_pve_error(text))
    else:
        return f'HTTP {response.status_code}'
    # escaped once, the same way on every branch: the alert showed &#x27; for a quote
    return html.escape(said, quote=False)


@bp.route('/api/clusters/<cluster_id>/storage-clusters', methods=['GET'])
@require_auth(perms=["storage.view"])
def get_storage_clusters(cluster_id):
    """Get all storage clusters for a proxmox cluster"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # MK Nov 2026 - the storage groups of the whole cluster, not for a confined caller
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    with _storage_config_lock:
        config = storage_clusters_config.get(cluster_id, {'clusters': []})
        # Return copy to prevent modification
        return jsonify(list(config.get('clusters', [])))


@bp.route('/api/clusters/<cluster_id>/storage-clusters', methods=['POST'])
@require_auth(perms=['storage.config'])
def create_storage_cluster(cluster_id):
    """Create a new storage cluster"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    # NS Aug 2026 (Aikido 469089261) — the auto_balance flag configured here drives a USERLESS
    # background worker (run_auto_storage_balance) that moves disks of EVERY VM in the cluster with no
    # per-VM authz. A background worker can't do per-VM checks, so confine the enable path to clusters
    # the caller's TENANT owns; a user who reached this cluster only via a VM-ACL / pool grant (the
    # #248/#555 fallbacks in check_cluster_access) must not enable cluster-wide balancing. Admins /
    # default-tenant (get_user_clusters None) unaffected.
    from pegaprox.utils.rbac import get_user_clusters as _guc
    from pegaprox.utils.auth import build_authz_user
    _usr = request.session.get('user', 'system')
    # #491 — floor an admin-owned scoped token to its effective_role before the tenant-ownership
    # check (matches check_cluster_access / trigger_balance_now), else the raw admin role bypasses it.
    # include_pools=False: a pool/VM-ACL reach (the #555/#248 fallbacks) must NOT arm the userless
    # cluster-wide balancing worker — only a caller whose TENANT owns the cluster may (Aikido 469089261
    # re-verify: the default include_pools=True re-added pool-reached clusters and defeated this guard).
    _allowed = _guc(build_authz_user(_usr, request.session), include_pools=False)
    if _allowed is not None and cluster_id not in _allowed:
        return jsonify({'error': 'Access denied'}), 403

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    data = request.json or {}
    name = _storage_cluster_name(data.get('name'))
    storages = _storage_cluster_members(data.get('storages', []))
    auto_balance = _storage_cluster_flag(data.get('auto_balance', False))
    # points of spread, the range the slider offers; the worker compares it as a number
    threshold = _bounded_worker_int(data.get('threshold', 20), 20, 5, 50)
    
    if not name:
        return jsonify({'error': 'A name of up to 128 characters is required'}), 400
    if storages is None:
        return jsonify({'error': 'storages must be a list of storage names'}), 400
    if auto_balance is None:
        return jsonify({'error': 'auto_balance must be true or false'}), 400
    if len(storages) < 2:
        return jsonify({'error': 'At least 2 storages required'}), 400
    
    with _storage_config_lock:
        if cluster_id not in storage_clusters_config:
            storage_clusters_config[cluster_id] = {'clusters': []}
        # the table keeps one row per name, so a second group of the same name replaced the
        # first one there and one of the two was gone after the next load
        if any(sc.get('name') == name for sc in storage_clusters_config[cluster_id]['clusters']):
            return jsonify({'error': 'A storage cluster with this name already exists'}), 409
        
        # Generate unique ID
        import uuid
        new_cluster = {
            'id': str(uuid.uuid4())[:8],
            'name': name,
            'storages': storages,
            'threshold': threshold,
            'enabled': True,
            'auto_balance': auto_balance,
            'max_concurrent': _bounded_worker_int(data.get('max_concurrent', 1), 1, 1, 32),
            'check_interval': _bounded_worker_int(data.get('check_interval', 3600), 3600, 60, 86400),  # seconds
            # the worker moves only above threshold + tolerance; the UI sent it and nothing kept it
            'tolerance': _bounded_worker_int(data.get('tolerance', 5), 5, 0, 20),
            'last_auto_run': None,
            'created': datetime.now().isoformat()
        }
        
        storage_clusters_config[cluster_id]['clusters'].append(new_cluster)
        save_storage_clusters()
    
    # Invalidate cache for this cluster
    _storage_cache.invalidate(cluster_id)
    
    # NS: Fixed audit log call - was causing 500 error
    user = request.session.get('user', 'unknown')
    manager = cluster_managers.get(cluster_id)
    cluster_name = manager.config.name if manager else cluster_id
    log_audit(user, 'storage_cluster.created', f"Created storage cluster '{name}' with storages: {', '.join(storages)}", cluster=cluster_name)
    
    return jsonify(new_cluster), 201


@bp.route('/api/clusters/<cluster_id>/storage-clusters/<sc_id>', methods=['PUT'])
@require_auth(perms=['storage.config'])
def update_storage_cluster(cluster_id, sc_id):
    """Update a storage cluster"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    # NS Aug 2026 (Aikido 469089261) — same tenant-ownership confinement as create: editing
    # auto_balance/enabled here arms the userless cluster-wide disk-move worker.
    from pegaprox.utils.rbac import get_user_clusters as _guc
    from pegaprox.utils.auth import build_authz_user
    _usr = request.session.get('user', 'system')
    # #491 — floor an admin-owned scoped token to its effective_role before the tenant-ownership
    # check (matches check_cluster_access / trigger_balance_now), else the raw admin role bypasses it.
    # include_pools=False: a pool/VM-ACL reach (the #555/#248 fallbacks) must NOT arm the userless
    # cluster-wide balancing worker — only a caller whose TENANT owns the cluster may (Aikido 469089261
    # re-verify: the default include_pools=True re-added pool-reached clusters and defeated this guard).
    _allowed = _guc(build_authz_user(_usr, request.session), include_pools=False)
    if _allowed is not None and cluster_id not in _allowed:
        return jsonify({'error': 'Access denied'}), 403

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    manager = cluster_managers[cluster_id]
    data = request.json or {}
    
    with _storage_config_lock:
        if cluster_id not in storage_clusters_config:
            return jsonify({'error': 'Storage cluster not found'}), 404
        
        clusters = storage_clusters_config[cluster_id].get('clusters', [])
        
        for i, sc in enumerate(clusters):
            if sc['id'] == sc_id:
                # its own name sent back unchanged is no rename
                renamed = 'name' in data and data['name'] != sc.get('name')
                if renamed:
                    new_name = _storage_cluster_name(data['name'])
                    if not new_name:
                        return jsonify({'error': 'A name of up to 128 characters is required'}), 400
                    if any(o.get('name') == new_name and o is not sc for o in clusters):
                        return jsonify({'error': 'A storage cluster with this name already exists'}), 409
                # checked before anything changes, a refusal leaves the group as it was
                members = _storage_cluster_members(data['storages']) if 'storages' in data else None
                if 'storages' in data and (members is None or len(members) < 2):
                    return jsonify({'error': 'storages must be a list of at least 2 storage names'}), 400
                for key in ('enabled', 'auto_balance'):
                    if key in data and _storage_cluster_flag(data[key]) is None:
                        return jsonify({'error': f'{key} must be true or false'}), 400
                # Update fields
                if renamed:
                    sc['name'] = new_name
                if members is not None:
                    sc['storages'] = members
                if 'threshold' in data:
                    sc['threshold'] = _bounded_worker_int(data['threshold'], 20, 5, 50)
                if 'enabled' in data:
                    sc['enabled'] = _storage_cluster_flag(data['enabled'])
                if 'auto_balance' in data:
                    sc['auto_balance'] = _storage_cluster_flag(data['auto_balance'])
                if 'max_concurrent' in data:
                    sc['max_concurrent'] = _bounded_worker_int(data['max_concurrent'], 1, 1, 32)
                if 'check_interval' in data:
                    sc['check_interval'] = _bounded_worker_int(data['check_interval'], 3600, 60, 86400)
                if 'tolerance' in data:
                    sc['tolerance'] = _bounded_worker_int(data['tolerance'], 5, 0, 20)
                
                storage_clusters_config[cluster_id]['clusters'][i] = sc
                save_storage_clusters()
                
                # Invalidate cache
                _storage_cache.invalidate(cluster_id)
                
                user = request.session.get('user', 'unknown')
                log_audit(user, 'storage_cluster.updated', f"Updated storage cluster '{sc['name']}'", cluster=manager.config.name)
                
                return jsonify(sc)
    
    return jsonify({'error': 'Storage cluster not found'}), 404


@bp.route('/api/clusters/<cluster_id>/storage-clusters/<sc_id>', methods=['DELETE'])
@require_auth(perms=['storage.config'])
def delete_storage_cluster(cluster_id, sc_id):
    """Delete a storage cluster"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # sec (audit): the POST and PUT siblings both gate on tenant ownership with
    # include_pools=False; the DELETE had nothing. Mirror them rather than reaching for
    # require_unconfined — that also denies on a pool grant or a VM-ACL entry, so an
    # owning-tenant admin who happens to hold one pool could still arm auto_balance via PUT
    # but no longer disarm it by deleting the group. Same predicate as the siblings.
    from pegaprox.utils.rbac import get_user_clusters as _guc
    from pegaprox.utils.auth import build_authz_user as _bau
    _allowed = _guc(_bau(request.session.get('user', 'system'), request.session),
                    include_pools=False)
    if _allowed is not None and cluster_id not in _allowed:
        return jsonify({'error': 'Access denied to this cluster'}), 403

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    
    with _storage_config_lock:
        if cluster_id not in storage_clusters_config:
            return jsonify({'error': 'Storage cluster not found'}), 404
        
        clusters = storage_clusters_config[cluster_id].get('clusters', [])
        for i, sc in enumerate(clusters):
            if sc['id'] == sc_id:
                deleted = clusters.pop(i)
                storage_clusters_config[cluster_id]['clusters'] = clusters
                save_storage_clusters()
                
                # Invalidate cache
                _storage_cache.invalidate(cluster_id)
                
                user = request.session.get('user', 'unknown')
                log_audit(user, 'storage_cluster.deleted', f"Deleted storage cluster '{deleted['name']}'", cluster=manager.config.name)
                _unbalanceable_groups.discard(f"{cluster_id}:{deleted.get('id')}")
                
                return jsonify({'success': True})
    
    return jsonify({'error': 'Storage cluster not found'}), 404


@bp.route('/api/clusters/<cluster_id>/storage-clusters/<sc_id>/status', methods=['GET'])
@require_auth(perms=["storage.view"])
def get_storage_cluster_status(cluster_id, sc_id):
    """get status + rebalancing recommendations for a storage cluster - LW Dec 2025"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    # Find the storage cluster config
    sc_config = None
    with _storage_config_lock:
        if cluster_id in storage_clusters_config:
            for sc in storage_clusters_config[cluster_id].get('clusters', []):
                if sc['id'] == sc_id:
                    sc_config = dict(sc)  # Copy to avoid holding lock
                    break
    
    if not sc_config:
        return jsonify({'error': 'Storage cluster not found'}), 404

    # NS Jan 2027 - asked once for the answer: a caller confined to some guests keeps the moves
    # proposed for those, not the node, size and fill of each member storage, which the storage
    # reads refuse them, nor the group's name and settings the group list refuses them. A
    # group id they were not shown was all that held those back
    from pegaprox.api.helpers import caller_is_scoped
    from pegaprox.utils.auth import build_authz_user
    confined = caller_is_scoped(build_authz_user(request.session.get('user', ''), request.session),
                                cluster_id)
    
    try:
        host, port = manager.host, manager.api_port
        
        # Try to get storage stats from cache first
        cache_key = f"storage_stats:{sc_id}"
        cached, cache_hit = _storage_cache.get(cluster_id, cache_key)
        
        if not cache_hit:
            # Rate limit API calls
            if not _api_rate_limiter.acquire(cluster_id):
                return jsonify({'error': 'API rate limit exceeded, please try again'}), 429
            cached = _read_members(manager, host, port, sc_config['storages'],
                                   lambda: _api_rate_limiter.acquire(cluster_id))
            if cached is None:
                return jsonify({'error': 'API rate limit exceeded'}), 429
            # Cache storage stats for 30 seconds
            _storage_cache.set(cluster_id, cache_key, cached, ttl_seconds=30)
        storage_stats, read_error = cached
        storage_stats = _ocfs2_members(cluster_id, storage_stats)
        
        # Calculate imbalance within this storage cluster, over the members that could be read
        imbalance, source_storage, target_storage = _spread(storage_stats)
        # MK Dec 2026 - an OCFS2 member over its fill limit sheds disks whatever the spread says
        over, to = _over_limit(storage_stats)
        shed_to = []
        if over is not None:
            source_storage, target_storage = over, to
            shed_to = _shed_targets(storage_stats, over, like=to)
        shown_imbalance = round(imbalance, 1) if imbalance is not None else None
        shown_storages = storage_stats
        threshold = sc_config.get('threshold', 20)
        # the group as the list shows it, which a confined caller does not get
        shown_group = {'name': sc_config['name'], 'enabled': sc_config.get('enabled', True),
                       'threshold': threshold, 'tolerance': sc_config.get('tolerance', 5)}
        if confined:
            # other names for the answer only, the cached read stays whole; read_error can
            # name the node that was asked
            shown_storages, shown_imbalance, read_error = [], None, None
            shown_group = dict.fromkeys(shown_group)
        
        # Generate recommendations if imbalance exceeds threshold
        recommendations = []
        max_recommendations = _bounded_worker_int(request.args.get('max_recommendations', 10), 10, 1, 100)
        
        if (over is not None or (imbalance is not None and imbalance > threshold)) and sc_config.get('enabled', True):
            local_node = _local_node(source_storage, target_storage)
            
            # Try to get VM list from cache
            vm_cache_key = f"vm_list:{cluster_id}"
            all_vms, vm_cache_hit = _storage_cache.get(cluster_id, vm_cache_key)
            
            if not vm_cache_hit:
                if not _api_rate_limiter.acquire(cluster_id):
                    # Return what we have so far without recommendations
                    return jsonify({
                        'id': sc_config['id'],
                        **shown_group,
                        'storages': shown_storages,
                        'imbalance': shown_imbalance,
                        'recommendations': [],
                        'rate_limited': True
                    })
                
                # Find VMs on the source storage that could be moved
                resources_url = f"https://{host}:{port}/api2/json/cluster/resources?type=vm"
                resources_response = manager._create_session().get(resources_url, timeout=15)
                
                if resources_response.status_code == 200:
                    all_vms = resources_response.json().get('data', [])
                    # Cache VM list for 60 seconds (VMs don't change that often)
                    _storage_cache.set(cluster_id, vm_cache_key, all_vms, ttl_seconds=60)
                else:
                    all_vms = []
            
            # NS Oct 2026 - the inventory is the whole cluster's; a caller confined to some of
            # its guests gets recommendations, names and disks for those only, as on the
            # other per-VM lists
            if confined:
                all_vms = scope_vm_rows(cluster_id, all_vms)

            # NS: Process VMs in batches to avoid blocking too long
            # and to spread out API calls over time
            vms_checked = 0
            max_vms_to_check = 100  # Don't check more than 100 VMs per request
            
            for vm in all_vms:
                if len(recommendations) >= max_recommendations:
                    break
                if vms_checked >= max_vms_to_check:
                    break
                
                vm_node = vm.get('node')
                vmid = vm.get('vmid')
                vm_type = 'qemu' if vm.get('type') == 'qemu' else 'lxc'
                vm_status = vm.get('status', '')
                if local_node and vm_node != local_node:
                    continue
                
                # Try to get VM config from cache
                config_cache_key = f"vm_config:{vmid}"
                vm_config, config_cache_hit = _storage_cache.get(cluster_id, config_cache_key)
                
                if not config_cache_hit:
                    # Rate limit each config fetch
                    if not _api_rate_limiter.acquire(cluster_id, timeout=5):
                        continue  # Skip this VM if rate limited
                    
                    vms_checked += 1
                    
                    # Check VM has active tasks (snapshot, backup, etc.)
                    try:
                        status_url = f"https://{host}:{port}/api2/json/nodes/{vm_node}/{vm_type}/{vmid}/status/current"
                        status_response = manager._create_session().get(status_url, timeout=5)
                        if status_response.status_code == 200:
                            status_data = status_response.json().get('data', {})
                            if status_data.get('lock'):
                                continue  # Skip VMs with active operations
                    except:
                        pass
                    
                    # Get VM config to find disks
                    config_url = f"https://{host}:{port}/api2/json/nodes/{vm_node}/{vm_type}/{vmid}/config"
                    config_response = manager._create_session().get(config_url, timeout=5)
                    
                    if config_response.status_code == 200:
                        vm_config = config_response.json().get('data', {})
                        # Cache VM config for 5 minutes
                        _storage_cache.set(cluster_id, config_cache_key, vm_config, ttl_seconds=300)
                    else:
                        continue
                
                if not vm_config:
                    continue
                
                for key, value in vm_config.items():
                    if not isinstance(value, str):
                        continue
                    if not any(key.startswith(prefix) for prefix in ['scsi', 'sata', 'virtio', 'ide', 'rootfs', 'mp']):
                        continue
                    if _is_cdrom(value):
                        continue
                    
                    # Check disk is on source storage (must be in this storage cluster)
                    if value.startswith(source_storage['storage'] + ':'):
                        from pegaprox.core import ocfs2_fill
                        read = ocfs2_fill.size_of(value)
                        disk_size = read or 0
                        dest = target_storage
                        if over is not None:
                            # off a member over its limit: to the emptiest member it fits on and
                            # leaves the emptier of the two; none for a disk without a size to tell
                            dest = _shed_target(source_storage, shed_to, read)
                            if dest is None:
                                continue
                        # a move that would take an OCFS2 target past its fill limit is no recommendation
                        elif not ocfs2_fill.balance_allows(target_storage, disk_size):
                            continue
                        
                        rec = {
                            'type': 'move_disk',
                            'vmid': vmid,
                            'vm_name': vm.get('name', f'VM {vmid}'),
                            'vm_type': vm_type,
                            'vm_status': vm_status,
                            'disk': key,
                            'source': source_storage['storage'],
                            'target': dest['storage'],
                            'disk_size': disk_size,
                            'movable': True,
                            'reason': (f"Over its OCFS2 fill limit: {source_storage['storage']} "
                                       f"({source_storage['usage_percent']}%) → {dest['storage']}" if over
                                       else f"Balance: {source_storage['storage']} ({source_storage['usage_percent']}%) → {dest['storage']} ({dest['usage_percent']}%)")
                        }
                        if confined:
                            # where their disk would go, not how full the two ends are
                            rec['reason'] = (f"Over its OCFS2 fill limit: {source_storage['storage']} → "
                                             f"{dest['storage']}" if over
                                             else f"Balance: {source_storage['storage']} → {dest['storage']}")
                        if vm_type == 'lxc' and vm_status == 'running':
                            rec.update(movable=False, blocked='ct_running', blocked_reason=CT_RUNNING_REASON)
                        recommendations.append(rec)
                        
                        if len(recommendations) >= max_recommendations:
                            break
        
        # Include rate limiter stats for monitoring
        rate_stats = _api_rate_limiter.get_stats(cluster_id)
        cache_stats = _storage_cache.get_stats(cluster_id)
        
        return jsonify({
            'id': sc_config['id'],
            **shown_group,
            'storages': shown_storages,
            'imbalance': shown_imbalance,
            # why no member could be read (node list refused, every node down), else None
            'read_error': read_error,
            'recommendations': recommendations,
            # MK: Include stats for debugging large clusters
            '_stats': {
                'rate_limiter': rate_stats,
                'cache': cache_stats,
                'cache_hit': cache_hit if 'cache_hit' in dir() else False
            }
        })
        
    except Exception as e:
        logging.error(f"Error getting storage cluster status: {e}")
        return jsonify({'error': safe_error(e, 'Failed to get storage cluster status')}), 500


@bp.route('/api/clusters/<cluster_id>/storage-balancing/migrate', methods=['POST'])
@require_auth(perms=['storage.config'])
def execute_storage_migration(cluster_id):
    """Execute a storage migration (move disk to different storage)"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    data = request.json or {}
    vmid = data.get('vmid')
    disk = data.get('disk')
    target_storage = data.get('target')
    
    if not all([vmid, disk, target_storage]):
        return jsonify({'error': 'Missing required parameters: vmid, disk, target'}), 400
    # the guest list has it as a number; "100" from a script found no guest
    try:
        vmid = int(vmid)
    except (TypeError, ValueError):
        return jsonify({'error': 'vmid must be a number'}), 400
    
    # Verify user has access to the specific VM before allowing disk operations —
    # stops a storage.config holder with any VM ACL from moving arbitrary VMs' disks.
    # build_authz_user so an admin-owned scoped token can't bypass via the stored role.
    from pegaprox.utils.auth import build_authz_user
    username = request.session.get('user', '')
    user = build_authz_user(username, request.session)

    # Require vm.config permission for the specific VM (disk operations are configuration changes)
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.config'):
        log_audit(username, 'storage_balancing.disk_move_denied',
                  f"Denied attempt to move disk {disk} of VM {vmid} (no VM access)")
        return jsonify({'error': 'Access denied: you do not have permission to modify this VM'}), 403
    
    try:
        host, port = manager.host, manager.api_port
        
        # Find the VM
        resources_url = f"https://{host}:{port}/api2/json/cluster/resources?type=vm"
        resources_response = manager._create_session().get(resources_url, timeout=5)
        
        vm_node = None
        vm_type = None
        vm_status = None
        
        if resources_response.status_code == 200:
            for vm in resources_response.json().get('data', []):
                if vm.get('vmid') == vmid:
                    vm_node = vm.get('node')
                    vm_type = 'qemu' if vm.get('type') == 'qemu' else 'lxc'
                    vm_status = vm.get('status')
                    
                    # Check for lock
                    status_url = f"https://{host}:{port}/api2/json/nodes/{vm_node}/{vm_type}/{vmid}/status/current"
                    status_response = manager._create_session().get(status_url, timeout=5)
                    if status_response.status_code == 200:
                        status_data = status_response.json().get('data', {})
                        if status_data.get('lock'):
                            return jsonify({
                                'error': f'VM {vmid} is locked ({status_data.get("lock")})'
                            }), 400
                        vm_status = status_data.get('status', vm_status)
                    break
        
        if not vm_node or not vm_type:
            return jsonify({'error': f'VM {vmid} not found'}), 404

        # NS: Feb 2026 - Block if disk has active efficient snapshot
        try:
            existing = get_db().get_efficient_snapshots(cluster_id, vmid)
            for snap in existing:
                if snap['status'] in ('invalidated', 'error'):
                    continue
                for d in snap['disks']:
                    if d['disk_key'] == disk:
                        return jsonify({'error': f"Disk has active efficient snapshot '{snap['snapname']}', delete it first"}), 400
        except Exception as e:
            logging.warning(f"Could not check efficient snapshots for VM {vmid}: {e}")

        # a container went through the QEMU move_disk call, which PVE does not have for
        # containers, and the user read '{"data":null}' from the 501
        if vm_type == 'lxc' and vm_status == 'running':
            return jsonify({'error': f'Container {vmid} is running: {CT_RUNNING_REASON}'}), 409

        # MK Dec 2026 - nothing onto an OCFS2 datastore that this disk would take past its fill limit
        from pegaprox.core import ocfs2_fill
        fill = ocfs2_fill.drives_refusal(manager, cluster_id, vm_node, vmid, vm_type, {disk: target_storage})
        if fill:
            return jsonify({'error': fill, 'code': ocfs2_fill.LOCK_CODE}), 409

        # MK Nov 2026 - onto OCFS2 a running drive must not be on io_uring, and the moved one
        # gets aio once the move is through
        from pegaprox.background import ocfs2_aio
        onto_ocfs2 = vm_type == 'qemu' and ocfs2_aio.on_ocfs2(cluster_id, target_storage)
        if onto_ocfs2:
            refusal = ocfs2_aio.live_copy_refusal(manager, cluster_id, vm_node, vmid, target_storage, [disk])
            if refusal:
                return jsonify({'error': refusal}), 409

        # Execute disk move, the source is deleted after it
        move_path, move_data = _move_call(vm_type, vm_node, vmid, disk, target_storage)
        move_url = f"https://{host}:{port}/api2/json{move_path}"
        
        response = manager._create_session().post(move_url, data=move_data, timeout=10)
        
        if response.status_code == 200:
            result = response.json()
            user = request.session.get('user', 'unknown')
            log_audit(user, 'storage_balancing.disk_moved',
                      f"Moved {disk} of {_guest_word(vm_type, vmid)} to {target_storage}")
            if onto_ocfs2:
                ocfs2_aio.follow(cluster_id, result.get('data'), vmid, [disk], 'disk move')
            
            return jsonify({
                'success': True,
                'message': f'Disk migration started',
                'upid': result.get('data')
            })
        else:
            return upstream_failure(response.status_code,
                                    f"Proxmox VE refused to move {disk} of {_guest_word(vm_type, vmid)} "
                                    f"to {target_storage}: {_pve_refusal(response)}")
            
    except Exception as e:
        logging.error(f"Error executing storage migration: {e}")
        return jsonify({'error': safe_error(e, 'Storage migration failed')}), 500


@bp.route('/api/clusters/<cluster_id>/storage-balancing/stats', methods=['GET'])
@require_auth(perms=['storage.config'])
def get_storage_balancing_stats(cluster_id):
    """Get storage balancing stats for monitoring large clusters

    MK: Added Dec 2025 for enterprise deployments
    Shows rate limiter status, cache stats, active migrations
    Useful for debugging performance issues
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # NS Jan 2027 - every storage group of the cluster is in here, id and name, as in
    # get_storage_clusters, and a confined caller is turned away as there
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    # Get rate limiter stats
    rate_stats = _api_rate_limiter.get_stats(cluster_id)
    
    # Get cache stats
    cache_stats = _storage_cache.get_stats(cluster_id)
    
    # Get active migrations for this cluster
    # MK Sep 2026 (audit) — every row here names a VM and one of its disks. The route is
    # cluster-scoped, so a caller confined to a pool or a VM-ACL was reading which of
    # somebody else's guests is being moved and off which disk. Same treatment as the
    # other per-VM lists: unconfined callers keep the lot, confined ones see their own.
    from pegaprox.api.helpers import caller_is_scoped as _cis
    from pegaprox.utils.auth import build_authz_user as _bau
    from pegaprox.utils.rbac import user_can_access_vm as _ucav
    _caller = _bau(request.session.get('user', ''), request.session)
    _confined = _cis(_caller, cluster_id)

    active_migrations = []
    with _migration_lock:
        for key, migrations in active_auto_migrations.items():
            if key.startswith(cluster_id + ':'):
                for m in migrations:
                    _vmid = m.get('vmid')
                    if _confined:
                        try:
                            if not _ucav(_caller, cluster_id, int(_vmid), 'vm.view'):
                                continue
                        except (TypeError, ValueError):
                            continue          # unparseable vmid -> not ours to show
                    active_migrations.append({
                        'storage_cluster': key.split(':')[1],
                        'vmid': _vmid,
                        'disk': m.get('disk'),
                        'started': m.get('started'),
                        'active': m.get('active', False)
                    })
    
    # Get storage cluster configs
    with _storage_config_lock:
        clusters = storage_clusters_config.get(cluster_id, {}).get('clusters', [])
        cluster_info = [{
            'id': sc['id'],
            'name': sc['name'],
            'enabled': sc.get('enabled', True),
            'auto_balance': sc.get('auto_balance', False),
            'last_auto_run': sc.get('last_auto_run'),
            'check_interval': sc.get('check_interval', 3600)
        } for sc in clusters]
    
    return jsonify({
        'rate_limiter': rate_stats,
        'cache': cache_stats,
        'active_migrations': active_migrations,
        'storage_clusters': cluster_info,
        # NS: Performance tuning info
        'config': {
            'rate_limit_calls_per_second': 10,
            'rate_limit_burst': 20,
            'cache_ttl_storage': 30,
            'cache_ttl_vms': 60,
            'cache_ttl_vm_config': 300,
            'max_vms_per_status_check': 100,
            'max_vms_per_auto_balance_cycle': 50
        }
    })


def _granted_pool_vmids(manager, granted):
    """The VMIDs of the guests in the pools of `granted`, as the cluster lists them now.

    NS Jan 2027 - read for the balance worker, not from the pool cache: that one reads a pool
    whose member list did not come as a pool without members, so the guests of that one pool
    went unfenced while the others answered. A granted pool that is not there (deleted, the
    grant left behind) or has no guests fences nothing. Raises when the pool list or the
    members of a granted pool could not be read."""
    pools = manager.get_pools_strict()
    if pools is None:
        raise RuntimeError('the pools could not be read')
    there = {p.get('poolid') for p in pools if isinstance(p, dict)}
    out = set()
    for pool_id in sorted(p for p in granted if p and p in there):
        got = manager.get_pool_members(pool_id, strict=True)
        if got is None:
            raise RuntimeError(f'the members of pool {pool_id} could not be read')
        for m in got.get('members') or []:
            if isinstance(m, dict) and m.get('type') in ('qemu', 'lxc'):
                try:
                    out.add(int(m.get('vmid')))
                except (TypeError, ValueError):
                    pass
    return out


def run_auto_storage_balance():
    """background worker for auto storage balancing - LW Dec 2025"""
    from pegaprox.background import ocfs2_aio
    logging.info("Auto-balance worker started")
    
    while True:
        try:
            time.sleep(60)  # Check every minute

            # a standby moves no disks, the active instance balances
            if not ha.is_active():
                continue
            
            # Get a snapshot of config
            with _storage_config_lock:
                config_snapshot = dict(storage_clusters_config)
            # a group that is gone (deleted, its cluster removed) need not be remembered
            _unbalanceable_groups.intersection_update(
                f"{cid}:{g.get('id')}" for cid, c in config_snapshot.items() for g in c.get('clusters', []))
            
            for cluster_id, config in config_snapshot.items():
                if cluster_id not in cluster_managers:
                    continue
                    
                manager = cluster_managers[cluster_id]
                if not manager.is_connected:
                    continue
                
                for sc in config.get('clusters', []):
                    if not sc.get('enabled') or not sc.get('auto_balance'):
                        continue
                    
                    # Check interval
                    check_interval = sc.get('check_interval', 3600)
                    last_run = sc.get('last_auto_run')
                    if last_run:
                        try:
                            last_run_time = datetime.fromisoformat(last_run)
                            if (datetime.now() - last_run_time).total_seconds() < check_interval:
                                continue
                        except:
                            pass
                    
                    # Check active migrations for this cluster                    # NS: Feb 2026 - also verify Proxmox task status to clean up finished ones (#83)
                    active_key = f"{cluster_id}:{sc['id']}"
                    with _migration_lock:
                        if active_key in active_auto_migrations:
                            still_active = []
                            for m in active_auto_migrations[active_key]:
                                age = (datetime.now() - datetime.fromisoformat(m['started'])).total_seconds()
                                if age > 7200:
                                    continue  # expired, drop it
                                # check proxmox task status if we have a upid and manager
                                upid = m.get('upid')
                                if upid and manager.is_connected:
                                    try:
                                        host, port = manager.host, manager.api_port
                                        # UPID format: UPID:node:..., extract node
                                        parts = upid.split(':')
                                        task_node = parts[1] if len(parts) > 1 else None
                                        if task_node:
                                            task_url = f"https://{host}:{port}/api2/json/nodes/{task_node}/tasks/{upid}/status"
                                            resp = manager._create_session().get(task_url, timeout=5)
                                            if resp.status_code == 200:
                                                task_status = resp.json().get('data', {}).get('status')
                                                if task_status and task_status != 'running':
                                                    continue  # task finished, drop from active list
                                    except:
                                        pass  # can't check, keep it active to be safe
                                still_active.append(m)
                            active_auto_migrations[active_key] = still_active
                            if len(still_active) >= sc.get('max_concurrent', 1):
                                continue
                    
                    try:
                        # Rate limit - wait for token before making API calls
                        if not _api_rate_limiter.acquire(cluster_id, timeout=10):
                            logging.debug(f"Auto-balance skipped for {sc['name']} - rate limited")
                            continue
                        
                        host, port = manager.host, manager.api_port
                        
                        # Try to get storage stats from cache first
                        cache_key = f"auto_balance_storage:{sc['id']}"
                        cached, cache_hit = _storage_cache.get(cluster_id, cache_key)
                        
                        if not cache_hit:
                            cached = _read_members(manager, host, port, sc['storages'],
                                                   lambda: _api_rate_limiter.acquire(cluster_id, timeout=5))
                            if cached is None:
                                continue
                            # Cache for 60 seconds
                            _storage_cache.set(cluster_id, cache_key, cached, ttl_seconds=60)
                        storage_stats, read_error = cached
                        storage_stats = _ocfs2_members(cluster_id, storage_stats)
                        
                        # Calculate imbalance, over the members that could be read and are up
                        imbalance, source, target = _spread(storage_stats)
                        # MK Dec 2026 - an OCFS2 member over its fill limit sheds one disk per check,
                        # whatever the spread (core/ocfs2_fill.py)
                        over, to = _over_limit(storage_stats)
                        shed_to = []
                        if over is not None:
                            source, target = over, to
                            shed_to = _shed_targets(storage_stats, over, like=to)
                        if imbalance is None:
                            # said once, not at every check of the group
                            if active_key not in _unbalanceable_groups:
                                _unbalanceable_groups.add(active_key)
                                logging.warning(f"Auto-balance: {sc['name']} has fewer than two member "
                                                f"storages that could be read and are active, nothing is moved"
                                                + (f" ({read_error})" if read_error else ''))
                        else:
                            _unbalanceable_groups.discard(active_key)
                        
                        # NS: tolerance deadband to prevent storage ping-pong
                        effective_threshold = sc.get('threshold', 20) + sc.get('tolerance', 5)
                        if over is None and (imbalance is None or imbalance <= effective_threshold):
                            # Update last run time
                            with _storage_config_lock:
                                # Re-find the cluster in case it changed
                                for sc_update in storage_clusters_config.get(cluster_id, {}).get('clusters', []):
                                    if sc_update['id'] == sc['id']:
                                        sc_update['last_auto_run'] = datetime.now().isoformat()
                                        break
                                save_storage_clusters()
                            continue
                        
                        # Find source and target
                        source_storage = source['storage']
                        target_storage = target['storage']
                        local_node = _local_node(source, target)
                        
                        # Get VM list from cache or API
                        vm_cache_key = f"auto_balance_vms:{cluster_id}"
                        all_vms, vm_cache_hit = _storage_cache.get(cluster_id, vm_cache_key)
                        
                        if not vm_cache_hit:
                            if not _api_rate_limiter.acquire(cluster_id, timeout=5):
                                continue
                            
                            resources_url = f"https://{host}:{port}/api2/json/cluster/resources?type=vm"
                            resources_response = manager._create_session().get(resources_url, timeout=15)
                            
                            if resources_response.status_code == 200:
                                all_vms = resources_response.json().get('data', [])
                                _storage_cache.set(cluster_id, vm_cache_key, all_vms, ttl_seconds=120)
                            else:
                                continue
                        
                        # Get node storage availability (cached)
                        node_storages_key = f"node_storages:{cluster_id}"
                        node_storages, ns_cache_hit = _storage_cache.get(cluster_id, node_storages_key)
                        
                        if not ns_cache_hit:
                            node_storages = {}
                            nodes_url = f"https://{host}:{port}/api2/json/nodes"
                            nodes_resp = manager._create_session().get(nodes_url, timeout=10)
                            if nodes_resp.status_code == 200:
                                for node_info in nodes_resp.json().get('data', []):
                                    node = node_info['node']
                                    if not _api_rate_limiter.acquire(cluster_id, timeout=2):
                                        break
                                    node_storage_url = f"https://{host}:{port}/api2/json/nodes/{node}/storage"
                                    ns_resp = manager._create_session().get(node_storage_url, timeout=5)
                                    if ns_resp.status_code == 200:
                                        node_storages[node] = [s['storage'] for s in ns_resp.json().get('data', [])]
                            _storage_cache.set(cluster_id, node_storages_key, node_storages, ttl_seconds=300)
                        
                        # NS: Process max 50 VMs per cycle to prevent blocking
                        vms_checked = 0
                        max_vms_per_cycle = 50
                        migration_done = False

                        # NS: Feb 2026 - skip VMs with active efficient snapshots (move would orphan them)
                        eff_snap_vmids = set()
                        try:
                            for s in get_db().get_all_efficient_snapshots(cluster_id):
                                if s['status'] not in ('invalidated', 'error'):
                                    eff_snap_vmids.add(s['vmid'])
                        except Exception as e:
                            logging.warning(f"Auto-balance: Could not check efficient snapshots: {e}")

                        # NS: Feb 2026 - collect VMIDs with active migrations to skip them (#83)
                        # This prevents "can't lock file" errors when we try to move another disk
                        # on a VM that already has a disk migration running
                        actively_migrating_vmids = set()
                        with _migration_lock:
                            for mig in active_auto_migrations.get(active_key, []):
                                if mig.get('active'):
                                    actively_migrating_vmids.add(mig.get('vmid'))

                        # MK Sep 2026 - this worker moves disks, and the interactive route that
                        # does the same thing (execute_storage_migration, ~300 lines up) requires
                        # vm.config on that specific VM. The worker runs USERLESS, so it has no
                        # identity to check and simply moved anything. A guest that somebody
                        # deliberately fenced off with a VM ACL or a pool grant is exactly the
                        # guest that should not be moved by a job nobody authorized. Built once
                        # per cycle, like the two skip-sets above.
                        restricted_vmids = set()
                        try:
                            from pegaprox.utils.rbac import get_vm_acls, acls_unavailable
                            _acls = get_vm_acls()
                            # NS Jan 2027 - an ACL store that was not read answers with an empty
                            # snapshot: no row is not the same as no fence
                            if acls_unavailable(_acls):
                                raise RuntimeError('the VM ACLs could not be read')
                            for _v in (_acls.get(cluster_id, {}) or {}):
                                try:
                                    restricted_vmids.add(int(_v))
                                except (TypeError, ValueError):
                                    pass
                            _granted_pools = {r.get('pool_id') for r
                                              in (get_db().get_pool_permissions(cluster_id) or [])}
                            if _granted_pools:
                                # NS Jan 2027 - the pool cache map is {'vmid:type': pool}; walked as
                                # {pool: [vmids]}, no granted pool guest was ever fenced, and whoever
                                # armed a group had the disks of other tenants' pools moved. The
                                # members are read pool by pool now, an unread one stops the cycle
                                restricted_vmids |= _granted_pool_vmids(manager, _granted_pools)
                        except Exception as e:
                            # a skip-set we could not build is not a reason to move MORE, so
                            # sit this cycle out rather than run unrestricted
                            logging.warning(f"Auto-balance: cannot determine protected VMs, "
                                            f"skipping this cycle: {e}")
                            continue

                        for vm in all_vms:
                            if migration_done or vms_checked >= max_vms_per_cycle:
                                break

                            vm_node = vm.get('node')
                            vmid = vm.get('vmid')
                            vm_type = 'qemu' if vm.get('type') == 'qemu' else 'lxc'

                            # NS: Feb 2026 - skip VMs that already have an active migration (#83)
                            if vmid in actively_migrating_vmids:
                                continue

                            # NS: Feb 2026 - skip VMs with active efficient snapshots
                            if vmid in eff_snap_vmids:
                                continue

                            # somebody fenced this guest off; only a human with vm.config on it
                            # may move its disks
                            if vmid in restricted_vmids:
                                continue

                            # a running container's volumes cannot move
                            if vm_type == 'lxc' and vm.get('status') == 'running':
                                continue
                            if local_node and vm_node != local_node:
                                continue

                            # Check if target storage is available on this VM's node
                            if vm_node in node_storages:
                                if target_storage not in node_storages[vm_node]:
                                    continue

                            # Rate limit before checking VM status
                            if not _api_rate_limiter.acquire(cluster_id, timeout=2):
                                break

                            vms_checked += 1

                            # Check for lock (API-level lock field)
                            try:
                                status_url = f"https://{host}:{port}/api2/json/nodes/{vm_node}/{vm_type}/{vmid}/status/current"
                                status_response = manager._create_session().get(status_url, timeout=5)
                                if status_response.status_code == 200:
                                    status_data = status_response.json().get('data', {})
                                    if status_data.get('lock'):
                                        actively_migrating_vmids.add(vmid)  # remember for rest of cycle
                                        continue
                                    # started since the guest list was read
                                    if vm_type == 'lxc' and status_data.get('status') == 'running':
                                        continue
                            except:
                                continue
                            
                            # Get VM config (try cache first)
                            config_cache_key = f"vm_config:{vmid}"
                            vm_config, config_hit = _storage_cache.get(cluster_id, config_cache_key)
                            
                            if not config_hit:
                                if not _api_rate_limiter.acquire(cluster_id, timeout=2):
                                    break
                                config_url = f"https://{host}:{port}/api2/json/nodes/{vm_node}/{vm_type}/{vmid}/config"
                                config_response = manager._create_session().get(config_url, timeout=5)
                                
                                if config_response.status_code == 200:
                                    vm_config = config_response.json().get('data', {})
                                    _storage_cache.set(cluster_id, config_cache_key, vm_config, ttl_seconds=300)
                                else:
                                    continue
                            
                            if not vm_config:
                                continue
                            
                            for key, value in vm_config.items():
                                if not isinstance(value, str):
                                    continue
                                if not any(key.startswith(p) for p in ['scsi', 'sata', 'virtio', 'ide', 'rootfs', 'mp']):
                                    continue
                                if _is_cdrom(value):
                                    continue
                                
                                if value.startswith(source_storage + ':'):
                                    # nothing that takes an OCFS2 target past its fill limit, read right
                                    # before the move; an unknown level skips this disk, not the loop
                                    from pegaprox.core import ocfs2_fill
                                    dest, dest_storage = target, target_storage
                                    if over is not None:
                                        # off a member over its limit, to the emptiest member it fits on
                                        # and leaves the emptier of the two; a disk without a size to
                                        # tell stays
                                        dest = _shed_target(source, shed_to, ocfs2_fill.size_of(value))
                                        if dest is None:
                                            continue
                                        dest_storage = dest['storage']
                                    elif not ocfs2_fill.balance_allows(target, ocfs2_fill.size_of(value) or 0):
                                        continue
                                    fill = ocfs2_fill.drives_refusal(manager, cluster_id, vm_node, vmid, vm_type,
                                                                     {key: dest_storage})
                                    if fill:
                                        logging.info(f"Auto-balance: {key} of VM {vmid} stays: {fill}")
                                        continue
                                    # a running drive on io_uring is not copied onto OCFS2 (core of it in
                                    # background/ocfs2_aio.py); the next guest may go instead
                                    onto_ocfs2 = vm_type == 'qemu' and ocfs2_aio.on_ocfs2(cluster_id, dest_storage)
                                    if onto_ocfs2:
                                        refusal = ocfs2_aio.live_copy_refusal(manager, cluster_id, vm_node, vmid,
                                                                              dest_storage, [key])
                                        if refusal:
                                            logging.info(f"Auto-balance: {key} of VM {vmid} stays: {refusal}")
                                            continue

                                    # Execute migration
                                    if not _api_rate_limiter.acquire(cluster_id, timeout=5):
                                        break
                                    
                                    move_path, move_data = _move_call(vm_type, vm_node, vmid, key, dest_storage)
                                    move_url = f"https://{host}:{port}/api2/json{move_path}"

                                    # it deletes the source: not from a leader that lost its lease (#625)
                                    if not ha.confirm_step(f'moving {key} of {vmid} to {dest_storage}'):
                                        break
                                    move_response = manager._create_session().post(move_url, data=move_data, timeout=10)
                                    
                                    if move_response.status_code == 200:
                                        guest = _guest_word(vm_type, vmid)
                                        logging.info(f"Auto-balance: Migrated {key} of {guest} from {source_storage} to {dest_storage}")
                                        log_audit('system', 'storage_balancing.auto_migrate',
                                                 f"Auto-migrated {key} of {guest} from {source_storage} to {dest_storage}")

                                        # Track migration
                                        with _migration_lock:
                                            if active_key not in active_auto_migrations:
                                                active_auto_migrations[active_key] = []
                                            active_auto_migrations[active_key].append({
                                                'vmid': vmid,
                                                'disk': key,
                                                'upid': move_response.json().get('data'),
                                                'active': True,
                                                'started': datetime.now().isoformat()
                                            })

                                        if onto_ocfs2:
                                            ocfs2_aio.follow(cluster_id, move_response.json().get('data'), vmid,
                                                             [key], 'disk move')

                                        # Don't touch this VM again in the same cycle
                                        actively_migrating_vmids.add(vmid)

                                        # Invalidate cache after migration
                                        _storage_cache.invalidate(cluster_id, config_cache_key)
                                        _storage_cache.invalidate(cluster_id, cache_key)

                                        migration_done = True
                                    else:
                                        # NS: Feb 2026 - handle lock errors gracefully (#83)
                                        err_text = _pve_refusal(move_response)
                                        if "lock" in err_text.lower() or "locked" in err_text.lower():
                                            logging.info(f"Auto-balance: VM {vmid} is locked (disk migration in progress?), skipping")
                                            actively_migrating_vmids.add(vmid)
                                        else:
                                            logging.warning(f"Auto-balance: Failed to migrate {key} of VM {vmid}: {err_text}")
                                    
                                    break  # Only do one migration per check
                            
                            if migration_done:
                                break
                        
                        # Update last run time
                        with _storage_config_lock:
                            for sc_update in storage_clusters_config.get(cluster_id, {}).get('clusters', []):
                                if sc_update['id'] == sc['id']:
                                    sc_update['last_auto_run'] = datetime.now().isoformat()
                                    break
                            save_storage_clusters()
                        
                    except Exception as e:
                        logging.error(f"Error in auto-balance for {sc['name']}: {e}")
                        
        except Exception as e:
            logging.error(f"Error in auto-balance worker: {e}")
            time.sleep(60)

# Start auto-balance thread
auto_balance_thread = threading.Thread(target=run_auto_storage_balance, daemon=True)
auto_balance_thread.start()


@bp.route('/api/clusters/<cluster_id>/datacenter/storage', methods=['POST'])
# MK Sep 2026 (audit) — adding storage is storage.create, not storage.config. The
# permission has existed since the RBAC work and was enforced on no route at all, so
# the distinction our own role templates draw was fiction: 'storage_admin' lists
# storage.create, the tenant-admin template deliberately does not, and both could add
# storage anyway. Same shape as node.reboot, which was also defined and never asked for.
@require_auth(perms=['storage.create'])
def create_storage(cluster_id):
    """create new storage on proxmox - NS Dec 2025"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/storage"
        data = request.json or {}
        
        # Validate required fields
        storage_type = data.get('type')
        storage_id = data.get('storage')
        
        if not storage_type:
            return jsonify({'error': 'Storage type is required'}), 400
        # MK Sep 2026 (audit) — the dedicated ESXi route requires cluster.admin because
        # registering a foreign hypervisor is a cluster-level act. This generic route
        # reaches the same PVE endpoint with type='esxi' and asked for far less, so it
        # was the cheaper way to do the same thing. Ask the same question here.
        if str(storage_type).lower() == 'esxi':
            from pegaprox.utils.auth import build_authz_user as _bau
            from pegaprox.utils.rbac import has_permission as _has
            _caller = _bau(request.session.get('user', ''), request.session)
            if not _has(_caller, 'cluster.admin'):
                return jsonify({'error': 'Registering an ESXi target requires cluster.admin'}), 403
        if not storage_id:
            return jsonify({'error': 'Storage ID is required'}), 400
        
        # Validate storage ID format (Proxmox requirements)
        import re
        if not re.match(r'^[a-zA-Z][a-zA-Z0-9\-\_\.]*$', storage_id):
            return jsonify({'error': 'Storage ID must start with a letter and contain only letters, numbers, -, _, .'}), 400
        
        # Define required fields per storage type
        required_fields = {
            'dir': ['path'],
            'nfs': ['server', 'export'],
            'cifs': ['server', 'share'],
            'lvm': ['vgname'],
            'lvmthin': ['vgname', 'thinpool'],
            'starlvm': ['vgname'],  # StarWind x Proxmox SAN plugin — thin snaps on a shared VG (needs the plugin installed on the node)
            'iscsi': ['portal', 'target'],
            'iscsidirect': ['portal', 'target'],
            'rbd': ['pool', 'monhost'],
            'cephfs': ['monhost'],
            'zfspool': ['pool'],
            'zfs': ['portal', 'target', 'pool'],
            'pbs': ['server', 'datastore', 'username', 'password'],
            'btrfs': ['path'],
        }
        
        # Check required fields for storage type
        if storage_type in required_fields:
            missing = [f for f in required_fields[storage_type] if not data.get(f)]
            if missing:
                return jsonify({'error': f'Missing required fields for {storage_type}: {", ".join(missing)}'}), 400
        
        # MK Dec 2026 - cetrafs (highly experimental in PegaProx) is a directory storage on a
        # mount PegaProx keeps on the nodes (POST .../storage/cetrafs/datastores). A storage of
        # the upstream plugin's type is not made from here: backup tools refuse custom types
        if str(storage_type).lower() == 'cetrafs':
            return jsonify({'error': 'PegaProx adds cetrafs as a directory storage it mounts itself: use '
                                     'POST /api/clusters/<cluster_id>/storage/cetrafs/datastores. A storage of the '
                                     'cetrafs plugin type is not added from PegaProx',
                            'error_code': 'cetrafs_use_datastores'}), 400
        # an id a cetrafs add works on: its entry comes from that add, which never takes over
        # one it did not create
        from pegaprox.api import cetrafs as cetrafs_api
        if cetrafs_api.changing(cluster_id) == storage_id:
            return jsonify({'error': f"A cetrafs datastore change of '{storage_id}' is running; try again once it "
                                     f"is done", 'code': 'cetrafs_datastore_busy'}), 409

        # Build Proxmox-compatible request data
        # Proxmox expects form-data, and 'type' must be included
        pve_data = {}
        
        # Copy all non-empty fields
        for key, value in data.items():
            if value is not None and value != '':
                # Convert Python booleans to Proxmox format
                if isinstance(value, bool):
                    pve_data[key] = 1 if value else 0
                else:
                    pve_data[key] = value
        
        # Ensure type is set
        pve_data['type'] = storage_type
        
        logging.info(f"Creating storage {storage_id} of type {storage_type}")
        # MK Sep 2026 (audit) — pve_data is a verbatim copy of the request body, and for a
        # pbs/cifs target that includes `password` (pbs even requires it, see required_fields
        # above). This line wrote it to the log in the clear at DEBUG.
        logging.debug(f"Storage data: {redact_secrets(pve_data)}")
        
        # NS May 2026 — bumped to 60s. PVE blocks the create call while it
        # verifies remote target (especially PBS — it pulls the cert + auths
        # against the datastore). 15s wasn't enough.
        response = manager._create_session().post(url, data=pve_data, timeout=60)
        
        if response.status_code == 200:
            result = response.json()
            user = request.session.get('user', 'unknown')
            log_audit(user, 'storage.created', f"Created storage '{storage_id}' of type {storage_type}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Storage created', 'data': result.get('data')})
        else:
            # NS May 2026 — surface the raw PVE body when errors[]/message is empty.
            # PVE returns 595 with no body in some setups (e.g. PBS unreachable from
            # the node). Without the raw text, the UI shows a useless empty toast.
            error_msg = ''
            try:
                error_data = response.json()
                if isinstance(error_data.get('errors'), dict) and error_data['errors']:
                    error_msg = ', '.join([f"{k}: {v}" for k, v in error_data['errors'].items()])
                elif error_data.get('message'):
                    error_msg = error_data.get('message')
            except Exception:
                pass
            if not error_msg:
                # fall back to raw text + status hint
                raw = (response.text or '').strip()
                error_msg = f'PVE {response.status_code}: {raw[:300] if raw else "no body"}'

            logging.error(f"Failed to create storage [{response.status_code}]: {error_msg}; raw_body={response.text[:500]!r}")
            return upstream_failure(response.status_code, error_msg, pve_status=response.status_code,
                                    pve_body=response.text[:500])
            
    except Exception as e:
        logging.error(f"Error creating storage: {e}")
        return jsonify({'error': safe_error(e, 'Failed to create storage')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/storage/<storage_id>', methods=['GET'])
@require_auth(perms=["storage.view"])
def get_storage_config(cluster_id, storage_id):
    """Get configuration for a specific storage"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # MK Nov 2026 - a storage definition is the cluster's (server, export, user), like its
    # PUT and DELETE below
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/storage/{storage_id}"
        
        response = manager._create_session().get(url, timeout=10)
        
        if response.status_code == 200:
            return jsonify(response.json().get('data', {}))
        return jsonify({'error': 'Storage not found'}), 404
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get storage config')}), 500


def _esxi_target_refusal(manager, storage_id, act):
    """The answer that refuses a change or removal of an ESXi storage to a caller without
    cluster.admin, or None.

    MK Jan 2027 - registering an ESXi target asks for cluster.admin, on the ESXi routes and on
    create_storage. The generic PUT and DELETE write the same storage definition, and PVE keeps
    the stored password when server, username or skip-cert-verification change, so the node
    would log in to the new address with the password entered for the old one. The stored
    type is read from PVE, not taken from the body or esxi_storages. An answer that is not
    200, or no answer, refuses: nothing is written either way. act: 'Changing' or 'Removing'."""
    from pegaprox.utils.auth import build_authz_user as _bau
    from pegaprox.utils.rbac import has_permission as _has
    try:
        if _has(_bau(request.session.get('user', ''), request.session), 'cluster.admin'):
            return None
        r = manager._create_session().get(
            f"https://{manager.host}:{manager.api_port}/api2/json/storage/{storage_id}", timeout=10)
        if r.status_code != 200:
            return upstream_failure(r.status_code, parse_pve_error(r.text))
        stored = (r.json() or {}).get('data') or {}
        kind = stored.get('type', '') if isinstance(stored, dict) else ''
    except Exception as e:
        logging.warning(f"type of storage {_sl(storage_id)} on {_sl(manager.config.name)} unreadable: {e}")
        return jsonify({'error': f'The type of storage {storage_id} could not be read; nothing was changed'}), 500
    if str(kind).lower() == 'esxi':
        return jsonify({'error': f'{act} an ESXi target requires cluster.admin',
                        'code': 'MISSING_PERMISSION', 'required': 'cluster.admin'}), 403
    return None


@bp.route('/api/clusters/<cluster_id>/datacenter/storage/<storage_id>', methods=['PUT'])
@require_auth(perms=["storage.config"])
def update_storage(cluster_id, storage_id):
    """Update storage configuration

    MK: Note that you cannot change the storage type after creation
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    # MK Dec 2026 - checked and sent under the datastore mark of the cluster, as the delete: a
    # cetrafs add that makes this id a datastore cannot come between the check and the PUT
    try:
        from pegaprox.api import cetrafs as cetrafs_api
    except Exception as e:
        logging.warning(f"cetrafs state of {_sl(cluster_id)} unreadable, storage not changed: {e}")
        return jsonify({'error': 'Whether this storage is a cetrafs datastore could not be read; nothing was '
                                 'changed'}), 503
    try:
        with cetrafs_api.StorageChange(cluster_id):
            refused = _cetrafs_update_refused(manager, cluster_id, storage_id, request.json or {}) \
                or _esxi_target_refusal(manager, storage_id, 'Changing')
            if refused:
                return refused
            return _update_storage_held(manager, cluster_id, storage_id)
    except cetrafs_api.Busy:
        return jsonify({'error': 'A cetrafs datastore change of this cluster is running; try again once it '
                                 'is done', 'code': 'cetrafs_datastore_busy'}), 409


def _update_storage_held(manager, cluster_id, storage_id):
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/storage/{storage_id}"
        data = request.json or {}
        
        # Remove fields that cannot be updated
        data.pop('storage', None)  # Can't change ID
        data.pop('type', None)     # Can't change type
        
        # Build Proxmox-compatible request data
        pve_data = {}
        for key, value in data.items():
            if value is not None and value != '':
                if isinstance(value, bool):
                    pve_data[key] = 1 if value else 0
                else:
                    pve_data[key] = value
        
        # Handle the 'delete' parameter for removing optional settings
        # Proxmox uses 'delete' param with comma-separated field names
        delete_fields = data.get('delete', '')
        if delete_fields:
            pve_data['delete'] = delete_fields
        
        response = manager._create_session().put(url, data=pve_data, timeout=10)
        
        if response.status_code == 200:
            user = request.session.get('user', 'unknown')
            log_audit(user, 'storage.updated', f"Updated storage '{storage_id}' "
                      f"({_sl(', '.join(sorted(map(str, pve_data)))) or 'nothing'})", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Storage updated'})
        else:
            try:
                error_data = response.json()
                error_msg = error_data.get('errors', error_data.get('message', response.text))
                if isinstance(error_msg, dict):
                    error_msg = ', '.join([f"{k}: {v}" for k, v in error_msg.items()])
            except:
                error_msg = response.text
            return upstream_failure(response.status_code, error_msg)
            
    except Exception as e:
        logging.error(f"Error updating storage: {e}")
        return jsonify({'error': safe_error(e, 'Failed to update storage')}), 500


# what the mounts of a cetrafs datastore depend on: its units mount it on exactly these nodes at
# /mnt/pve/<id>, and is_mountpoint keeps Proxmox VE from writing below a mount that is not there
_CETRAFS_KEPT = frozenset(('nodes', 'path', 'is_mountpoint', 'shared', 'mkdir', 'create-base-path',
                           'create-subdirs', 'content-dirs'))


def _cetrafs_update_refused(manager, cluster_id, storage_id, data):
    """The answer that refuses a generic change of a cetrafs datastore, or None: a datastore
    PegaProx keeps can be disabled and get other content types or options, never other nodes,
    path or mount check (MK Dec 2026). Asked under the datastore mark of the cluster, so no
    cetrafs add or remove runs meanwhile."""
    try:
        from pegaprox.core import cetrafs_state
        cetra = storage_id in cetrafs_state.managed(cluster_id)
    except Exception as e:
        logging.warning(f"cetrafs datastores of {_sl(cluster_id)} unreadable, storage not changed: {e}")
        return jsonify({'error': 'Whether this storage is a cetrafs datastore could not be read; nothing was '
                                 'changed'}), 503
    if not cetra:
        return None
    wanted = {k for k, v in (data.items() if isinstance(data, dict) else ()) if v is not None and v != ''}
    dropped = {k.strip() for k in str((data or {}).get('delete') or '').split(',') if k.strip()}
    touched = sorted((wanted | dropped) & _CETRAFS_KEPT)
    if not touched or _cetrafs_shaped(manager, storage_id) is False:
        return None
    return jsonify({'error': f"Storage '{storage_id}' is a cetrafs datastore PegaProx manages: its units mount it on "
                             f"its nodes at /mnt/pve/{storage_id}, so {', '.join(touched)} stay as the add set them. "
                             f"To give it other nodes, remove it in the cetrafs block of Datacenter > Storage and add "
                             f"it again.", 'code': 'CETRAFS_DATASTORE', 'fields': touched}), 409


def _cetrafs_shaped(manager, storage_id):
    """Whether the storage still has the shape of a cetrafs datastore (a directory storage on
    /mnt/pve/<id>): False when Proxmox VE lists another shape or no such storage at all, None
    when its list could not be read (the guard then holds)."""
    try:
        r = manager._create_session().get(
            f"https://{manager.host}:{manager.api_port}/api2/json/storage", timeout=10)
        if r.status_code != 200:
            return None
        listed = (r.json() or {}).get('data')
        if not isinstance(listed, list):
            return None
    except Exception:
        return None
    # not listed at all: the storage went, the row outlived it
    e = next((x for x in listed if isinstance(x, dict) and x.get('storage') == storage_id), None)
    if e is None:
        return False
    return e.get('type') == 'dir' and str(e.get('path') or '').rstrip('/') == f'/mnt/pve/{storage_id}'


@bp.route('/api/clusters/<cluster_id>/datacenter/storage/<storage_id>', methods=['DELETE'])
@require_auth(perms=["storage.delete"])
def delete_storage(cluster_id, storage_id):
    """Delete storage

    LW: This only removes the storage configuration, it does NOT delete any data!
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    # MK Nov 2026 - an OCFS2 datastore PegaProx manages goes through its own removal, which
    # unmounts it on every node first; the storage entry deleted alone leaves it mounted
    try:
        from pegaprox.core import ocfs2_state
        managed = any(s['storeid'] == storage_id for d in ocfs2_state.list_domains(cluster_id)
                      for s in d['datastores'])
    except Exception as e:
        logging.warning(f"OCFS2 datastores of {_sl(cluster_id)} unreadable, storage not deleted: {e}")
        return jsonify({'error': 'Whether this storage is an OCFS2 datastore could not be read; nothing was deleted'}), 503
    if managed:
        return jsonify({'error': f"Storage '{storage_id}' is an OCFS2 datastore PegaProx manages. Remove it in the "
                                 f"OCFS2 datastores panel: that unmounts it on every node first, while deleting the "
                                 f"storage entry alone leaves it mounted.", 'code': 'OCFS2_DATASTORE'}), 409

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    # MK Dec 2026 - the same for a cetrafs datastore PegaProx added (core/cetrafs_state.py): its
    # units stay mounted and mount it again at every boot when only the entry goes. What is
    # checked and the delete itself happen under the datastore mark of the cluster: no cetrafs
    # add or remove starts meanwhile, and while one runs (or a node step of one is not back)
    # the delete waits. Whatever cannot be told refuses
    try:
        from pegaprox.api import cetrafs as cetrafs_api
        from pegaprox.core import cetrafs_state
    except Exception as e:
        logging.warning(f"cetrafs state of {_sl(cluster_id)} unreadable, storage not deleted: {e}")
        return jsonify({'error': 'Whether this storage is a cetrafs datastore could not be read; nothing was '
                                 'deleted'}), 503
    try:
        with cetrafs_api.StorageChange(cluster_id):
            return _delete_storage_held(manager, cluster_id, storage_id, cetrafs_state)
    except cetrafs_api.Busy:
        return jsonify({'error': 'A cetrafs datastore change of this cluster is running; try again once it '
                                 'is done', 'code': 'cetrafs_datastore_busy'}), 409


def _delete_storage_held(manager, cluster_id, storage_id, cetrafs_state):
    try:
        cetra = storage_id in cetrafs_state.managed(cluster_id)
    except Exception as e:
        logging.warning(f"cetrafs datastores of {_sl(cluster_id)} unreadable, storage not deleted: {e}")
        return jsonify({'error': 'Whether this storage is a cetrafs datastore could not be read; nothing was '
                                 'deleted'}), 503
    if cetra and _cetrafs_shaped(manager, storage_id) is not False:
        return jsonify({'error': f"Storage '{storage_id}' is a cetrafs datastore PegaProx manages. Remove it in the "
                                 f"cetrafs block of Datacenter > Storage: that unmounts it on every node and takes "
                                 f"its units away first, while deleting the storage entry alone leaves it mounted.",
                        'code': 'CETRAFS_DATASTORE'}), 409
    refused = _esxi_target_refusal(manager, storage_id, 'Removing')
    if refused:
        return refused
    if cetra:
        # the row outlived its datastore: the storage of that id now is something else
        cetrafs_state.forget(cluster_id, storage_id)

    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/storage/{storage_id}"

        response = manager._create_session().delete(url, timeout=10)
        
        if response.status_code == 200:
            user = request.session.get('user', 'unknown')
            log_audit(user, 'storage.deleted', f"Deleted storage '{storage_id}'", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Storage deleted'})
        else:
            try:
                error_data = response.json()
                error_msg = error_data.get('errors', error_data.get('message', response.text))
            except:
                error_msg = response.text
            return upstream_failure(response.status_code, error_msg)
            
    except Exception as e:
        logging.error(f"Error deleting storage: {e}")
        return jsonify({'error': safe_error(e, 'Failed to delete storage')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/storage/<storage_id>/status', methods=['GET'])
@require_auth(perms=["storage.view"])
def get_storage_status(cluster_id, storage_id):
    """Get storage status including usage from all nodes

    NS: This is useful for checking if storage is actually accessible
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # MK Nov 2026 - asks every node of the cluster: not for a confined caller
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        
        # Get storage config first
        config_url = f"https://{host}:{port}/api2/json/storage/{storage_id}"
        config_resp = manager._create_session().get(config_url, timeout=5)
        config = {}
        if config_resp.status_code == 200:
            config = config_resp.json().get('data', {})
        
        # Get nodes
        nodes_url = f"https://{host}:{port}/api2/json/nodes"
        nodes_resp = manager._create_session().get(nodes_url, timeout=5)
        nodes = []
        if nodes_resp.status_code == 200:
            nodes = [n['node'] for n in nodes_resp.json().get('data', []) if n.get('status') == 'online']
        
        # Get status from each node
        node_status = []
        for node in nodes:
            try:
                status_url = f"https://{host}:{port}/api2/json/nodes/{node}/storage/{storage_id}/status"
                status_resp = manager._create_session().get(status_url, timeout=5)
                if status_resp.status_code == 200:
                    status = status_resp.json().get('data', {})
                    status['node'] = node
                    node_status.append(status)
            except:
                pass
        
        return jsonify({
            'storage': storage_id,
            'config': config,
            'status': node_status
        })

    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get storage status')}), 500


def _is_ip_literal(h):
    import ipaddress
    try:
        ipaddress.ip_address(h)
    except ValueError:
        return False
    return True


@bp.route('/api/clusters/<cluster_id>/datacenter/storage/<storage_id>/rescan', methods=['POST'])
@require_auth(perms=['storage.config'])
def rescan_storage(cluster_id, storage_id):
    """Rescan storage to detect new LUNs, volumes, or refresh status

    NS: Feb 2026 - Useful for iSCSI, Shared LVM, FC storage after adding new LUNs
    Performs rescan on all nodes where the storage is available

    Options:
    - deep_scan: true = Use SSH to run system-level rescan commands (for LUN resize)
    - pvresize: true = Auto-resize LVM PVs after SCSI rescan
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    username = request.session.get('user', 'unknown')
    
    try:
        host, port = manager.host, manager.api_port
        session = manager._create_session()
        data = request.json or {}
        target_nodes = data.get('nodes', [])  # Optional: specific nodes to rescan
        deep_scan = data.get('deep_scan', False)  # Use SSH for deeper rescan
        auto_pvresize = data.get('pvresize', True)  # Auto pvresize for LVM
        
        # Get storage config to determine type
        config_url = f"https://{host}:{port}/api2/json/storage/{storage_id}"
        config_resp = session.get(config_url, timeout=5)
        if config_resp.status_code != 200:
            return jsonify({'error': f'Storage {storage_id} not found'}), 404
        
        storage_config = config_resp.json().get('data', {})
        storage_type = storage_config.get('type', '')
        vgname = storage_config.get('vgname', '')  # For LVM
        base_path = storage_config.get('base', '')  # For iscsi LVM base device
        
        # Get online nodes
        nodes_url = f"https://{host}:{port}/api2/json/nodes"
        nodes_resp = session.get(nodes_url, timeout=5)
        if nodes_resp.status_code != 200:
            return jsonify({'error': 'Could not get nodes'}), 500
        
        all_nodes = [n['node'] for n in nodes_resp.json().get('data', []) if n.get('status') == 'online']
        
        # Filter to target nodes if specified
        if target_nodes:
            nodes = [n for n in all_nodes if n in target_nodes]
        else:
            nodes = all_nodes
        
        if not nodes:
            return jsonify({'error': 'No online nodes available for rescan'}), 400
        
        results = []
        # MK Oct 2026 (#941) - the deep scan logs in to every node with the stored key; with
        # SSH switched off it stays out, and the API rescan below still runs
        ssh_block = ssh_blocked_for(manager) if deep_scan else None
        paramiko = get_paramiko() if deep_scan and not ssh_block else None
        
        for node in nodes:
            node_result = {'node': node, 'actions': [], 'success': True}
            
            try:
                if ssh_block:
                    node_result['actions'].append({
                        'action': 'deep_scan', 'status': 'skipped', 'code': ssh_block,
                        'error': 'SSH is not available for this cluster',
                    })
                # Deep scan using SSH for more thorough rescan
                if deep_scan and paramiko:
                    ssh_acquired = False
                    try:
                        # Use SSH rate limiting like update manager
                        ssh_acquired = _g._ssh_semaphore.acquire(timeout=60)
                        if not ssh_acquired:
                            node_result['actions'].append({
                                'action': 'ssh_queue',
                                'status': 'failed',
                                'error': 'SSH queue timeout - too many concurrent connections'
                            })
                        else:
                            _ssh_track_connection('normal', +1)
                            
                            # Get SSH config from cluster
                            ssh_user = node_login(manager.config)
                            ssh_key = getattr(manager.config, 'ssh_key', '')

                            # Determine node hostname. MK Oct 2026 (#1136): the node's own
                            # address first - the cluster host is not necessarily nodes[0]
                            # `host` is bracketed for URLs, paramiko and the pin want it plain.
                            # The '<node>.<domain>' guess only means something for a name: from
                            # an IP literal it made 'pve2.0.0.5', or 'pve2.[2001:db8::10]'
                            node_host = bare_host(manager.member_node_ip(node))
                            # the node's own SSH port and password go with its own address,
                            # not with a guess
                            dial_as = node if node_host else None
                            ssh_port = ssh_port_of(manager.config, dial_as, node_host)
                            if not node_host:
                                _cluster_host = bare_host(host)
                                if node == nodes[0]:
                                    node_host = _cluster_host
                                elif not _is_ip_literal(_cluster_host):
                                    node_host = f"{node}.{_cluster_host.split('.', 1)[1] if '.' in _cluster_host else _cluster_host}"
                            # None rather than '' so paramiko offers no password at all;
                            # the node's own password where it has one
                            ssh_pass = ssh_password_to(manager, node_host, dial_as) or None
                            
                            # Try to connect via SSH
                            # its commands ask the transport guard of an automatic group (#625)
                            from pegaprox.utils.ssh_security import secure_ssh_client, persist_host_keys
                            ssh = secure_ssh_client(paramiko, cluster_id=cluster_id)

                            connect_kwargs = {
                                'hostname': node_host,
                                'port': ssh_port,
                                'username': ssh_user,
                                'timeout': 30,
                                'banner_timeout': 30,
                                'allow_agent': False,
                                'look_for_keys': False
                            }
                            
                            # Use SSH key if configured, otherwise password
                            if ssh_key:
                                import io
                                key_file = io.StringIO(ssh_key)
                                pkey = None
                                for key_name, key_class in [
                                    ('RSA', paramiko.RSAKey),
                                    ('Ed25519', paramiko.Ed25519Key),
                                    ('ECDSA', paramiko.ECDSAKey),
                                    ('DSA', getattr(paramiko, 'DSSKey', None))
                                ]:
                                    if key_class is None:
                                        continue
                                    try:
                                        key_file.seek(0)
                                        pkey = key_class.from_private_key(key_file)
                                        break
                                    except:
                                        continue
                                if pkey:
                                    connect_kwargs['pkey'] = pkey
                                else:
                                    connect_kwargs['password'] = ssh_pass
                            else:
                                connect_kwargs['password'] = ssh_pass
                            
                            try:
                                if not node_host:
                                    # never an empty hostname: paramiko would dial localhost
                                    raise ValueError(f"no address known for node {node}")
                                ssh.connect(**connect_kwargs)
                                persist_host_keys(ssh)

                                # 1. SCSI bus rescan (detects new LUNs AND size changes)
                                if storage_type in ['iscsi', 'iscsidirect', 'lvm', 'lvmthin', 'starlvm']:
                                    stdin, stdout, stderr = ssh.exec_command(
                                        'for host in /sys/class/scsi_host/host*; do echo "- - -" > "$host/scan" 2>/dev/null; done && '
                                        'for device in /sys/class/scsi_device/*/device/rescan; do echo 1 > "$device" 2>/dev/null; done',
                                        timeout=30
                                    )
                                    exit_code = stdout.channel.recv_exit_status()
                                    node_result['actions'].append({
                                        'action': 'scsi_bus_rescan',
                                        'status': 'success' if exit_code == 0 else 'partial',
                                        'ssh': True
                                    })
                                    
                                    # 1b. Multipath reconfigure (if multipath is installed)
                                    # This updates multipath maps after SCSI rescan
                                    # MK Nov 2026 - one WWID per map, counted here. `grep -c mpath`
                                    # found 0 maps on a node whose maps are named by WWID or alias,
                                    # and printed a second 0 when it found none at all
                                    stdin, stdout, stderr = ssh.exec_command(
                                        'if command -v multipathd >/dev/null 2>&1; then '
                                        '  multipathd reconfigure >/dev/null 2>&1; rc=$?; '
                                        '  sleep 1; '
                                        '  multipathd show maps raw format "%w" 2>/dev/null || rc=$?; '
                                        '  exit $rc; '
                                        'else echo "no_multipath"; fi',
                                        timeout=30
                                    )
                                    mp_output = _read_capped(stdout).strip()
                                    mp_exit_code = stdout.channel.recv_exit_status()
                                    if mp_output != "no_multipath":
                                        mp_maps = [ln.strip() for ln in mp_output.splitlines() if ln.strip()]
                                        # multipathd answers a list of no maps with the one line "ok"
                                        if mp_maps == ['ok']:
                                            mp_maps = []
                                        node_result['actions'].append({
                                            'action': 'multipath_reconfigure',
                                            'status': 'success' if mp_exit_code == 0 else 'partial',
                                            'maps_count': len(mp_maps) if mp_exit_code == 0 else None,
                                            'ssh': True
                                        })
                                    
                                    # 1c. Resize multipath devices (for LUN expansion)
                                    # read line by line: a map name never goes through word
                                    # splitting or a glob of the shell. The whole list first,
                                    # as a lone "ok" is no map but multipathd's empty answer.
                                    # Every map counts, not only the last one of the loop.
                                    # MK Dec 2026 - and a list that could not be read is a
                                    # failed resize, not a node without maps
                                    stdin, stdout, stderr = ssh.exec_command(
                                        'if command -v multipathd >/dev/null 2>&1; then '
                                        '  maps=$(multipathd show maps raw format "%n" 2>/dev/null) || exit $?; '
                                        '  [ "$maps" != ok ] || maps=; '
                                        '  printf "%s\\n" "$maps" | { rc=0; while IFS= read -r map; do '
                                        '    [ -n "$map" ] || continue; '
                                        '    multipathd resize map "$map" 2>/dev/null || rc=1; '
                                        '  done; exit $rc; } && echo "resized"; '
                                        'else echo "no_multipath"; fi',
                                        timeout=60
                                    )
                                    resize_output = _read_capped(stdout).strip()
                                    resize_exit_code = stdout.channel.recv_exit_status()
                                    if resize_output != "no_multipath":
                                        node_result['actions'].append({
                                            'action': 'multipath_resize',
                                            'status': 'success' if resize_exit_code == 0 else 'partial',
                                            'ssh': True
                                        })
                                
                                # 2. LVM pvresize (auto-resize PVs to use new LUN size)
                                if storage_type in ['lvm', 'lvmthin', 'starlvm'] and auto_pvresize and vgname:
                                    # NS 2026-05-06: vgname kommt aus storage.cfg (admin-managed),
                                    # aber shlex.quote() schadet hier nicht und beruhigt semgrep.
                                    # falls jemand mal nen vgname mit ; oder backticks reindreht
                                    # wuerde sonst pvs --select clause kaputtgehen oder schlimmer.
                                    stdin, stdout, stderr = ssh.exec_command(
                                        f'pvs --noheadings -o pv_name -S vgname={shlex.quote(vgname)} 2>/dev/null | xargs -r -n1 pvresize 2>&1',
                                        timeout=60
                                    )
                                    output = _read_capped(stdout)
                                    exit_code = stdout.channel.recv_exit_status()
                                    node_result['actions'].append({
                                        'action': 'pvresize',
                                        'status': 'success' if exit_code == 0 else 'failed',
                                        'vgname': vgname,
                                        'output': output.strip()[:200] if output else None,
                                        'ssh': True
                                    })
                                
                                # 3. ZFS autoexpand
                                if storage_type in ['zfspool', 'zfs']:
                                    pool = storage_config.get('pool', storage_id)
                                    # NS: same defense-in-depth als bei vgname oben
                                    pool_q = shlex.quote(pool)
                                    stdin, stdout, stderr = ssh.exec_command(
                                        f'zpool online -e {pool_q} 2>&1 || zpool scrub {pool_q} 2>&1',
                                        timeout=30
                                    )
                                    exit_code = stdout.channel.recv_exit_status()
                                    node_result['actions'].append({
                                        'action': 'zfs_expand',
                                        'status': 'success' if exit_code == 0 else 'partial',
                                        'pool': pool,
                                        'ssh': True
                                    })
                                
                            except Exception as ssh_err:
                                node_result['actions'].append({
                                    'action': 'ssh_connect',
                                    'status': 'failed',
                                    'error': str(ssh_err)[:100]
                                })
                            finally:
                                # a command that raised (refused, timed out) left it connected
                                try:
                                    ssh.close()
                                except Exception:
                                    pass
                    except Exception as e:
                        node_result['actions'].append({
                            'action': 'deep_scan',
                            'status': 'failed',
                            'error': safe_error(e, 'Deep scan failed')[:100]
                        })
                    finally:
                        # Always release SSH semaphore
                        if ssh_acquired:
                            _ssh_track_connection('normal', -1)
                            _g._ssh_semaphore.release()
                
                # API-based rescan (always run as fallback/supplement)
                
                # 1. For iSCSI storage: rescan iSCSI sessions via API
                if storage_type in ['iscsi', 'iscsidirect']:
                    scsi_url = f"https://{host}:{port}/api2/json/nodes/{node}/disks/scsi"
                    scsi_resp = session.post(scsi_url, timeout=30)
                    if scsi_resp.status_code in [200, 204]:
                        node_result['actions'].append({'action': 'scsi_rescan_api', 'status': 'success'})
                    else:
                        node_result['actions'].append({'action': 'scsi_rescan_api', 'status': 'failed', 'error': scsi_resp.text[:100]})
                
                # 2. For LVM/shared LVM: trigger LVM rescan via API
                if storage_type in ['lvm', 'lvmthin', 'starlvm']:
                    lvm_url = f"https://{host}:{port}/api2/json/nodes/{node}/disks/lvm"
                    lvm_resp = session.get(lvm_url, timeout=30)
                    if lvm_resp.status_code == 200:
                        node_result['actions'].append({'action': 'lvm_scan_api', 'status': 'success'})
                    else:
                        node_result['actions'].append({'action': 'lvm_scan_api', 'status': 'failed', 'error': lvm_resp.text[:100]})
                
                # 3. For ZFS: refresh pool status via API
                if storage_type in ['zfspool', 'zfs']:
                    zfs_url = f"https://{host}:{port}/api2/json/nodes/{node}/disks/zfs"
                    zfs_resp = session.get(zfs_url, timeout=30)
                    if zfs_resp.status_code == 200:
                        node_result['actions'].append({'action': 'zfs_scan_api', 'status': 'success'})
                    else:
                        node_result['actions'].append({'action': 'zfs_scan_api', 'status': 'failed', 'error': zfs_resp.text[:100]})
                
                # 4. Always: Refresh storage status to update cache
                status_url = f"https://{host}:{port}/api2/json/nodes/{node}/storage/{storage_id}/status"
                status_resp = session.get(status_url, timeout=10)
                if status_resp.status_code == 200:
                    status_data = status_resp.json().get('data', {})
                    node_result['actions'].append({
                        'action': 'status_refresh', 
                        'status': 'success',
                        'storage_active': status_data.get('active', False),
                        'storage_enabled': status_data.get('enabled', False),
                        'total': status_data.get('total', 0),
                        'used': status_data.get('used', 0),
                        'avail': status_data.get('avail', 0),
                    })
                else:
                    node_result['actions'].append({'action': 'status_refresh', 'status': 'failed'})
                    node_result['success'] = False
                    
            except Exception as e:
                node_result['success'] = False
                node_result['error'] = str(e)
            
            results.append(node_result)
        
        # Log the action
        # the fourth argument is the caller's address, the cluster goes by name
        log_audit(username, 'storage.rescan', f'Rescanned storage {storage_id} on {len(nodes)} nodes (deep_scan={deep_scan})',
                  cluster=manager.config.name)
        
        success_count = sum(1 for r in results if r['success'])
        
        return jsonify({
            'success': success_count > 0,
            'storage': storage_id,
            'type': storage_type,
            'vgname': vgname if storage_type in ['lvm', 'lvmthin', 'starlvm'] else None,
            'deep_scan': deep_scan,
            'nodes_scanned': len(results),
            'nodes_successful': success_count,
            'results': results
        })
        
    except Exception as e:
        logging.error(f"Error rescanning storage {storage_id}: {e}")
        return jsonify({'error': safe_error(e, 'Failed to rescan storage')}), 500


@bp.route('/api/clusters/<cluster_id>/storage/scan', methods=['POST'])
@require_auth(perms=['storage.config'])
def scan_storage(cluster_id):
    """Scan/discover storage targets (for iSCSI, NFS exports, etc.)

    MK: This is useful for discovering available targets before adding storage
    NS: Changed route to not require storage_id since we're scanning BEFORE creating storage
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        data = request.json or {}
        storage_type = data.get('type', 'iscsi')
        
        # Get a node to run the scan on
        nodes_url = f"https://{host}:{port}/api2/json/nodes"
        nodes_resp = manager._create_session().get(nodes_url, timeout=5)
        if nodes_resp.status_code != 200:
            return jsonify({'error': 'Could not get nodes'}), 500
        
        nodes = [n['node'] for n in nodes_resp.json().get('data', []) if n.get('status') == 'online']
        if not nodes:
            return jsonify({'error': 'No online nodes available'}), 500
        
        node = nodes[0]
        
        # Different scan endpoints for different storage types
        if storage_type == 'iscsi':
            portal = data.get('portal')
            if not portal:
                return jsonify({'error': 'Portal address required for iSCSI scan'}), 400
            scan_url = f"https://{host}:{port}/api2/json/nodes/{node}/scan/iscsi"
            scan_resp = manager._create_session().get(scan_url, params={'portal': portal}, timeout=30)
            
        elif storage_type == 'nfs':
            server = data.get('server')
            if not server:
                return jsonify({'error': 'Server address required for NFS scan'}), 400
            scan_url = f"https://{host}:{port}/api2/json/nodes/{node}/scan/nfs"
            scan_resp = manager._create_session().get(scan_url, params={'server': server}, timeout=30)
            
        elif storage_type == 'cifs':
            server = data.get('server')
            if not server:
                return jsonify({'error': 'Server address required for CIFS scan'}), 400
            params = {'server': server}
            if data.get('username'):
                params['username'] = data['username']
            if data.get('password'):
                params['password'] = data['password']
            if data.get('domain'):
                params['domain'] = data['domain']
            scan_url = f"https://{host}:{port}/api2/json/nodes/{node}/scan/cifs"
            scan_resp = manager._create_session().get(scan_url, params=params, timeout=30)
            
        elif storage_type == 'lvm':
            scan_url = f"https://{host}:{port}/api2/json/nodes/{node}/scan/lvm"
            scan_resp = manager._create_session().get(scan_url, timeout=30)
            
        elif storage_type == 'lvmthin':
            vgname = data.get('vgname')
            if not vgname:
                return jsonify({'error': 'Volume group name required for LVM-thin scan'}), 400
            scan_url = f"https://{host}:{port}/api2/json/nodes/{node}/scan/lvmthin"
            scan_resp = manager._create_session().get(scan_url, params={'vg': vgname}, timeout=30)
            
        elif storage_type == 'zfs':
            scan_url = f"https://{host}:{port}/api2/json/nodes/{node}/scan/zfs"
            scan_resp = manager._create_session().get(scan_url, timeout=30)
            
        else:
            return jsonify({'error': f'Scan not supported for storage type: {storage_type}'}), 400
        
        if scan_resp.status_code == 200:
            return jsonify({
                'success': True,
                'type': storage_type,
                'node': node,
                'data': scan_resp.json().get('data', [])
            })
        else:
            try:
                error_msg = scan_resp.json().get('errors', scan_resp.text)
            except:
                error_msg = scan_resp.text
            return upstream_failure(scan_resp.status_code, error_msg)
            
    except Exception as e:
        logging.error(f"Error scanning storage: {e}")
        return jsonify({'error': safe_error(e, 'Failed to scan storage')}), 500


# Template Download API
# template downloads from Proxmox repo and ISOs from Proxmox appliance repository

@bp.route('/api/clusters/<cluster_id>/templates/available', methods=['GET'])
@require_auth(perms=['storage.view'])
def get_available_templates(cluster_id):
    """Get available templates from Proxmox appliance repository

    Query params:
    - type: 'lxc' (default), 'iso', or 'all'
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    if is_incus(manager):
        # MK Dec 2026 (#542) - the images PegaProx offers to pull, by alias
        got, bad = incus_read(manager, 'get_available_templates', (request.args.get('type', 'lxc'),),
                              'the images to pull')
        return bad or jsonify(got)
    
    try:
        host, port = manager.host, manager.api_port
        template_type = request.args.get('type', 'lxc')
        
        # Get a node to query
        nodes_url = f"https://{host}:{port}/api2/json/nodes"
        nodes_resp = manager._create_session().get(nodes_url, timeout=5)
        if nodes_resp.status_code != 200:
            return jsonify({'error': 'Could not get nodes'}), 500
        
        nodes = [n['node'] for n in nodes_resp.json().get('data', []) if n.get('status') == 'online']
        if not nodes:
            return jsonify({'error': 'No online nodes available'}), 500
        
        node = nodes[0]
        templates = []
        
        # Get LXC container templates (aplinfo)
        if template_type in ['lxc', 'all']:
            apl_url = f"https://{host}:{port}/api2/json/nodes/{node}/aplinfo"
            apl_resp = manager._create_session().get(apl_url, timeout=30)
            if apl_resp.status_code == 200:
                for tmpl in apl_resp.json().get('data', []):
                    templates.append({
                        'type': 'lxc',
                        'template': tmpl.get('template'),
                        'package': tmpl.get('package'),
                        'headline': tmpl.get('headline'),
                        'description': tmpl.get('description', ''),
                        'os': tmpl.get('os'),
                        'version': tmpl.get('version'),
                        'section': tmpl.get('section'),
                        'source': tmpl.get('source'),
                        'sha512sum': tmpl.get('sha512sum'),
                        'infopage': tmpl.get('infopage'),
                        'location': tmpl.get('location'),
                    })
        
        # Sort by section then package name
        templates.sort(key=lambda x: (x.get('section', ''), x.get('package', '')))
        
        return jsonify(templates)
        
    except Exception as e:
        logging.error(f"Error getting available templates: {e}")
        return jsonify({'error': safe_error(e, 'Failed to list templates')}), 500


def _incus_download_template(cluster_id, manager):
    """The Incus arm of the template download: a pull of an image by its alias through the
    Incus server (POST /1.0/images, source image, mode pull), from a remote the manager
    names, never one of the body. image_type: the one of the row of the template list
    (container or virtual-machine), for an alias the remote has of both; without it the
    type the catalogue lists the alias as, a container where it lists both. The answer
    carries the task. MK Dec 2026 (#542)"""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'Expected a JSON object'}), 400
    template, target_node = data.get('template'), data.get('node') or None
    itype = data.get('image_type') or None
    from pegaprox.core.incus_client import valid_alias
    from pegaprox.utils.sanitization import validate_hostname
    if target_node and not (isinstance(target_node, str) and validate_hostname(target_node)):
        return jsonify({'error': 'Invalid node name'}), 400
    if not valid_alias(template):
        return jsonify({'error': 'Template is the alias of an image'}), 400
    if itype not in (None, 'container', 'virtual-machine'):
        return jsonify({'error': 'image_type is container or virtual-machine', 'code': 'INCUS_BAD_TYPE'}), 400
    for key in ('server', 'protocol', 'secret', 'certificate', 'source'):
        if key in data:
            return jsonify({'error': f'{key} is not taken here: the remote is the one PegaProx is set up with',
                            'code': 'INCUS_KEY_REFUSED'}), 400
    try:
        pull = incus_method(manager, 'download_template')
    except IncusMissing:
        return incus_missing()
    from pegaprox.utils.auth import build_authz_user
    caller = incus_caller(build_authz_user(request.session.get('user', ''), request.session), cluster_id)
    try:
        result = pull(target_node, data.get('storage'), template, caller=caller, itype=itype)
    except Exception as e:
        from pegaprox.core.federation import LeaseRefused
        from pegaprox.core.ha import NoLease
        if isinstance(e, (NoLease, LeaseRefused)):
            # refused at the exit: the app answers it (503 HA_NO_LEASE, 409 FED_NO_LEASE)
            raise
        from pegaprox.core.incus_client import scrub
        logging.error(f"[INCUS] image pull on {_sl(cluster_id)} failed: "
                      f"{_sl(scrub(f'{type(e).__name__}: {e}'))[:300]}")
        return jsonify({'error': 'The image pull failed, see the server log'}), 500
    if not isinstance(result, dict) or not result.get('success'):
        return incus_failed(result)
    user = request.session.get('user', 'unknown')
    # the operation id only: a pull Incus answered at once has none, and data is the pull's record
    task = result.get('task') if isinstance(result.get('task'), str) else None
    if task:
        from pegaprox.api.helpers import register_task_user
        register_task_user(task, user, cluster_id)
    log_audit(user, 'template.downloaded', f"Image pull of '{template}' started", cluster=manager.config.name)
    return jsonify({'success': True, 'message': f'Download started for {template}', 'data': task, 'upid': task,
                    'task': task})


@bp.route('/api/clusters/<cluster_id>/templates/download', methods=['POST'])
@require_auth(perms=['storage.download'])
def download_template(cluster_id):
    """Download a template to storage

    Body:
    - storage: Target storage name (must support vztmpl content)
    - template: Template filename (e.g., 'debian-12-standard_12.2-1_amd64.tar.zst')
    - node: Optional - specific node to download on
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # NS Oct 2026 - a template lands on a storage of the whole cluster, like an ISO upload
    # (vms.py upload_to_datastore): not for a caller confined to some guests here (#1109)
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    if is_incus(manager):
        return _incus_download_template(cluster_id, manager)
    
    try:
        host, port = manager.host, manager.api_port
        data = request.json or {}
        
        storage = data.get('storage')
        template = data.get('template')
        target_node = data.get('node')
        # MK Nov 2026 - the node goes into the API path as it comes: a node name only
        from pegaprox.utils.sanitization import validate_hostname
        if target_node and not (isinstance(target_node, str) and validate_hostname(target_node)):
            return jsonify({'error': 'Invalid node name'}), 400
        
        if not storage:
            return jsonify({'error': 'Storage is required'}), 400
        if not template:
            return jsonify({'error': 'Template is required'}), 400
        
        # Get a node if not specified
        if not target_node:
            nodes_url = f"https://{host}:{port}/api2/json/nodes"
            nodes_resp = manager._create_session().get(nodes_url, timeout=5)
            if nodes_resp.status_code != 200:
                return jsonify({'error': 'Could not get nodes'}), 500
            
            nodes = [n['node'] for n in nodes_resp.json().get('data', []) if n.get('status') == 'online']
            if not nodes:
                return jsonify({'error': 'No online nodes available'}), 500
            target_node = nodes[0]
        
        # Download template using aplinfo/download endpoint
        download_url = f"https://{host}:{port}/api2/json/nodes/{target_node}/aplinfo"
        download_data = {
            'storage': storage,
            'template': template
        }
        
        logging.info(f"Downloading template {template} to {storage} on {target_node}")
        resp = manager._create_session().post(download_url, data=download_data, timeout=60)
        
        if resp.status_code == 200:
            result = resp.json()
            user = request.session.get('user', 'unknown')
            log_audit(user, 'template.downloaded', f"Downloaded template '{template}' to storage '{storage}'", cluster=manager.config.name)
            return jsonify({
                'success': True,
                'message': f'Download started for {template}',
                'data': result.get('data'),
                'upid': result.get('data')  # Usually returns task UPID
            })
        else:
            try:
                error_msg = resp.json().get('errors', resp.text)
            except:
                error_msg = resp.text
            return upstream_failure(resp.status_code, error_msg)
            
    except Exception as e:
        logging.error(f"Error downloading template: {e}")
        return jsonify({'error': safe_error(e, 'Failed to download template')}), 500


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/storage/<storage>/content', methods=['GET'])
@require_auth(perms=['storage.view'])
def get_node_storage_content(cluster_id, node, storage):
    """Get storage content for a specific node and storage

    Query params:
    - content: Filter by content type (images, iso, vztmpl, backup, rootdir)

    MK: Added for Import Disk feature
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    # MK Nov 2026 - the rows below without a vmid (ISOs, snippets, templates) are not scoped:
    # a confined caller reads the storage of a node their guests run on, as its storage list
    _nerr = require_guest_node(cluster_id, node)
    if _nerr:
        return _nerr
    
    try:
        host, port = manager.host, manager.api_port
        content_type = request.args.get('content', '')
        
        url = f"https://{host}:{port}/api2/json/nodes/{node}/storage/{storage}/content"
        # MK Nov 2026 - a parameter, not URL text: written in, an '&' in the filter added
        # parameters of its own and a '#' cut off what came after it
        params = {'content': content_type} if content_type else None
        resp = manager._create_session().get(url, params=params, timeout=30)

        if resp.status_code == 200:
            data = resp.json().get('data', [])
            # MK May 2026 (PVE 9.2) — `size` is now optional. Shared LVM /
            # thick qcow2 storages where size is expensive to compute now
            # populate `approximate-size` instead. Surface it as `size` for
            # the UI when the real size is missing, with a `size_is_approx`
            # flag so the frontend can mark it ("~12 GB").
            for entry in data:
                if not isinstance(entry, dict):
                    continue
                if entry.get('size') in (None, 0) and entry.get('approximate-size') is not None:
                    entry['size'] = entry['approximate-size']
                    entry['size_is_approx'] = True
            # sec (private disclosure Sep 2026 — audit): content rows for images/rootdir/backup carry a
            # vmid + volid (vm-<id>-disk, vzdump-<type>-<id>-...), so an unscoped list leaked every VM's
            # disks + backups to any pool-/ACL-scoped storage.view holder. Scope the vmid-carrying rows
            # per-VM; ISO/vztmpl rows have no vmid (shared storage content) and stay for everyone.
            _ok_vmids = {r.get('vmid') for r in scope_vm_rows(cluster_id, [r for r in data
                         if isinstance(r, dict) and r.get('vmid') is not None])}
            data = [r for r in data if not (isinstance(r, dict) and r.get('vmid') is not None)
                    or r.get('vmid') in _ok_vmids]
            # MK Jan 2027 - and of the backups left, those of the guest on the number today
            from pegaprox.api.helpers import backups_of_guests_now, without_foreign_guests
            from pegaprox.utils.auth import build_authz_user
            data = backups_of_guests_now(cluster_id, build_authz_user(
                request.session.get('user', ''), request.session), data)
            # an ESXi storage lists the VMs of its host, rows with no vmid to scope them by
            return jsonify(without_foreign_guests(cluster_id, data))
        else:
            return jsonify([])
    except Exception as e:
        logging.error(f"Error getting storage content: {e}")
        return jsonify([])


# MK May 2026 (PVE 9.2) — stable backend identity for a storage. For PBS this
# is the PBS instance UUID; for other backends it's a deterministic identifier
# we can use for cross-cluster dedup ("two clusters reference the same PBS")
# without having to compare server+datastore strings. Pre-9.2 clusters 404
# this endpoint, we surface it as `{ "supported": false }` so the UI can hide
# the column.
@bp.route('/api/clusters/<cluster_id>/nodes/<node>/storage/<storage>/identity', methods=['GET'])
@require_auth(perms=['storage.view'])
def get_node_storage_identity(cluster_id, node, storage):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    # MK Nov 2026 - as the node's storage list: the nodes of the caller's own guests
    _nerr = require_guest_node(cluster_id, node)
    if _nerr:
        return _nerr
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/nodes/{node}/storage/{storage}/identity"
        resp = manager._api_get(url)
        if resp.status_code in (404, 501):
            return jsonify({'supported': False})
        if resp.status_code == 200:
            data = resp.json().get('data') or {}
            return jsonify({'supported': True, **data})
        return upstream_failure(resp.status_code, resp.text or f'HTTP {resp.status_code}')
    except Exception as e:
        return jsonify({'error': safe_error(e)}), 500


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/storage/<storage>/download-url', methods=['POST'])
@require_auth(perms=['storage.download'])
def download_from_url(cluster_id, node, storage):
    """Download file from URL to storage

    Body:
    - url: URL to download from
    - filename: Target filename
    - content: Content type (iso, vztmpl)
    - checksum: Optional checksum (format: algorithm:hash)
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)   # same as the template download above (#1109)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        data = request.json or {}
        
        url = data.get('url')
        filename = data.get('filename')
        content = data.get('content', 'iso')
        checksum = data.get('checksum')
        
        if not url:
            return jsonify({'error': 'URL is required'}), 400
        if not filename:
            return jsonify({'error': 'Filename is required'}), 400

        # NS Jul 2026 (pentest HIGH) — the URL is handed to the Proxmox node, which
        # fetches it FROM the PVE management network (SSRF: internal services, cloud
        # metadata 169.254.169.254, etc.). Validate before delegating. http+https only
        # (ISO mirrors use both); require_resolution fails CLOSED on unresolvable hosts.
        # NS Aug 2026 (Aikido pentest) — sanitize_* validated the host's CURRENT resolution but
        # handed PVE the hostname, which the node re-resolves independently (TOCTOU / DNS-rebind:
        # public IP during our check, 169.254.169.254 during PVE's fetch). resolve_and_pin_url
        # pins http URLs to the validated IP; https is left as the hostname (PVE's TLS cert
        # validation defeats a rebind on its own — an internal IP won't present the mirror's cert).
        from pegaprox.utils.url_security import resolve_and_pin_url, SsrfError
        try:
            # sec (audit): tls_verified=False pins the resolved IP for https too (defense-in-depth vs
            # DNS-rebind), matching the sibling ISO-download path in vms.py. That path also turns
            # PVE's certificate check off (below), which a pinned https URL needs anyway.
            url = resolve_and_pin_url(url, allowed_schemes=('https', 'http'), tls_verified=False)
        except SsrfError as _ssrf:
            return jsonify({'error': f'URL rejected by SSRF guard: {_ssrf}'}), 400

        # Use Proxmox download-url API
        download_url = f"https://{host}:{port}/api2/json/nodes/{node}/storage/{storage}/download-url"
        download_data = {
            'url': url,
            'filename': filename,
            'content': content
        }

        # the host is the pinned IP now, and no mirror's certificate names that, so PVE
        # would refuse every https download; same rule as download_iso_from_url in vms.py
        if url.startswith('https://'):
            download_data['verify-certificates'] = 0

        if checksum:
            # Format: algorithm:hash (e.g., sha256:abc123...)
            if ':' in checksum:
                algo, hash_value = checksum.split(':', 1)
                download_data['checksum-algorithm'] = algo
                download_data['checksum'] = hash_value
        
        # the login comes off by structure, a blank in the password would end it early in redact_url
        logging.info(f"Downloading {_sl(redact_url(url_without_login(url)))} as {_sl(filename)} to {_sl(storage)}")
        resp = manager._create_session().post(download_url, data=download_data, timeout=60)
        
        if resp.status_code == 200:
            result = resp.json()
            user = request.session.get('user', 'unknown')
            log_audit(user, 'file.downloaded', f"Downloaded '{filename}' from URL to storage '{storage}'", cluster=manager.config.name)
            return jsonify({
                'success': True,
                'message': f'Download started for {filename}',
                'upid': result.get('data')
            })
        else:
            try:
                error_msg = resp.json().get('errors', resp.text)
            except:
                error_msg = resp.text
            return upstream_failure(resp.status_code, error_msg)
            
    except Exception as e:
        # the exception text repeats the URL, pre-signed query and all
        logging.error(f"Error downloading from URL: {redact_url(str(e))}")
        return jsonify({'error': safe_error(e, 'Failed to download from URL')}), 500


# Backup API
@bp.route('/api/clusters/<cluster_id>/datacenter/backup', methods=['GET'])
@require_auth(perms=['backup.view'])
def get_backup_jobs(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/backup"
        r = manager._create_session().get(url, timeout=5)
        
        if r.status_code == 200:
            jobs = r.json().get('data', [])
            # sec (private disclosure Sep 2026 — audit): a scoped caller must not see backup coverage
            # for VMs outside their grant. The first revision reused the WRITE gate
            # (_authz_backup_targets) here, which also demanded vm.backup on every target and treated
            # cluster-wide jobs as admin-only — that blanked the Backup page for EVERY non-admin,
            # viewers and plain cluster-wide operators included. Confine only a genuinely scoped
            # caller, and to viewing rights: explicit-vmid jobs whose targets they can all see.
            # all=1 / pool / exclude jobs span VMs beyond their grant, so those stay hidden from them.
            from pegaprox.utils.auth import build_authz_user
            from pegaprox.api.helpers import caller_is_scoped
            _bu = build_authz_user(request.session.get('user', ''), request.session)
            if caller_is_scoped(_bu, cluster_id):
                jobs = [j for j in jobs if _job_visible(_bu, cluster_id, j)]
            return jsonify(jobs)
        return jsonify([])
    except:
        return jsonify([])


def _job_visible(user, cluster_id, job):
    """Whether a scoped caller sees a backup job: one naming its guests, every one of them theirs
    to see. All/pool/exclude jobs span guests beyond any grant."""
    from pegaprox.utils.rbac import user_can_access_vm
    if (str(job.get('all', '')).strip() in ('1', 'true', 'True', 'yes')
            or (job.get('pool') or '').strip() or (job.get('exclude') or '').strip()):
        return False
    _vmids = [x.strip() for x in str(job.get('vmid') or '').split(',') if x.strip()]
    if not _vmids:
        return False
    try:
        return all(user_can_access_vm(user, cluster_id, int(v), 'vm.view') for v in _vmids)
    except (TypeError, ValueError):
        return False


def _authz_backup_targets(cluster_id, data):
    """NS Aug 2026 (Aikido #469089226) — a backup.schedule holder must own every VM a backup
    job targets. Explicit vmids are authorized per-VM; a cluster-wide (all=1) or pool selection
    is admin-only (a scoped user must not schedule backups for VMs they don't control)."""
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.models.permissions import ROLE_ADMIN
    if request.session.get('effective_role', request.session.get('role')) == ROLE_ADMIN:
        return None
    # non-admin: only an explicit include-list of VMs they own is allowed. PVE treats a
    # cluster-wide (all=1), pool, exclude-mode, or *empty* selection as "every VM", so each of
    # those is admin-only — this also covers the load→edit→save round-trip of an admin-made job,
    # whose all=1/pool/exclude/foreign-vmid fields survive into `data` on PUT and get re-checked.
    _sel = str(data.get('selMode') or data.get('selmode') or '').strip().lower()
    _vmids = [x.strip() for x in str(data.get('vmid') or '').split(',') if x.strip()]
    if (str(data.get('all', '')).strip() in ('1', 'true', 'True', 'yes')
            or (data.get('pool') or '').strip()
            or (data.get('exclude') or '').strip()
            or _sel in ('all', 'exclude', 'pool')
            or not _vmids):
        return jsonify({'error': 'Access denied: cluster-wide, pool, or exclusion backup jobs require admin'}), 403
    user = build_authz_user(request.session.get('user', ''), request.session)
    for v in _vmids:
        if not v.isdigit() or not user_can_access_vm(user, cluster_id, int(v), 'vm.backup'):
            return jsonify({'error': f'Access denied: no permission for VM {v}'}), 403
    return None


# MK Jan 2027 - vzdump options Proxmox VE takes from root@pam alone (stop ends every backup
# running on the node). A job body went to /cluster/backup whole, on the cluster's login, so on
# a cluster PegaProx reaches with root@pam's password a caller confined to one guest ran a
# script of their own as root on the node. The answer is the one the guest config gives (#1102).
_BACKUP_HOST_OPTIONS = ('script', 'dumpdir', 'tmpdir', 'job-id', 'stop')


def _backup_host_option(data, stored=None):
    """The first of _BACKUP_HOST_OPTIONS a job body sets to something other than the stored
    job has, or names in its delete list, else None. stored is None on a create. The delete
    list is split where Proxmox VE splits it, each item of a JSON list on its own."""
    if not isinstance(data, dict):
        return None
    for k in _BACKUP_HOST_OPTIONS:
        v = data.get(k)
        if v is None or v == '':
            continue
        if stored is None or str(v).strip() != str((stored or {}).get(k, '')).strip():
            return k
    items = data.get('delete')
    items = items if isinstance(items, (list, tuple)) else [items]
    named = {n for it in items for n in re.split(r'[,;\s]+', str(it if it is not None else '')) if n}
    return next((k for k in _BACKUP_HOST_OPTIONS if k in named), None)


def _backup_host_refusal(cluster_id, data, stored=None, what='setting {} on a backup job'):
    """The #1102 refusal for a caller confined on the cluster whose job body touches one of
    _BACKUP_HOST_OPTIONS, else None. Admins and whole-cluster operators keep them."""
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.api.helpers import caller_is_scoped, confined_root_refusal
    key = _backup_host_option(data, stored)
    if key and caller_is_scoped(build_authz_user(request.session.get('user', ''), request.session), cluster_id):
        return confined_root_refusal(what.format(key))
    return None


@bp.route('/api/clusters/<cluster_id>/datacenter/backup', methods=['POST'])
@require_auth(perms=['backup.schedule'])
def create_backup_job(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/backup"
        data = request.json or {}
        _aerr = _authz_backup_targets(cluster_id, data) or _backup_host_refusal(cluster_id, data)
        if _aerr:
            return _aerr
        # NS May 2026 — PVE backup-job create can take >10s when it has to
        # validate the destination (PBS in particular). Bumped to 60s.
        r = manager._create_session().post(url, data=data, timeout=60)

        if r.status_code == 200:
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'backup.job_created', f"Created backup job", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Backup job created', 'data': r.json().get('data')})
        # surface the actual PVE response so the UI shows useful errors
        try:
            err_body = r.json()
            err_msg = err_body.get('errors') or err_body.get('message') or r.text
            if isinstance(err_msg, dict):
                err_msg = ', '.join(f'{k}: {v}' for k, v in err_msg.items())
        except Exception:
            err_msg = r.text or f'PVE {r.status_code}'
        return upstream_failure(r.status_code, err_msg, pve_status=r.status_code)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to create backup job')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/backup/<job_id>', methods=['PUT'])
@require_auth(perms=['backup.schedule'])
def update_backup_job(cluster_id, job_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/backup/{job_id}"
        data = dict(request.json or {})
        # What is being ASKED for — cheap, no I/O, so an obviously-bad payload is refused here.
        _aerr = _authz_backup_targets(cluster_id, data)
        if _aerr:
            return _aerr
        # sec (audit): ...and then what is being TOUCHED. Checking only `data` assumed the
        # client round-trips the whole job back; a crafted PUT naming nothing but the caller's
        # own vmid passed and still landed on a job targeting someone else's guests. Same shape
        # as the schedule-PUT hijack, same narrowing as delete_backup_job — only a confined
        # caller pays for the read-back.
        from pegaprox.api.helpers import caller_is_scoped as _cis
        from pegaprox.utils.auth import build_authz_user as _bau
        if _cis(_bau(request.session.get('user', ''), request.session), cluster_id):
            _read_ok, _stored = False, {}
            try:
                _sr = manager._create_session().get(url, timeout=10)
                if _sr.status_code == 200:
                    _read_ok, _stored = True, (_sr.json().get('data') or {})
            except Exception:
                _read_ok = False
            if not _read_ok:
                return jsonify({'error': 'Cannot verify backup job ownership right now'}), 503
            # the raw body, before the empty values and read-only keys go: a value the stored
            # job has passes, so the edit dialog can send an admin's job back whole
            _serr = _authz_backup_targets(cluster_id, _stored) or _backup_host_refusal(cluster_id, data, _stored)
            if _serr:
                return _serr

        # MK Apr 2026 (#338) — sanitise the payload before bouncing back to PVE.
        # When a job was created in PVE itself, GETing it returns fields that
        # PVE then rejects on PUT (server-managed / read-only / wrong shape).
        # The user just edited the VMID list, so the rest of the dict is "load
        # → save round-trip" leftovers we shouldn't be sending.
        READONLY = ('id', 'type', 'subtype', 'next-run', 'last-run-status',
                    'duration', 'errors', 'state', 'starttime-display')
        for k in READONLY:
            data.pop(k, None)
        # Drop empty / null values — PVE 8+ rejects "" for some optional fields
        # (e.g. it complains about `mailto: ""` on jobs that never had it set).
        # JB Nov 2026 - an emptied optional field is a delete for PVE, leaving it out kept the old
        # value (All Nodes stayed on the node). Only these: an empty storage or guest list means nothing
        emptied = [k for k, v in list(data.items()) if v in (None, '')]
        for k in emptied:
            data.pop(k, None)
        emptied = [k for k in emptied if k in ('node', 'mailto', 'comment', 'notes-template')]
        if emptied:
            data['delete'] = ','.join(filter(None, [str(data.get('delete') or '')] + emptied))

        # `prune-backups` and `fleecing` come back from GET as either a dict
        # or a string. PVE's PUT only accepts the property-string form
        # (`keep-last=3,keep-daily=7` / `enabled=1,storage=local`). Normalise.
        def _to_pve_propstring(v):
            if isinstance(v, dict):
                parts = []
                for kk, vv in v.items():
                    if isinstance(vv, bool): vv = '1' if vv else '0'
                    if vv is None or vv == '': continue
                    parts.append(f"{kk}={vv}")
                return ','.join(parts)
            return v
        if 'prune-backups' in data:
            data['prune-backups'] = _to_pve_propstring(data['prune-backups'])
            if not data['prune-backups']:
                data.pop('prune-backups')
        if 'fleecing' in data:
            data['fleecing'] = _to_pve_propstring(data['fleecing'])
            if not data['fleecing']:
                data.pop('fleecing')
        # Same shape applies to performance and notification-mode-specific
        # fields that PVE 8+ also returns as dicts.
        for k in ('performance', 'notification-policy'):
            if k in data and isinstance(data[k], dict):
                data[k] = _to_pve_propstring(data[k])
                if not data[k]: data.pop(k)

        r = manager._create_session().put(url, data=data, timeout=10)

        if r.status_code == 200:
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'backup.job_updated', f"Updated backup job {job_id}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Backup job updated'})
        return upstream_failure(r.status_code, r.text)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to update backup job')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/backup/<job_id>', methods=['DELETE'])
# NS Jan 2027 - a job is a schedule, and creating or changing one asks backup.schedule. This
# asked backup.delete, the archives' permission, which the plain user role holds: refused the
# PUT that switches the nightly job off, such an account deleted the job
@require_auth(perms=['backup.schedule'])
def delete_backup_job(cluster_id, job_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/backup/{job_id}"

        # sec (audit): create/update authorize the job's targets, delete did not — so a scoped
        # backup.delete holder could drop ANY job on the cluster, including an admin's cluster-wide
        # one.
        #
        # ...but _authz_backup_targets is the WRITE gate: it short-circuits only on admin and then
        # rejects every all=1/pool/exclude job. Applied unconditionally it 403s an unconfined
        # tenant_admin deleting the cluster-wide job PVE creates by default, and locks out a
        # backup_operator role entirely (one made from that template before Dec 2026 has
        # backup.delete but not vm.backup). The read
        # sibling above hit this exact wall and narrowed to caller_is_scoped; do the same here
        # instead of repeating it. An unconfined owning-tenant caller keeps the route.
        from pegaprox.api.helpers import caller_is_scoped as _cis
        from pegaprox.utils.auth import build_authz_user as _bau
        _dbu = _bau(request.session.get('user', ''), request.session)
        if _cis(_dbu, cluster_id):
            _read_ok, _job = False, {}
            try:
                _jr = manager._create_session().get(url, timeout=10)
                if _jr.status_code == 200:
                    _read_ok, _job = True, (_jr.json().get('data') or {})
            except Exception:
                _read_ok = False
            if not _read_ok:
                # can't see what we'd be deleting — fail closed, but say so rather than
                # reporting it as a permission problem
                return jsonify({'error': 'Cannot verify backup job ownership right now'}), 503
            _aerr = _authz_backup_targets(cluster_id, _job)
            if _aerr:
                return _aerr

        response = manager._create_session().delete(url, timeout=10)
        
        if response.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'backup.job_deleted', f"Deleted backup job {job_id}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Backup job deleted'})
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to delete backup job')}), 500


# MK Oct 2026 - what the runs of a backup job did, from the vzdump tasks of the nodes
# (core/backup_runs.py). A caller sees the runs of the jobs the job list shows them.
_JOB_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')
RUN_TASKS_MAX = 128


def _job_for_caller(cluster_id, job_id):
    """(manager, job, None), or (None, None, error response) when the cluster is out of reach,
    the job is unknown or not one this caller sees"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return None, None, err
    manager, error = get_connected_manager(cluster_id)
    if error:
        return None, None, error
    if not _JOB_ID_RE.fullmatch(job_id or '') or getattr(manager, 'cluster_type', 'proxmox') != 'proxmox':
        return None, None, (jsonify({'error': 'Backup job not found'}), 404)
    try:
        r = manager._api_get(f"https://{manager.host}:{manager.api_port}/api2/json/cluster/backup/{job_id}",
                             timeout=10)
    except Exception as e:
        logging.warning(f"[BACKUP-RUNS] job {_sl(job_id)} on {cluster_id} unreadable: {e}")
        return None, None, (jsonify({'error': 'The backup job cannot be read right now'}), 503)
    if r.status_code != 200:
        return None, None, (jsonify({'error': 'Backup job not found'}), 404)
    job = r.json().get('data') or {}
    if not isinstance(job, dict) or not job:
        return None, None, (jsonify({'error': 'Backup job not found'}), 404)
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.api.helpers import caller_is_scoped
    user = build_authz_user(request.session.get('user', ''), request.session)
    if caller_is_scoped(user, cluster_id) and not _job_visible(user, cluster_id, job):
        return None, None, (jsonify({'error': 'Backup job not found'}), 404)
    return manager, job, None


def _run_tasks(manager, cluster_id, job, upids):
    """The tasks `upids` name, each checked to be a vzdump task of `job`: (tasks, None) or
    (None, error response). One that is not answers the same as an unknown one."""
    from pegaprox.core import backup_runs as runs
    if not upids or len(upids) > RUN_TASKS_MAX or len(set(upids)) != len(upids):
        return None, (jsonify({'error': f'Name 1 to {RUN_TASKS_MAX} tasks of the run'}), 400)
    tasks = []
    for upid in upids:
        m = runs.UPID_RE.fullmatch(upid or '')
        if not m or m.group('type') != 'vzdump':
            return None, (jsonify({'error': 'Not a task of this backup job'}), 404)
        tasks.append({'upid': upid, 'node': m.group('node'), 'end': None})
    # the runs list read these already; a task named here without it costs one read
    heads = [runs.header(manager, cluster_id, t) for t in tasks]
    if any(h is None for h in heads):
        return None, (jsonify({'error': 'The task log cannot be read right now'}), 503)
    if not all(runs.belongs(job, h.get('opts')) for h in heads):
        return None, (jsonify({'error': 'Not a task of this backup job'}), 404)
    return tasks, None


def _caller_sees(cluster_id):
    """A predicate for the guests of a run: everything for an unconfined caller"""
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import user_can_access_vm as _ucav
    from pegaprox.api.helpers import caller_is_scoped
    user = build_authz_user(request.session.get('user', ''), request.session)
    if not caller_is_scoped(user, cluster_id):
        return None
    return lambda vmid, kind: _ucav(user, cluster_id, int(vmid), 'vm.view', kind)


LAST_RUNS_JOBS_MAX = 200


@bp.route('/api/clusters/<cluster_id>/datacenter/backup/last-runs', methods=['GET'])
@require_auth(perms=['backup.view'])
def get_backup_jobs_last_runs(cluster_id):
    """How the newest run of every backup job the caller sees went

    {'jobs': {job_id: {state, start, end} or None}, 'partial', 'unread_nodes'}. state is ok,
    warning, failed or running; None is no run in the last 14 days. Proxmox has no last
    run status of a job (the job list carries none), this reads it from the vzdump tasks
    like .../runs does, and the reads are shared between the jobs.
    """
    from pegaprox.core import backup_runs as runs
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    if getattr(manager, 'cluster_type', 'proxmox') != 'proxmox':
        return jsonify({'jobs': {}, 'partial': False, 'unread_nodes': []})
    try:
        r = manager._api_get(f"https://{manager.host}:{manager.api_port}/api2/json/cluster/backup",
                             timeout=10)
    except Exception as e:
        logging.warning(f"[BACKUP-RUNS] job list of {cluster_id} unreadable: {e}")
        return jsonify({'error': 'The backup jobs cannot be read right now'}), 503
    if r.status_code != 200:
        return upstream_failure(r.status_code, parse_pve_error(r.text))
    jobs = [j for j in (r.json().get('data') or [])
            if isinstance(j, dict) and _JOB_ID_RE.fullmatch(str(j.get('id') or ''))]
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.api.helpers import caller_is_scoped
    user = build_authz_user(request.session.get('user', ''), request.session)
    if caller_is_scoped(user, cluster_id):
        jobs = [j for j in jobs if _job_visible(user, cluster_id, j)]
    partial = len(jobs) > LAST_RUNS_JOBS_MAX
    out, unread = {}, set()
    for job in jobs[:LAST_RUNS_JOBS_MAX]:
        try:
            got = runs.job_runs(manager, cluster_id, job, days=runs.DAYS_DEFAULT, limit=1)
        except Exception as e:
            logging.debug(f"[BACKUP-RUNS] last run of {_sl(job['id'])} unreadable: {e}")
            partial = True
            continue
        partial = partial or got['partial']
        unread.update(got['unread_nodes'])
        last = got['runs'][0] if got['runs'] else None
        out[job['id']] = {k: last[k] for k in ('state', 'start', 'end')} if last else None
    return jsonify({'jobs': out, 'partial': partial, 'unread_nodes': sorted(unread)})


@bp.route('/api/clusters/<cluster_id>/datacenter/backup/<job_id>/runs', methods=['GET'])
@require_auth(perms=['backup.view'])
def get_backup_job_runs(cluster_id, job_id):
    """The runs of a backup job

    Read from the vzdump tasks of the nodes it runs on, newest first: when each run started
    and ended, how it went (ok, warning, failed, running), whether the schedule started it,
    and its task on every node. ?days= (1-60, default 14) is how far back, ?limit= (1-100,
    default 20) how many runs. partial says some tasks could not be read in this call;
    asking again goes on where it stopped. unread_nodes are offline or did not answer.
    """
    from pegaprox.core import backup_runs as runs
    from pegaprox.api.helpers import bounded_limit, get_task_user
    manager, job, err = _job_for_caller(cluster_id, job_id)
    if err:
        return err
    days = bounded_limit(request.args.get('days'), runs.DAYS_DEFAULT, runs.DAYS_MAX)
    limit = bounded_limit(request.args.get('limit'), runs.RUNS_DEFAULT, runs.RUNS_MAX)
    try:
        out = runs.job_runs(manager, cluster_id, job, days=days, limit=limit)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to read the runs of the backup job')}), 500
    for run in out['runs']:
        run['started_by'] = '' if run['scheduled'] else (get_task_user(run['id']) or '')
    out.update(job_id=job_id, days=days, limit=limit)
    return jsonify(out)


@bp.route('/api/clusters/<cluster_id>/datacenter/backup/<job_id>/runs/guests', methods=['GET'])
@require_auth(perms=['backup.view'])
def get_backup_job_run_guests(cluster_id, job_id):
    """The guests of one run of a backup job

    ?upid= once per task of the run (from .../runs). Per guest: its node, state (ok,
    failed, running, unknown), when it started and ended, how long it took, the error, the
    archive and its size. missing lists the guests the job names that no task of the run
    backed up. Read from the task logs, so this costs one log read per task.
    """
    from pegaprox.core import backup_runs as runs
    from pegaprox.utils.concurrent import run_per_node
    manager, job, err = _job_for_caller(cluster_id, job_id)
    if err:
        return err
    tasks, terr = _run_tasks(manager, cluster_id, job, request.args.getlist('upid'))
    if terr:
        return terr
    by_upid = {t['upid']: t for t in tasks}
    read = run_per_node({u: (lambda uu: runs.guests_of(manager, cluster_id, by_upid[uu])) for u in by_upid},
                        max_concurrent=8, timeout=90)
    sees = _caller_sees(cluster_id)
    guests, out_tasks = [], []
    for t in tasks:
        got = read.get(t['upid'])
        if got is None:
            out_tasks.append({'node': t['node'], 'upid': t['upid'], 'readable': False, 'status': ''})
            continue
        rows, status = got
        rows = [dict(g) for g in rows if sees is None or sees(g['vmid'], g['type'])]
        guests.extend(rows)
        out_tasks.append({'node': t['node'], 'upid': t['upid'], 'readable': True, 'status': status,
                          'guests': len(rows)})
    guests.sort(key=lambda g: (g['vmid'], g['node']))
    kind, what = runs.selection(job)
    seen = {g['vmid'] for g in guests}
    missing = sorted(v for v in what if v not in seen) if kind == 'vmid' and all(
        t['readable'] for t in out_tasks) else []
    return jsonify({'guests': guests, 'tasks': out_tasks, 'missing': missing})


@bp.route('/api/clusters/<cluster_id>/datacenter/backup/<job_id>/runs/log', methods=['GET'])
@require_auth(perms=['backup.view'])
def get_backup_job_run_log(cluster_id, job_id):
    """The log of one guest in a run of a backup job, or of a whole task of it

    ?upid= names the task, ?vmid= the guest: its lines only. Without vmid the task log,
    ?start= and ?limit= (at most 5000 lines) to page through it; a caller confined to some
    guests names one.
    """
    from pegaprox.core import backup_runs as runs
    from pegaprox.api.helpers import bounded_limit
    manager, job, err = _job_for_caller(cluster_id, job_id)
    if err:
        return err
    upids = request.args.getlist('upid')
    if len(upids) != 1:
        return jsonify({'error': 'Name one task'}), 400
    tasks, terr = _run_tasks(manager, cluster_id, job, upids)
    if terr:
        return terr
    task = tasks[0]
    sees = _caller_sees(cluster_id)
    vmid = request.args.get('vmid')
    try:
        if vmid is None:
            if sees is not None:
                return jsonify({'error': 'Name the guest whose log you want'}), 403
            try:
                start = max(0, int(request.args.get('start', 0)))
            except (TypeError, ValueError):
                return jsonify({'error': 'start is a line number'}), 400
            limit = bounded_limit(request.args.get('limit'), runs.LOG_PAGE, runs.LOG_PAGE)
            lines = runs.guest_lines(manager, task['node'], task['upid'], start + 1, start + limit)
            if lines is None:
                return jsonify({'error': 'The task log cannot be read right now'}), 503
            return jsonify({'lines': lines, 'start': start, 'more': len(lines) >= limit})
        if not str(vmid).isdigit():
            return jsonify({'error': 'vmid is a number'}), 400
        got = runs.guests_of(manager, cluster_id, task)
        if got is None:
            return jsonify({'error': 'The task log cannot be read right now'}), 503
        guest = next((g for g in got[0] if g['vmid'] == int(vmid)), None)
        if guest is None or (sees is not None and not sees(guest['vmid'], guest['type'])):
            return jsonify({'error': 'This guest is not in that task'}), 404
        lines = runs.guest_lines(manager, task['node'], task['upid'], guest['first'], guest['last'])
        if lines is None:
            return jsonify({'error': 'The task log cannot be read right now'}), 503
        return jsonify({'lines': lines, 'start': guest['first'] - 1,
                        'more': guest['last'] - guest['first'] + 1 > len(lines)})
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to read the task log')}), 500


# ============================================
# ISO/Template Sync — LW Apr 2026
# ============================================

@bp.route('/api/clusters/<cluster_id>/iso-sync/status', methods=['GET'])
@require_auth(perms=['storage.view'])
def iso_sync_status(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # MK Nov 2026 - the ISOs of every node, as the sync it starts (POST) refuses as well
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    mgr = cluster_managers[cluster_id]
    content_type = request.args.get('content', 'iso')
    if content_type not in ('iso', 'vztmpl'):
        return jsonify({'error': 'content must be iso or vztmpl'}), 400
    status = mgr.get_content_sync_status(content_type)
    # MK Nov 2026 - no status at all is an error, not a cluster without ISOs
    if status.get('error'):
        if status.get('offline'):
            return jsonify({'error': 'Cluster temporarily unreachable: could not read the sync status',
                            'code': 'PVE_UNREACHABLE', 'offline': True}), 503
        return jsonify({'error': f"Could not read the sync status: {status['error']}", 'code': 'READ_FAILED'}), 500
    return jsonify(status)


@bp.route('/api/clusters/<cluster_id>/iso-sync', methods=['POST'])
@require_auth(perms=['storage.upload'])
def iso_sync_trigger(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # MK Sep 2026 (audit) — copying content between every node of the cluster is a
    # whole-cluster action with no per-object notion. storage.upload plus cluster reach
    # let a pool-/ACL-scoped caller start it through the #248/#555 fallbacks.
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    mgr = cluster_managers[cluster_id]
    data = request.get_json() or {}
    source = data.get('source_node')
    storage = data.get('storage')
    filename = data.get('filename')
    content_type = data.get('content_type', 'iso')
    targets = data.get('target_nodes')

    if content_type not in ('iso', 'vztmpl'):
        return jsonify({'error': 'content_type must be iso or vztmpl'}), 400
    if not all([source, storage, filename]):
        return jsonify({'error': 'source_node, storage, filename required'}), 400

    # MK May 2026 (#481 port) — storage name is concatenated into a `pvesm` shell
    # command downstream. Block anything outside [A-Za-z0-9._-] before the shell
    # ever sees it.
    from pegaprox.utils.sanitization import validate_storage_name, validate_content_filename
    if not validate_storage_name(storage):
        return jsonify({'error': 'Invalid storage name. Must be alphanumeric with hyphens, underscores, or dots only.'}), 400

    # NS Jul 2026 (pentest CRIT) — `filename` is interpolated UNESCAPED into SSH
    # shell commands in sync_content_to_nodes (only single-quoted → a quote breaks
    # out = root RCE on every node for a low-priv storage.upload holder). Reject
    # anything that isn't a plain ISO/template filename before it reaches the shell.
    if not validate_content_filename(filename):
        return jsonify({'error': 'Invalid filename. Must be a plain ISO/template filename (letters, digits, . _ + -), no path or shell characters.'}), 400

    if hasattr(mgr, '_get_syncable_storage'):
        _, storage_err = mgr._get_syncable_storage(source, storage, content_type)
        if storage_err:
            return jsonify({'error': storage_err}), 400

    def _do_sync():
        results = mgr.sync_content_to_nodes(source, storage, filename, content_type, targets)
        logging.info(f"[SYNC] {filename}: {sum(1 for r in results if r.get('success'))} ok, {sum(1 for r in results if not r.get('success'))} failed")

    # a user job: in an automatic group each copy asks for the lease (#625)
    threading.Thread(target=ha.as_job(_do_sync, f'ISO sync of {filename}'), daemon=True,
                     name=f'iso-sync-{filename}').start()
    return jsonify({'success': True, 'message': f'Sync started for {filename}'})


@bp.route('/api/clusters/<cluster_id>/iso-sync/all', methods=['POST'])
@require_auth(perms=['storage.upload'])
def iso_sync_all(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)   # same as the single-file sync above
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    mgr = cluster_managers[cluster_id]
    data = request.get_json() or {}
    content_type = data.get('content_type', 'iso')
    if content_type not in ('iso', 'vztmpl'):
        return jsonify({'error': 'content_type must be iso or vztmpl'}), 400

    def _do_sync_all():
        status = mgr.get_content_sync_status(content_type)
        synced = 0
        for key, node_map in status.get('matrix', {}).items():
            src = next((n for n, has in node_map.items() if has), None)
            if not src: continue
            missing = [n for n, has in node_map.items() if not has]
            if not missing: continue
            parts = key.split(':', 1)
            if len(parts) != 2: continue
            stor, fname = parts
            results = mgr.sync_content_to_nodes(src, stor, fname, content_type, missing)
            synced += sum(1 for r in results if r.get('success'))
        logging.info(f"[SYNC] Sync-all done: {synced} files distributed")

    threading.Thread(target=ha.as_job(_do_sync_all, 'ISO sync'), daemon=True, name='iso-sync-all').start()
    return jsonify({'success': True, 'message': 'Full sync started'})


@bp.route('/api/clusters/<cluster_id>/iso-sync/last-result', methods=['GET'])
@require_auth(perms=['storage.view'])
def iso_sync_last_result(cluster_id):
    """Get result of last sync operation for UI feedback"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    mgr = cluster_managers[cluster_id]
    result = getattr(mgr, '_sync_last_result', None)
    return jsonify(result or {})
