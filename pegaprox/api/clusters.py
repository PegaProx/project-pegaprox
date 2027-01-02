# -*- coding: utf-8 -*-
"""cluster CRUD, HA & maintenance routes - split from monolith dec 2025, NS"""

import copy
import json
import logging
import re
import secrets
import threading
import time
import uuid
from contextlib import nullcontext
from types import SimpleNamespace
from datetime import datetime, timezone
from flask import Blueprint, jsonify, request

from pegaprox.constants import *
from pegaprox.globals import *
from pegaprox.models.permissions import *
from pegaprox.models.tasks import (PegaProxConfig, balancer_cooldown, BALANCER_COOLDOWN_MIN,
                                   BALANCER_COOLDOWN_MAX, PREDICTIVE_THRESHOLD_DEFAULT,
                                   normalize_node_endpoints, endpoint_host, endpoint_port,
                                   endpoint_fails_over, same_host, via_proxy_of)
from pegaprox.core.db import get_db
from pegaprox.core import ha
from pegaprox.core.cache import StorageDataCache

from pegaprox.utils.auth import require_auth, load_users, build_authz_user
from pegaprox.utils.audit import log_audit
from pegaprox.utils.sanitization import sanitize_log_message as _sl  # CWE-117
from pegaprox.utils.rbac import (
    invalidate_tenants_cache,
    has_permission, get_user_clusters, filter_clusters_for_user,
    user_can_access_vm, invalidate_pool_cache, user_vm_access,
)
from pegaprox.utils.realtime import broadcast_sse, broadcast_update, push_immediate_update
from pegaprox.core.config import load_config, save_config, save_cluster_row
from pegaprox.core.manager import PegaProxManager, ha_cache_node_status, management_token_form
from pegaprox.core.manager import hold_paused
from pegaprox.core.xcpng import XENAPI_AVAILABLE, xapi_target_refusal
from pegaprox.core.managers import build_manager, cluster_type_of, known_type, CLUSTER_TYPES
from pegaprox.core import incus_client, incus_identity
from pegaprox.core.incus_client import IncusClient, IncusError
from pegaprox.utils.sanitization import bounded_list, validate_ssh_user, validate_host_address, dns_suffix
from pegaprox.utils.sanitization import task_ref_ok
from pegaprox.utils.url_security import infra_target_refusal
from pegaprox.api.helpers import (load_server_settings, get_connected_manager, check_cluster_access,
                                  safe_error, scope_vm_rows, require_unconfined, parse_pve_error,
                                  bounded_limit, node_map_for_caller, upstream_failure)
from pegaprox.api.helpers import caller_guest_nodes, unread_failure
from pegaprox.api.helpers import pve_read_failed, pve_unreachable
from pegaprox.api.helpers import cluster_paused, paused_refusal
from pegaprox.api.helpers import caller_acts_as_admin, _request_caller, caller_is_scoped

# MK: this used to be 200 lines down in the monolith, good luck finding anything there
bp = Blueprint('clusters', __name__)

@bp.route('/api/clusters', methods=['GET'])
@require_auth()
def get_clusters():
    """Get all configured clusters (filtered by tenant + VM ACLs)

    NS: Clusters are now sorted by sort_order, then by name for consistent ordering
    LW: Apr 2026 - users with VM ACLs can see their clusters without cluster.view (#248)
    MK Dec 2026 - paused, paused_by, paused_at and paused_note: a cluster an admin paused
    (POST /api/clusters/<id>/pause), not connected on purpose. pve_cluster_id: the random
    id of a PVE 9.3+ cluster as last read; also_added_as names the other entries of the
    same cluster the caller sees.
    """
    # get user's allowed clusters
    user = build_authz_user(request.session.get('user', ''), request.session)
    allowed = get_user_clusters(user)
    has_cluster_view = has_permission(user, 'cluster.view')

    # #248: users without cluster.view can still see clusters where they have VM ACLs
    acl_cluster_ids = set()
    if not has_cluster_view:
        from pegaprox.utils.rbac import load_vm_acls, acl_grants_user, acl_group_keys_for
        all_acls = load_vm_acls()
        for cid, vm_acls in all_acls.items():
            # MK Dec 2026 - and the rows naming one of their directory groups; groups
            # that cannot be read show no cluster through a group (#635)
            try:
                gkeys = acl_group_keys_for(vm_acls.values(), user['username'], user.get('groups', []))
            except Exception as e:
                logging.error(f"[VM-ACL] directory groups of '{user['username']}' unread: {e}")
                gkeys = frozenset()
            for vmid, acl in vm_acls.items():
                if acl_grants_user(acl, user['username'], gkeys):
                    acl_cluster_ids.add(cid)
                    break
        # #555: also surface clusters where the user holds pool perms
        try:
            for cid in get_db().get_user_pool_clusters(user['username'], user.get('groups', [])):
                acl_cluster_ids.add(cid)
        except Exception:
            pass
        if not acl_cluster_ids:
            return jsonify([])

    # Get cluster metadata from database (display_name, group_id, sort_order)
    db = get_db()
    cluster_meta = {}
    try:
        meta_rows = db.query('SELECT id, display_name, group_id, sort_order FROM clusters')
        for row in meta_rows:
            cluster_meta[row['id']] = {
                'display_name': row['display_name'],
                'group_id': row['group_id'],
                'sort_order': row['sort_order'] if row['sort_order'] is not None else 0
            }
    except:
        pass

    clusters = []
    for cluster_id, mgr in list(cluster_managers.items()):
        # filter by tenant
        if allowed is not None and cluster_id not in allowed:
            # fallback: allow if user has VM ACLs in this cluster
            if cluster_id not in acl_cluster_ids:
                continue
        # without cluster.view, only show clusters with VM ACLs
        if not has_cluster_view and cluster_id not in acl_cluster_ids:
            continue

        meta = cluster_meta.get(cluster_id, {})
        display_name = meta.get('display_name') or ''

        # ACL-only users get minimal info (no admin settings)
        # MK Jan 2027 - so does a caller held to a pool or to single guests here: its role
        # brings cluster.view, yet require_unconfined refuses it fallback-hosts, excluded-nodes
        # and transfer-network one by one, and the full record told it all of them
        if not has_cluster_view or caller_is_scoped(user, cluster_id):
            clusters.append({
                'id': cluster_id,
                'name': mgr.config.name,
                'display_name': display_name,
                'group_id': meta.get('group_id'),
                'sort_order': meta.get('sort_order', 0),
                'status': 'running' if mgr.running else 'stopped',
                'connected': mgr.is_connected,
                'cluster_type': getattr(mgr, 'cluster_type', 'proxmox'),
                'paused': cluster_paused(mgr),
            })
        else:
            clusters.append({
                'id': cluster_id,
                'name': mgr.config.name,
                'display_name': display_name,
                'group_id': meta.get('group_id'),
                'sort_order': meta.get('sort_order', 0),
                'host': mgr.config.host,
                'status': 'running' if mgr.running else 'stopped',
                'connected': mgr.is_connected,
                'connection_error': mgr.connection_error,
                # #16745 — presence only (never the key). Lets the Harden PVE Node UI warn before
                # the sshd_hardening control (PermitRootLogin prohibit-password) cuts off PegaProx's
                # own access on a cluster we reach by root password with no key deployed.
                'has_ssh_key': bool(getattr(mgr.config, 'ssh_key', '')),
                # MK Sep 2026 (#941) — the listing is what the cluster dialog reads back, so
                # a field missing here is a toggle that reverts on refresh. Same trap as
                # proxlb_tags_enabled below (#628); the round-trip test I wrote went through
                # save_cluster/get_cluster and never touched this serializer, so only the
                # live E2E caught it.
                'ssh_disabled': bool(getattr(mgr.config, 'ssh_disabled', False)),
                'migration_threshold': mgr.config.migration_threshold,
                'migration_tolerance': getattr(mgr.config, 'migration_tolerance', 10),
                'migration_cooldown': balancer_cooldown(getattr(mgr.config, 'migration_cooldown', None)),
                'check_interval': mgr.config.check_interval,
                'auto_migrate': mgr.config.auto_migrate,
                'balance_containers': getattr(mgr.config, 'balance_containers', False),
                'balance_local_disks': getattr(mgr.config, 'balance_local_disks', False),
                'proxlb_tags_enabled': getattr(mgr.config, 'proxlb_tags_enabled', False),  # #628 — was missing from GET, made the UI toggle revert on refresh
                'proxlb_pins_auto_migrate': bool(getattr(mgr.config, 'proxlb_pins_auto_migrate', False)),
                'proxlb_pins_strict': bool(getattr(mgr.config, 'proxlb_pins_strict', False)),
                'dry_run': mgr.config.dry_run,
                'predictive_balancing': getattr(mgr.config, 'predictive_balancing', False),
                'predictive_threshold': getattr(mgr.config, 'predictive_threshold', PREDICTIVE_THRESHOLD_DEFAULT),
                'balance_cpu_weight': getattr(mgr.config, 'balance_cpu_weight', 1.0),
                'balance_mem_weight': getattr(mgr.config, 'balance_mem_weight', 1.0),
                'balance_io_weight': getattr(mgr.config, 'balance_io_weight', 0.0),
                'cpu_baseline': getattr(mgr.config, 'cpu_baseline', None),
                'enabled': mgr.config.enabled,
                'ha_enabled': mgr.config.ha_enabled,
                'fallback_hosts': mgr.config.fallback_hosts,
                'excluded_nodes': getattr(mgr.config, 'excluded_nodes', []),
                'node_endpoints': getattr(mgr.config, 'node_endpoints', {}) or {},
                'ssh_port': getattr(mgr.config, 'ssh_port', 22) or 22,
                'api_port': getattr(mgr.config, 'api_port', 8006) or 8006,
                # MK Dec 2026 - host and api_port are a reverse proxy in front of the cluster
                'via_proxy': via_proxy_of(mgr.config),
                'current_host': getattr(mgr, '_original_host', None) or getattr(mgr, 'current_host', None),
                'last_run': mgr.last_run.isoformat() if mgr.last_run else None,
                'api_token_active': bool(getattr(mgr, '_using_api_token', False)),
                'cluster_type': getattr(mgr, 'cluster_type', 'proxmox'),
                # MK May 2026 — worldmap location (per-cluster). None when not set.
                'latitude': getattr(mgr.config, 'latitude', None),
                'longitude': getattr(mgr.config, 'longitude', None),
                'location_label': getattr(mgr.config, 'location_label', '') or '',
                'node_ui_suffix': getattr(mgr.config, 'node_ui_suffix', '') or '',
                'transfer_network': getattr(mgr.config, 'transfer_network', '') or '',
                # MK Dec 2026 - paused by an admin: not offline, no call goes out to it
                'paused': cluster_paused(mgr),
                'paused_by': getattr(mgr.config, 'paused_by', '') or '',
                'paused_at': getattr(mgr.config, 'paused_at', '') or '',
                'paused_note': getattr(mgr.config, 'paused_note', '') or '',
                'pve_cluster_id': getattr(mgr.config, 'pve_cluster_id', '') or '',
            })
            if getattr(mgr, 'cluster_type', None) == 'incus' and callable(getattr(mgr, 'old_certificates', None)):
                # MK Dec 2026 - old client certificates a rotation did not see leave the trust
                # store of Incus (None: the list could not be read); _elsewhere: the server
                # fingerprint of each one listed under the server pinned before
                clusters[-1]['incus_old_certificates'] = mgr.old_certificates()
                clusters[-1]['incus_old_certificates_elsewhere'] = mgr.old_certificates_elsewhere()

    _mark_added_twice(clusters)

    # MK: Sort clusters by sort_order first, then by name for consistent ordering
    # MK Sep 2026 - coerce in the key: rows written before the validation above exist,
    # and one of them must not be able to 500 the cluster list for everyone.
    def _order_key(c):
        v = c.get('sort_order', 0)
        return (v if isinstance(v, int) and not isinstance(v, bool) else 0,
                str(c.get('name', '')).lower())
    clusters.sort(key=_order_key)

    return jsonify(clusters)


def _mark_added_twice(rows):
    """MK Dec 2026 - entries of the list that are one Proxmox VE cluster, by the random
    cluster id of PVE 9.3+: each names the others under also_added_as. Only among the
    clusters the caller sees; nothing is refused or removed for it."""
    by_id = {}
    for row in rows:
        pid = row.get('pve_cluster_id')
        if pid and row.get('cluster_type', 'proxmox') == 'proxmox':
            by_id.setdefault(pid, []).append(row)
    for same in by_id.values():
        if len(same) < 2:
            continue
        for row in same:
            row['also_added_as'] = [{'id': o['id'], 'name': o.get('display_name') or o['name']}
                                    for o in same if o is not row]


def _added_already(pve_id, exclude=None):
    """The configured Proxmox VE clusters with the random cluster id `pve_id` other than
    `exclude`, as (cluster_id, name). Nothing for an empty id: a node of 9.2 or older
    answers without one, and then nothing is refused or guessed."""
    if not pve_id:
        return []
    return [(cid, mgr.config.name) for cid, mgr in list(cluster_managers.items())
            if cid != exclude and getattr(mgr, 'cluster_type', 'proxmox') == 'proxmox'
            and getattr(getattr(mgr, 'config', None), 'pve_cluster_id', '') == pve_id]


_adding = threading.Lock()
# MK Dec 2026 - the Incus clusters a delete cleans up, under _adding: no re-configure installs
# another manager for one of them meanwhile
_incus_deleting = set()


def _caller_lists(cluster_id):
    """Whether GET /api/clusters shows `cluster_id` to the caller: one of their tenant's
    clusters (all without a list) with cluster.view, or one where they hold a VM ACL or a
    pool grant. The rule of get_clusters for one cluster."""
    user = build_authz_user(request.session.get('user', ''), request.session)
    allowed = get_user_clusters(user)
    # MK Dec 2026 - with cluster.view the list goes by the tenant alone and never looks at
    # VM ACLs or pool grants, so one of those on another tenant's cluster names nothing here
    if has_permission(user, 'cluster.view'):
        return allowed is None or cluster_id in allowed
    from pegaprox.utils.rbac import load_vm_acls, acl_grants_user, acl_group_keys_for
    name = user.get('username', '')
    rows = load_vm_acls().get(cluster_id) or {}
    try:
        gkeys = acl_group_keys_for(rows.values(), name, user.get('groups', []))
    except Exception as e:
        logging.error(f"[VM-ACL] directory groups of '{name}' unread for {cluster_id}: {e}")
        gkeys = frozenset()
    if any(acl_grants_user(acl, name, gkeys) for acl in rows.values()):
        return True
    try:
        return cluster_id in get_db().get_user_pool_clusters(name, user.get('groups', []))
    except Exception:
        return False


def _already_added_refusal(manager, exclude=None):
    """409 when the cluster `manager` just connected to is added here already under
    another entry, else None. An API token the connect made for it goes again.

    MK Dec 2026 - the entry is named only to a caller the cluster list shows it to, as
    also_added_as there. Any other, another tenant's say, refuses all the same without its
    id or name."""
    same = _added_already(getattr(manager.config, 'pve_cluster_id', ''), exclude)
    if not same:
        return None
    _drop_minted_token(manager)
    seen = [(cid, name) for cid, name in same if _caller_lists(cid)]
    if not seen:
        return jsonify({'error': 'This Proxmox VE cluster is added already, under an entry an '
                                 'administrator can tell you about',
                        'code': 'cluster_already_added'}), 409
    cid, name = seen[0]
    return jsonify({'error': f"This Proxmox VE cluster is added already, as '{name}'",
                    'code': 'cluster_already_added',
                    'existing_cluster': {'id': cid, 'name': name}}), 409


def _drop_candidate(manager, token=True):
    """A manager a re-configure built and connected but does not put in place: the API
    token its connect made goes (`token`), and its connections are closed."""
    if token and getattr(manager, 'cluster_type', 'proxmox') != 'xcpng':
        _drop_minted_token(manager)
    for close in (getattr(getattr(manager, '_session_cache', None), 'close', None),
                  getattr(manager, 'disconnect', None)):
        if callable(close):
            try:
                close()
            except Exception:
                pass


def _drop_minted_token(manager):
    """The API token connect_to_proxmox made for a cluster that is refused after all, so it
    is not left on the cluster with nobody to use it."""
    if not getattr(manager, '_token_auto_created', False):
        return
    token_user = getattr(manager.config, 'api_token_user', '') or ''
    if '!' not in token_user:
        return
    try:
        resp, why = manager._token_request('DELETE', token_user.split('!', 1)[1],
                                           what='the API token of a refused cluster')
        if resp is None or resp.status_code != 200:
            logging.warning(f"Could not revoke API token {_sl(token_user)}: "
                            f"{why or f'HTTP {resp.status_code}'} - delete it on the cluster")
    except Exception as e:
        logging.warning(f"Could not revoke API token {_sl(token_user)} ({type(e).__name__}) "
                        f"- delete it on the cluster")


# what a body that adds or re-configures a cluster may not set: a pause has its own routes,
# the PVE cluster id is read from the cluster
_NOT_FROM_THE_BODY = ('paused', 'paused_by', 'paused_at', 'paused_note', 'pve_cluster_id')


# --- a Proxmox VE cluster behind a reverse proxy ----------------------------------------------
#
# MK Dec 2026 - via_proxy: host and api_port are a reverse proxy in front of the cluster
# (models/tasks.py). Only an administrator switches it on or off, and every add with it on,
# every switch and every new host or port while it is on is in the audit log, with the
# certificate check: with that off TLS ends at the proxy and the leg to it is unverified.

PROXY_TLS_UNVERIFIED = ('Certificate checking is off: TLS ends at the reverse proxy, and the '
                        'connection from PegaProx to the proxy is not verified')


def _via_proxy_error(data, cluster_type, current=False):
    """400 or 403 for the via_proxy of a body, None when it may go on. Left out or null it
    stays `current`. A real bool only; true for a Proxmox VE cluster alone (PROXY_PVE_ONLY),
    and another value than `current` from an administrator alone (PROXY_NEEDS_ADMIN)."""
    if data.get('via_proxy') is None:
        data.pop('via_proxy', None)
        return None
    wanted = data['via_proxy']
    if type(wanted) is not bool:
        return jsonify({'error': "'via_proxy' must be a boolean"}), 400
    if wanted and cluster_type != 'proxmox':
        return jsonify({'error': 'Only a Proxmox VE cluster can be reached through a reverse proxy',
                        'code': 'PROXY_PVE_ONLY'}), 400
    if wanted != (current is True) and not caller_acts_as_admin():
        return jsonify({'error': 'Only an administrator can switch the reverse proxy of a cluster '
                                 'on or off', 'code': 'PROXY_NEEDS_ADMIN'}), 403
    return None


def _proxy_state(cfg):
    """(via_proxy, host, api_port) of a config, what the audit compares."""
    return (via_proxy_of(cfg), getattr(cfg, 'host', ''), int(getattr(cfg, 'api_port', 8006) or 8006))


def _audit_proxy(user, cluster_id, cfg, before=None, how=''):
    """The audit entry of an add with via_proxy on (before None), of via_proxy switched on
    or off, or of a new host or port while it is on. Nothing else is written. `how` ends
    the details (a restore says so)."""
    on, host, port = _proxy_state(cfg)
    if before is None:
        if not on:
            return
        action = 'cluster.proxy_on'
    elif on != before[0]:
        action = 'cluster.proxy_on' if on else 'cluster.proxy_off'
    elif on and (not same_host(host, before[1]) or port != before[2]):
        action = 'cluster.proxy_address'
    else:
        return
    check = 'on' if getattr(cfg, 'ssl_verification', False) else 'off'
    name = getattr(cfg, 'name', '') or cluster_id
    if action == 'cluster.proxy_off':
        what = f"is reached at {host}:{port} directly, no longer through a reverse proxy"
    elif action == 'cluster.proxy_address':
        what = f"is reached through the reverse proxy at {host}:{port} (was {before[1]}:{before[2]})"
    else:
        what = f"is reached through the reverse proxy at {host}:{port}"
    if check == 'off' and on:
        what += ', TLS ends at the proxy and the leg to it is unverified'
    log_audit(user, action, f"Cluster {name} {what}; certificate check {check}{how}",
              cluster=name, cluster_id=cluster_id,
              severity='warning' if check == 'off' and on else None)


def _proxy_warnings(cfg):
    """The warnings an answer carries for a cluster behind a reverse proxy."""
    if via_proxy_of(cfg) and not getattr(cfg, 'ssl_verification', False):
        return [{'code': 'PROXY_TLS_UNVERIFIED', 'message': PROXY_TLS_UNVERIFIED}]
    return []


def _after_proxy_switch(mgr):
    """A manager whose via_proxy was switched, or whose proxy moved, logs in afresh: behind
    the proxy by name at the proxy it names now, the IP pinned before goes; without it as
    before."""
    for attr in ('_ticket', '_csrf_token', '_original_host'):
        if hasattr(mgr, attr):
            setattr(mgr, attr, None)
    mgr.current_host = None
    mgr.is_connected = False


def _proxy_moved(before, cfg):
    """Whether `cfg` is reached otherwise than `before` (_proxy_state) where a reverse proxy
    is in it: switched on or off, or the proxy at another host or port while on. What
    _audit_proxy writes an entry for; a cluster without the switch before and after never."""
    on, host, port = _proxy_state(cfg)
    if on != before[0]:
        return True
    return on and (not same_host(host, before[1]) or port != before[2])


def _touches_proxy(cfg, data):
    """Whether a checked edit body (PUT, PATCH: via_proxy a bool or left out, host trimmed)
    switches via_proxy or moves the host of a cluster behind the proxy. The API port is no
    field of an edit."""
    on = via_proxy_of(cfg)
    if 'via_proxy' in data and data['via_proxy'] is not on:
        return True
    return on and 'host' in data and not same_host(data['host'], getattr(cfg, 'host', ''))


def _proxy_edit_checks(mgr, cluster_id, data, locked):
    """(error, whether the body edits the reverse proxy) for PUT and PATCH, under _adding
    where `locked`. MK Dec 2026 - checked as the manager is now: an admin's switch that landed
    since the check before the lock makes a via_proxy that was its old value a switch back,
    one for an administrator alone (PROXY_NEEDS_ADMIN); an edit of the proxy on a manager a
    re-configure put away meanwhile is refused (CLUSTER_CHANGED)."""
    if not locked:
        return None, False
    refused = _via_proxy_error(data, getattr(mgr, 'cluster_type', 'proxmox'), via_proxy_of(mgr.config))
    if refused:
        return refused, False
    proxy_edit = _touches_proxy(mgr.config, data)
    if proxy_edit and cluster_managers.get(cluster_id) is not mgr:
        return _changed_meanwhile(), False
    return None, proxy_edit


class _Staged:
    """MK Dec 2026 - an edit of the reverse proxy whose row is written before it acts past its
    config (_store_proxy_edit). The own root passwords of nodes it clears go first all the
    same, so none is offered where it was not typed for, but their values are kept to be put
    back when the row is not stored (`cleared`); the audit of that and the reset of the login
    wait for the stored row (`then`). `kept`: the config before the edit."""

    def __init__(self, cfg=None):
        self.kept = dict(vars(cfg)) if cfg is not None else None
        self.cleared = {}
        self.then = []

    def keep_passwords(self, cluster_id, nodes):
        if nodes:
            held = get_db().node_credential_secrets(cluster_id)
            self.cleared.update({n: held[n] for n in nodes if n in held})


def _once_stored(staged, fn):
    """fn now, or once the row of a staged edit is stored (_Staged)."""
    if staged is None:
        fn()
    else:
        staged.then.append(fn)


def _store_proxy_edit(cluster_id, staged, undo, what='nothing was changed'):
    """The row of an edit of the reverse proxy, written and checked (save_cluster_row): a
    switch the next start does not know of is none, and its audit entry would say what is
    not stored. One that cannot be stored is undone (`undo`), with the node passwords it
    cleared put back; else what waited for the row runs (_Staged.then). The error answer,
    or None."""
    try:
        save_cluster_row(cluster_id)
    except Exception as e:
        undo()
        logging.error(f"Could not store the reverse proxy edit of cluster {_sl(cluster_id)}: {e}")
        lost = _put_back_node_passwords(cluster_id, staged)
        body = {'error': f'The change could not be stored, so {what} - check the server logs'}
        if lost:
            body['error'] = (f"The change could not be stored, so {what} but the own root password of "
                             f"node(s) {', '.join(lost)}, which could not be put back: enter it again - "
                             f"check the server logs")
            body['node_passwords_cleared'] = lost
        return jsonify(body), 500
    for fn in staged.then:
        fn()
    return None


def _put_back_node_passwords(cluster_id, staged):
    """The own root passwords a staged edit cleared, stored again when its row was not. The
    nodes whose password could not be."""
    from pegaprox.core import node_creds
    usr = getattr(request, 'session', {}).get('user', 'system')
    lost = []
    for node, password in sorted(staged.cleared.items()):
        try:
            node_creds.store(cluster_id, node, password, usr)
        except Exception as e:
            logging.error(f"Could not put back the root password of node {_sl(node)} of cluster "
                          f"{_sl(cluster_id)}: {type(e).__name__}")
            lost.append(node)
    return lost


@bp.route('/api/clusters', methods=['POST'])
@require_auth(perms=['cluster.add'])
def add_cluster():
    """Add a new cluster

    MK Dec 2026 - 409 cluster_already_added, with existing_cluster {id, name} where the
    cluster list shows the caller that entry, when the Proxmox VE cluster is configured
    already: told by its cluster id (PVE 9.3+). cluster_type is proxmox (the default),
    xcpng or incus, any other is 400 UNKNOWN_CLUSTER_TYPE. An Incus cluster takes name,
    host, api_port (8443) and trust_token, or enrol_id and server_fingerprint from
    POST /api/clusters/incus/probe (_add_incus_cluster)."""
    data = request.json
    if not isinstance(data, dict):
        return jsonify({'error': 'Expected a JSON object'}), 400
    cluster_type = cluster_type_of(data)
    refused = _cluster_type_refusal(cluster_type)
    if refused:
        return refused
    refused = _via_proxy_error(data, cluster_type)
    if refused:
        return refused
    if cluster_type == 'incus':
        return _add_incus_cluster(data)

    # Validate required fields
    required = ['name', 'host', 'user']
    for field in required:
        if field not in data:
            return jsonify({'error': f'Missing required field: {field}'}), 400

    # password or ssh key - need at least one
    if not data.get('pass') and not data.get('ssh_key'):
        return jsonify({'error': 'Password or SSH key is required'}), 400
    if 'pass' not in data:
        data['pass'] = ''
    _uerr = _ssh_user_error(data)
    if _uerr:
        return _uerr
    _cd_err = _cooldown_error(data) or _check_interval_error(data)
    if _cd_err:
        return _cd_err
    _xn_err = _transfer_network_error(data)
    if _xn_err:
        return _xn_err
    _sfx_err = _node_ui_suffix_error(data)
    if _sfx_err:
        return _sfx_err
    _ne_err = _node_endpoints_error(data) or _hosts_error(data)
    if _ne_err:
        return _ne_err

    for key in _NOT_FROM_THE_BODY:
        data.pop(key, None)

    # Generate unique ID
    cluster_id = str(uuid.uuid4())[:8]

    # the manager below is built from this body and started: no HA settings from it (#625)
    data['ha_settings'] = _ha_settings_for_new_cluster()

    # Create config
    config = PegaProxConfig(data)
    _why = _dial_refusal(config, cluster_type)
    if _why:
        return jsonify({'error': _why}), 400

    if cluster_type == 'xcpng' and not XENAPI_AVAILABLE:
        return jsonify({'error': 'XenAPI library not installed. Run: pip install XenAPI'}), 400
    manager = build_manager(cluster_id, config, cluster_type)
    if cluster_type == 'xcpng':
        if not manager.connect():
            error_detail = manager.connection_error or 'Failed to connect to XCP-ng pool'
            return jsonify({'error': f'Failed to connect: {error_detail}'}), 400
    else:
        # Test connection - MK: return actual error instead of generic message (#88)
        if not manager.connect_to_proxmox():
            error_detail = manager.connection_error or 'Failed to connect to Proxmox cluster'
            # #683 — surface a machine code so the UI can show a localized 2FA hint (API token OR
            # temporarily disable 2FA), not just the English fallback text.
            return jsonify({'error': f'Failed to connect: {error_detail}',
                            'error_code': getattr(manager, 'connection_error_code', None)}), 400

    # MK Dec 2026 - the same cluster under a second entry, by the id PVE 9.3 gives it. Two
    # adds of one cluster connect side by side, so the check and the entry go together
    with _adding:
        if cluster_type == 'proxmox':
            refused = _already_added_refusal(manager)
            if refused:
                return refused
        if via_proxy_of(config):
            # MK Dec 2026 - one behind a reverse proxy is stored before it runs and is answered
            # or audited, as a switch is (_store_proxy_edit): the next start would not know it
            def _not_added():
                cluster_managers.pop(cluster_id, None)
                _drop_candidate(manager)
            cluster_managers[cluster_id] = manager
            refused = _store_proxy_edit(cluster_id, _Staged(), _not_added, 'the cluster was not added')
            if refused:
                return refused
        manager.start()
        cluster_managers[cluster_id] = manager

    # the row carries the type the manager has
    save_config()

    # Audit log
    log_audit(request.session['user'], 'cluster.added',
              f"Added {_TYPE_LABELS[cluster_type]} cluster: {data.get('name')} ({data.get('host')})")
    _audit_proxy(request.session['user'], cluster_id, config)

    result = {'id': cluster_id, 'message': 'Cluster added successfully'}
    # NS: let frontend know if we auto-created an API token (#110)
    if getattr(manager, '_token_auto_created', False):
        result['api_token_created'] = True
    warnings = _proxy_warnings(config)
    if warnings:
        result['warnings'] = warnings
    if cluster_type == 'proxmox':
        # MK Oct 2026 (#1136) - one login per node in the background: a node with a root
        # password of its own refuses the cluster's, and the UI points at Node credentials
        from pegaprox.core import node_creds
        node_creds.check_in_background(cluster_id)
        result['node_check'] = True
    return jsonify(result), 201


_TYPE_LABELS = {'proxmox': 'Proxmox', 'xcpng': 'XCP-ng', 'incus': 'Incus'}


def _cluster_type_refusal(ctype):
    """400 UNKNOWN_CLUSTER_TYPE for a type PegaProx has no manager for. It built a Proxmox
    VE manager for any of them before, and stored it under that type."""
    if known_type(ctype):
        return None
    return jsonify({'error': 'Unknown cluster type', 'code': 'UNKNOWN_CLUSTER_TYPE',
                    'cluster_types': list(CLUSTER_TYPES)}), 400


# --- Incus (#542) -------------------------------------------------------------------------------
#
# MK Dec 2026 - an Incus cluster is added with a trust token (`incus config trust add pegaprox`
# on a member), or, the manual way, by trusting the certificate PegaProx shows
# (`incus config trust add-certificate`) once the admin confirmed the fingerprint of the server
# certificate the probe saw. Either way PegaProx dials the host the admin typed and pins the
# certificate it found there. The token goes to no one but the server whose certificate it
# names, and is neither stored, logged nor answered; the key of PegaProx's certificate never
# leaves this process but sealed into the database.

INCUS_NAME_MAX = 100
# the manual way: the certificate a probe made, until the add takes it (bound to the caller)
INCUS_PENDING_TTL = 1800
INCUS_PENDING_MAX = 64
INCUS_PENDING_PER_USER = 4
# token addresses probed for fallback hosts, at most (3 s each)
INCUS_ADDRESSES_MAX = 8
_incus_pending = {}
_incus_pending_lock = threading.Lock()


def _incus_answer(e, status=400, secrets_=()):
    """The answer to an Incus call that failed (an IncusError): its text, scrubbed once more
    of the token, and its code. A refusal of the HA or federation guard is no such error and
    goes on to its own handler."""
    return jsonify({'error': incus_client.scrub(e.message, secrets_), 'code': e.code}), status


def _incus_target(data, host=None, port=None):
    """(host, port, None) of the Incus server a body names, or (None, None, error). The SSRF
    rule of the PBS probe: no link-local or metadata address, loopback for an admin only."""
    host = data.get('host', host)
    port = data.get('api_port', data.get('port', port))
    if not isinstance(host, str) or not incus_client.valid_host(host.strip()):
        return None, None, (jsonify({'error': 'host must be a host name or an IP address'}), 400)
    host = incus_client.bare_host(host.strip())
    if port in (None, ''):
        port = incus_client.DEFAULT_PORT
    if not _port_number(port):
        return None, None, (jsonify({'error': 'api_port must be a port number'}), 400)
    why = incus_client.target_refusal(host, allow_loopback=caller_acts_as_admin())
    if why:
        return None, None, (jsonify({'error': why, 'code': 'INCUS_BAD_HOST'}), 400)
    return host, int(port), None


def _port_number(value):
    return (not isinstance(value, bool) and bool(re.fullmatch(r'[0-9]{1,5}', str(value).strip()))
            and 1 <= int(value) <= 65535)


def _incus_name_error(name):
    if not isinstance(name, str) or not name.strip():
        return jsonify({'error': 'Missing required field: name'}), 400
    if len(name.strip()) > INCUS_NAME_MAX or any(ord(c) < 32 or c == '\x7f' for c in name):
        return jsonify({'error': f'name must be text of {INCUS_NAME_MAX} characters at most'}), 400
    return None


def _ssh_port_error(data):
    if data.get('ssh_port') in (None, ''):
        data.pop('ssh_port', None)
        return None
    port = data['ssh_port']
    if not _port_number(port):
        return jsonify({'error': 'ssh_port must be a port number'}), 400
    data['ssh_port'] = int(port)
    return None


def _incus_added_already(fingerprint, exclude=None):
    """The Incus clusters configured here other than `exclude` that are pinned to this
    server certificate, as (cluster_id, name): the members of a cluster share it."""
    if not incus_identity.normalize_fingerprint(fingerprint):
        return []
    return [(cid, mgr.config.name) for cid, mgr in list(cluster_managers.items())
            if cid != exclude and getattr(mgr, 'cluster_type', None) == 'incus'
            and incus_identity.same_fingerprint(getattr(mgr, 'server_fingerprint', ''), fingerprint)]


def _incus_added_refusal(fingerprint, exclude=None):
    """409 cluster_already_added when an Incus cluster with this certificate is configured
    already, named only to a caller the cluster list shows it to (_already_added_refusal)."""
    same = _incus_added_already(fingerprint, exclude)
    if not same:
        return None
    seen = [(cid, name) for cid, name in same if _caller_lists(cid)]
    if not seen:
        return jsonify({'error': 'This Incus cluster is added already, under an entry an administrator '
                                 'can tell you about', 'code': 'cluster_already_added'}), 409
    cid, name = seen[0]
    return jsonify({'error': f"This Incus cluster is added already, as '{name}'",
                    'code': 'cluster_already_added', 'existing_cluster': {'id': cid, 'name': name}}), 409


def _incus_identity_of(result):
    """The identity of an EnrolResult, in the shape of db.incus_get_identity."""
    return {'cert_name': result.cert_name, 'client_cert_pem': result.identity.cert_pem,
            'client_key_pem': result.identity.key_pem, 'server_cert_pem': result.server_cert_pem,
            'server_fingerprint': result.server_fingerprint, 'restricted': bool(result.restricted),
            'projects': list(result.projects or [])}


def _incus_save_identity(cluster_id, ident, commit=True):
    get_db().incus_save_identity(cluster_id, ident['client_cert_pem'], ident['client_key_pem'],
                                 ident['server_cert_pem'], ident['server_fingerprint'],
                                 cert_name=ident.get('cert_name', ''), restricted=ident.get('restricted'),
                                 projects=ident.get('projects') or (), commit=commit)


def _incus_settle(commit):
    """MK Dec 2026 - the end of the transaction an identity written without its commit opened
    (_incus_save_identity commit=False): the cluster row's write commits the two together, a
    failure rolls both back. Committed one after the other, a stop between the two left a new
    certificate and pin beside the old address and settings. True when that worked."""
    conn = get_db().conn
    try:
        if not commit:
            conn.rollback()
        elif conn.in_transaction:
            conn.commit()
        return True
    except Exception as e:
        logging.error(f"[INCUS] the identity and the row of a cluster could not be "
                      f"{'committed' if commit else 'rolled back'}: {type(e).__name__}")
        return False


def _incus_cert_in_use(manager):
    """True when a manager entered here, other than `manager`, holds its client certificate."""
    fp = getattr(manager, 'client_fingerprint', '') or ''
    if not fp:
        return False
    return any(m is not manager and getattr(m, 'cluster_type', None) == 'incus'
               and incus_identity.same_fingerprint(getattr(m, 'client_fingerprint', '') or '', fp)
               for m in list(cluster_managers.values()))


def _incus_drop(manager):
    """A manager an add or re-enrol built and does not keep: its certificate leaves the
    trust store again (best effort), its connection is closed. A certificate a cluster
    entered here holds stays: taking it back would lock that cluster out. Returns the
    fingerprint of the certificate that may stay trusted when Incus did not confirm its
    removal (a restricted one cannot remove itself): nothing here holds it once this
    manager is gone, so the refusal names it (_naming_left). None otherwise."""
    left = None
    try:
        if _incus_cert_in_use(manager):
            logging.warning("[INCUS] the certificate of a refused cluster is held by a cluster added here, "
                            "it stays in the trust store")
        elif not manager.forget_identity():
            left = getattr(manager, 'client_fingerprint', '') or None
    except Exception as e:
        left = getattr(manager, 'client_fingerprint', '') or None
        logging.warning(f"[INCUS] could not take back the certificate of a refused cluster: "
                        f"{incus_client.scrub(e)}")
    if left:
        logging.warning(f"[INCUS] the certificate {left[:12]}... of a refused cluster may stay in the trust "
                        f"store of Incus, remove it there (incus config trust remove {left})")
    manager.disconnect()
    return left


def _naming_left(refused, left):
    """A refusal (response, status) of an add or re-configure, with the certificate it may
    have left trusted in Incus (incus_certificate_left, from _incus_drop)."""
    if not left or not isinstance(refused, tuple) or len(refused) != 2:
        return refused
    body = refused[0].get_json(silent=True)
    if not isinstance(body, dict):
        return refused
    body['incus_certificate_left'] = left
    return jsonify(body), refused[1]


def _incus_restore_identity(cluster_id, ident):
    """The identity a cluster had before a re-enrol that is not kept, stored again (none
    stored when it had none). True when that worked."""
    try:
        if ident and ident.get('client_cert_pem') and ident.get('client_key_pem'):
            _incus_save_identity(cluster_id, ident)
        else:
            get_db().incus_delete_identity(cluster_id)
        return True
    except Exception as e:
        logging.error(f"[INCUS] the old certificate of {_sl(cluster_id)} could not be stored again: "
                      f"{type(e).__name__}")
        return False


def _incus_holds_identity(cluster_id, fingerprint):
    """True when the identity stored for the cluster is the one of `fingerprint`, or the
    stored one cannot be read (a certificate that may be in use is not taken back)."""
    try:
        got = get_db().incus_get_identity(cluster_id)
    except Exception:
        return True
    return bool(got) and incus_identity.same_fingerprint(
        incus_identity.fingerprint(got['client_cert_pem']), fingerprint or '')


def _incus_take_back(ident, host, port, cluster_id):
    """Best effort, for a cluster that is not set up after all once its certificate was
    trusted: the certificate leaves the trust store again, with itself."""
    try:
        with IncusClient(host, port, ident['client_cert_pem'], ident['client_key_pem'], ident['server_cert_pem'],
                         cluster_id=cluster_id) as client:
            incus_identity.forget(client)
    except Exception as e:
        logging.warning(f"[INCUS] could not take back the certificate of a cluster that was not set up: "
                        f"{incus_client.scrub(e)}")


def _incus_fallback_hosts(addresses, host, port, fingerprint):
    """The token addresses that answer with the pinned certificate, as fallback hosts
    ('host', or 'host:port' on another port), and what each said, for the admin."""
    if not addresses:
        return [], []
    rows = incus_identity.check_addresses(list(addresses)[:INCUS_ADDRESSES_MAX], fingerprint, timeout=3.0,
                                          allow_loopback=caller_acts_as_admin())
    hosts = []
    for r in rows:
        if not r['ok'] or (r['host'], r['port']) == (host, port):
            continue
        hosts.append(r['host'] if r['port'] == port else f"{incus_client.url_host(r['host'])}:{r['port']}")
    return hosts[:32], rows


def _incus_config(data, host, port, cert_name, fallback_hosts, kept=None):
    """The PegaProxConfig body of an Incus cluster: what the add or the re-configure
    takes from the request, the rest from `kept` (the old config) or the defaults. No
    password, no API token, no HA: the certificate is the login."""
    cfg = dict(kept or {})
    cfg.update({
        'name': data['name'].strip() if isinstance(data.get('name'), str) else cfg.get('name', ''),
        'host': host, 'api_port': port, 'user': cert_name, 'pass': '',
        'cluster_type': 'incus', 'ssl_verification': True, 'fallback_hosts': list(fallback_hosts),
        'api_token_user': '', 'api_token_secret': '', 'ha_enabled': False, 'ha_settings': {},
        'transfer_network': '',
    })
    for key in ('ssh_user', 'ssh_port', 'ssh_disabled', 'check_interval', 'node_ui_suffix'):
        if key in data:
            cfg[key] = data[key]
    if isinstance(data.get('ssh_key'), str) and data['ssh_key'].strip():
        cfg['ssh_key'] = data['ssh_key']
    cfg.setdefault('dry_run', True)
    cfg.setdefault('auto_migrate', False)
    return cfg


def _incus_settings_error(data):
    """The SSH, interval and link settings of an Incus body, normalised in place."""
    if 'ssh_disabled' in data and type(data['ssh_disabled']) is not bool:
        return jsonify({'error': 'ssh_disabled must be a boolean'}), 400
    return (_ssh_user_error(data) or _ssh_port_error(data) or _check_interval_error(data)
            or _node_ui_suffix_error(data))


def _incus_body_error(data):
    return _incus_name_error(data.get('name')) or _incus_settings_error(data)


def _incus_pending_for(enrol_id, user, claim=False):
    """The certificate a probe made for `user` under this id, None when there is none
    (any more). claim takes it out of the pending ones in the same step: two adds with one
    enrol_id would both build a manager on that certificate, and the one refused as the
    duplicate would take it out of the trust store under the other."""
    now = time.monotonic()
    with _incus_pending_lock:
        for key in [k for k, v in _incus_pending.items() if now - v['at'] > INCUS_PENDING_TTL]:
            _incus_pending.pop(key, None)
        got = _incus_pending.get(enrol_id) if isinstance(enrol_id, str) else None
        if got is None or got['user'] != user:
            return None
        if claim:
            _incus_pending.pop(enrol_id, None)
        return got


def _incus_pending_touch(enrol_id, user, host, port):
    """The pending certificate of an earlier probe of `user`, its host, port and time set
    anew, in one step under the lock; None when there is none (any more). Looked up and
    updated apart, an add could claim it in between and the probe put it back for a second
    add to claim."""
    now = time.monotonic()
    with _incus_pending_lock:
        for key in [k for k, v in _incus_pending.items() if now - v['at'] > INCUS_PENDING_TTL]:
            _incus_pending.pop(key, None)
        got = _incus_pending.get(enrol_id) if isinstance(enrol_id, str) else None
        if got is None or got['user'] != user:
            return None
        got.update(host=host, port=port, at=now)
        return got


def _incus_release_pending(enrol_id, pending):
    """A claimed certificate back with the pending ones, after an add refused before Incus
    was found to trust it: the same enrol_id may be tried again."""
    with _incus_pending_lock:
        _incus_pending.setdefault(enrol_id, pending)
        while len(_incus_pending) > INCUS_PENDING_MAX:
            _incus_pending.pop(next(iter(_incus_pending)))


def _incus_enrol_manually(data, cluster_id, host, port, user):
    """The identity of the manual way: the certificate the probe made, trusted on the
    server by the admin, and the server certificate the admin confirmed. (identity, None)
    or (None, error). The certificate is claimed first, and given back when the add is
    refused before Incus trusted it."""
    enrol_id = data.get('enrol_id')
    pending = _incus_pending_for(enrol_id, user, claim=True)
    if pending is None:
        return None, (jsonify({'error': 'Probe the Incus server again: the PegaProx certificate of that '
                                        'probe is gone', 'code': 'INCUS_ENROL_EXPIRED'}), 400)
    ident, err = _incus_manual_identity(pending, data, cluster_id, host, port)
    if err:
        _incus_release_pending(enrol_id, pending)
    return ident, err


def _incus_manual_identity(pending, data, cluster_id, host, port):
    if (pending['host'], pending['port']) != (host, port):
        return None, (jsonify({'error': 'Probe this host first: the PegaProx certificate was made for '
                                        'another one', 'code': 'INCUS_ENROL_EXPIRED'}), 400)
    confirmed = incus_identity.normalize_fingerprint(data.get('server_fingerprint'))
    if not confirmed:
        return None, (jsonify({'error': 'server_fingerprint, the SHA-256 of the server certificate the '
                                        'admin confirmed, is required'}), 400)
    refused = _incus_added_refusal(confirmed)
    if refused:
        return None, refused
    mine = pending['identity']
    try:
        seen = incus_client.probe_certificate(host, port)
        if not incus_identity.same_fingerprint(seen['fingerprint'], confirmed):
            return None, (jsonify({'error': 'The Incus server presents another certificate than the one '
                                            'confirmed', 'code': 'INCUS_FINGERPRINT_MISMATCH'}), 400)
        with IncusClient(host, port, mine.cert_pem, mine.key_pem, seen['certificate'],
                         cluster_id=cluster_id) as client:
            info = client.server()
            if info.get('auth') != 'trusted':
                return None, (jsonify({'error': 'Incus does not trust the PegaProx certificate yet: add it '
                                                'with `incus config trust add-certificate` on a member',
                                       'code': 'INCUS_UNTRUSTED'}), 400)
            why = incus_identity.version_refusal(info)
            if why:
                return None, (jsonify({'error': why[1], 'code': why[0]}), 400)
            entry = incus_identity.own_entry(client) or {}
            pem = client.server_cert_pem
    except IncusError as e:
        return None, _incus_answer(e)
    return {'cert_name': str(entry.get('name') or mine.name), 'client_cert_pem': mine.cert_pem,
            'client_key_pem': mine.key_pem, 'server_cert_pem': pem,
            'server_fingerprint': seen['fingerprint'], 'restricted': bool(entry.get('restricted')),
            'projects': [p for p in entry.get('projects') or [] if isinstance(p, str)]}, None


def _incus_enter(cluster_id, manager, ident):
    """The identity and the row of a new cluster stored, checked, before its manager runs:
    save_config logs a row that fails and answers True, save_config(only=) raises. None, or
    the answer when either one was not stored, the entry and the identity taken out again
    (the certificate is the caller's to take back). Under _adding."""
    try:
        _incus_save_identity(cluster_id, ident, commit=False)
    except Exception as e:
        _incus_settle(False)
        logging.error(f"[INCUS] the certificate of the new cluster could not be stored: {type(e).__name__}")
        return jsonify({'error': 'The Incus certificate could not be stored, so the cluster '
                                 'was not added - check the server logs'}), 500
    cluster_managers[cluster_id] = manager
    try:
        # the identity goes with the row's commit
        save_config(only=cluster_id)
        if not _incus_settle(True):
            raise RuntimeError('the commit failed')
    except Exception as e:
        logging.error(f"[INCUS] the new cluster could not be stored: {type(e).__name__}")
        cluster_managers.pop(cluster_id, None)
        _incus_settle(False)
        try:
            get_db().incus_delete_identity(cluster_id)
        except Exception as e2:
            logging.error(f"[INCUS] the certificate of a cluster that was not added stays stored: "
                          f"{type(e2).__name__}")
        return jsonify({'error': 'The Incus cluster could not be stored, so it was not added - check '
                                 'the server logs'}), 500
    manager.start()
    return None


def _add_incus_cluster(data):
    """The Incus part of POST /api/clusters. 201 {id, message, server_fingerprint,
    client_fingerprint, cert_name, restricted, projects, server_version, clustered,
    addresses}; addresses are the token's, each with ok and reason, the ones that answer
    with the pinned certificate become fallback hosts."""
    err = _incus_body_error(data)
    if err:
        return err
    host, port, err = _incus_target(data)
    if err:
        return err
    token = data.get('trust_token')
    if token is not None and not isinstance(token, str):
        return jsonify({'error': 'trust_token must be text'}), 400
    token = (token or '').strip()
    if bool(token) == bool(data.get('enrol_id')):
        return jsonify({'error': 'Give either trust_token or enrol_id (the manual way)'}), 400
    user = request.session['user']
    cluster_id = str(uuid.uuid4())[:8]
    addresses = []
    if token:
        try:
            tok = incus_identity.decode_trust_token(token)
        except IncusError as e:
            return _incus_answer(e, secrets_=(token,))
        # told by the fingerprint the token names, before the token is spent
        refused = _incus_added_refusal(tok.fingerprint)
        if refused:
            return refused
        try:
            result = incus_identity.enrol(host, port, token, cluster_id=cluster_id,
                                          allow_loopback=caller_acts_as_admin())
        except IncusError as e:
            return _incus_answer(e, secrets_=(token, tok.secret))
        ident, addresses = _incus_identity_of(result), result.token_addresses
    else:
        ident, err = _incus_enrol_manually(data, cluster_id, host, port, user)
        if err:
            return err

    try:
        fallback, rows = _incus_fallback_hosts(addresses, host, port, ident['server_fingerprint'])
        config = PegaProxConfig(_incus_config(data, host, port, ident['cert_name'], fallback))
        manager = build_manager(cluster_id, config, 'incus', identity=ident)
    except Exception as e:
        logging.error(f"[INCUS] the new cluster could not be set up: {type(e).__name__}: {incus_client.scrub(e)[:200]}")
        _incus_take_back(ident, host, port, cluster_id)
        return jsonify({'error': 'The Incus cluster could not be set up - check the server logs'}), 500
    if not manager.connect():
        left = _incus_drop(manager)
        return _naming_left((jsonify({'error': f'Failed to connect: {manager.connection_error or "unknown"}',
                                      'code': manager.connection_error_code,
                                      'error_code': manager.connection_error_code}), 400), left)

    # the check and the entry go together; what is refused is undone after the lock
    with _adding:
        refused = _incus_added_refusal(ident['server_fingerprint']) or _incus_enter(cluster_id, manager, ident)
    if refused:
        return _naming_left(refused, _incus_drop(manager))

    env = manager.server.get('environment') or {}
    log_audit(user, 'cluster.added', f"Added Incus cluster: {config.name} ({host}:{port}), certificate "
              f"{manager.client_fingerprint[:16]}..." + (', restricted' if manager.restricted else ''))
    return jsonify({'id': cluster_id, 'message': 'Cluster added successfully',
                    'server_fingerprint': manager.server_fingerprint,
                    'client_fingerprint': manager.client_fingerprint, 'cert_name': manager.cert_name,
                    'restricted': manager.restricted, 'projects': manager.projects,
                    'server_version': env.get('server_version', ''),
                    'clustered': bool(env.get('server_clustered')), 'addresses': rows}), 201


@bp.route('/api/clusters/incus/probe', methods=['POST'])
@require_auth(perms=['cluster.add'])
def probe_incus_server():
    """The certificate an Incus server presents, for the admin to confirm, and the
    certificate PegaProx would be trusted with on the manual way of adding a cluster.

    Body: {"host": "10.0.0.5", "api_port": 8443, "enrol_id": "..."}; the enrol_id of an
    earlier probe keeps that PegaProx certificate. Answers host, port, fingerprint,
    subject and not_after of the server certificate; client_certificate (PEM),
    client_fingerprint and enrol_id, kept for 30 minutes; auth, 'trusted' once an
    admin ran `incus config trust add-certificate` with it, else 'untrusted'; and, once
    trusted, server_name, server_version and clustered. The key never leaves PegaProx."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'Expected a JSON object'}), 400
    host, port, err = _incus_target(data)
    if err:
        return err
    user = request.session['user']
    try:
        seen = incus_client.probe_certificate(host, port)
    except IncusError as e:
        return _incus_answer(e)
    enrol_id = data.get('enrol_id')
    pending = _incus_pending_touch(enrol_id, user, host, port) if enrol_id else None
    if pending is None:
        # a new id: nothing an add holds is ever put back under it
        enrol_id = secrets.token_urlsafe(18)
        pending = {'identity': incus_identity.generate_identity(), 'user': user,
                   'host': host, 'port': port, 'at': time.monotonic()}
        with _incus_pending_lock:
            # the oldest go first, the caller's own before anybody else's
            mine = [k for k, v in _incus_pending.items() if v['user'] == user]
            for key in mine[:max(0, len(mine) - INCUS_PENDING_PER_USER + 1)]:
                _incus_pending.pop(key, None)
            _incus_pending[enrol_id] = pending
            while len(_incus_pending) > INCUS_PENDING_MAX:
                _incus_pending.pop(next(iter(_incus_pending)))
    mine = pending['identity']
    out = {'host': host, 'port': port, 'fingerprint': seen['fingerprint'], 'subject': seen['subject'],
           'not_after': seen['not_after'], 'client_certificate': mine.cert_pem,
           'client_fingerprint': mine.fingerprint, 'enrol_id': enrol_id, 'expires_in': INCUS_PENDING_TTL,
           'auth': 'untrusted'}
    # what Incus says to that certificate, pinned to the one just seen
    try:
        with IncusClient(host, port, mine.cert_pem, mine.key_pem, seen['certificate']) as client:
            info = client.server()
    except IncusError as e:
        out['auth_error'] = e.message
        return jsonify(out)
    if info.get('auth') == 'trusted':
        env = info.get('environment') or {}
        out.update(auth='trusted', server_name=str(env.get('server_name') or ''),
                   server_version=str(env.get('server_version') or ''),
                   clustered=bool(env.get('server_clustered')))
    return jsonify(out)


@bp.route('/api/clusters/<cluster_id>/config/export', methods=['GET'])
@require_auth(perms=['cluster.config'])
def export_cluster_config(cluster_id):
    """Export cluster config WITHOUT secrets — for re-configure pre-fill (#256)"""
    # NS Jul 2026 (CodeAnt re-scan auth-bypass/IDOR) — cluster-scoped route was missing the tenant gate
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    # read for a re-configure, which a confined caller may not do
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    mgr = cluster_managers[cluster_id]
    c = mgr.config
    out = _export_of(mgr, c)
    if getattr(mgr, 'cluster_type', None) == 'incus':
        # MK Dec 2026 - the certificates and what Incus granted; the key never (#542)
        out['incus'] = {'server_fingerprint': mgr.server_fingerprint,
                        'client_fingerprint': mgr.client_fingerprint, 'cert_name': mgr.cert_name,
                        'restricted': mgr.restricted, 'projects': list(mgr.projects),
                        'client_certificate': (getattr(mgr, '_identity', None) or {}).get('client_cert_pem', ''),
                        'old_certificates': mgr.old_certificates()}
    return jsonify(out)


def _export_of(mgr, c):
    return {
        'name': c.name, 'host': c.host, 'user': c.user,
        'ssl_verification': c.ssl_verification,
        'migration_threshold': c.migration_threshold,
        'migration_tolerance': getattr(c, 'migration_tolerance', 10),
        'migration_cooldown': balancer_cooldown(getattr(c, 'migration_cooldown', None)),
        'check_interval': c.check_interval,
        'auto_migrate': c.auto_migrate,
        'balance_containers': getattr(c, 'balance_containers', False),
        'balance_local_disks': getattr(c, 'balance_local_disks', False),
        'proxlb_tags_enabled': getattr(c, 'proxlb_tags_enabled', False),  # #628
        'proxlb_pins_auto_migrate': bool(getattr(c, 'proxlb_pins_auto_migrate', False)),
        'proxlb_pins_strict': bool(getattr(c, 'proxlb_pins_strict', False)),
        'dry_run': c.dry_run,
        'cluster_type': getattr(mgr, 'cluster_type', 'proxmox'),
        'vnc_tunnel': bool(getattr(c, 'vnc_tunnel', False)),  # MK Apr 2026
        'ssh_disabled': bool(getattr(c, 'ssh_disabled', False)),  # MK Sep 2026 (#941)
        'transfer_network': getattr(c, 'transfer_network', '') or '',
        # MK Nov 2026 (#1322) - the dialog fills these from here and sends them back; they
        # were missing, so a re-save switched the HA off, dropped the API port, the node
        # link suffix and the predictive settings
        'api_port': getattr(c, 'api_port', 8006) or 8006,
        'via_proxy': via_proxy_of(c),  # MK Dec 2026
        'node_ui_suffix': getattr(c, 'node_ui_suffix', '') or '',
        'ha_enabled': bool(getattr(c, 'ha_enabled', False)),
        'predictive_balancing': bool(getattr(c, 'predictive_balancing', False)),
        'predictive_threshold': getattr(c, 'predictive_threshold', PREDICTIVE_THRESHOLD_DEFAULT),
        'balance_cpu_weight': getattr(c, 'balance_cpu_weight', 1.0),
        'balance_mem_weight': getattr(c, 'balance_mem_weight', 1.0),
        'balance_io_weight': getattr(c, 'balance_io_weight', 1.0),
        'cpu_baseline': getattr(c, 'cpu_baseline', '') or '',
        'ssh_user': getattr(c, 'ssh_user', '') or '',
        'has_ssh_key': bool(getattr(c, 'ssh_key', '')),
        # secrets intentionally omitted: pass, ssh_key, api_token_secret
    }


# MK May 2026 (PVE 9.2) — rotate the auto-created API token without dropping
# its ACL entries. The classic delete+recreate path resets all permissions;
# PVE 9.2 regenerates the secret in place. On pre-9.2 we fall back to a new
# token + warn that ACLs reset.
# MK Nov 2026 - the in-place one is PUT .../token/{id} regenerate=1 (a POST there is a new
# token, "Token already exists"). It goes through the manager's token ladder: 9.3 wants
# Permissions.Modify for it over a token, else the account's password login does it. The
# session takes the new secret at once. Pre-9.2 gets its new token before the old one,
# which the session signs in with, is deleted.
@bp.route('/api/clusters/<cluster_id>/api-token/rotate', methods=['POST'])
@require_auth(perms=['cluster.config'])
def rotate_cluster_api_token(cluster_id):
    # NS Jul 2026 (CodeAnt re-scan auth-bypass/IDOR) — cluster-scoped route was missing the tenant gate
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    mgr = cluster_managers[cluster_id]
    if not getattr(mgr.config, 'api_token_user', ''):
        return jsonify({'error': 'No API token configured for this cluster'}), 400

    try:
        token_user = mgr.config.api_token_user
        user_part, token_id = token_user.split('!', 1)
        if user_part != mgr._token_owner():
            return jsonify({'error': f'The stored API token {token_user} is not one of '
                                     f'{mgr._token_owner()}: reconfigure the cluster'}), 409
        pve_ver = mgr.get_pve_version_tuple()
        new_secret = None
        preserved = False
        # NS May 2026 — only try the 9.2 in-place regenerate when we KNOW the
        # cluster is 9.2+. Older PVE gets the new token below instead.
        if pve_ver is not None and pve_ver >= (9, 2):
            resp, why = mgr._token_request('PUT', token_id, {'regenerate': 1},
                                           what='a new secret of its API token')
            if resp is None:
                return jsonify({'error': why}), 409
            if resp.status_code == 200:
                data = resp.json().get('data') or {}
                new_secret = data.get('value')
                preserved = True
                if not new_secret:
                    return jsonify({'error': 'Token regenerated but PVE did not return a secret'}), 502
            elif not _lacks_regenerate(resp):
                return upstream_failure(resp.status_code, parse_pve_error(resp.text))

        new_user = token_user
        if not preserved:
            # Legacy path: a new token, then the old one goes. Warn caller ACLs are lost.
            import random, string
            new_name = 'pegaprox_' + ''.join(random.choices(string.digits, k=6))
            form = management_token_form(*mgr.token_policy())
            if form is None:
                return jsonify({'error': 'The API token policy of this cluster requires privilege '
                                         'separation, which leaves a new token of PegaProx '
                                         'without any right'}), 409
            create, why = mgr._token_request('POST', new_name, form, what='a new API token')
            if create is None:
                return jsonify({'error': why}), 409
            if create.status_code != 200:
                return upstream_failure(create.status_code, parse_pve_error(create.text))
            data = create.json().get('data') or {}
            new_secret = data.get('value')
            new_user = data.get('full-tokenid') or f'{user_part}!{new_name}'
            if not new_secret:
                return jsonify({'error': 'Token created but PVE did not return a secret'}), 502

        # Persist the new secret in our DB so subsequent connects use it, and the session
        # signs in with it from now on
        on_it = getattr(mgr, '_api_token', None) and mgr._api_token.split('=', 1)[0] == token_user
        mgr.config.api_token_user = new_user
        mgr.config.api_token_secret = new_secret
        if on_it:
            mgr._api_token = f'{new_user}={new_secret}'
        if not preserved:
            # MK Nov 2026 (#1390) - its end kept as that of the first one is: the renewal goes
            # by it, and the documented role may not read its own token
            try:
                mgr._hold_token_end(new_user, int((data.get('info') or {}).get('expire')
                                                  or form.get('expire') or 0))
            except (TypeError, ValueError):
                pass
        # MK Nov 2026 - PVE took the rotation from here on: what fails below goes with the
        # success instead of a 500, and the audit entry is written either way
        try:
            saved = save_config() is not False
            if saved:
                # save_config logs a cluster row it could not write and goes on with the
                # others: only the row read back says the next start signs in with the new token
                row = get_db().get_cluster(cluster_id) or {}
                saved = (row.get('api_token_user') == new_user
                         and row.get('api_token_secret') == new_secret)
                if not saved:
                    logging.error(f"[token-rotate] the stored row of {mgr.config.name} does not "
                                  f"hold the new token {new_user}")
        except Exception as e:
            logging.error(f"[token-rotate] the new secret of {token_user} was not stored: "
                          f"{type(e).__name__}")
            saved = False

        dropped, kept = True, False
        if not preserved and not saved:
            # the stored login is still the old token: it stays on the cluster, or the next
            # start signs in with a token PVE no longer has
            dropped, kept = False, True
        elif not preserved:
            try:
                gone, why = mgr._token_request('DELETE', token_id, what='deleting the old API token')
            except Exception as e:
                gone, why = None, f'no answer ({type(e).__name__})'
            dropped = gone is not None and gone.status_code == 200
            if not dropped:
                logging.warning(f"[token-rotate] old API token {token_user} was not deleted: "
                                f"{why or parse_pve_error(gone.text)} - delete it on the cluster")

        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'cluster.api_token_rotated',
                  f"Rotated API token {token_user}" + (f" to {new_user}" if new_user != token_user else '')
                  + f" (ACLs preserved={preserved})" + ('' if saved else ', not stored'),
                  cluster=mgr.config.name)
        message = 'Token rotated; ACLs preserved' if preserved else \
            'Token rotated via a new token; ACL entries on the old token were lost (pre-PVE-9.2 cluster)'
        if kept:
            message += (f'. The old token {token_user} stays on the cluster, as PegaProx still has '
                        f'it stored: delete it there once a rotation could be stored')
        elif not dropped:
            message += f'. The old token {token_user} is still on the cluster: delete it there'
        out = {'success': True, 'acls_preserved': preserved}
        if not saved:
            out['warning'] = ('The new secret is in use, but PegaProx could not store it: after its '
                              'next start it signs in with the token stored before. Rotate again '
                              'once its database can be written.')
            message += '. ' + out['warning']
        out['message'] = message
        return jsonify(out)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Token rotation failed')}), 500


def _lacks_regenerate(resp):
    """True when PVE answered a regenerate=1 with the parameter error of a release that
    does not know it, or with no such method."""
    if resp.status_code in (404, 405, 501):
        return True
    if resp.status_code != 400:
        return False
    try:
        return 'regenerate' in ((resp.json() or {}).get('errors') or {})
    except ValueError:
        return False


@bp.route('/api/clusters/<cluster_id>/reconfigure', methods=['POST'])
@require_auth(perms=['cluster.config'])
def reconfigure_cluster(cluster_id):
    """Re-configure cluster credentials. Requires re-authentication. (#256)
    Keeps same cluster_id so VM ACLs, replication jobs etc. stay intact.

    MK Dec 2026 - 409 cluster_already_added when it points at a cluster configured under
    another entry (existing_cluster where the caller sees that entry), 409 CLUSTER_PAUSED
    while the cluster is paused.
    """
    # NS Jul 2026 (CodeAnt re-scan auth-bypass/IDOR) — cluster-scoped route was missing the tenant gate
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    # MK Dec 2026 - re-configure logs in to the cluster and starts its manager again
    _perr = paused_refusal(cluster_managers[cluster_id])
    if _perr:
        return _perr

    data = request.json or {}
    if isinstance(data, dict):
        for key in _NOT_FROM_THE_BODY:
            data.pop(key, None)

    # Re-auth: user must verify their own password
    from pegaprox.utils.auth import verify_password
    current_password = data.pop('current_password', '')
    username = request.session['user']
    users = load_users()
    user = users.get(username, {})

    auth_source = user.get('auth_source', 'local')
    if auth_source == 'local':
        if not current_password or not user.get('password_hash') or not verify_password(current_password, user.get('password_salt', ''), user['password_hash']):
            return jsonify({'error': 'Invalid password'}), 401
    elif auth_source == 'ldap':
        # LDAP user: verify against LDAP server
        from pegaprox.utils.ldap import ldap_authenticate
        ldap_result = ldap_authenticate(username, current_password) if current_password else {}
        if not current_password or not ldap_result.get('success'):
            return jsonify({'error': 'Invalid LDAP password'}), 401
    else:
        return jsonify({'error': 'Re-authentication not supported for this account type. Use a local admin account.'}), 400

    # MK Dec 2026 - the type stays what it is between Incus and the others: an Incus cluster
    # names its guests by uuid, its ACLs and schedules would point at nothing elsewhere
    old_type = getattr(cluster_managers[cluster_id], 'cluster_type', 'proxmox')
    cluster_type = cluster_type_of(data, old_type)
    refused = _cluster_type_refusal(cluster_type)
    if refused:
        return refused
    if cluster_type != old_type and 'incus' in (cluster_type, old_type):
        return jsonify({'error': 'An Incus cluster cannot become another kind of cluster, nor the other '
                                 'way round: add it as a new one', 'code': 'CLUSTER_TYPE_FIXED'}), 400
    # MK Dec 2026 - the reverse proxy switch stays what it is unless the body says otherwise
    # (_KEPT_BY_RECONFIGURE); a cluster that is no Proxmox VE cluster any more has none
    proxy_before = _proxy_state(cluster_managers[cluster_id].config)
    if cluster_type != 'proxmox' and proxy_before[0] and data.get('via_proxy') is None:
        data['via_proxy'] = False
    refused = _via_proxy_error(data, cluster_type, proxy_before[0])
    if refused:
        return refused
    if cluster_type == 'incus':
        return _reconfigure_incus(cluster_id, data, username)
    # MK Dec 2026 - left out it is the switch checked here, not a copy of the running config
    # further down: an admin's switch in between, switched back while the connection is
    # tested, came into the copy past this check and the one under the lock
    data.setdefault('via_proxy', proxy_before[0])

    # Validate required fields (same as add_cluster)
    for field in ['name', 'host', 'user']:
        if field not in data:
            return jsonify({'error': f'Missing required field: {field}'}), 400
    # NS Nov 2026 (#1251) - a key field with nothing but whitespace in it is no key: it must not
    # replace the stored one, which the dialog cannot read back, nor pass the check below
    if isinstance(data.get('ssh_key'), str) and not data['ssh_key'].strip():
        data['ssh_key'] = ''
    # JB Nov 2026 (#1251) - the dialog cannot read a stored key back, so an empty field keeps it
    # and the stored key goes only on an explicit remove, a real true like the other flags
    _remove_key = data.pop('ssh_key_remove', False) is True
    if not data.get('pass') and not data.get('ssh_key'):
        return jsonify({'error': 'Password or SSH key is required'}), 400
    if 'pass' not in data:
        data['pass'] = ''
    _uerr = _ssh_user_error(data) or _hosts_error(data)
    if _uerr:
        return _uerr
    # MK Jan 2027 - the ports are judged before anything logs in: a value int() takes and
    # that is no port (Infinity) raised only after the test login, short of the drop of
    # the node passwords
    _uerr = _ssh_port_error(data)
    if _uerr:
        return _uerr
    if data.get('api_port') not in (None, '') and not _port_number(data['api_port']):
        return jsonify({'error': 'api_port must be a port number'}), 400

    # MK Oct 2026 (#625) - the dialog sends the connection, never the HA settings, and
    # the new manager is built from this body alone: the agent token, the two-node
    # settings and the cluster claim went with the old manager. They stay the cluster's.
    old_mgr = cluster_managers[cluster_id]
    if hasattr(old_mgr, 'ha_config'):
        data['ha_settings'] = _ha_settings_of(old_mgr)
    else:
        kept = getattr(old_mgr.config, 'ha_settings', None)
        data['ha_settings'] = dict(kept) if isinstance(kept, dict) else {}
    # the balancer cooldown is no connection setting either: one the dialog leaves out stays
    _cd_err = _cooldown_error(data) or _check_interval_error(data)
    if _cd_err:
        return _cd_err
    data.setdefault('migration_cooldown', balancer_cooldown(getattr(old_mgr.config, 'migration_cooldown', None)))
    # nor is the transfer network
    _xn_err = _transfer_network_error(data)
    if _xn_err:
        return _xn_err
    data.setdefault('transfer_network', getattr(old_mgr.config, 'transfer_network', '') or '')
    _ne_err = _node_endpoints_error(data)
    if _ne_err:
        return _ne_err
    _sfx_err = _node_ui_suffix_error(data)
    if _sfx_err:
        return _sfx_err
    # MK Nov 2026 (#1322) - and everything else the body leaves out: the stored SSH key
    # and user, a custom SSH port, the excluded nodes... went with the old manager on
    # every re-save. An empty key keeps the stored one. The fallback hosts only while the
    # cluster stays where it was, the new manager finds its own.
    old_cfg = old_mgr.config
    for key in _KEPT_BY_RECONFIGURE:
        if key not in data and hasattr(old_cfg, key):
            data[key] = copy.deepcopy(getattr(old_cfg, key))
    if not data.get('ssh_key'):
        data['ssh_key'] = '' if _remove_key else getattr(old_cfg, 'ssh_key', '') or ''
    if 'fallback_hosts' not in data and _host_key(data.get('host')) == _host_key(old_cfg.host):
        data['fallback_hosts'] = list(getattr(old_cfg, 'fallback_hosts', None) or [])

    # Create new config + manager, test connection
    new_config = PegaProxConfig(data)
    # a re-configure that keeps the cluster where it is asks nothing new; as another kind
    # of cluster the same address is a new target
    _why = _dial_refusal(new_config, cluster_type, old_cfg if cluster_type == old_type else None)
    if _why:
        return jsonify({'error': _why}), 400
    if cluster_type == 'xcpng' and not XENAPI_AVAILABLE:
        return jsonify({'error': 'XenAPI library not installed'}), 400
    new_mgr = build_manager(cluster_id, new_config, cluster_type)
    # MK Jan 2027 (#1136) - the test login runs under the cluster's id, where the nodes' own
    # passwords are still stored and the address book holds what a host of this request
    # reported for its nodes. A move gets none of them, an edit of node_endpoints none of
    # the nodes whose entry it changes; they are dropped under the lock further down
    moved = _moved_by_reconfigure(old_mgr.config, new_config, data, old_type, cluster_type)
    new_mgr.withhold_node_passwords = True if moved else frozenset(_changed_endpoints(
        getattr(old_cfg, 'node_endpoints', None) or {}, getattr(new_config, 'node_endpoints', None) or {}))

    def _not_taken():
        # what it noted came from where the request pointed it, and it does not take over
        if new_mgr.withhold_node_passwords:
            from pegaprox.core import node_creds
            node_creds.forget_cluster(cluster_id)
    if cluster_type == 'xcpng':
        if not new_mgr.connect():
            _not_taken()
            return jsonify({'error': f'Connection failed: {new_mgr.connection_error or "unknown"}'}), 400
    else:
        if not new_mgr.connect_to_proxmox():
            _not_taken()
            return jsonify({'error': f'Connection failed: {new_mgr.connection_error or "unknown"}',
                            'error_code': getattr(new_mgr, 'connection_error_code', None)}), 400

    # MK Dec 2026 - the connection test above takes seconds. A pause, a resume, a delete or
    # another re-configure can land meanwhile, and an add of the same Proxmox VE cluster can
    # publish its entry: the checks below and the swap go together, under the lock an add
    # and a pause take as well, against the manager as it is now
    with _adding:
        now = cluster_managers.get(cluster_id)
        # MK Dec 2026 - and the reverse proxy as it was checked and copied above: an edit that
        # switched it or moved the proxy meanwhile is not undone by a copy from before it
        # (PUT and PATCH make that edit under this lock). Without the switch as before
        if now is not old_mgr or cluster_paused(old_mgr) or _proxy_moved(proxy_before, old_mgr.config):
            _drop_candidate(new_mgr)
            _not_taken()
            if now is None:
                return jsonify({'error': 'Cluster not found'}), 404
            return paused_refusal(now) or (jsonify({
                'error': 'The cluster was changed while the connection was tested - nothing was '
                         're-configured', 'code': 'CLUSTER_CHANGED'}), 409)
        if cluster_type == 'proxmox':
            # pointed at a cluster that is added here under another entry
            refused = _already_added_refusal(new_mgr, exclude=cluster_id)
            if refused:
                _drop_candidate(new_mgr, token=False)
                _not_taken()
                return refused

        # MK Oct 2026 (#1136) - the dialog types the cluster's credential again, never the
        # nodes' own passwords. Where it points the cluster elsewhere those go, as in
        # _config_edit_checks, before the new manager takes the cluster over. Judged again
        # here, against the config as it is now: an edit may have moved it meanwhile
        cleared = []
        # MK Dec 2026 - a switch or a new proxy is stored before it runs, is answered or audited
        # (_store_proxy_edit), and the node passwords it clears come back when it is not
        staged = _Staged() if _proxy_moved(proxy_before, new_config) else None
        # MK Jan 2027 - whatever cluster_type the body names: the rows belong to the cluster
        # id, which a re-configure keeps, and one as a pool left them for the next one
        moved = _moved_by_reconfigure(old_mgr.config, new_config, data, old_type, cluster_type)
        if moved:
            cleared = _drop_node_passwords(cluster_id, data.get('name') or cluster_id, moved, staged)
        elif 'node_endpoints' in data:
            cleared = _drop_moved_node_passwords(
                cluster_id, data.get('name') or cluster_id,
                getattr(old_mgr.config, 'node_endpoints', None) or {},
                getattr(new_config, 'node_endpoints', None) or {}, staged)
        if staged is not None:
            # in place for the write, which takes the running manager's; the old one back
            # (it still runs) when the row is not stored
            def _not_swapped():
                cluster_managers[cluster_id] = old_mgr
                _drop_candidate(new_mgr)
                _not_taken()
            cluster_managers[cluster_id] = new_mgr
            refused = _store_proxy_edit(cluster_id, staged, _not_swapped, 'nothing was re-configured')
            if refused:
                return refused
        # a node password stored from now on was typed for where the cluster is now
        new_mgr.withhold_node_passwords = frozenset()

        # Stop old manager, swap in new one
        try:
            old_mgr.stop()
        except Exception:
            pass

        new_mgr.start()
        cluster_managers[cluster_id] = new_mgr
    save_config()

    log_audit(username, 'cluster.reconfigured', f"Re-configured cluster: {data.get('name')} ({data.get('host')})")
    _audit_proxy(username, cluster_id, new_config, proxy_before)

    result = {'success': True, 'message': 'Cluster re-configured successfully'}
    if getattr(new_mgr, '_token_auto_created', False):
        result['api_token_created'] = True
    if cleared:
        result['node_passwords_cleared'] = cleared
    warnings = _proxy_warnings(new_config)
    if warnings:
        result['warnings'] = warnings
    return jsonify(result)


def _reconfigure_incus(cluster_id, data, username):
    """The Incus part of POST /api/clusters/<id>/reconfigure, after the re-authentication.

    MK Dec 2026 (#542) - name, host and api_port; what the body leaves out stays
    (_KEPT_BY_RECONFIGURE). The certificate stays as well, and so does the pin: a host
    that presents another certificate is refused. With a trust_token the cluster is
    enrolled anew - a new key and certificate, pinned to the certificate the token names,
    so this is also how a cluster whose certificate changed is pinned again - stored
    before the old certificate leaves the trust store. 200 {success, message, re_enrolled,
    old_certificate_removed (with a token), server_fingerprint, client_fingerprint}.
    Without a token it holds the claim of a rotation (409 INCUS_ROTATE_BUSY while one
    runs): the new manager takes the certificate in use, which a rotation would retire."""
    token = data.get('trust_token')
    if isinstance(token, str) and token.strip():
        return _reconfigure_incus_with(cluster_id, data, username)
    from pegaprox.api.incus_cluster_api import ROTATE_CLAIM
    from pegaprox.core import incus_storage
    if not incus_storage.claim(cluster_id, ROTATE_CLAIM):
        return jsonify({'error': 'A rotation of the certificate of this cluster is under way, or the outcome of '
                                 'the last one is not known yet', 'code': 'INCUS_ROTATE_BUSY'}), 409
    try:
        return _reconfigure_incus_with(cluster_id, data, username)
    finally:
        incus_storage.release(cluster_id, ROTATE_CLAIM)


def _reconfigure_incus_with(cluster_id, data, username):
    old_mgr = cluster_managers[cluster_id]
    old_cfg = old_mgr.config
    data.setdefault('name', old_cfg.name)
    _remove_key = data.pop('ssh_key_remove', False) is True
    err = _incus_body_error(data)
    if err:
        return err
    host, port, err = _incus_target(data, old_cfg.host, getattr(old_cfg, 'api_port', None))
    if err:
        return err
    token = data.get('trust_token')
    if token is not None and not isinstance(token, str):
        return jsonify({'error': 'trust_token must be text'}), 400
    token = (token or '').strip()

    kept = {key: copy.deepcopy(getattr(old_cfg, key)) for key in _KEPT_BY_RECONFIGURE if hasattr(old_cfg, key)}
    kept['ssh_key'] = '' if _remove_key else getattr(old_cfg, 'ssh_key', '') or ''
    kept['migration_cooldown'] = balancer_cooldown(getattr(old_cfg, 'migration_cooldown', None))
    same_place = (_host_key(host), port) == (_host_key(old_cfg.host), getattr(old_cfg, 'api_port', None))
    fallback = list(getattr(old_cfg, 'fallback_hosts', None) or []) if same_place else []
    rows = []
    if token:
        try:
            tok = incus_identity.decode_trust_token(token)
        except IncusError as e:
            return _incus_answer(e, secrets_=(token,))
        refused = _incus_added_refusal(tok.fingerprint, exclude=cluster_id)
        if refused:
            return refused
        try:
            result = incus_identity.enrol(host, port, token, cluster_id=cluster_id,
                                          allow_loopback=caller_acts_as_admin())
        except IncusError as e:
            return _incus_answer(e, secrets_=(token, tok.secret))
        ident = _incus_identity_of(result)
    else:
        ident = old_mgr._identity or old_mgr._load_identity()
        if not ident:
            return jsonify({'error': 'No Incus certificate is stored for this cluster: re-configure it '
                                     'with a trust token', 'code': 'INCUS_NO_IDENTITY'}), 400
    try:
        if token:
            fallback, rows = _incus_fallback_hosts(result.token_addresses, host, port, ident['server_fingerprint'])
        new_config = PegaProxConfig(_incus_config(data, host, port, ident['cert_name'], fallback, kept))
        new_mgr = build_manager(cluster_id, new_config, 'incus', identity=ident)
    except Exception as e:
        logging.error(f"[INCUS] {_sl(cluster_id)} could not be re-configured: {type(e).__name__}: "
                      f"{incus_client.scrub(e)[:200]}")
        if token:
            # the new certificate only, the old one is still the cluster's
            _incus_take_back(ident, host, port, cluster_id)
        return jsonify({'error': 'The Incus cluster could not be re-configured - check the server logs'}), 500
    if not new_mgr.connect():
        left = None
        if token:
            left = _incus_drop(new_mgr)
        else:
            new_mgr.disconnect()
        return _naming_left((jsonify({'error': f'Connection failed: {new_mgr.connection_error or "unknown"}',
                                      'code': new_mgr.connection_error_code,
                                      'error_code': new_mgr.connection_error_code}), 400), left)

    # the checks and the swap under the lock an add and a pause take; what is refused is
    # undone after it, a new certificate taken out of the trust store again
    keep_new = False
    with _adding:
        # MK Dec 2026 - read under the lock a rotation stores its pair under (_installed):
        # one read before it can be the pair a rotation retired meanwhile
        old_ident = old_mgr._identity
        refused = None
        now = cluster_managers.get(cluster_id)
        if cluster_id in _incus_deleting:
            refused = (jsonify({'error': 'The cluster is being deleted - nothing was re-configured',
                                'code': 'CLUSTER_CHANGED'}), 409)
        elif now is not old_mgr or cluster_paused(old_mgr):
            refused = (jsonify({'error': 'Cluster not found'}), 404) if now is None else (
                paused_refusal(now) or (jsonify({
                    'error': 'The cluster was changed while the connection was tested - nothing was '
                             're-configured', 'code': 'CLUSTER_CHANGED'}), 409))
        else:
            refused = _incus_added_refusal(ident['server_fingerprint'], exclude=cluster_id)
        if not refused and token:
            try:
                # committed with the row below, or rolled back with it
                _incus_save_identity(cluster_id, ident, commit=False)
            except Exception as e:
                _incus_settle(False)
                logging.error(f"[INCUS] the new certificate of {_sl(cluster_id)} could not be stored: "
                              f"{type(e).__name__}")
                refused = (jsonify({'error': 'The new Incus certificate could not be stored, nothing was '
                                             're-configured - check the server logs'}), 500)
        if not refused:
            # the row of the new settings is written, checked, before the old manager stops:
            # one that is not stored leaves the old manager in place, and its identity
            cluster_managers[cluster_id] = new_mgr
            try:
                save_config(only=cluster_id)
                if not _incus_settle(True):
                    raise RuntimeError('the commit failed')
            except Exception as e:
                logging.error(f"[INCUS] the new settings of {_sl(cluster_id)} could not be stored: "
                              f"{type(e).__name__}")
                cluster_managers[cluster_id] = old_mgr
                # the new identity went with the row's rollback; the old one is stored again only
                # where it did not (the row is still the new one: a row the rollback left may hold
                # a pending pair the write would clear), and the new certificate stays trusted
                # while it is the stored one
                _incus_settle(False)
                if token:
                    if _incus_holds_identity(cluster_id, new_mgr.client_fingerprint):
                        _incus_restore_identity(cluster_id, old_ident)
                    keep_new = _incus_holds_identity(cluster_id, new_mgr.client_fingerprint)
                refused = (jsonify({'error': 'The re-configured Incus cluster could not be stored, nothing '
                                             'was re-configured - check the server logs'}), 500)
        if not refused:
            try:
                old_mgr.stop()
            except Exception:
                pass
            if token:
                # MK Dec 2026 - it connected before the store listed a pending certificate the
                # new identity overtook: its loop settles the list from here on
                new_mgr._unsettle()
            new_mgr.start()
    if refused:
        left = None
        if token and not keep_new:
            left = _incus_drop(new_mgr)
        else:
            new_mgr.disconnect()
        return _naming_left(refused, left)
    out = {'success': True, 'message': 'Cluster re-configured successfully', 're_enrolled': bool(token),
           'server_fingerprint': new_mgr.server_fingerprint, 'client_fingerprint': new_mgr.client_fingerprint}
    if token:
        # the old certificate, with itself, once the new one and the row are stored and in use
        out['old_certificate_removed'] = bool(old_mgr.forget_identity())
        out['addresses'] = rows
    log_audit(username, 'cluster.reconfigured', f"Re-configured Incus cluster: {new_config.name} ({host}:{port})"
              + (f", enrolled anew, certificate {new_mgr.client_fingerprint[:16]}..." if token else ''))
    return jsonify(out)


# the settings a re-configure body may leave out and the cluster keeps (#1322). Not the
# credential (user, pass), nor what re-configure handles on its own: ssh_key, the fallback
# hosts, ha_settings, migration_cooldown, transfer_network, the minted API token. An Incus
# cluster keeps the same ones, its identity stays besides (_reconfigure_incus).
_KEPT_BY_RECONFIGURE = (
    'ssl_verification', 'migration_threshold', 'migration_tolerance', 'check_interval',
    'auto_migrate', 'balance_containers', 'balance_local_disks', 'proxlb_tags_enabled',
    'proxlb_pins_auto_migrate', 'proxlb_pins_strict', 'dry_run', 'enabled', 'ha_enabled',
    'ssh_user', 'ssh_port', 'ssh_disabled', 'api_port', 'excluded_nodes', 'smbios_autoconfig',
    'vnc_tunnel', 'latitude', 'longitude', 'location_label', 'node_ui_suffix',
    'predictive_balancing', 'predictive_threshold', 'balance_cpu_weight', 'balance_mem_weight',
    'balance_io_weight', 'cpu_baseline', 'backup_sla_max_age_hours', 'node_endpoints',
    'via_proxy',
)


def _listeners(cfg):
    """(address, port) of every listener the cluster's credential already goes to: its host
    and fallback hosts on its SSH and API ports, each node endpoint's host on that node's."""
    ssh, api = int(getattr(cfg, 'ssh_port', 22) or 22), int(getattr(cfg, 'api_port', 8006) or 8006)
    hosts = [cfg.host] + list(getattr(cfg, 'fallback_hosts', None) or [])
    pairs = {(_host_key(h), p) for h in hosts if h for p in (ssh, api)}
    for e in (getattr(cfg, 'node_endpoints', None) or {}).values():
        if e.get('host'):
            pairs.add((_host_key(e['host']), e.get('ssh_port') or ssh))
            pairs.add((_host_key(e['host']), e.get('api_port') or api))
    return pairs


def _endpoints_moved(old_cfg, new, ssh, api):
    """Whether a replacement node_endpoints map moves where a credential is offered: an
    entry that changed and names an (address, port) the cluster does not use yet, or a
    changed port on a node at its own address (another listener there, a removed
    override included). Taking a host away is no move, the node goes back to its own
    address. `ssh` and `api` are the cluster's ports after the change."""
    known = _listeners(old_cfg)
    current = getattr(old_cfg, 'node_endpoints', None) or {}
    for node in set(current) | set(new):
        old_e, new_e = current.get(node) or {}, new.get(node) or {}
        if new_e == old_e:
            continue
        if new_e.get('host'):
            host = _host_key(new_e['host'])
            if not {(host, new_e.get('ssh_port') or ssh), (host, new_e.get('api_port') or api)} <= known:
                return True
        elif any(new_e.get(k) != old_e.get(k) for k in ('ssh_port', 'api_port')):
            return True
    return False


def _moved_by_reconfigure(old, new, data, old_type='proxmox', new_type='proxmox'):
    """What of host, fallback_hosts, ssh_port and ssl_verification a re-configure moves,
    by the rule of _config_edit_checks: an address not among the old ones, another SSH
    port, verification switched off. The dialog sends no SSH port; the cluster keeps its
    own then (#1322), no move. MK Jan 2027 - another cluster_type is one as well: what a
    node's own password was typed for is no node of the other platform."""
    known = {_host_key(old.host)} | {_host_key(h) for h in (getattr(old, 'fallback_hosts', None) or [])}
    moved = []
    if _host_key(new.host) not in known:
        moved.append('host')
    fallback = getattr(new, 'fallback_hosts', None) or []
    if isinstance(fallback, (list, tuple)) and any(_host_key(h) not in known for h in fallback):
        moved.append('fallback_hosts')

    def port(cfg):
        try:
            return int(getattr(cfg, 'ssh_port', 22) or 22)
        except (TypeError, ValueError):
            return 22
    if data.get('ssh_port') not in (None, '') and port(new) != port(old):
        moved.append('ssh_port')
    if getattr(old, 'ssl_verification', False) and not getattr(new, 'ssl_verification', False):
        moved.append('ssl_verification')
    # a map the body leaves out is the old one (_KEPT_BY_RECONFIGURE), no move
    if 'node_endpoints' in data and _endpoints_moved(old, getattr(new, 'node_endpoints', None) or {},
                                                     port(new), int(getattr(new, 'api_port', 8006) or 8006)):
        moved.append('node_endpoints')
    if old_type != new_type:
        moved.append('cluster_type')
    return moved


def _changed_endpoints(old_eps, new_eps):
    """The nodes whose node_endpoints entry differs between two maps."""
    return {n for n in set(old_eps) | set(new_eps) if (old_eps.get(n) or {}) != (new_eps.get(n) or {})}


# --- pause and resume -------------------------------------------------------------------------
#
# MK Dec 2026 - a cluster in maintenance can be paused: PegaProx keeps its configuration and
# makes no call to it until it is resumed. Its manager stays in cluster_managers, held
# (core/manager.hold_paused): not connected and never connecting, so every loop that leaves
# out a cluster that is not connected leaves this one out too. A resume builds the manager
# the way a start of PegaProx does (app._start_managers).

PAUSE_NOTE_MAX = 500


def _pause_target(cluster_id):
    """(manager, None) for a cluster this caller may pause or resume, else (None, error)."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return None, err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return None, _cerr
    mgr = cluster_managers.get(cluster_id)
    if mgr is None:
        return None, (jsonify({'error': 'Cluster not found'}), 404)
    # an ESXi host XHM lists among the clusters is a server of its own, no cluster
    if getattr(mgr, 'cluster_type', 'proxmox') not in ('proxmox', 'xcpng', 'incus'):
        return None, (jsonify({'error': 'Only a Proxmox VE cluster, an XCP-ng pool or an Incus cluster '
                                        'can be paused', 'code': 'NOT_PAUSABLE'}), 400)
    return mgr, None


def _pause_note(data):
    """(note, None) from the body of a pause, or (None, error)."""
    note = data.get('note')
    if note is None:
        return '', None
    if not isinstance(note, str):
        return None, (jsonify({'error': 'note must be a string'}), 400)
    note = note.strip()
    if len(note) > PAUSE_NOTE_MAX:
        return None, (jsonify({'error': f'note may be {PAUSE_NOTE_MAX} characters at most'}), 400)
    if any(ord(c) < 32 and c not in '\n\t' for c in note) or '\x7f' in note:
        return None, (jsonify({'error': 'note must not contain control characters'}), 400)
    # MK Dec 2026 - a lone surrogate (JSON lets one through as \ud800) is no text the
    # database stores: refused here, before the cluster is held for a pause never saved
    try:
        note.encode('utf-8')
    except UnicodeEncodeError:
        return None, (jsonify({'error': 'note must be valid text'}), 400)
    return note, None


@bp.route('/api/clusters/<cluster_id>/pause', methods=['POST'])
@require_auth(perms=['cluster.config'])
def pause_cluster(cluster_id):
    """Pause a cluster

    Its configuration stays, and PegaProx makes no call to it - no polling, metrics,
    balancing, HA monitor, scheduled jobs or alerts - until it is resumed. Nothing is
    switched off on the cluster itself. Body: {"note": "..."}, optional, 500 characters
    at most. Who paused it, when and the note are kept with the cluster."""
    mgr, err = _pause_target(cluster_id)
    if err:
        return err
    data = request.get_json(silent=True)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        return jsonify({'error': 'The request body must be a JSON object'}), 400
    note, err = _pause_note(data)
    if err:
        return err

    user = request.session['user']
    # MK Dec 2026 - under the lock a re-configure and a resume swap the manager with, and on
    # the manager as it is now: one that was swapped meanwhile is the one to hold
    with _adding:
        mgr = cluster_managers.get(cluster_id)
        if mgr is None:
            return jsonify({'error': 'Cluster not found'}), 404
        if cluster_paused(mgr):
            return jsonify({'error': 'The cluster is paused already', 'code': 'CLUSTER_PAUSED',
                            'paused': True}), 409
        cfg = mgr.config
        before = (cfg.paused, cfg.paused_by, cfg.paused_at, cfg.paused_note)
        # first the flag: a call under way when this lands finds it and does not go out
        cfg.paused = True
        cfg.paused_by = user
        cfg.paused_at = datetime.now(timezone.utc).isoformat(timespec='seconds')
        cfg.paused_note = note
        # its own row, checked: a pause the next start does not know of is none
        try:
            save_cluster_row(cluster_id)
        except Exception as e:
            cfg.paused, cfg.paused_by, cfg.paused_at, cfg.paused_note = before
            logging.error(f"Could not store the pause of cluster {_sl(cluster_id)}: {e}")
            return jsonify({'error': 'The pause could not be stored, so the cluster was not paused '
                                     '- check the server logs'}), 500
        hold_paused(mgr)

    log_audit(user, 'cluster.paused', f"Paused cluster {cfg.name}" + (f": {note}" if note else ''),
              cluster=cfg.name)
    return jsonify({'success': True, 'paused': True, 'paused_by': user,
                    'paused_at': cfg.paused_at, 'paused_note': note})


@bp.route('/api/clusters/<cluster_id>/resume', methods=['POST'])
@require_auth(perms=['cluster.config'])
def resume_cluster(cluster_id):
    """Resume a paused cluster

    Its manager is built from the stored configuration and started, as on a start of
    PegaProx: polling, balancing, the HA monitor, scheduled jobs and alerts come back.
    Jobs that came due while it was paused are not run late."""
    mgr, err = _pause_target(cluster_id)
    if err:
        return err

    user = request.session['user']
    # MK Dec 2026 - the swap under the lock of a pause and a re-configure, on the manager as
    # it is now; and the row is checked: a resume the next start does not know of holds the
    # cluster again there, so one that cannot be stored puts the held manager back
    with _adding:
        mgr = cluster_managers.get(cluster_id)
        if mgr is None:
            return jsonify({'error': 'Cluster not found'}), 404
        if not cluster_paused(mgr):
            return jsonify({'error': 'The cluster is not paused', 'code': 'CLUSTER_NOT_PAUSED'}), 409
        cfg = mgr.config
        # the held manager keeps its paused config: whatever still holds that object makes no
        # call with it. The new one is built from the row as it is stored, less the pause
        try:
            row = get_db().get_all_clusters().get(cluster_id)
            if row is None:
                raise LookupError('the row of the cluster cannot be read')
            row.update(paused=False, paused_by='', paused_at='', paused_note='')
            from pegaprox.app import _start_managers
            _start_managers({cluster_id: row}, only=())
            if cluster_managers.get(cluster_id) is mgr:
                raise RuntimeError('no new manager was built')
        except Exception as e:
            # it stays paused, as it was
            logging.error(f"Could not resume cluster {_sl(cluster_id)}: {e}")
            return jsonify({'error': safe_error(e, 'The cluster could not be resumed')}), 500
        try:
            save_cluster_row(cluster_id)
        except Exception as e:
            new = cluster_managers.get(cluster_id)
            cluster_managers[cluster_id] = mgr
            if new is not None and new is not mgr:
                try:
                    new.stop()
                except Exception:
                    logging.exception(f"stopping the manager of an unstored resume of {_sl(cluster_id)}")
            logging.error(f"Could not store the resume of cluster {_sl(cluster_id)}: {e}")
            return jsonify({'error': 'The resume could not be stored, so the cluster stays paused '
                                     '- check the server logs'}), 500

    log_audit(user, 'cluster.resumed', f"Resumed cluster {cfg.name}, paused by {cfg.paused_by or '-'} "
              f"since {cfg.paused_at or '-'}", cluster=cfg.name)
    return jsonify({'success': True, 'paused': False})


@bp.route('/api/clusters/<cluster_id>/nodes', methods=['GET'])
@require_auth(perms=['node.view'])
def get_cluster_nodes(cluster_id):
    """Get list of nodes in a cluster
    
    NS: Made more resilient - returns cached/last known nodes if connection fails
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]

    # MK Nov 2026 - a confined caller gets the nodes their own guests run on, on every
    # answer below (the cache keeps the whole list)
    try:
        mine = caller_guest_nodes(cluster_id)
    except Exception as e:
        logging.error(f"[NODES] cannot read the caller's guests on {cluster_id}: {e}")
        return jsonify({'error': 'Cannot read your guests on this cluster - check the server logs',
                        'nodes': []}), 503

    def _theirs(rows):
        if mine is None:
            return rows
        return [n for n in rows or [] if isinstance(n, dict) and n.get('node') in mine]

    # MK: XCP-ng clusters use their own get_nodes()
    if getattr(manager, 'cluster_type', 'proxmox') == 'xcpng':
        try:
            nodes = manager.get_nodes()
            return jsonify(_theirs(nodes))
        except Exception as e:
            logging.debug(f"XCP-ng get_nodes failed for {cluster_id}: {e}")
            return jsonify({'error': 'Connection temporarily unavailable', 'nodes': [], 'offline': True}), 503

    # MK Dec 2026 - an Incus cluster answers its members from the manager's cache (#542)
    if getattr(manager, 'cluster_type', 'proxmox') == 'incus':
        if not manager.is_connected:
            return jsonify({'error': 'Connection temporarily unavailable', 'nodes': [], 'offline': True}), 503
        return jsonify(_theirs(manager.get_nodes()))

    # Try to get live data
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/nodes"
        r = manager._create_session().get(url, timeout=10)

        if r.status_code == 200:
            nodes = r.json().get('data', [])
            # MK May 2026 (#415 KowMangler): the cross-cluster-migration target-
            # node dropdown wants per-node "CPU: X% RAM: Y%" strings, but raw
            # /api2/json/nodes returns `cpu` as a 0..1 fraction and `mem`/`maxmem`
            # as bytes. Frontend was reading `.cpu_percent`/`.mem_percent` which
            # didn't exist → empty text. Cheaper to compute it here once than
            # to teach every consumer the conversion.
            for n in nodes:
                if not isinstance(n, dict):
                    continue
                cpu = n.get('cpu')
                if isinstance(cpu, (int, float)):
                    n['cpu_percent'] = round(cpu * 100, 2)
                mem = n.get('mem')
                maxmem = n.get('maxmem')
                if isinstance(mem, (int, float)) and isinstance(maxmem, (int, float)) and maxmem > 0:
                    n['mem_percent'] = round((mem / maxmem) * 100, 2)
            # Cache the nodes data
            manager._cached_nodes = nodes
            return jsonify(_theirs(nodes))
    except Exception as e:
        logging.debug(f"Failed to get nodes for {cluster_id}: {e}")

    # If live data failed, return cached data with offline status
    if hasattr(manager, '_cached_nodes') and manager._cached_nodes:
        cached = manager._cached_nodes
        # Mark all as potentially stale
        for node in cached:
            if 'connection_status' not in node:
                node['connection_status'] = 'stale'
        return jsonify(_theirs(cached))

    # If HA is tracking nodes, return those
    if manager.ha_node_status:
        nodes = []
        for name, data in manager.ha_node_status.items():
            nodes.append({
                'node': name,
                'status': data.get('status', 'unknown'),
                'connection_status': 'from_ha_cache'
            })
        return jsonify(_theirs(nodes))
    
    # Last resort - return empty but with error info
    return jsonify({
        'error': 'Connection temporarily unavailable',
        'nodes': [],
        'offline': not manager.is_connected
    }), 503


@bp.route('/api/clusters/<cluster_id>/ssh/repin-host-keys', methods=['POST'])
@require_auth(perms=['cluster.config'])
def repin_cluster_host_keys(cluster_id):
    """Drop the pinned SSH host keys for this cluster's hosts so the next connection
    re-learns them via TOFU.

    #717: after CIS hardening or a reinstall a node regenerates its SSH host key; the
    pinned key then trips reject-on-change and every SSH feature fails - and it reads
    like an auth error, not a host-key one. Deleting + re-adding the cluster already
    clears the pins on the way out; this exposes that same cleanup on its own so an
    operator doesn't have to tear the cluster down to recover. The next SSH connect
    pins the new key.

    On an Incus cluster the hosts are the addresses PegaProx dials its members at over
    SSH, each on its own SSH port, read from one list of the members (an error while that
    was not read, and nothing is dropped: never a part of them), and the cluster's host;
    `skipped` names the members PegaProx does not dial. Another Incus cluster whose members
    were not read counts as one that dials every one of these hosts.

    A host another cluster dials as well keeps its pin unless the caller could re-pin that
    cluster too (one of its clusters, no pool or VM grant confining it there). A host
    PegaProx dials as a backup server, an ESXi server or a QNetd host always keeps it; the
    QNetd hosts not read is a 500 and nothing is dropped. `kept` counts both.
    """
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    mgr = cluster_managers[cluster_id]
    # MK Dec 2026 - phase 4b: Incus members are dialled at member_node_ip, not at a node IP
    if getattr(mgr, 'cluster_type', None) == 'incus':
        return _repin_incus(cluster_id, mgr)
    try:
        from pegaprox.utils.ssh_security import remove_host_keys
        from pegaprox.utils.ssh import _node_ip_cache
        # same host set the delete path cleans: configured host + resolved node IPs
        hosts = set()
        v = getattr(mgr, 'host', None) or getattr(mgr.config, 'host', None)
        if v:
            hosts.add(v)
        for (cid, _node), val in list(_node_ip_cache.items()):
            if cid == cluster_id and val and val[0]:
                hosts.add(val[0])
        try:
            for n in (mgr.get_nodes() or []):
                ip = (n or {}).get('ip') or (n or {}).get('host')
                if ip:
                    hosts.add(ip)
        except Exception:
            pass
        # the addresses node_endpoints gives nodes, pinned per port
        own_eps, ep_ports = _endpoint_pins(mgr)
        hosts |= own_eps
        # A host another cluster also reaches keeps its pin unless the caller may act on
        # every cluster that reaches it: dropping it re-learns the key for that cluster too.
        kept = _repin_kept(hosts, _hosts_others_dial(cluster_id, hosts), _other_ssh_hosts())
        hosts -= kept
        # MK Dec 2026 - a pin file that could not be rewritten is a 500, not "0 dropped"; a line
        # naming another host beside one of these keeps that name
        removed = remove_host_keys(hosts, ports=[getattr(mgr.config, 'ssh_port', 22) or 22, *ep_ports],
                                   strict=True, tokens_only=True)
        logging.info(f"[SSH] host-key re-pin for cluster {cluster_id}: dropped {removed} pin(s) "
                     f"across {len(hosts)} host(s) — next connect re-learns")
        log_audit(request.session['user'], 'cluster.ssh_host_keys_repinned',
                  f"Re-pinned SSH host keys of {mgr.config.name}: {removed} pin(s) dropped"
                  + (f", {len(kept)} shared host(s) kept" if kept else ''),
                  cluster=mgr.config.name)
        return jsonify({'success': True, 'removed': removed, 'hosts': len(hosts), 'kept': len(kept)})
    except Exception as e:
        logging.exception(f"host-key re-pin failed for {cluster_id}")
        return jsonify({'error': safe_error(e, 'Re-pin failed')}), 500


def _other_ssh_hosts():
    """The hosts PegaProx dials over SSH as something other than a cluster - its backup
    servers, its ESXi servers and its QNetd hosts - as _host_key. A re-pin or delete of a
    cluster keeps their pins whatever its nodes or members say they are at: one dropped would
    re-learn that server's key at its next connect. Raises when the QNetd hosts could not be
    read: then no pin is dropped."""
    hosts = set()
    for m in list(pbs_managers.values()) + list(vmware_managers.values()):
        h = getattr(m, 'host', None)
        if isinstance(h, str) and h.strip():
            hosts.add(_host_key(h))
    for row in get_db().list_qnetd_hosts():
        for key in ('ssh_host', 'address'):
            if isinstance(row.get(key), str) and row[key].strip():
                hosts.add(_host_key(row[key]))
    return hosts


def _hosts_others_dial(cluster_id, hosts):
    """{_host_key: the ids of the other clusters that dial that host over SSH}, from what
    PegaProx holds of them, no call to a cluster: the host of each, the addresses its
    node_endpoints give, those _node_ip_cache resolved for its nodes, and for an Incus cluster
    the addresses of one read of its members (cached). An Incus cluster whose members are not
    read, or that is not connected, counts as one that dials every host of `hosts`. The re-pin
    of either cluster type and the delete of a cluster keep what this names."""
    from pegaprox.utils.ssh import _node_ip_cache
    shared = {}
    for cid, other in list(cluster_managers.items()):
        if cid == cluster_id:
            continue
        if getattr(other, 'cluster_type', None) == 'incus':
            # MK Dec 2026 - one read of its members: unread is no "it dials none of ours"
            try:
                read = other.get_node_status() if getattr(other, 'is_connected', False) else None
            except Exception:
                read = None
            if not read or getattr(read, 'unavailable', False):
                theirs = set(hosts) | {h for h, _p in _incus_ssh_hosts(other, [])[0]}
            else:
                theirs = {h for h, _p in _incus_ssh_hosts(other, list(read))[0]}
        else:
            v = getattr(other, 'host', None) or getattr(getattr(other, 'config', None), 'host', None)
            theirs = ({v} if isinstance(v, str) and v else set()) | _endpoint_pins(other)[0]
        for h in theirs:
            shared.setdefault(_host_key(h), set()).add(cid)
    for (cid, _node), val in list(_node_ip_cache.items()):
        if cid != cluster_id and val and val[0]:
            shared.setdefault(_host_key(val[0]), set()).add(cid)
    return shared


def _repin_kept(hosts, shared, others):
    """The hosts of a re-pin that keep their pin: one in `others` (_other_ssh_hosts), and one
    another cluster dials too (shared: _hosts_others_dial) unless the caller could re-pin
    each of them itself - a cluster it reaches without a pool or VM grant confining it there,
    what require_unconfined asks of a re-pin of that one."""
    from pegaprox.api.helpers import acting_user, caller_is_scoped
    from pegaprox.utils.rbac import get_user_clusters
    mine = get_user_clusters(acting_user(), include_pools=False)
    user = build_authz_user(request.session.get('user', ''), request.session)
    whole = {}

    def reaches(cid):
        if cid not in whole:
            try:
                whole[cid] = (mine is None or cid in mine) and not caller_is_scoped(user, cid)
            except Exception:
                whole[cid] = False
        return whole[cid]
    return {h for h in hosts if _host_key(h) in others
            or not all(reaches(c) for c in shared.get(_host_key(h), ()))}


def _incus_ssh_hosts(mgr, names=None):
    """((host, SSH port) pairs, the members PegaProx does not dial) of an Incus cluster:
    the address and port incus_ssh._ssh_open dials each member of `names` at
    (member_node_ip, node_ssh_port; every member the manager holds without `names`), and
    the cluster's own host on the cluster's port."""
    from pegaprox.core.incus_client import parse_address
    from pegaprox.utils.ssh import node_ssh_port
    if names is None:
        names = [m.get('name') for m in (getattr(mgr, '_cache', None) or {}).get('members') or ()]
    pairs, skipped = set(), []
    for name in sorted(n for n in names if isinstance(n, str)):
        host = mgr.member_node_ip(name)
        if not host:
            skipped.append(name)
            continue
        pairs.add((host, node_ssh_port(mgr.config, name, host)))
    own = parse_address(getattr(mgr.config, 'host', '') or '')
    if own is not None:
        pairs.add((own[0], node_ssh_port(mgr.config)))
    return pairs, skipped


def _repin_incus(cluster_id, mgr):
    """repin_cluster_host_keys for an Incus cluster. The members are those of one read of
    get_node_status(): unread is its error and nothing is dropped, an offline cluster a 503.
    Only the pin of each (host, port) a member is dialled at goes (ssh_security
    remove_host_key_pairs), never one of that host on another port. A host another cluster
    dials too keeps its pin under the rule of the Proxmox VE arm, hosts compared without
    the brackets of IPv6; an Incus cluster whose members are not read (or that is not
    connected) may dial any of them, so each counts as shared with it. A host of a backup
    server, an ESXi server or a QNetd host keeps its pin (_other_ssh_hosts). A pin file that
    could not be rewritten is a 500, never a removal."""
    from pegaprox.utils.ssh_security import remove_host_key_pairs
    if not getattr(mgr, 'is_connected', False):
        return jsonify({'error': 'Cluster not connected', 'offline': True}), 503
    members = mgr.get_node_status()
    bad = unread_failure(members, 'the members of this cluster')
    if bad:
        return bad
    try:
        pairs, skipped = _incus_ssh_hosts(mgr, list(members))
        hosts = {_host_key(h) for h, _p in pairs}
        shared = _hosts_others_dial(cluster_id, hosts)
        # MK Dec 2026 - the members are where Incus says they are: a host it names that another
        # part of PegaProx dials keeps its pin, as does one of a cluster the caller may not re-pin
        kept = _repin_kept(hosts, shared, _other_ssh_hosts())
        pairs = {(h, p) for h, p in pairs if _host_key(h) not in kept}
        hosts -= kept
        removed = remove_host_key_pairs(pairs)
        logging.info(f"[SSH] host-key re-pin for Incus cluster {cluster_id}: dropped {removed} pin(s) "
                     f"across {len(hosts)} host(s) - next connect re-learns")
        log_audit(request.session['user'], 'cluster.ssh_host_keys_repinned',
                  f"Re-pinned SSH host keys of {mgr.config.name}: {removed} pin(s) dropped"
                  + (f", {len(kept)} shared host(s) kept" if kept else '')
                  + (f", {len(skipped)} member(s) PegaProx does not dial" if skipped else ''),
                  cluster=mgr.config.name)
        return jsonify({'success': True, 'removed': removed, 'hosts': len(hosts), 'kept': len(kept),
                        'skipped': skipped})
    except Exception as e:
        logging.exception(f"host-key re-pin failed for {cluster_id}")
        return jsonify({'error': safe_error(e, 'Re-pin failed')}), 500


@bp.route('/api/clusters/<cluster_id>/connection-check', methods=['POST'])
@require_auth(perms=['cluster.config'])
def check_cluster_connection(cluster_id):
    """Read-only connection check of one Proxmox VE cluster, on demand (core/conncheck.py).

    MK Oct 2026 - API addresses with timing and certificate, the credential and the
    privileges it carries, versions, clocks, quorum and SSH per node. POST because it
    logs in to the nodes over SSH (once each, only where a credential applies), which
    an admin should ask for; {"ssh": false} leaves that part out. A standby forwards it
    to the active or refuses it like any other write (app.py), so the check always
    runs where the clusters are acted on.
    """
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    mgr = cluster_managers[cluster_id]
    if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
        return jsonify({'error': 'The connection check covers Proxmox VE clusters only',
                        'code': 'PVE_ONLY'}), 400
    # it dials the nodes with sessions of its own
    _perr = paused_refusal(mgr)
    if _perr:
        return _perr
    data = request.get_json(silent=True)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        return jsonify({'error': 'The request body must be a JSON object'}), 400
    with_ssh = data.get('ssh', True) is not False
    from pegaprox.core import conncheck
    try:
        report = conncheck.run_check(mgr, include_ssh=with_ssh)
    except Exception as e:
        logging.exception(f"connection check failed for {_sl(cluster_id)}")
        return jsonify({'error': safe_error(e, 'The connection check failed')}), 500
    report['cluster_id'] = cluster_id
    report['ssh_checked'] = with_ssh
    # the capability matrix answers from these privileges until the next check
    from pegaprox.core import pve_access
    pve_access.remember_report(cluster_id, mgr, report)
    if with_ssh:
        # what each node said goes to its row under Node credentials (#1136)
        from pegaprox.core import node_creds
        try:
            node_creds.record(cluster_id, report.get('items') or [], [])
        except Exception as e:
            logging.warning(f"[NodeCreds] could not keep the SSH results of {_sl(cluster_id)}: {e}")
        report['refused'] = node_creds.refused(report.get('items') or [])
    s = report['summary']
    log_audit(request.session['user'], 'cluster.connection_check',
              f"Connection check of {mgr.config.name}: {s['ok']} ok, {s['warn']} warnings, "
              f"{s['fail']} failed" + ('' if with_ssh else ' (without SSH)'),
              cluster=mgr.config.name)
    return jsonify(report)


@bp.route('/api/clusters/<cluster_id>/capabilities', methods=['GET'])
@require_auth(perms=['cluster.config'])
def get_cluster_capabilities(cluster_id):
    """Which features of PegaProx work with this cluster's connection, and what each one
    that does not still needs (core/pve_access.py).

    MK Oct 2026 - from the privileges the last connection check read, whether SSH is off,
    the kind of login and whether a key or a password is stored. Asking sends nothing to
    the cluster; ?refresh=1 reads /access/permissions once, the read of the check. Nothing
    is changed and nothing goes to a node. Like the check itself: the login and SSH setup
    of the whole cluster are no business of a caller confined to part of it.
    """
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    mgr = cluster_managers[cluster_id]
    if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
        return jsonify({'error': 'The capability list covers Proxmox VE clusters only',
                        'code': 'PVE_ONLY'}), 400
    refresh = request.args.get('refresh', '')
    if refresh not in ('', '0', '1'):
        return jsonify({'error': 'refresh must be 0 or 1'}), 400
    from pegaprox.core import pve_access
    try:
        item, source = pve_access.privileges(cluster_id, mgr, refresh=refresh == '1')
        out = pve_access.capabilities(cluster_id, mgr, item, source)
    except Exception as e:
        logging.exception(f"capability list failed for {_sl(cluster_id)}")
        return jsonify({'error': safe_error(e, 'The capability list failed')}), 500
    out.update(cluster_id=cluster_id, connected=bool(mgr.is_connected))
    return jsonify(out)


@bp.route('/api/pve-role-recipe', methods=['GET'])
@require_auth()
def get_pve_role_recipe():
    """The pveum commands for a least-privilege PegaProx role, a dedicated account and an
    API token with privilege separation (core/pve_access.recipe).

    MK Oct 2026 - ?features=a,b picks the optional features (all of them without the
    parameter, none for an empty value), ?pve=8|9 the release (the guest agent read has
    another name in each), ?user=, ?token= and ?role= the names. Built from the privilege
    table of the connection check, no cluster is asked. For whoever adds or sets up a
    cluster: cluster.add or cluster.config.
    """
    user = build_authz_user(request.session.get('user', ''), request.session)
    if not (has_permission(user, 'cluster.add') or has_permission(user, 'cluster.config')):
        return jsonify({'error': 'Permission denied: cluster.add or cluster.config'}), 403
    from pegaprox.core import pve_access
    args = request.args
    try:
        features = pve_access.parse_features(args.get('features'))
        pve = args.get('pve', '9')
        if pve not in ('8', '9'):
            raise ValueError('pve must be 8 or 9')
        out = pve_access.recipe(features, pve=int(pve), user=args.get('user', 'pegaprox@pve'),
                                token=args.get('token', 'pegaprox'), role=args.get('role', 'PegaProx'))
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    return jsonify(out)


_XFER_NODE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.\-]{0,62}$')
_XFER_CHECK_STATUS = {'NO_NETWORK': 409, 'NOT_MEMBER': 400, 'SSH_DISABLED': 409,
                      'SSH_NO_CREDENTIALS': 409, 'NODE_BACKOFF': 409, 'SSH_FAILED': 502}


def _pve_cluster_or_error(cluster_id):
    """(manager, None) for a Proxmox VE cluster the caller may act on as a whole, else
    (None, response)."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return None, err
    if cluster_id not in cluster_managers:
        return None, (jsonify({'error': 'Cluster not found'}), 404)
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return None, _cerr
    mgr = cluster_managers[cluster_id]
    if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
        return None, (jsonify({'error': 'The transfer network applies to Proxmox VE clusters only',
                               'code': 'PVE_ONLY'}), 400)
    return mgr, None


@bp.route('/api/clusters/<cluster_id>/transfer-network', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_transfer_network(cluster_id):
    """The transfer network of a Proxmox VE cluster and each node's address in it.

    MK Oct 2026 - remote migrations PegaProx starts into this cluster dial the target node
    at that address instead of the management host (core/transfer_net.py). Answers from
    the cache of the nodes' network configs; nodes it lacks are read in the background and
    come back with state 'pending' until then. ?network=<cidr> shows another network
    before it is saved. migration_network is the datacenter option PVE uses for
    migrations inside the cluster, for reference: it is edited there, not here.
    """
    mgr, err = _pve_cluster_or_error(cluster_id)
    if err:
        return err
    from pegaprox.core import transfer_net
    override = request.args.get('network')
    if override is not None:
        cidr, nerr = transfer_net.normalize(override)
        if nerr:
            return jsonify({'error': nerr.replace('transfer_network', 'network')}), 400
        override = cidr
    view = transfer_net.cluster_view(mgr, override)
    view['cluster_id'] = cluster_id
    view['saved'] = getattr(mgr.config, 'transfer_network', '') or ''
    return jsonify(view)


@bp.route('/api/clusters/<cluster_id>/transfer-network/check', methods=['POST'])
@require_auth(perms=['cluster.config'])
def check_transfer_network(cluster_id):
    """From one node of a source cluster, whether the transfer addresses of this cluster's
    nodes answer on port 8006 - the path the disk data of a remote migration takes.

    MK Oct 2026 - body {"source_cluster": id, "source_node": name}. Logs in to that node
    over SSH once, through the same path as the other node checks, and opens one TCP
    connection per address from there; nothing is changed. Both clusters must be ones the
    caller may act on as a whole. A standby forwards it to the active or refuses it like
    any other write (app.py).
    """
    mgr, err = _pve_cluster_or_error(cluster_id)
    if err:
        return err
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'The request body must be a JSON object'}), 400
    src_id, node = data.get('source_cluster'), data.get('source_node')
    if not isinstance(src_id, str) or not src_id or len(src_id) > 64:
        return jsonify({'error': 'source_cluster must be the id of a cluster'}), 400
    if not isinstance(node, str) or not _XFER_NODE_RE.match(node):
        return jsonify({'error': 'source_node must be a node name'}), 400
    src, err = _pve_cluster_or_error(src_id)
    if err:
        return err
    from pegaprox.core import transfer_net
    try:
        report, fail = transfer_net.check_from(src, node, mgr)
    except Exception as e:
        logging.exception(f"transfer network check failed for {_sl(cluster_id)}")
        return jsonify({'error': safe_error(e, 'The check failed')}), 500
    user = request.session['user']
    if fail:
        code, detail = fail
        log_audit(user, 'cluster.transfer_network_check',
                  f"Transfer network check of {mgr.config.name} from {_sl(node)} could not run: {code}",
                  cluster=mgr.config.name)
        return jsonify({'error': detail, 'code': code}), _XFER_CHECK_STATUS.get(code, 400)
    rows = report['nodes']
    log_audit(user, 'cluster.transfer_network_check',
              f"Transfer network check of {mgr.config.name} ({report['network']}) from "
              f"{src.config.name}/{_sl(node)}: {sum(1 for r in rows if r['status'] == 'ok')} answer, "
              f"{sum(1 for r in rows if r['status'] == 'fail')} do not, "
              f"{sum(1 for r in rows if r['status'] in ('none', 'unreadable'))} without an address",
              cluster=mgr.config.name)
    report.update(cluster_id=cluster_id, source_cluster=src_id)
    return jsonify(report)


# --- per-node root passwords (#1136) -----------------------------------------------------
# MK Oct 2026 - a node with a root password of its own gets that one instead of the
# cluster's (core/node_creds.py). Seen and set like the cluster's own credentials: by
# whoever may re-configure the cluster, never by a confined admin or a caller who reaches
# the cluster through a pool. The value goes in and never comes back out.

def _node_creds_cluster(cluster_id):
    """(manager, None) for a cluster whose node logins the caller may see and set, else
    (None, the response)."""
    if cluster_id not in cluster_managers:
        return None, (jsonify({'error': 'Cluster not found'}), 404)
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return None, err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return None, _cerr
    mgr = cluster_managers[cluster_id]
    if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
        return None, (jsonify({'error': 'Node credentials are for Proxmox VE clusters',
                               'code': 'PVE_ONLY'}), 400)
    return mgr, None


def _cluster_members(mgr):
    """{node: /nodes entry} as the cluster lists itself, {} when it does not answer."""
    try:
        members = mgr.nodes
        return dict(members) if isinstance(members, dict) else {}
    except Exception:
        return {}


def _node_check_view(row):
    if not row or not row.get('checked_at'):
        return None
    return {'code': row.get('check_status') or '', 'detail': row.get('check_detail') or '',
            'credential': row.get('check_credential') or '', 'checked_at': row.get('checked_at')}


@bp.route('/api/clusters/<cluster_id>/node-credentials', methods=['GET'])
@require_auth(perms=['cluster.config'])
def get_node_credentials(cluster_id):
    """Every node of the cluster with whether it has a password of its own, who set it
    when, and what its last login check said. Never the value."""
    mgr, err = _node_creds_cluster(cluster_id)
    if err:
        return err
    from pegaprox.core import node_creds
    from pegaprox.utils.ssh import ssh_password_for, node_login
    rows = {r['node']: r for r in node_creds.state(cluster_id)}
    members = _cluster_members(mgr)
    nodes = []
    for name in sorted(set(members) | set(rows)):
        row = rows.get(name) or {}
        info = members.get(name) or {}
        nodes.append({
            'node': name,
            'member': (name in members) if members else None,
            'online': (info.get('status') == 'online') if info else None,
            'has_password': bool(row.get('has_password')),
            'updated_at': row.get('updated_at') if row.get('has_password') else None,
            'updated_by': (row.get('updated_by') or None) if row.get('has_password') else None,
            # where the manager last placed it, the one address its password goes to
            'address': (row.get('address') or None) if row.get('has_password') else None,
            'last_check': _node_check_view(row),
        })
    cfg = mgr.config
    user = getattr(cfg, 'user', '') or ''
    return jsonify({
        'cluster_id': cluster_id,
        'nodes': nodes,
        'ssh_user': node_login(cfg),
        'ssh_key': bool(getattr(cfg, 'ssh_key', '')),
        'ssh_disabled': bool(getattr(cfg, 'ssh_disabled', False)),
        'token_auth': '!' in user,
        'cluster_password': bool(ssh_password_for(cfg)),
        'max_length': node_creds.MAX_LEN,
    })


@bp.route('/api/clusters/<cluster_id>/node-credentials/<node>', methods=['PUT'])
@require_auth(perms=['cluster.config'])
def set_node_credential(cluster_id, node):
    """{"password": "..."}: the root password of this one node. It is offered to that
    node's own address only, in place of the cluster password."""
    mgr, err = _node_creds_cluster(cluster_id)
    if err:
        return err
    from pegaprox.core import node_creds
    if not node_creds.node_name_ok(node):
        return jsonify({'error': 'Invalid node name'}), 400
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'The request body must be a JSON object'}), 400
    problem = node_creds.value_problem(data.get('password'))
    if problem:
        return jsonify({'error': problem}), 400
    members = _cluster_members(mgr)
    if not members:
        return jsonify({'error': 'The node list of this cluster could not be read'}), 503
    if node not in members:
        return jsonify({'error': f'{node} is no node of this cluster'}), 404
    user = request.session['user']
    try:
        node_creds.store(cluster_id, node, data['password'], user)
    except Exception as e:
        logging.error(f"[NodeCreds] storing the password of {_sl(node)} failed: {type(e).__name__}")
        return jsonify({'error': 'The password could not be stored'}), 500
    log_audit(user, 'cluster.node_credential_set',
              f"Set the own root password of node {node} (it replaces the cluster password there)",
              cluster=mgr.config.name)
    return jsonify({'success': True, 'node': node, 'has_password': True})


@bp.route('/api/clusters/<cluster_id>/node-credentials/<node>', methods=['DELETE'])
@require_auth(perms=['cluster.config'])
def clear_node_credential(cluster_id, node):
    """The node gets the cluster password again."""
    mgr, err = _node_creds_cluster(cluster_id)
    if err:
        return err
    from pegaprox.core import node_creds
    if not node_creds.node_name_ok(node):
        return jsonify({'error': 'Invalid node name'}), 400
    row = next((r for r in node_creds.state(cluster_id) if r['node'] == node), None)
    if not row or not row.get('has_password'):
        return jsonify({'error': f'{node} has no password of its own'}), 404
    user = request.session['user']
    node_creds.clear(cluster_id, node, user)
    log_audit(user, 'cluster.node_credential_cleared',
              f"Cleared the own root password of node {node} (the cluster password applies again)",
              cluster=mgr.config.name)
    return jsonify({'success': True, 'node': node, 'has_password': False})


@bp.route('/api/clusters/<cluster_id>/node-credentials/check', methods=['POST'])
@require_auth(perms=['cluster.config'])
def check_node_credentials(cluster_id):
    """One SSH login per online node with what that node gets (its own password, the
    cluster's or the key), kept per node; `refused` names the nodes that said no.
    {"nodes": [...]} narrows it down. A standby forwards or refuses it like any write."""
    mgr, err = _node_creds_cluster(cluster_id)
    if err:
        return err
    from pegaprox.core import node_creds
    data = request.get_json(silent=True)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        return jsonify({'error': 'The request body must be a JSON object'}), 400
    only = data.get('nodes')
    if only is not None:
        if (not isinstance(only, list) or len(only) > 512
                or not all(node_creds.node_name_ok(n) for n in only)):
            return jsonify({'error': 'nodes must be a list of node names'}), 400
    if not getattr(mgr, 'is_connected', False):
        return jsonify({'error': 'The cluster is not connected', 'code': 'NOT_CONNECTED'}), 409
    try:
        items, names = node_creds.run_check(mgr, cluster_id, only=set(only) if only else None)
    except Exception as e:
        logging.warning(f"[NodeCreds] login check of {_sl(cluster_id)} failed: {e}")
        return jsonify({'error': safe_error(e, 'The login check failed')}), 502
    refused = node_creds.refused(items)
    ok = sum(1 for it in items if it.get('code') in node_creds.LOGIN_OK)
    log_audit(request.session['user'], 'cluster.node_credential_check',
              f"Checked the node logins of {mgr.config.name}: {ok} of {len(names)} logged in"
              + (f", refused by {', '.join(refused)}" if refused else ''),
              cluster=mgr.config.name)
    from datetime import datetime, timezone
    return jsonify({'cluster_id': cluster_id, 'nodes': items, 'refused': refused,
                    'checked': names,
                    'checked_at': datetime.now(timezone.utc).isoformat(timespec='seconds')})


def _retire_cluster_claim(mgr, every_node=False):
    """Take our cluster claim off the cluster and switch the claim off, for HA disable,
    for deleting the cluster and for the switch itself. What the response reports
    about it; None where the claim was off, or the cluster is of a kind that has none.

    A removal that raised is reported as one that failed. It answered None before,
    which the responses show as "the claim was off": the file may still be in
    /etc/pve/pegaprox then, and nothing said so."""
    if not hasattr(mgr, '_ha_claim_retire'):
        return None
    try:
        claim = mgr._ha_claim_retire(every_node=True) if every_node else mgr._ha_claim_retire()
    except Exception as e:
        logging.warning(f"[HA] cluster claim removal failed: {e}")
        return _claim_removal_failed(mgr)
    return claim if isinstance(claim, dict) else None


def _claim_removal_failed(mgr):
    """The report of _ha_claim_retire for a removal that did not get that far. The
    switch goes off as it does there, and the command for the admin removes the file
    only while it is ours."""
    by_hand = None
    try:
        from pegaprox.core import ha
        instance, epoch = ha.lock_holder()
        by_hand = mgr._claim_by_hand(epoch, instance)
    except Exception:
        pass
    try:
        mgr.ha_config['claim_enabled'] = False
        mgr.ha_config.pop('claim_state', None)
    except Exception:
        pass
    warning = ("The cluster claim could not be removed (the removal ended with an error): "
               "/etc/pve/pegaprox/claim may still be there. "
               + (f"To remove it by hand, run on one node of the cluster, which has to be quorate for it: `{by_hand}`"
                  if by_hand else
                  "Look at the file on one node of the cluster and remove it when it names this PegaProx instance."))
    return {'state': 'failed', 'removed': False, 'path': '/etc/pve/pegaprox/claim', 'instance': None,
            'epoch': None, 'warning': warning, 'by_hand': by_hand}


def _ensure_cluster_claim(mgr, takeover=False):
    """_ha_claim_ensure for the claim route. A write that raised is the state 'failed',
    as a write the node refused is: the switch stays where the admin put it, and the
    next look at the claim tries again."""
    try:
        return mgr._ha_claim_ensure(takeover=takeover)
    except Exception as e:
        logging.warning(f"[HA] cluster claim write failed: {e}")
        from datetime import datetime as _dt
        result = {'state': 'failed', 'node': None, 'checked_at': _dt.now().isoformat(),
                  'epoch': None, 'instance': None}
        mgr.ha_config['claim_state'] = result
        return result


@bp.route('/api/clusters/<cluster_id>', methods=['DELETE'])
@require_auth(perms=['cluster.delete'])
def delete_cluster(cluster_id):
    """Delete a cluster"""
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    # Check cluster-scoped authorization (tenant/VM-ACL access)
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    mgr = cluster_managers[cluster_id]
    if getattr(mgr, 'cluster_type', None) != 'incus':
        return _delete_cluster(cluster_id, mgr)
    # MK Dec 2026 - not while a rotation runs, nor while the outcome of the last one is not
    # known: one that stores its pair after _delete_cluster read the list would leave a
    # certificate trusted that no record names once the cluster is gone
    from pegaprox.api.incus_cluster_api import ROTATE_CLAIM
    from pegaprox.core import incus_storage
    if not incus_storage.claim(cluster_id, ROTATE_CLAIM):
        return jsonify({'error': 'A rotation of the certificate of this cluster is under way, or the outcome of '
                                 'the last one is not known yet', 'code': 'INCUS_ROTATE_BUSY'}), 409
    try:
        # the manager as it is under the claim: a re-configure with a token may have installed
        # another one since the read above, and none does from here until the delete is done
        with _adding:
            mgr = cluster_managers.get(cluster_id)
            if mgr is not None:
                _incus_deleting.add(cluster_id)
        if mgr is None:
            return jsonify({'error': 'Cluster not found'}), 404
        try:
            return _delete_cluster(cluster_id, mgr)
        finally:
            with _adding:
                _incus_deleting.discard(cluster_id)
    finally:
        incus_storage.release(cluster_id, ROTATE_CLAIM)


def _delete_cluster(cluster_id, mgr):
    cluster_name = mgr.config.name

    # NS: revoke auto-created API token on PVE before removing cluster (#110)
    if getattr(mgr.config, 'api_token_user', '') and mgr.is_connected:
        try:
            token_user = mgr.config.api_token_user  # e.g. root@pam!pegaprox
            user_part, token_id = token_user.split('!', 1)
            # MK Nov 2026 - the token cannot delete itself unless it holds User.Modify, and a
            # refused revoke left it on PVE for good (no expire): the account's own login does
            if user_part == mgr._token_owner():
                resp, why = mgr._token_request('DELETE', token_id)
            else:
                url = f"https://{mgr.host}:{mgr.api_port}/api2/json/access/users/{user_part}/token/{token_id}"
                resp, why = mgr._create_session().delete(url, timeout=10), None
            if resp is not None and resp.status_code == 200:
                logging.info(f"Revoked API token {token_user} on PVE")
            else:
                logging.warning(f"Could not revoke API token {token_user}: "
                                f"{why or f'HTTP {resp.status_code}'} - delete it on the cluster")
        except Exception as e:
            logging.warning(f"Could not revoke API token on PVE ({type(e).__name__}) - delete it on the cluster")

    # MK Dec 2026 - PegaProx's certificate leaves the trust store of an Incus cluster (#542).
    # Incus 7.0 refuses a restricted certificate removing itself (403 "Certificate is
    # restricted", lab 23.12.): the answer names the one left, so the admin is told, not
    # only the log
    trust_left = old_left = None
    # MK Dec 2026 - elsewhere: {certificate: server} of the ones left that are listed under the
    # server pinned before a re-configure with a token, in that one's trust store; the record
    # goes with the cluster, so the answer names it
    old_unread, elsewhere = False, {}
    if getattr(mgr, 'cluster_type', None) == 'incus':
        # the old certificates of rotations first, while ours may still remove them: their
        # list goes with the cluster, so the answer and the audit row name the ones left
        try:
            old_left = mgr.forget_old_certificates(servers=elsewhere)
        except Exception:
            old_left = None
        old_unread = old_left is None
        if old_unread:
            logging.error(f"The old certificates of rotations of Incus cluster {_sl(cluster_name)} could not "
                          f"be read, some may stay in its trust store (incus config trust list)")
        elif old_left:
            logging.warning(f"{len(old_left)} old certificate(s) of rotations stay in the trust store of Incus "
                            f"cluster {_sl(cluster_name)}, remove them there (incus config trust remove)")
        try:
            gone = mgr.forget_identity()
        except Exception:
            gone = False
        if not gone:
            logging.warning(f"The certificate of PegaProx stays in the trust store of Incus cluster "
                            f"{_sl(cluster_name)}, remove it there (incus config trust list)")
            ident = getattr(mgr, '_identity', None) or {}
            try:
                fp = incus_client.cert_fingerprint(ident.get('client_cert_pem') or '')
            except Exception:
                fp = ''
            trust_left = {'cert_name': str(ident.get('cert_name') or '')[:64], 'fingerprint': fp[:12]}

    # Our cluster claim leaves the cluster with it (#625): once the cluster is gone
    # from PegaProx nobody could take the file out of /etc/pve/pegaprox any more.
    # Before the host-key pins go, the removal is an SSH call.
    claim = _retire_cluster_claim(mgr)

    # Clean up pinned SSH host keys for this cluster's hosts BEFORE stopping the
    # manager (so re-adding a node that was reinstalled meanwhile works via TOFU
    # rather than tripping reject-on-change on the stale key).
    try:
        from pegaprox.utils.ssh_security import remove_host_keys
        from pegaprox.utils.ssh import _node_ip_cache
        hosts_to_clean = set()
        for attr in ('host',):
            v = getattr(mgr, attr, None) or getattr(mgr.config, attr, None)
            if v:
                hosts_to_clean.add(v)
        for (cid, _node), val in list(_node_ip_cache.items()):
            if cid == cluster_id and val and val[0]:
                hosts_to_clean.add(val[0])
        try:
            for n in (mgr.get_nodes() or []):
                ip = (n or {}).get('ip') or (n or {}).get('host')
                if ip:
                    hosts_to_clean.add(ip)
        except Exception:
            pass
        # NS Sep 2026 (Aikido 469089277) — a host can be reachable through more than one
        # configured cluster (shared management IP, a node moved between clusters, two entries
        # for the same box). Dropping its pin here would silently re-TOFU it for the OTHER
        # cluster on its next SSH connection, which is exactly the window reject-on-change
        # exists to close. Keep any host another manager still points at; only local state is
        # consulted, no per-cluster network calls. MK Dec 2026 - the members of an Incus
        # cluster as well (_hosts_others_dial, the rule of the re-pin)
        own_eps, ep_ports = _endpoint_pins(mgr)
        hosts_to_clean |= own_eps
        shared = _hosts_others_dial(cluster_id, hosts_to_clean)
        still_pinned = {h for h in hosts_to_clean if _host_key(h) in shared}
        hosts_to_clean -= still_pinned
        # MK Dec 2026 - a backup server, ESXi server or QNetd host on a node's host keeps its pin too
        # (the QNetd hosts unread raises: then none is dropped)
        others = _other_ssh_hosts()
        hosts_to_clean = {h for h in hosts_to_clean if _host_key(h) not in others}

        n_removed = remove_host_keys(hosts_to_clean, ports=[getattr(mgr.config, 'ssh_port', 22) or 22, *ep_ports],
                                     tokens_only=True)
        if n_removed:
            logging.info(f"Removed {n_removed} SSH host-key pin(s) for deleted cluster {cluster_id}")
        if still_pinned:
            logging.debug(f"Kept {len(still_pinned)} host-key pin(s) still referenced by another cluster")
    except Exception as e:
        logging.debug(f"known_hosts cleanup on cluster delete failed (non-critical): {e}")

    mgr.stop()
    del cluster_managers[cluster_id]

    # MK: Delete cluster and all related data from database
    try:
        db = get_db()
        # who led the row, read before it goes (only while the federation is switched on)
        _fed_owner = None
        try:
            from pegaprox.core import federation as _fed_core
            if _fed_core.enabled():
                _fed_owner = _fed_core.cluster_owner(cluster_id)
        except Exception as e:
            logging.warning(f"[FED] the owner of cluster {cluster_id} could not be read before "
                            f"its delete, no record of it is kept: {e}")
            _fed_owner = None
        # #779 (zobsg) — db.delete_cluster now sweeps EVERY cluster_id-keyed table (vm_acls,
        # affinity_rules, cluster_alerts, pool_permissions, node_maintenance, … ~20 of them), so the
        # per-table DELETEs that used to live here are gone — they only ever covered three of them.
        db.delete_cluster(cluster_id)

        # the federation lease goes with the cluster - the voters hear it, so the next one
        # to hold this id starts without waiting out an old promise - and an enrolled row
        # stays on record as this instance's, so its vote backs no stale owner for the id.
        # Only while the federation is switched on
        try:
            from pegaprox.core import federation as _fed_core
            if _fed_core.enabled():
                _fed_core.forget_deleted_cluster(cluster_id, _fed_owner)
                _fed_core.drop_owner_cache()
        except Exception as e:
            logging.warning(f"[FED] the lease of deleted cluster {cluster_id} could not be given "
                            f"back, the voters let it run out: {e}")
        # the node passwords went with it (cluster_node_credentials), and so does what this
        # process remembers of them (#1136)
        from pegaprox.core import node_creds
        node_creds.forget_cluster(cluster_id)

        # tenants.clusters is a JSON array, not a cluster_id column, so prune it separately: drop the
        # deleted cluster from every tenant's assigned-clusters list, else the tenant's "N clusters"
        # badge stays stale and a reused 8-char id could re-inherit that grant.
        try:
            from pegaprox.utils.rbac import load_tenants, save_tenants
            import pegaprox.utils.rbac as _rbac
            _tenants = load_tenants()
            _changed = False
            for _tid, _t in _tenants.items():
                _cl = _t.get('clusters') or []
                if cluster_id in _cl:
                    _left = [c for c in _cl if c != cluster_id]
                    # MK Jan 2027 - an empty list is "every cluster" for the default tenant
                    # (_role_clusters), and only a global admin's PUT /api/tenants/default opens it.
                    # Its last cluster going leaves it limited to none: an entry no cluster id can
                    # be, not the deleted id, which a later cluster could be given again
                    if not _left and _tid == _rbac.DEFAULT_TENANT_ID:
                        _left = [_rbac.NO_CLUSTER]
                        logging.warning(f"Cluster {cluster_id} was the last cluster of the default tenant, "
                                        f"which now reaches no cluster until an admin assigns one")
                    _t['clusters'] = _left
                    _changed = True
            if _changed:
                save_tenants(_tenants)
                # the cluster just left this tenant — drop rbac's cached copy so
                # get_user_clusters stops handing it out
                invalidate_tenants_cache()
        except Exception as _te:
            logging.error(f"Failed to prune deleted cluster {cluster_id} from tenants: {_te}")

        logging.info(f"Deleted cluster {cluster_id} and related data from database")
    except Exception as e:
        logging.error(f"Failed to delete cluster from database: {e}")
    
    old_text = ', '.join(fp[:12] + '...' + (f' (server {elsewhere[fp][:12]}...)' if elsewhere.get(fp) else '')
                         for fp in old_left or ())
    log_audit(request.session['user'], 'cluster.deleted', f"Deleted cluster: {cluster_name}"
              + (f" (our cluster claim: {claim.get('state')})" if claim else '')
              + (f", old certificates that may stay in its trust store: {old_text}" if old_left else '')
              + (", the list of its old certificates could not be read" if old_unread else ''))

    result = {'message': 'Cluster deleted successfully'}
    if trust_left:
        result['incus_trust_left'] = trust_left
    if old_left:
        result['incus_old_certificates_left'] = [fp[:12] for fp in old_left]
    if elsewhere:
        # {certificate: the server whose trust store holds it}, both cut as the list above
        result['incus_old_certificates_elsewhere'] = {fp[:12]: str(srv or '')[:12] for fp, srv in elsewhere.items()}
    if old_unread:
        result['incus_old_certificates_unread'] = True
    if claim:
        # the cluster is gone from here either way; what is left on it has to be said
        result['claim'] = claim
        if claim.get('warning'):
            result['warning'] = claim['warning']
    return jsonify(result)


@bp.route('/api/clusters/reorder', methods=['POST'])
@require_auth(perms=['cluster.config'])
def reorder_clusters():
    """Update cluster sort order for sidebar display
    
    NS: Allows admins to reorder clusters via drag-and-drop in UI
    Request body: { "order": ["cluster_id_1", "cluster_id_2", ...] }
    """
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({'error': 'Body must be an object'}), 400
    # MK Sep 2026 - this ran one UPDATE per element of a caller-supplied array inside a
    # single transaction, with nothing bounding the array. And it reordered by id without
    # asking whose cluster that is; sidebar order is cosmetic, but it is still somebody
    # else's row.
    order, _lerr = bounded_list(data.get('order'), max_items=512, max_length=64,
                                name='order')
    if _lerr:
        return jsonify({'error': _lerr}), 400
    if not order:
        return jsonify({'error': 'No order provided'}), 400

    # MK Nov 2026 - the clusters PUT .../sort-order lets the caller move. A pool grant on
    # another tenant's cluster put that cluster in the list as well
    from pegaprox.api.helpers import caller_is_scoped
    _caller = build_authz_user(request.session.get('user', ''), request.session)
    _own = get_user_clusters(_caller, include_pools=False)
    if _own is not None:
        order = [c for c in order if c in _own]
    order = [c for c in order if not caller_is_scoped(_caller, c)]
    if not order:
        return jsonify({'error': 'No order provided'}), 400

    db = get_db()
    cursor = db.conn.cursor()
    
    try:
        for idx, cluster_id in enumerate(order):
            cursor.execute(
                'UPDATE clusters SET sort_order = ? WHERE id = ?',
                (idx, cluster_id)
            )
        db.conn.commit()
        
        log_audit(request.session['user'], 'cluster.reordered', f"Reordered {len(order)} clusters")
        
        return jsonify({'message': 'Cluster order updated', 'order': order})
    except Exception as e:
        logging.error(f"Failed to reorder clusters: {e}")
        return jsonify({'error': safe_error(e, 'Operation failed')}), 500


@bp.route('/api/clusters/<cluster_id>/sort-order', methods=['PUT'])
@require_auth(perms=['cluster.config'])
def update_cluster_sort_order(cluster_id):
    """Update a single cluster's sort order

    Request body: { "sort_order": 5 }
    """
    # MK Nov 2026 - cluster.config alone let a caller move any cluster it could name, another
    # tenant's too. The same gate as the location route beside it, and before the lookup,
    # so an id of somebody else's cluster is answered like one that does not exist
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({'error': 'Body must be an object'}), 400
    # MK Sep 2026 - this went to the DB unchecked, and GET /api/clusters sorts on the
    # column. One string in one row and the cluster list raises TypeError comparing str
    # to int - for everybody, durably, until somebody finds the row. bool is excluded on
    # purpose: it is an int subclass and `True` is not a position.
    _raw = data.get('sort_order', 0)
    if isinstance(_raw, bool) or not isinstance(_raw, int):
        return jsonify({'error': 'sort_order must be an integer'}), 400
    if not (-100000 <= _raw <= 100000):
        return jsonify({'error': 'sort_order is out of range'}), 400
    sort_order = _raw

    db = get_db()
    cursor = db.conn.cursor()

    try:
        cursor.execute(
            'UPDATE clusters SET sort_order = ? WHERE id = ?',
            (sort_order, cluster_id)
        )
        db.conn.commit()

        return jsonify({'message': 'Sort order updated', 'sort_order': sort_order})
    except Exception as e:
        logging.error(f"Failed to update sort order: {e}")
        return jsonify({'error': safe_error(e, 'Operation failed')}), 500


# MK May 2026 — Worldmap location (per-cluster).
# Body: { "latitude": 50.1109, "longitude": 8.6821, "location_label": "Frankfurt DC1" }
# Pass `null` for lat+lon to remove the dot from the map.
#
# MK May 2026 — light per-IP+per-cluster rate limit. Authenticated users with
# cluster.config could otherwise hammer this endpoint to flood the HMAC-signed
# audit log (each location update writes one entry). 30 updates/min is way more
# than any legitimate UI flow needs — operators set lat/lon once and move on.
from pegaprox.utils.ratelimit import SlidingWindow as _SlidingWindow

# keyed by (ip, cluster_id): the IP half is caller-chosen, so this needs a ceiling
_location_put_attempts = _SlidingWindow(limit=30, window=60, max_keys=4096, name='cluster-location')


@bp.route('/api/clusters/<cluster_id>/location', methods=['PUT'])
@require_auth(perms=['cluster.config'])
def update_cluster_location(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    # rate-limit per (IP, cluster) — 30 updates / 60s window
    from pegaprox.utils.audit import get_client_ip
    import time as _t
    client_ip = get_client_ip()
    if not _location_put_attempts.allow((client_ip, cluster_id)):
        logging.warning(f"[CLUSTER-LOC] rate-limited update on {cluster_id} from {client_ip}")
        return jsonify({'error': 'Too many location updates — slow down'}), 429

    data = request.get_json() or {}
    lat = data.get('latitude')
    lon = data.get('longitude')

    # MK May 2026 — strict type check before float() cast. Python's bool subclasses
    # int, so `float(True)` is 1.0 — would pass range check and silently set lat=1.
    # Also reject dict / list / bytes which could slip through some serializers.
    if lat is not None and (isinstance(lat, bool) or not isinstance(lat, (int, float))):
        return jsonify({'error': 'latitude must be a number'}), 400
    if lon is not None and (isinstance(lon, bool) or not isinstance(lon, (int, float))):
        return jsonify({'error': 'longitude must be a number'}), 400

    # MK May 2026 — label sanitisation: strip control chars + collapse internal
    # whitespace + cap length. Newlines/CR in audit-log details would let an
    # operator forge multi-line audit entries that look like separate events
    # to a naive log reader. Defense-in-depth.
    raw_label = data.get('location_label') or ''
    if not isinstance(raw_label, str):
        return jsonify({'error': 'location_label must be a string'}), 400
    # remove ASCII control chars (0x00-0x1F + 0x7F) including \n \r \t \0
    label = ''.join(ch for ch in raw_label if ord(ch) >= 0x20 and ord(ch) != 0x7F)
    label = label.strip()[:120]

    # both lat+lon must be set together, OR both null to clear the dot
    if (lat is None) != (lon is None):
        return jsonify({'error': 'latitude and longitude must be set together (or both null)'}), 400
    if lat is not None:
        try:
            lat = float(lat)
            lon = float(lon)
        except (TypeError, ValueError):
            return jsonify({'error': 'latitude/longitude must be numeric'}), 400
        # also catches NaN/Inf since the comparison returns False for those
        if not (-90.0 <= lat <= 90.0):
            return jsonify({'error': 'latitude must be between -90 and 90'}), 400
        if not (-180.0 <= lon <= 180.0):
            return jsonify({'error': 'longitude must be between -180 and 180'}), 400

    db = get_db()
    cursor = db.conn.cursor()
    try:
        from datetime import datetime as _dt
        cursor.execute(
            'UPDATE clusters SET latitude = ?, longitude = ?, location_label = ?, updated_at = ? WHERE id = ?',
            (lat, lon, label, _dt.now().isoformat(), cluster_id)
        )
        db.conn.commit()
        # mirror into in-memory config so the next /api/clusters GET reflects it
        mgr = cluster_managers[cluster_id]
        mgr.config.latitude = lat
        mgr.config.longitude = lon
        mgr.config.location_label = label

        usr = getattr(request, 'session', {}).get('user', 'system')
        log_audit(usr, 'cluster.location_updated',
                  f"Cluster '{mgr.config.name}' location set to {lat},{lon} ({label or '—'})")
        return jsonify({'message': 'Location updated',
                        'latitude': lat, 'longitude': lon, 'location_label': label})
    except Exception as e:
        logging.error(f"Failed to update cluster location: {e}")
        return jsonify({'error': safe_error(e, 'Operation failed')}), 500


@bp.route('/api/clusters/<cluster_id>/metrics', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_cluster_metrics(cluster_id):
    """Get cluster node metrics
    
    NS: Made more resilient - returns cached/HA data if connection fails
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    
    # Try to get live metrics
    if mgr.is_connected:
        try:
            metrics = mgr.get_node_status()
            if metrics:
                # Cache the metrics
                mgr._cached_metrics = metrics
                # MK Nov 2026 - a confined caller gets the nodes their guests run on, and a
                # maintenance there without the guests in it
                return jsonify(node_map_for_caller(cluster_id, metrics))
        except Exception as e:
            logging.debug(f"Error getting metrics for {cluster_id}: {e}")
    
    # If live data failed, try cached data
    if hasattr(mgr, '_cached_metrics') and mgr._cached_metrics:
        return jsonify(node_map_for_caller(cluster_id, mgr._cached_metrics))
    
    # If HA is tracking nodes, build metrics from HA data
    # MK Nov 2026 - the entries of a disconnected get_node_status(): the node card formats
    # the score and the percentages of every node that is not offline
    if mgr.ha_node_status:
        ha_metrics = {name: dict(entry, from_ha_cache=True)
                      for name, entry in ha_cache_node_status(mgr.ha_node_status).items()}
        return jsonify(node_map_for_caller(cluster_id, ha_metrics))
    
    # Return error with empty metrics - frontend will keep old data
    return jsonify({'error': 'Connection temporarily unavailable', 'offline': True}), 503


# MK Oct 2026 (#946) - the health pill polls from every open tab, so the storage part of the
# score is shared per cluster for a short while instead of being fetched per request.
_HEALTH_STORAGE_TTL = 30
_health_storage_cache = StorageDataCache()


def cluster_storage_resources(cluster_id, mgr):
    """Every storage on every node of a Proxmox cluster as /cluster/resources?type=storage
    lists it, or None when the read failed (not cached, so the next caller tries again).
    The health check and the storage overview share one read per cluster for the TTL."""
    rows, hit = _health_storage_cache.get(cluster_id, 'resources')
    if hit:
        return rows
    # /nodes/<n>/storage builds live status for every storage one after another, a login
    # per PBS datastore, seconds per node. /cluster/resources is served from pvestatd's cache
    # and covers all nodes in one call. Storages of offline nodes come back 'unknown'.
    url = f"https://{mgr.host}:{mgr.api_port}/api2/json/cluster/resources?type=storage"
    r = mgr._api_get(url, timeout=8)
    if r is None or r.status_code != 200:
        return None
    rows = [s for s in (r.json().get('data') or []) if isinstance(s, dict)]
    _health_storage_cache.set(cluster_id, 'resources', rows, ttl_seconds=_HEALTH_STORAGE_TTL)
    return rows


def _health_storage_rows(cluster_id, mgr, ns):
    """(node, storage, used, total) for every active storage, or None when the lookup failed
    (not cached, so the next poll tries again)."""
    if getattr(mgr, 'cluster_type', 'proxmox') == 'proxmox':
        rows = cluster_storage_resources(cluster_id, mgr)
        if rows is None:
            return None
        return [(s.get('node') or '?', s.get('storage') or '?', s.get('disk') or 0, s.get('maxdisk') or 0)
                for s in rows if s.get('status') == 'available']

    # XCP-ng has no cluster-wide storage view, keep the per-node listing.
    # MK 2026-05-31 (F1a) - parallel fanout, ONLINE nodes only: a dead node's
    # storage call would otherwise park the whole batch at the gevent-pool
    # timeout. (D2) node names are checked before they go into a URL.
    from pegaprox.utils.concurrent import run_concurrent_dict
    _SAFE_NODE = re.compile(r'^[a-zA-Z][a-zA-Z0-9.\-]{0,62}$')
    online_node_names = [
        name for name, d in ns.items()
        if (d.get('status') in ('online', 'running') or not d.get('offline'))
        and name and _SAFE_NODE.match(name)
    ]
    if not online_node_names:
        return []
    tasks = {n: (lambda nn=n: mgr.get_storage_list(nn) or []) for n in online_node_names}
    rows = []
    for node_name, stors in run_concurrent_dict(tasks, timeout=8).items():
        for s in (stors or []):
            if s.get('active'):
                rows.append((node_name, s.get('storage', '?'), s.get('used') or 0, s.get('total') or 0))
    return rows


# NS Oct 2026 - Ceph in the health score (#948). The status is the read the ceph_health alert
# and the Ceph overview share (alert_events.ceph_status, one per cluster per CEPH_FRESH), and a
# poll never waits for it: once it is older than that, a new read starts in the background and
# the poll scores the last one while it is younger than _HEALTH_CEPH_SERVE_MAX. Only a cluster
# with a Ceph storage, or whose Ceph answered before, is asked at all, so one without Ceph
# scores and is read exactly as it was.
_HEALTH_CEPH_SERVE_MAX = 300
# status -> (points off, the most the score can be then). WARN keeps a cluster out of
# 'excellent', ERR puts it in 'critical' however good the rest looks
_HEALTH_CEPH_PENALTY = {'HEALTH_WARN': (15, 75), 'HEALTH_ERR': (50, 25)}
_HEALTH_CEPH_SEVERITY = {'HEALTH_OK': 'ok', 'HEALTH_WARN': 'warning', 'HEALTH_ERR': 'critical'}
_HEALTH_CEPH_STORAGE = ('rbd', 'cephfs')
# a Ceph that answered before and whose reads have failed since for longer than the serve
# window: monitors that lost quorum fail the status call itself, so silence counts as a
# warning, not as nothing to report
_HEALTH_CEPH_SILENT = 'silent'
_health_ceph_reads = set()
_health_ceph_lock = threading.Lock()


def _health_ceph_spawn(fn):
    threading.Thread(target=fn, daemon=True, name='health-ceph-read').start()


def _health_ceph_refresh(cluster_id, mgr):
    """Start a Ceph status read in the background unless one for this cluster runs already."""
    from pegaprox.background import alert_events
    with _health_ceph_lock:
        if cluster_id in _health_ceph_reads:
            return
        _health_ceph_reads.add(cluster_id)

    def run():
        try:
            alert_events.ceph_status(cluster_id, mgr, max_age=alert_events.CEPH_FRESH)
        except Exception as e:
            logging.debug(f"[health] ceph read of {_sl(cluster_id)} failed: {e}")
        finally:
            with _health_ceph_lock:
                _health_ceph_reads.discard(cluster_id)
    try:
        _health_ceph_spawn(run)
    except Exception as e:
        logging.debug(f"[health] ceph read of {_sl(cluster_id)} not started: {e}")
        with _health_ceph_lock:
            _health_ceph_reads.discard(cluster_id)


def _health_ceph_status(cluster_id, mgr):
    """(Ceph status dict or None, whether the cluster has Ceph) for the health score. The
    status is None while there is no recent read; a cluster whose Ceph never answered and
    that has no Ceph storage counts as one without Ceph."""
    import time as _t
    from pegaprox.background import alert_events
    if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
        return None, False
    if not alert_events.ceph_seen(cluster_id):
        # the storage factor just read these (or took them from the cache); not read again here
        rows, hit = _health_storage_cache.get(cluster_id, 'resources')
        if not hit or not any(r.get('plugintype') in _HEALTH_CEPH_STORAGE for r in (rows or [])):
            return None, False
    now = _t.time()
    last = alert_events.ceph_reading(cluster_id)
    if (last is None or not 0 <= now - last[0] < alert_events.CEPH_FRESH) \
            and not alert_events.ceph_absent(cluster_id, now):
        _health_ceph_refresh(cluster_id, mgr)
        last = alert_events.ceph_reading(cluster_id)
    if last is not None and now - last[0] < _HEALTH_CEPH_SERVE_MAX:
        return last[1], True
    if alert_events.ceph_silent_since(cluster_id):
        return _HEALTH_CEPH_SILENT, True
    return None, alert_events.ceph_seen(cluster_id)


def _health_ceph_factor(status, score):
    """The Ceph factor for a score so far, and the issue line for it (None when there is none).
    Without a status the factor shows as unknown and takes nothing off; a Ceph gone silent
    counts as HEALTH_WARN does."""
    from pegaprox.api.ceph import ceph_rollup
    if status == _HEALTH_CEPH_SILENT:
        off, cap = _HEALTH_CEPH_PENALTY['HEALTH_WARN']
        return {'key': 'ceph', 'label': 'Ceph', 'value': 'not answering', 'delta': min(score - off, cap) - score,
                'severity': 'warning', 'status': None, 'silent': True, 'checks': [], 'cap': cap}, \
            'Ceph status unreadable for more than 5 minutes'
    roll = ceph_rollup(status) if isinstance(status, dict) else None
    state = roll['health'] if roll else None
    if state not in _HEALTH_CEPH_SEVERITY:
        return {'key': 'ceph', 'label': 'Ceph', 'value': 'unknown', 'delta': 0,
                'severity': 'unknown', 'status': None, 'checks': [], 'cap': 100}, None
    names = [c['name'] for c in roll['checks']]
    count = len(names) + roll['checks_more']
    off, cap = _HEALTH_CEPH_PENALTY.get(state, (0, 100))
    delta = min(score - off, cap) - score
    value = f"{state}: {count} check{'' if count == 1 else 's'}" if count else state
    osds = roll['osds']
    if osds['total'] and osds['up'] < osds['total']:
        value += f", {osds['up']}/{osds['total']} OSDs up"
    issue = None
    if state != 'HEALTH_OK':
        issue = f'Ceph reports {state}'
        if names:
            issue += ': ' + ', '.join(names[:5]) + (f' and {count - 5} more' if count > 5 else '')
    return {'key': 'ceph', 'label': 'Ceph', 'value': value, 'delta': delta,
            'severity': _HEALTH_CEPH_SEVERITY[state], 'status': state, 'checks': names,
            'cap': cap}, issue


# NS May 2026 — single-number cluster health score (0-100). Inputs are cheap-to-compute
# stuff we already pull elsewhere: node status, per-node storages, replication, backup-SLA.
# The drill-down list lets the user see what dragged the score down.
# Where the cluster has Ceph, its health status counts as well (#948).
@bp.route('/api/clusters/<cluster_id>/health', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_cluster_health(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    mgr = cluster_managers[cluster_id]
    score = 100
    factors = []
    issues = []

    # Connectivity gate — if API isn't reachable, everything else is moot
    if not mgr.is_connected:
        return jsonify({
            'score': 0,
            'band': 'critical',
            'factors': [{'key': 'api', 'label': 'API connectivity', 'value': 'disconnected', 'delta': -100}],
            'issues': ['Cluster API not reachable'],
            'computed_at': None,
        })

    # MK Nov 2026 (#1218) - a caller confined to some guests is told about the nodes those
    # run on: which are offline, the fullest storage, their replication jobs and backups.
    # Nothing of it while their guests cannot be read, and no Ceph (below)
    try:
        mine = caller_guest_nodes(cluster_id)
    except Exception as e:
        logging.warning(f"[health] guests on {cluster_id} unread, node factors left out for this caller: {e}")
        mine = set()

    # 1) Nodes online
    try:
        ns = mgr.get_node_status() or {}
    except Exception:
        ns = {}
    if mine is not None:
        ns = {name: d for name, d in ns.items() if name in mine}
    total_nodes = len(ns)
    online_nodes = sum(1 for n in ns.values() if (n.get('status') in ('online', 'running') or not n.get('offline')))
    if total_nodes:
        offline = total_nodes - online_nodes
        delta = -25 * offline
        score += delta
        factors.append({
            'key': 'nodes', 'label': 'Nodes online',
            'value': f'{online_nodes}/{total_nodes}', 'delta': delta,
            'severity': 'critical' if offline else 'ok',
        })
        if offline:
            offline_names = [name for name, d in ns.items()
                             if d.get('status') == 'offline' or d.get('offline')]
            issues.append(f'{offline} node(s) offline: {", ".join(offline_names) or "?"}')

    # 2) Storage pressure — worst-offender across all nodes
    worst_pct = 0.0
    worst_label = None
    try:
        rows, hit = _health_storage_cache.get(cluster_id, 'storage')
        if not hit:
            rows = _health_storage_rows(cluster_id, mgr, ns)
            if rows is not None:
                _health_storage_cache.set(cluster_id, 'storage', rows, ttl_seconds=_HEALTH_STORAGE_TTL)
        for node_name, stor_name, used, total in (rows or []):
            if total <= 0 or (mine is not None and node_name not in mine):
                continue
            pct = (used / total) * 100.0
            if pct > worst_pct:
                worst_pct = pct
                worst_label = f"{stor_name} @ {node_name}"
    except Exception as e:
        logging.debug(f"[health] storage scan failed: {e}")
    if worst_label is not None:
        if worst_pct >= 95:
            d = -25
        elif worst_pct >= 90:
            d = -15
        elif worst_pct >= 80:
            d = -5
        else:
            d = 0
        score += d
        factors.append({
            'key': 'storage', 'label': 'Worst storage',
            'value': f'{worst_label} ({worst_pct:.0f}%)', 'delta': d,
            'severity': 'critical' if worst_pct >= 95 else 'warning' if worst_pct >= 80 else 'ok',
        })
        if worst_pct >= 90:
            issues.append(f'Storage near full: {worst_label} at {worst_pct:.0f}%')

    # 3) Replication — failed jobs hurt
    try:
        repl = mgr.get_replication_status() or []
    except Exception:
        repl = []
    if mine is not None:
        # a job's 'type' is the replication type (local), not the guest's: asked as either
        repl = scope_vm_rows(cluster_id, repl, vmid_key='guest', type_key='guest_type') if mine else []
    if repl:
        # PVE flags failures via 'fail_count' or non-zero error
        failed = sum(1 for r in repl if (r.get('fail_count') or 0) > 0 or r.get('error'))
        d = max(-20, -5 * failed)
        score += d
        factors.append({
            'key': 'replication', 'label': 'Replication',
            'value': f'{failed} failing / {len(repl)} jobs',
            'delta': d,
            'severity': 'warning' if failed else 'ok',
        })
        if failed:
            issues.append(f'{failed} replication job(s) failing')

    # 4) Backup-SLA — only if admin set a max-age threshold on the cluster
    try:
        db = get_db()
        row = db.conn.cursor().execute(
            "SELECT backup_sla_max_age_hours FROM clusters WHERE id = ?", (cluster_id,)
        ).fetchone()
        max_age = (dict(row).get('backup_sla_max_age_hours') if row else None) or 0
    except Exception:
        max_age = 0
    if max_age and max_age > 0:
        # Pull the most-recent backup timestamp via cluster/backup-info — cheap call
        try:
            import time as _t
            now = _t.time()
            url = f"https://{mgr.host}:{mgr.api_port}/api2/json/cluster/backup-info/not-backed-up"
            r = mgr._api_get(url)
            stale = 0
            if r is not None and r.status_code == 200:
                _rows = r.json().get('data') or []
                if mine is not None:
                    _rows = scope_vm_rows(cluster_id, _rows) if mine else []
                stale = len(_rows)
            d = -10 if stale else 0
            score += d
            factors.append({
                'key': 'backup_sla', 'label': 'Backup SLA',
                'value': f'{stale} VM(s) past RPO ({max_age}h)' if stale else 'within RPO',
                'delta': d,
                'severity': 'warning' if stale else 'ok',
            })
            if stale:
                issues.append(f'{stale} VMs past backup RPO of {max_age}h')
        except Exception as e:
            logging.debug(f"[health] backup-sla check failed: {e}")

    # 5) Ceph - last, its cap holds whatever the factors above left. Not for a caller confined
    # to a pool or to guests: Ceph is the cluster's storage, and the Ceph overview answers
    # 'confined' to them as well
    try:
        ceph, has_ceph = (None, False) if mine is not None else _health_ceph_status(cluster_id, mgr)
        if has_ceph:
            f, issue = _health_ceph_factor(ceph, score)
            score += f['delta']
            factors.append(f)
            if issue:
                issues.append(issue)
    except Exception as e:
        logging.debug(f"[health] ceph check failed: {e}")

    # Clamp & band
    score = max(0, min(100, score))
    if score >= 90:
        band = 'excellent'
    elif score >= 70:
        band = 'good'
    elif score >= 50:
        band = 'warning'
    elif score >= 30:
        band = 'degraded'
    else:
        band = 'critical'

    import datetime as _dt
    return jsonify({
        'score': score,
        'band': band,
        'factors': factors,
        'issues': issues,
        'computed_at': _dt.datetime.utcnow().isoformat() + 'Z',
    })


# MK May 2026 — API latency dashboard backing endpoint. Reads the deque the
# manager populates on every Proxmox API roundtrip. Cheap: in-memory only.
@bp.route('/api/clusters/<cluster_id>/api-latency', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_cluster_api_latency(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    # MK Dec 2026 - every call PegaProx made to the cluster, the paths of task logs, HA
    # resources and volumes of other guests in them: not for a caller confined to some guests.
    # The panel polls it, so the record require_auth fetched is asked
    _cerr = require_unconfined(cluster_id, user=_request_caller())
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    mgr = cluster_managers[cluster_id]
    samples = list(getattr(mgr, '_api_latency', []) or [])
    if not samples:
        return jsonify({
            'samples': 0,
            'p50': 0, 'p95': 0, 'p99': 0, 'avg': 0, 'max': 0,
            'error_rate': 0,
            'recent': [],
            'by_endpoint': [],
        })

    # window: only consider last 5 min for headline stats; recent for sparkline
    import time as _t
    now = _t.time()
    window = [s for s in samples if (now - s.get('ts', 0)) <= 300]
    if not window:
        window = samples[-50:]

    durations = sorted(s['duration_ms'] for s in window)
    n = len(durations)
    def pct(q):
        idx = max(0, min(n - 1, int(n * q)))
        return round(durations[idx], 1)
    avg = round(sum(durations) / n, 1)
    mx = round(durations[-1], 1)
    errs = sum(1 for s in window if (s.get('status') or 0) >= 400 or s.get('status') == 0)

    by_ep = {}
    for s in window:
        ep = s.get('endpoint') or '?'
        e = by_ep.setdefault(ep, {'endpoint': ep, 'count': 0, 'total_ms': 0.0,
                                   'max_ms': 0.0, 'errors': 0})
        d = float(s.get('duration_ms') or 0)
        e['count'] += 1
        e['total_ms'] += d
        if d > e['max_ms']:
            e['max_ms'] = d
        if (s.get('status') or 0) >= 400 or s.get('status') == 0:
            e['errors'] += 1
    by_ep_list = sorted(by_ep.values(), key=lambda x: -x['total_ms'])[:12]
    for e in by_ep_list:
        e['avg_ms'] = round(e['total_ms'] / e['count'], 1)
        e['max_ms'] = round(e['max_ms'], 1)
        e['total_ms'] = round(e['total_ms'], 1)

    # last ~30 samples for sparkline
    recent = [{'ts': s['ts'], 'duration_ms': round(s['duration_ms'], 1),
               'status': s.get('status', 0), 'method': s.get('method', '?')}
              for s in samples[-30:]]

    return jsonify({
        'samples': n,
        'window_seconds': 300,
        'p50': pct(0.5), 'p95': pct(0.95), 'p99': pct(0.99),
        'avg': avg, 'max': mx,
        'error_rate': round((errs / n) * 100.0, 1) if n else 0,
        'recent': recent,
        'by_endpoint': by_ep_list,
    })


# MK Nov 2026 - every caller who gets the whole guest list (an admin, an operator of the
# owning tenant on a cluster without VM-ACLs) had it encoded and compressed for them alone:
# 75 ms of jsonify on the hub and 20-110 ms of compression per poll at 10k guests, with a
# few dozen dashboards polling several times a second. The same rows give the same bytes, so
# the body is made once per snapshot of the manager (get_vm_resources' read-cache, which the
# broadcast loop renews), each coding once per body and off the hub, every variant with a
# strong ETag of its own. Only the two answers of the route that send the list as it is take
# it; a caller the route filters for never comes near it.
_whole_lists = {}     # cluster_id -> _WholeList of the snapshot asked for last


class _WholeList:
    """One snapshot's body as jsonify made it, its tag and the codings made of it so far."""

    def __init__(self, stamp, made, rows=None):
        import hashlib
        from pegaprox.utils.index_page import CODINGS
        self.stamp = stamp
        # the list itself: two reads can carry the same time.time() stamp (a clock set back)
        self.rows = rows
        self.raw = made.get_data()
        self.mimetype = made.mimetype
        self.tag = hashlib.sha256(self.raw).hexdigest()[:32]
        self.coded = {}
        self.failed = set()
        self.locks = {name: threading.Lock() for name, _ in CODINGS}

    def offered(self, min_size):
        from pegaprox.utils.index_page import CODINGS
        if len(self.raw) < min_size:
            return []
        return [name for name, _ in CODINGS if name not in self.failed]

    def etag(self, coding):
        return self.tag if coding is None else f'{self.tag}-{coding}'

    def body(self, coding, level):
        """The bytes of a coding, None when it cannot be made (then it is not offered again
        for this snapshot). The first caller of a coding compresses, the others wait."""
        if coding is None:
            return self.raw
        data = self.coded.get(coding)
        if data is not None:
            return data
        from pegaprox.utils.index_page import _off_hub
        with self.locks[coding]:
            data = self.coded.get(coding)
            if data is None and coding not in self.failed:
                try:
                    data = _off_hub(_code_whole_list, coding, self.raw, level)
                except Exception:
                    logging.exception(f"[resources] {coding} of a guest list failed, "
                                      f"it goes out as it is")
                    self.failed.add(coding)
                    return None
                self.coded[coding] = data
        return data


def _code_whole_list(coding, raw, level):
    from pegaprox.utils import index_page
    if coding == 'zstd':
        return index_page._zstd.compress(raw, level=level)
    if coding == 'br':
        return index_page._brotli.compress(raw, quality=level)
    import gzip
    return gzip.compress(raw, compresslevel=level, mtime=0)


def _whole_list_answer(cluster_id, rows, snapshot):
    """The answer for a caller the route gives every row of `rows`. `snapshot` is the manager's
    read-cache as it stood right after `rows` came out of it; rows that are not the list it
    holds (a fresh read, a manager without that cache) go out through jsonify as before."""
    if not (isinstance(snapshot, tuple) and len(snapshot) == 2 and snapshot[1] is rows):
        return jsonify(rows)
    from flask import Response, current_app
    from pegaprox.utils.index_page import negotiate
    held = _whole_lists.get(cluster_id)
    if held is None or held.stamp != snapshot[0] or held.rows is not rows:
        held = _WholeList(snapshot[0], jsonify(rows), rows)
        _whole_lists[cluster_id] = held
        for gone in [c for c in _whole_lists if c not in cluster_managers]:
            _whole_lists.pop(gone, None)
    config = current_app.config
    coding = negotiate(request.headers.get('Accept-Encoding', ''),
                       held.offered(config.get('COMPRESS_MIN_SIZE', 500)))
    if request.if_none_match.contains_weak(held.etag(coding)):
        resp = Response(status=304)
    else:
        # the levels flask-compress takes for the rest of the API
        level = {'zstd': config.get('COMPRESS_ZSTD_LEVEL', 3),
                 'br': config.get('COMPRESS_BR_LEVEL', 4),
                 'gzip': config.get('COMPRESS_LEVEL', 6)}.get(coding)
        body = held.body(coding, level)
        if body is None:
            coding, body = None, held.raw
        resp = Response(body, mimetype=held.mimetype)
        if coding:
            resp.headers['Content-Encoding'] = coding
    resp.set_etag(held.etag(coding))
    resp.headers['Vary'] = 'Accept-Encoding'
    # app.py: flask-compress leaves a response alone that carries its own coding
    resp.pp_encoded = True
    return resp


@bp.route('/api/clusters/<cluster_id>/resources', methods=['GET'])
@require_auth()
def get_cluster_resources(cluster_id):
    """Get cluster VM resources - filtered by VM ACLs
    
    NS: Dec 2025 - Now filters based on VM-specific ACLs
    Admin sees all VMs, others see only VMs they have access to
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    
    if not mgr.is_connected:
        return jsonify({'error': 'Cluster not connected', 'offline': True}), 503
    
    # get all resources — NS Jul 2026 (SSE-perf): reuse the 1s broadcast loop's
    # fresh snapshot (max_age) instead of firing another /cluster/resources walk;
    # this endpoint is polled 15s (selected) + 30s (overview) + per expanded sidebar
    # cluster, so the same heavy walk was happening 2-3x per window per cluster.
    all_resources = mgr.get_vm_resources(max_age=6)
    # MK Dec 2026 - a guest list that was not read is no cluster without guests. It went out
    # as 200 [], and the views showed no guests until the next read; on an error they keep
    # what they showed. Seen when the member an Incus cluster was added at went down
    unread = unread_failure(all_resources, 'the guest list of the cluster')
    if unread is not None:
        return unread
    # which snapshot that is, read before anything below can let the loop renew it
    snapshot = getattr(mgr, '_vm_resources_cache', None)

    # NS Aug 2026 — build the authz user so an admin-owned scoped API token is floored to its
    # effective_role (the stored-role fast-path let such a token see everything).
    from pegaprox.utils.auth import build_authz_user
    user = build_authz_user(request.session['user'], request.session)
    user['username'] = request.session['user']
    from pegaprox.utils.rbac import acts_as_admin
    if acts_as_admin(user):
        return _whole_list_answer(cluster_id, all_resources, snapshot)

    # Aikido 469089182 re-verify — the RESTRICTIVE ACL listing below (an ACL'd VM is hidden from
    # non-whitelisted TENANT operators; a no-ACL VM stays visible via role-level vm.view) is correct
    # ONLY for a caller whose tenant actually OWNS this cluster. A caller who reached it via a #555
    # pool / #248 ACL fallback (tenant does NOT own it) must NOT get that blanket vm.view fallback —
    # confine them to exactly the VMs their pool/ACL grants, via user_can_access_vm (which enforces
    # the tenant gate). None => admin/default-tenant (unscoped).
    # MK Sep 2026 (#773, mbo-nw) — a caller with an explicit POOL grant is confined to their pool's
    # (+ any ACL'd) VMs even on a cluster their tenant owns. The restrictive-ACL listing below would
    # otherwise fall a pool-scoped operator through to the blanket vm.view branch and hand back the
    # WHOLE cluster, while the portal (get_user_pool_vmids) shows only that pool's members — a
    # portal-only user querying /resources directly saw every VM + template. Route pool-scoped
    # callers, like non-owners, through the same per-VM user_can_access_vm check (which confines
    # them to exactly their ACL + pool VMs), so the list matches per-VM access. Pure operators with no
    # pool/ACL grant keep the tenant-owner listing below.
    # sec (private disclosure Sep 2026): this predicate was open-coded here as
    # `(not owner) or user_has_any_pool_access(...)`, which asks about POOL grants only. A caller
    # whose tenant OWNS the cluster and who is confined by a VM-ACL instead of a pool has neither
    # condition true, so they fell past this into the restrictive listing below — where the
    # `elif has_general_view` arm hands back every VM that has no ACL entry of its own. helpers
    # .caller_is_scoped was written for exactly this miss and the other endpoints moved onto it;
    # this one kept its copy. Use the shared predicate so the two cannot drift again.
    from pegaprox.api.helpers import caller_is_scoped as _scoped
    if _scoped(user, cluster_id):
        # MK Dec 2026 - one user_vm_access for the list, not user_can_access_vm per guest: that
        # ran four or five SQL statements a guest and held the hub 2-11 s per poll at 10k guests
        may_view = user_vm_access(user, cluster_id, 'vm.view')
        filtered = []
        for vm in all_resources:
            _vmid = vm.get('vmid')
            if _vmid is None:
                continue
            try:
                if may_view(int(_vmid), vm.get('type')):
                    filtered.append(vm)
            except Exception:
                continue
        return jsonify(filtered)

    # MK Dec 2026 - an ACL row grants, it hides nothing. This branch listed a guest with a row
    # only to the accounts the row names, so the tenant's own operators lost it here while
    # GET /vms, the per-VM routes and the resources stream showed it to them. The same answer
    # as the stream now: what the role or a grant lets this caller view.
    may_view = user_vm_access(user, cluster_id, 'vm.view')
    if getattr(may_view, 'everything', False):
        return _whole_list_answer(cluster_id, all_resources, snapshot)
    return jsonify([vm for vm in all_resources if may_view(vm.get('vmid'), vm.get('type'))])


# MK Dec 2026 - what the guest menus and buttons offer. They asked the account's global list,
# and since a grant on a guest is enough on its routes (as in Proxmox VE) that list hid what an
# ACL row or a pool grant lets an account do, and offered what a denial takes away. These are
# the permissions of the per-VM routes; vm.backup stands for backup now (the role's
# backup.create with it, or a grant carrying vm.backup on the guest).
GUEST_ACTION_PERMS = ('vm.start', 'vm.stop', 'vm.restart', 'vm.console', 'vm.config', 'vm.snapshot',
                      'vm.backup', 'vm.clone', 'vm.migrate', 'vm.delete')


_XEN_POWER_ASKS = {'vm.start': 'xapi.vm.power', 'vm.stop': 'xapi.vm.power', 'vm.restart': 'xapi.vm.power'}


@bp.route('/api/clusters/<cluster_id>/guest-permissions', methods=['GET'])
@require_auth()
def get_guest_permissions(cluster_id):
    """What the caller may do on the guests of a cluster, as the per-VM routes decide it

    Answer: {all: the permissions held on every guest the caller may view here, guests: {vmid:
    the further ones held on that guest}}. A guest the caller may not view is not named. With
    ?vmid=<id> (and ?type=qemu|lxc where it is known) only that guest: {vmid, permissions}.
    The permissions are those of the guest routes: vm.start, vm.stop, vm.restart, vm.console,
    vm.config, vm.snapshot, vm.backup (backup now), vm.clone, vm.migrate, vm.delete. What a
    route asks beyond the guest (the node a guest may go to, a quota) is the route's answer.
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import acts_as_admin, vm_grant_carries, denied_outright
    user = build_authz_user(request.session['user'], request.session)
    user['username'] = request.session['user']
    by_role = has_permission(user, 'backup.create')
    # a denied backup.create holds over a grant on the guest, as on backup now (vms._role_or_grant)
    by_grant = not denied_outright(user, 'backup.create')

    # MK Dec 2026 - the power route of an XCP-ng pool asks xapi.vm.power for start, stop and
    # restart alike (vm_action_api), so that is what those three are checked against there
    mgr = cluster_managers[cluster_id]
    asks = _XEN_POWER_ASKS if getattr(mgr, 'cluster_type', 'proxmox') == 'xcpng' else {}
    # MK Dec 2026 (#542, phase 2) - and vm.exec on an Incus cluster, the shell
    # inside a guest: its console window offers Shell only where the guest route would open it,
    # which is for an admin or an ACL row that lists it (may_exec), never a role alone
    perms = GUEST_ACTION_PERMS + (('vm.exec',) if getattr(mgr, 'cluster_type', '') == 'incus' else ())
    from pegaprox.api.incus_console_api import may_exec

    one = request.args.get('vmid')
    if one is not None:
        # isdigit() takes '²' as well, which int() refuses
        if not (one.isascii() and one.isdigit() and len(one) <= 10):
            return jsonify({'error': 'vmid is a number'}), 400
        vmid, kind = int(one), request.args.get('type') or None
        if kind not in (None, 'qemu', 'lxc'):
            return jsonify({'error': 'type is qemu or lxc'}), 400
        if not user_can_access_vm(user, cluster_id, vmid, 'vm.view', kind):
            return jsonify({'vmid': vmid, 'permissions': []})
        held = [p for p in perms if user_can_access_vm(user, cluster_id, vmid, asks.get(p, p), kind)
                and (p != 'vm.backup' or by_role or (by_grant and vm_grant_carries(user, cluster_id, vmid, p, kind)))
                and (p != 'vm.exec' or may_exec(user, cluster_id, vmid, kind))]
        return jsonify({'vmid': vmid, 'permissions': held})

    if acts_as_admin(user):
        return jsonify({'all': list(perms), 'guests': {}})
    rows = mgr.get_vm_resources(max_age=6) if mgr.is_connected else []
    if getattr(rows, 'unavailable', False):
        rows = []
    sees = user_vm_access(user, cluster_id, 'vm.view')
    guests = [(r.get('vmid'), r.get('type')) for r in rows or []
              if isinstance(r, dict) and r.get('vmid') is not None and sees(r.get('vmid'), r.get('type'))]
    everywhere, per_guest = [], {}
    for perm in perms:
        may = user_vm_access(user, cluster_id, asks.get(perm, perm))
        if getattr(may, 'everything', False) and (perm != 'vm.backup' or by_role) and perm != 'vm.exec':
            everywhere.append(perm)
            continue
        for vmid, kind in guests:
            if may(vmid, kind) and (perm != 'vm.backup' or by_role
                                   or (by_grant and vm_grant_carries(user, cluster_id, vmid, perm, kind))) \
                    and (perm != 'vm.exec' or may_exec(user, cluster_id, vmid, kind)):
                per_guest.setdefault(str(vmid), []).append(perm)
    return jsonify({'all': everywhere, 'guests': per_guest})

# NS: Feb 2026 - SECURITY: explicit allowlist prevents mass assignment attacks
# Password/key changes must go through dedicated endpoints with their own auth
# MK: also keeps 'sort_order' out because that was causing issues with drag-and-drop
# MK Oct 2026 (#625) - 'ha_settings' is out as well. It was taken as it came and stored
# whole: cluster.config (an API token too) could switch the cluster claim and the unsafe
# two-node recovery on past their own routes, and the same request dropped the agent
# token and what the agent installs had recorded. The HA routes write those settings.
# 'user' is out too: it is half of the credential. Editing it alone turned a token cluster
# ('user@realm!tokenid' + the token secret in pass_) into an account cluster whose SSH
# password was that secret, offered to every node. /reconfigure changes both together.
ALLOWED_CONFIG_FIELDS = {
    'name', 'host', 'ssl_verification', 'migration_threshold', 'migration_tolerance',
    'migration_cooldown',  # MK Oct 2026 - seconds the balancer leaves a moved guest alone
    'check_interval', 'auto_migrate', 'balance_containers', 'balance_local_disks',
    'dry_run', 'enabled', 'ha_enabled', 'fallback_hosts', 'ssh_user', 'ssh_port',
    'excluded_nodes',
    'predictive_balancing', 'predictive_threshold',
    'balance_cpu_weight', 'balance_mem_weight', 'balance_io_weight',
    'cpu_baseline',
    'vnc_tunnel',  # MK Apr 2026 — SSH-tunnel-mode for VNC console
    'ssh_disabled',  # MK Sep 2026 (#941) — no SSH to this cluster's nodes at all
    'proxlb_tags_enabled',  # MK Jul 2026 (#426) — derive placement from ProxLB VM tags
    'proxlb_pins_auto_migrate',  # opt-in: migrate guests back onto their plb_pin_ node
    'proxlb_pins_strict',  # opt-in: a pin also vetoes a maintenance evacuation
    'node_ui_suffix',  # MK Aug 2026 (#689) — FQDN suffix for "Open in Proxmox" node links
    'node_endpoints',  # per-node address/port overrides, see docs/node-endpoints.md
    'transfer_network',  # MK Oct 2026 - CIDR for remote migrations into this cluster
    'via_proxy',  # MK Dec 2026 - an admin's switch, checked by _via_proxy_error first
}

# These persist as INTEGER (db.py save_cluster) and reload through bool(), so a
# truthy string like "false" would round-trip back to True and silently flip an
# opt-in on. Only a real bool is accepted for them, no bool() coercion.
BOOLEAN_CONFIG_FIELDS = {'proxlb_pins_auto_migrate', 'proxlb_pins_strict'}

# MK Dec 2026 - what an edit may set on an Incus cluster (#542). No balancer, HA or PVE
# setting: phase 1 has none of them. A host or fallback host may move without the
# credential typed again, unlike above: the certificate is pinned and goes to no one that
# does not present the cluster's, and the key never leaves PegaProx in a TLS handshake.
# MK Dec 2026 - phase 3a: the stored SSH key too, which the node jobs of a member log in with
# (core/incus_ssh.py). Set, replaced or removed (ssh_key_remove: true), never read back: the
# answer, the audit line and the export name the field, not the key.
INCUS_CONFIG_FIELDS = {'name', 'host', 'fallback_hosts', 'check_interval', 'ssh_user', 'ssh_port',
                       'ssh_disabled', 'node_ui_suffix', 'ssh_key'}
# MK Dec 2026 - phase 3b: the balancer of an Incus cluster (core/incus_balancer.py). Live moves
# of stateful VMs only, so balance_containers stays out (D12), and Incus copies a local disk of
# such a VM anyway (balance_local_disks); no predictive or weighted scores either
INCUS_BALANCER_FIELDS = {'enabled', 'auto_migrate', 'dry_run', 'migration_threshold', 'migration_tolerance',
                         'migration_cooldown', 'excluded_nodes'}
INCUS_CONFIG_FIELDS |= INCUS_BALANCER_FIELDS
INCUS_SSH_KEY_MAX = 16 * 1024
_PRIVATE_KEY_RE = re.compile(r'-----BEGIN (?:OPENSSH |RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----')


def _incus_ssh_key_change(fields, data):
    """The SSH key of an Incus edit in fields, checked: a private key replaces the stored one,
    an empty field keeps it (the dialog cannot read it back), ssh_key_remove: true takes it
    away. None, or the 400."""
    remove = data.get('ssh_key_remove', False)
    if not isinstance(remove, bool):
        return jsonify({'error': 'ssh_key_remove must be a boolean'}), 400
    if 'ssh_key' in fields:
        key = fields['ssh_key']
        if not isinstance(key, str):
            return jsonify({'error': 'ssh_key must be text'}), 400
        if not key.strip():
            del fields['ssh_key']
        elif len(key) > INCUS_SSH_KEY_MAX or not _PRIVATE_KEY_RE.search(key):
            # never echoed: a public key pasted by mistake is said to be one, the text is not
            return jsonify({'error': 'ssh_key must be a private key in PEM or OpenSSH form', 'code': 'INVALID_FIELD',
                            'field': 'ssh_key'}), 400
    if remove:
        if 'ssh_key' in fields:
            return jsonify({'error': 'ssh_key and ssh_key_remove exclude each other'}), 400
        fields['ssh_key'] = ''
    return None


_incus_edit_locks = {}
_incus_edit_guard = threading.Lock()


def _update_incus_config(mgr, data):
    """PUT /api/clusters/<id> and PATCH .../config of an Incus cluster: the fields of
    INCUS_CONFIG_FIELDS, each checked before any is set; others are left out as above.
    MK Dec 2026 - one edit of a cluster at a time: one whose row is not stored puts back what
    it found, which must not be over the change of another one (whose save wrote this one's
    fields as well)."""
    with _incus_edit_guard:
        lock = _incus_edit_locks.setdefault(mgr.id, threading.Lock())
    with lock:
        return _incus_config_edit(mgr, data)


def _incus_config_edit(mgr, data):
    cfg = mgr.config
    fields = {k: data[k] for k in INCUS_CONFIG_FIELDS if k in data}
    err = _incus_ssh_key_change(fields, data)
    if err:
        return err
    if 'name' in fields:
        err = _incus_name_error(fields['name'])
        if err:
            return err
        fields['name'] = fields['name'].strip()
    err = _incus_settings_error(fields) or _incus_balancer_error(fields)
    if err:
        return err
    if 'host' in fields:
        host, _port, err = _incus_target({'host': fields['host'], 'api_port': getattr(cfg, 'api_port', None)})
        if err:
            return err
        fields['host'] = host
    if 'fallback_hosts' in fields:
        hosts, lerr = bounded_list(fields['fallback_hosts'], max_items=32, max_length=300, name='fallback_hosts')
        if lerr:
            return jsonify({'error': lerr}), 400
        for h in hosts:
            hp = incus_client.parse_address(h, default_port=getattr(cfg, 'api_port', None) or 8443)
            if hp is None or incus_client.target_refusal(hp[0], allow_loopback=caller_acts_as_admin()):
                return jsonify({'error': 'fallback_hosts entries must be host or host:port of an Incus member'}), 400
        fields['fallback_hosts'] = hosts
    moved = 'host' in fields and _host_key(fields['host']) != _host_key(cfg.host)
    before = {key: getattr(cfg, key, None) for key in fields}
    for key, value in fields.items():
        setattr(cfg, key, value)
    try:
        # MK Dec 2026 - the row is written or nothing changed: a key said replaced or removed and
        # back after a restart is worse than a refusal
        save_config(only=mgr.id)
    except Exception as e:
        for key, value in before.items():
            setattr(cfg, key, value)
        logging.error(f"[INCUS] the settings of {_sl(mgr.id)} could not be stored: {type(e).__name__}")
        return jsonify({'error': 'The settings could not be stored, nothing was changed - check the server logs'}), 500
    if moved:
        mgr.reset_connection()
    usr = getattr(request, 'session', {}).get('user', 'system')
    if fields:
        log_audit(usr, 'cluster.config_changed', f"Cluster {cfg.name} config updated: {', '.join(sorted(fields))}")
    return jsonify({'message': 'Configuration updated successfully', 'updated_fields': sorted(fields)})


def _check_interval_error(data):
    # JB Nov 2026 - it goes straight into the wait of the cluster's daemon loop: a string ended the loop for good,
    # and 0 made it spin
    if 'check_interval' not in data:
        return None
    value = data['check_interval']
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 1 <= value <= 86400:
        return jsonify({'error': "'check_interval' must be seconds from 1 to 86400"}), 400
    return None


def _incus_balancer_error(data):
    """The balancer settings of an Incus edit, each checked before any is set (#542): the
    switches true or false (a stored "false" would read back as on), the threshold and the
    tolerance a number of score points, the cooldown and the excluded members as elsewhere."""
    for key in ('enabled', 'auto_migrate', 'dry_run'):
        if key in data and type(data[key]) is not bool:
            return jsonify({'error': f"'{key}' must be a boolean", 'code': 'INVALID_FIELD', 'field': key}), 400
    for key, low in (('migration_threshold', 1), ('migration_tolerance', 0)):
        value = data.get(key)
        if key in data and (isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= 100):
            return jsonify({'error': f"'{key}' must be a number from {low} to 100", 'code': 'INVALID_FIELD',
                            'field': key}), 400
    if 'excluded_nodes' in data:
        nodes, lerr = bounded_list(data['excluded_nodes'], max_items=512, max_length=253, name='excluded_nodes')
        if lerr:
            return jsonify({'error': lerr}), 400
        data['excluded_nodes'] = nodes
    return _cooldown_error(data)


def _cooldown_error(data):
    """A 400 when the body sets migration_cooldown to anything but whole seconds in
    range. Checked before any field is applied, like the booleans above."""
    if 'migration_cooldown' not in data:
        return None
    value = data['migration_cooldown']
    if isinstance(value, bool) or not isinstance(value, int) \
            or not BALANCER_COOLDOWN_MIN <= value <= BALANCER_COOLDOWN_MAX:
        return jsonify({'error': f"'migration_cooldown' must be whole seconds from "
                                 f"{BALANCER_COOLDOWN_MIN} to {BALANCER_COOLDOWN_MAX}"}), 400
    return None


def _transfer_network_error(data, mgr=None):
    """A 400 when the body sets transfer_network to anything but a network in CIDR
    notation or empty, or sets one on a cluster that is no Proxmox VE cluster. Normalises
    it in place (10.20.0.5/24 is 10.20.0.0/24)."""
    if 'transfer_network' not in data:
        return None
    from pegaprox.core.transfer_net import normalize
    cidr, err = normalize(data['transfer_network'])
    if err:
        return jsonify({'error': err}), 400
    kind = getattr(mgr, 'cluster_type', None) if mgr is not None else data.get('cluster_type', 'proxmox')
    if cidr and (kind or 'proxmox') != 'proxmox':
        return jsonify({'error': 'transfer_network applies to Proxmox VE clusters only'}), 400
    data['transfer_network'] = cidr
    return None


def _node_ui_suffix_error(data):
    """A 400 when the body sets node_ui_suffix to anything but a DNS suffix or empty.
    The UI puts it behind the node name in the "Open in Proxmox" link, so a '/', '@' or
    ':' there would move the link to another host, and a number or an object broke the
    link builder and the save of the cluster row. Normalises it in place (no leading or
    trailing dot, no surrounding space). A config restore checks it the same way."""
    if 'node_ui_suffix' not in data:
        return None
    value = dns_suffix(data['node_ui_suffix'])
    if value is None:
        return jsonify({'error': "'node_ui_suffix' must be a domain name such as example.local: "
                                 "letters, digits and hyphens, separated by dots"}), 400
    data['node_ui_suffix'] = value
    return None


def _endpoint_pins(mgr):
    """(addresses, SSH ports) node_endpoints gives the nodes of a manager's cluster: their
    host keys are pinned as [address]:port, one per node behind a shared forward."""
    hosts, ports = set(), set()
    for e in (getattr(getattr(mgr, 'config', None), 'node_endpoints', None) or {}).values():
        if isinstance(e, dict) and e.get('host'):
            hosts.add(e['host'])
            if e.get('ssh_port'):
                ports.add(e['ssh_port'])
    return hosts, sorted(ports)


NODE_ENDPOINTS_MAX = 512   # as many nodes as excluded_nodes takes


def node_endpoints_problem(raw):
    """What is wrong with a node_endpoints map, None when it is {node: {host?, ssh_port?,
    api_port?}} with node names, host names or addresses and ports. The cluster routes and
    the backup restore ask the same."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        return 'node_endpoints must be an object keyed by node name'
    if len(raw) > NODE_ENDPOINTS_MAX:
        return f'node_endpoints takes at most {NODE_ENDPOINTS_MAX} nodes'
    from pegaprox.core import node_creds
    for node, spec in raw.items():
        if not node_creds.node_name_ok(node):
            return 'node_endpoints keys must be node names'
        if not isinstance(spec, dict):
            return f"node_endpoints[{node}] must be an object"
        unknown = set(spec) - {'host', 'ssh_port', 'api_port'}
        if unknown:
            return f"node_endpoints[{node}]: unknown field {sorted(unknown)[0]!r}"
        host = spec.get('host')
        if host not in (None, '') and not (endpoint_host(host) and validate_host_address(host.strip())):
            return (f"node_endpoints[{node}]: host must be a bare host name or address, "
                    f"without scheme, path or port")
        for key in ('ssh_port', 'api_port'):
            port = spec.get(key)
            if port not in (None, '') and endpoint_port(port) is None:
                return f"node_endpoints[{node}]: {key} must be a port between 1 and 65535"
    return None


def _node_endpoints_error(data):
    """A 400 when the body sets node_endpoints to anything node_endpoints_problem refuses.
    Normalises it in place.

    Rejected rather than quietly dropped: an operator who mistypes a port here would
    otherwise be told the cluster saved fine and find PegaProx still dialling the old
    one, which is the failure this map exists to end.
    """
    if 'node_endpoints' not in data:
        return None
    problem = node_endpoints_problem(data['node_endpoints'])
    if problem:
        return jsonify({'error': problem}), 400
    data['node_endpoints'] = normalize_node_endpoints(data['node_endpoints'])
    return None


def _ssh_user_error(data):
    """A 400 when the body names an ssh_user that is no login name. Normalises it in
    place; empty means the default user."""
    if 'ssh_user' not in data:
        return None
    user = data.get('ssh_user')
    user = user.strip() if isinstance(user, str) else user
    if user not in (None, '') and not validate_ssh_user(user):
        return jsonify({'error': 'ssh_user must be a user name: letters, digits and ._- only, '
                                 'not starting with - or .'}), 400
    data['ssh_user'] = user or ''
    return None


def _host_key(h):
    return str(h or '').strip().strip('[]').lower()


def _hosts_error(data):
    """A 400 when an add or a re-configure sends a host that is no text, or fallback_hosts
    that are no list of bounded size. Both are tidied in place, so what is checked is what
    gets dialled and stored; which addresses they may name is _dial_refusal's part."""
    host = data.get('host')
    if not isinstance(host, str) or not host.strip():
        return jsonify({'error': 'host must be a host name or an IP address'}), 400
    data['host'] = host.strip()
    if 'fallback_hosts' in data:
        hosts, lerr = bounded_list(data['fallback_hosts'], max_items=32, max_length=253,
                                   name='fallback_hosts')
        if lerr:
            return jsonify({'error': lerr}), 400
        data['fallback_hosts'] = hosts
    return None


# MK Jan 2027 - a cluster host was dialled exactly as typed. Add and re-configure connect at
# once and answer with the error of the attempt, an edit stores the host for the next
# reconnect and the connection check. With cluster.config in a tenant that went through
# the ports of this server's loopback, and with an XCP-ng URL as host it read back what a
# service there said. PBS and ESXi hosts are kept off those addresses by
# url_security.infra_target_refusal; every address a cluster is dialled at goes through it too.
def _target_refusal(host, cluster_type='proxmox', label='host'):
    """Why the caller of this request may not point a cluster at `host`, or ''. As for a
    PBS or an ESXi host: the LAN stays open, link-local and cloud metadata are refused to
    everybody, loopback is left to a global admin (PegaProx may run on a node). A Proxmox
    host goes into https://{host}:{api_port}/ as it is, so it has to be a bare name or
    address; an XCP-ng host may be a URL, which xapi_target_refusal reads."""
    if cluster_type == 'xcpng':
        return xapi_target_refusal(host, allow_loopback=caller_acts_as_admin())
    if not validate_host_address(host):
        return f'{label} must be a host name or an IP address'
    return infra_target_refusal(host, allow_loopback=caller_acts_as_admin(), label='cluster host')


def _dial_refusal(cfg, cluster_type, old_cfg=None):
    """_target_refusal over every address a manager built from `cfg` dials: the host and
    each fallback host on the SSH and API ports, each node endpoint's host on that node's.
    What `old_cfg` (the config an edit or a re-configure replaces, of the same kind of
    cluster) dials already on the same port is no new target and is not asked about
    again, so a cluster a global admin put on 127.0.0.1 can still be saved by others.
    The same address on another port is a new target."""
    known = _listeners(old_cfg) if old_cfg is not None else set()
    ssh = int(getattr(cfg, 'ssh_port', 22) or 22)
    api = int(getattr(cfg, 'api_port', 8006) or 8006)

    def new(host, *ports):
        return not {(_host_key(host), p) for p in ports} <= known

    if new(cfg.host, ssh, api):
        why = _target_refusal(cfg.host, cluster_type)
        if why:
            return why
    for h in getattr(cfg, 'fallback_hosts', None) or []:
        if new(h, ssh, api):
            why = _target_refusal(h, label='fallback_hosts entries')
            if why:
                return why
    for e in (getattr(cfg, 'node_endpoints', None) or {}).values():
        host = e.get('host')
        if host and new(host, e.get('ssh_port') or ssh, e.get('api_port') or api):
            why = _target_refusal(host, label='node_endpoints hosts')
            if why:
                return why
    return ''


# NS Oct 2026 - the stored password or token secret goes to the cluster's host and fallback
# hosts on every reconnect and console ticket mint, over TLS verified or not as the cluster
# says. An edit that adds an address, changes the SSH port or turns verification off moves
# that credential, so like PBS and the ESXi servers it needs the credential typed again,
# and a stored secret nobody re-entered is dropped instead of carried along.
def _config_edit_checks(mgr, data):
    """Check a cluster config edit. Returns (error, rebind): error is a response to hand
    back as it is; rebind is None when the credential stays where it was, else
    {'creds': what this request typed, 'moved': which fields moved it}.
    ssh_user, ssh_port, host and fallback_hosts are normalised in place."""
    cfg = mgr.config
    err = _ssh_user_error(data)
    if err:
        return err, None

    def bad(msg):
        return (jsonify({'error': msg}), 400), None

    known = set()
    if 'host' in data or 'fallback_hosts' in data:
        known = {_host_key(cfg.host)} | {_host_key(h) for h in (getattr(cfg, 'fallback_hosts', None) or [])}
    moved = []
    if 'host' in data:
        host = data.get('host')
        if not isinstance(host, str) or not host.strip():
            return bad('host must be a host name or an IP address')
        data['host'] = host = host.strip()
        if _host_key(host) != _host_key(cfg.host):
            if not validate_host_address(host):
                return bad('host must be a host name or an IP address')
            if _host_key(host) not in known:
                moved.append('host')
    if 'fallback_hosts' in data:
        hosts, lerr = bounded_list(data.get('fallback_hosts'), max_items=32, max_length=253,
                                   name='fallback_hosts')
        if lerr:
            return bad(lerr)
        data['fallback_hosts'] = hosts
        new = [h for h in hosts if _host_key(h) not in known]
        if any(not validate_host_address(h) for h in new):
            return bad('fallback_hosts entries must be host names or IP addresses')
        if new:
            moved.append('fallback_hosts')
    if data.get('ssh_port') in (None, ''):
        data.pop('ssh_port', None)
    if 'ssh_port' in data:
        port = data.get('ssh_port')
        if isinstance(port, bool) or not str(port).strip().isdigit() or not 1 <= int(port) <= 65535:
            return bad('ssh_port must be a port number')
        data['ssh_port'] = int(port)
        try:
            old_port = int(getattr(cfg, 'ssh_port', 22) or 22)
        except (TypeError, ValueError):
            old_port = 22
        if data['ssh_port'] != old_port:
            moved.append('ssh_port')
    # An endpoint map moves the credential exactly as host and ssh_port do: the cluster
    # password or token secret is offered at every address PegaProx dials a node at, and
    # the port decides which listener receives it. A listener the cluster does not use
    # yet, so the same rule -- type the credential again. _node_endpoints_error has
    # already checked and normalised the map by the time this runs.
    if 'node_endpoints' in data:
        ssh = data.get('ssh_port') or int(getattr(cfg, 'ssh_port', 22) or 22)
        if _endpoints_moved(cfg, data.get('node_endpoints') or {}, ssh, int(getattr(cfg, 'api_port', 8006) or 8006)):
            moved.append('node_endpoints')
    if 'ssl_verification' in data and getattr(cfg, 'ssl_verification', False) \
            and not data.get('ssl_verification'):
        moved.append('ssl_verification')
    # MK Jan 2027 - where the edit leaves the cluster goes through the rule add and
    # re-configure apply: an address it is not dialled at yet is checked, the rest is not
    after = SimpleNamespace(
        host=data.get('host', cfg.host),
        fallback_hosts=data.get('fallback_hosts', getattr(cfg, 'fallback_hosts', None)),
        node_endpoints=data.get('node_endpoints', getattr(cfg, 'node_endpoints', None)),
        ssh_port=data.get('ssh_port', getattr(cfg, 'ssh_port', 22)),
        api_port=getattr(cfg, 'api_port', 8006))
    why = _dial_refusal(after, getattr(mgr, 'cluster_type', 'proxmox'), cfg)
    if why:
        return bad(why)
    if not moved:
        return None, None

    def typed(key):
        return isinstance(data.get(key), str) and data[key] not in ('', '********')

    token_user = getattr(cfg, 'api_token_user', '') or ''
    # nobody was ever shown the secret of a token PegaProx made itself (#110), the admin of
    # such a cluster has the password (#1485)
    is_pve = getattr(mgr, 'cluster_type', 'proxmox') == 'proxmox'
    own_token = bool(token_user) and is_pve and mgr._is_own_management_token(token_user)
    asks_secret = bool(token_user) and not own_token
    login_is_token = '!' in (getattr(cfg, 'user', '') or '')
    creds = {'pass_': data['pass'] if typed('pass') else '',
             'api_token_user': '', 'api_token_secret': ''}
    if token_user and typed('api_token_secret'):
        creds.update(api_token_user=token_user, api_token_secret=data['api_token_secret'])
    if not creds['pass_'] and not creds['api_token_secret']:
        return (jsonify({'error': 'Re-enter the cluster password (pass) or the API token secret '
                                  '(api_token_secret) to change ' + ', '.join(moved) + '.',
                         'code': 'CREDENTIAL_REQUIRED',
                         # which one this cluster logs in with, for a form that asks for
                         # one secret: a token secret sent as pass replaces the token
                         'credential_field': 'api_token_secret' if asks_secret else 'pass',
                         # a token id typed as the user has its secret in pass
                         'credential_kind': 'token_secret' if asks_secret or login_is_token
                         else 'password'}), 400), None
    # What was typed replaces the only login there is, so PVE is asked first, where the
    # cluster is now. Another host, a fallback as well, may have another credential, and
    # without an answer the edit goes on: it may be what brings the cluster back.
    same_host = 'host' not in data or _host_key(data['host']) == _host_key(cfg.host)
    if same_host and is_pve and getattr(cfg, 'paused', False) is not True:
        tries = []
        if creds['api_token_secret']:
            tries.append(('', f"{token_user}={creds['api_token_secret']}"))
        if creds['pass_']:
            tries.append(('', f"{cfg.user}={creds['pass_']}") if login_is_token else (creds['pass_'], ''))
        # audited and limited, or this would be a quiet way to guess the password
        from pegaprox.utils.ssh import check_auth_action_rate_limit
        usr = getattr(request, 'session', {}).get('user', 'system')
        if not check_auth_action_rate_limit(f'cluster_credential:{usr}:{mgr.id}', max_attempts=5, window=300):
            return (jsonify({'error': 'Too many attempts. Try again in 5 minutes.'}), 429), None
        for password, token in tries:
            taken, why = mgr.try_credential(password, token)
            if taken is False:
                log_audit(usr, 'cluster.credential_refused',
                          f"Cluster {cfg.name}: Proxmox VE refused the credential typed to change {', '.join(moved)}",
                          severity='warning')
                return (jsonify({'error': f"{why.rstrip('.')}. Nothing was changed.",
                                 'code': 'CREDENTIAL_REFUSED'}), 400), None
        if taken and own_token and not creds['api_token_secret']:
            # who has the password can make such a token: it moves along, instead of staying
            # behind on the cluster next to a new one. Not copied, it may be renewed meanwhile
            del creds['api_token_user'], creds['api_token_secret']
    return None, {'creds': creds, 'moved': moved}


def _drop_node_passwords(cluster_id, cluster_name, moved, staged=None):
    """MK Oct 2026 (#1136) - the root passwords of single nodes are stored secrets of the
    cluster as well, and go wherever the cluster then says its nodes are. Nobody typed
    them again for this edit, so they are dropped like the cluster's own. Before the edit
    is applied: a drop that fails stops the edit. Returns the nodes that lost theirs.
    `staged`: an edit of the reverse proxy (_Staged), kept to be put back, audited once stored."""
    from pegaprox.core import node_creds
    usr = getattr(request, 'session', {}).get('user', 'system')
    gone = [r['node'] for r in node_creds.state(cluster_id) if r.get('has_password')]
    if staged is not None:
        staged.keep_passwords(cluster_id, gone)
    for node in gone:
        node_creds.clear(cluster_id, node, usr)
    # what this process placed where came from the old endpoint
    node_creds.forget_cluster(cluster_id)
    from pegaprox.utils.ssh import forget_node_ips
    forget_node_ips(cluster_id)
    if gone:
        _once_stored(staged, lambda: log_audit(
            usr, 'cluster.node_credential_removed',
            f"Cluster {cluster_name}: cleared the own root password of node(s) {', '.join(gone)}, "
            f"{', '.join(moved)} changed and they were not entered again", cluster=cluster_name,
            cluster_id=cluster_id))
    return gone


def _drop_moved_node_passwords(cluster_id, cluster_name, old_eps, new_eps, staged=None):
    """The own root passwords (#1136) of the nodes an edit of node_endpoints points at
    another address or port. Each went to its node's old listener only, and where several
    nodes share one forward a port is all that tells them apart: an entry that moved,
    a swap of two ports included, takes its node's password along nowhere. Nobody typed
    them again, so they go, as _drop_node_passwords does for a move of the cluster.
    Returns the nodes that lost theirs. `staged` as there."""
    from pegaprox.core import node_creds
    changed = _changed_endpoints(old_eps, new_eps)
    if not changed:
        return []
    usr = getattr(request, 'session', {}).get('user', 'system')
    gone = sorted(r['node'] for r in node_creds.state(cluster_id)
                  if r.get('has_password') and r.get('node') in changed)
    if staged is not None:
        staged.keep_passwords(cluster_id, gone)
    for node in gone:
        node_creds.clear(cluster_id, node, usr)
    if gone:
        _once_stored(staged, lambda: log_audit(
            usr, 'cluster.node_credential_removed',
            f"Cluster {cluster_name}: cleared the own root password of node(s) {', '.join(gone)}, "
            f"their node_endpoints entry changed and they were not entered again", cluster=cluster_name,
            cluster_id=cluster_id))
    return gone


def _rebind(mgr, rebind, cluster_id, staged=None):
    """Swap in the credential the request typed and forget the login of the old
    destination, so the next call logs in afresh where the admin pointed it. In an edit
    of the reverse proxy (`staged`) the login goes once its row is stored."""
    rebind['node_passwords_cleared'] = _drop_node_passwords(
        cluster_id, getattr(mgr.config, 'name', cluster_id), rebind['moved'], staged)
    for key, value in rebind['creds'].items():
        setattr(mgr.config, key, value)
    # MK Dec 2026 - the PVE cluster id read at the old address need not be the new one's; the
    # next connect reads it again (a 9.2 node there answers none, and none is kept then)
    if 'host' in rebind['moved'] and hasattr(mgr.config, 'pve_cluster_id'):
        mgr.config.pve_cluster_id = ''
    _once_stored(staged, lambda: _forget_login(mgr))


def _forget_login(mgr):
    for attr in ('_ticket', '_csrf_token', '_api_token', '_original_host'):
        if hasattr(mgr, attr):
            setattr(mgr, attr, None)
    mgr.current_host = None
    mgr.is_connected = False
    reset = getattr(mgr, '_reset_auth_failures', None)
    if callable(reset):
        reset()


def _leave_a_dropped_endpoint(mgr, old_eps):
    """After an edit of node_endpoints. A manager that failed over to an address the old
    map gave a node, and that the new one no longer lets stand in for the cluster host
    (taken away, or a port of its own now), logs in afresh on its next call. Taking an
    entry away needs no credential, the node goes back to its own address, so nothing may
    keep dialling the old one on the cluster's ports."""
    here = getattr(mgr, '_original_host', None) or getattr(mgr, 'current_host', None)
    if not here or not any(isinstance(e, dict) and same_host(here, e.get('host')) for e in old_eps.values()):
        return
    cfg = mgr.config
    if any(same_host(here, h) for h in [cfg.host] + list(getattr(cfg, 'fallback_hosts', None) or [])):
        return
    if any(same_host(here, e.get('host')) and endpoint_fails_over(cfg, n)
           for n, e in (getattr(cfg, 'node_endpoints', None) or {}).items()):
        return
    for attr in ('_ticket', '_csrf_token', '_original_host'):
        if hasattr(mgr, attr):
            setattr(mgr, attr, None)
    mgr.current_host = None
    mgr.is_connected = False


def _with_cleared(body, rebind, cleared=None):
    """The response of an edit, naming the nodes whose own password it cleared."""
    if rebind and rebind.get('node_passwords_cleared'):
        body['node_passwords_cleared'] = rebind['node_passwords_cleared']
    elif cleared:
        body['node_passwords_cleared'] = cleared
    return body


@bp.route('/api/clusters/<cluster_id>', methods=['PUT'])
@require_auth(perms=['cluster.config'])
def update_cluster_config(cluster_id):
    """Update cluster configuration"""
    # NS Jul 2026 (CodeAnt re-scan auth-bypass/IDOR) — cluster-scoped route was missing the tenant gate
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    data = request.json
    if not isinstance(data, dict):
        return jsonify({'error': 'Expected a JSON object'}), 400
    mgr = cluster_managers[cluster_id]
    _perr = _via_proxy_error(data, getattr(mgr, 'cluster_type', 'proxmox'),
                             via_proxy_of(getattr(mgr, 'config', None)))
    if _perr:
        return _perr
    if getattr(mgr, 'cluster_type', None) == 'incus':
        return _update_incus_config(mgr, data)

    # Reject non-boolean pin flags before any assignment, so a partial apply
    # can't leave mgr.config half-mutated.
    for _bk in BOOLEAN_CONFIG_FIELDS:
        if _bk in data and type(data[_bk]) is not bool:
            return jsonify({'error': f"'{_bk}' must be a boolean"}), 400
    _cd_err = _cooldown_error(data) or _check_interval_error(data)
    if _cd_err:
        return _cd_err
    _xn_err = _transfer_network_error(data, mgr) or _node_ui_suffix_error(data)
    if _xn_err:
        return _xn_err
    _ne_err = _node_endpoints_error(data)
    if _ne_err:
        return _ne_err
    _err, rebind = _config_edit_checks(mgr, data)
    if _err:
        return _err
    # MK Dec 2026 - a body that names via_proxy or moves the reverse proxy goes under the lock a
    # re-configure checks the switch and swaps the manager under, and every switch is made under:
    # checked again there as it is now (_proxy_edit_checks). An edit of the proxy is stored
    # before it is answered, audited or acts past its config (_store_proxy_edit). Any other
    # edit as before
    locked = 'via_proxy' in data or _touches_proxy(mgr.config, data)
    with _adding if locked else nullcontext():
        _lerr, proxy_edit = _proxy_edit_checks(mgr, cluster_id, data, locked)
        if _lerr:
            return _lerr
        staged = _Staged(mgr.config) if proxy_edit else None
        if rebind:
            _rebind(mgr, rebind, cluster_id, staged)
        ep_cleared = [] if rebind or 'node_endpoints' not in data else _drop_moved_node_passwords(
            cluster_id, mgr.config.name, getattr(mgr.config, 'node_endpoints', None) or {}, data['node_endpoints'],
            staged)

        # update config - only allowed fields
        updated = []
        old_eps = dict(getattr(mgr.config, 'node_endpoints', None) or {})
        proxy_before = _proxy_state(mgr.config)
        for key, value in data.items():
            if key in ALLOWED_CONFIG_FIELDS and hasattr(mgr.config, key):
                old = getattr(mgr.config, key)
                setattr(mgr.config, key, value)
                updated.append(key)
        if 'node_endpoints' in updated:
            _once_stored(staged, lambda: _leave_a_dropped_endpoint(mgr, old_eps))

        if proxy_edit:
            _serr = _store_proxy_edit(cluster_id, staged, lambda: vars(mgr.config).update(staged.kept))
            if _serr:
                return _serr
        else:
            save_config()

    usr = getattr(request, 'session', {}).get('user', 'system')
    if rebind:
        log_audit(usr, 'cluster.endpoint_changed', f"Cluster {mgr.config.name}: "
                  f"{', '.join(rebind['moved'])} changed with the credential re-entered")
    log_audit(usr, 'cluster.config_changed', f"Cluster {mgr.config.name} config updated: {', '.join(updated)}")

    return jsonify(_proxy_edit_done(mgr, cluster_id, proxy_before, data, _with_cleared(
        {'message': 'Configuration updated successfully', 'updated_fields': updated}, rebind, ep_cleared)))


def _changed_meanwhile():
    return jsonify({'error': 'The cluster was re-configured meanwhile - nothing was changed',
                    'code': 'CLUSTER_CHANGED'}), 409


def _proxy_edit_done(mgr, cluster_id, before, data, body):
    """After PUT /api/clusters/<id> or PATCH .../config: the audit entry of the reverse
    proxy (_audit_proxy), a fresh login where via_proxy was switched or the proxy moved,
    and the warning in the answer when the edit touched it, the host or the certificate
    check."""
    _audit_proxy(getattr(request, 'session', {}).get('user', 'system'), cluster_id, mgr.config, before)
    if _proxy_moved(before, mgr.config):
        _after_proxy_switch(mgr)
    if {'via_proxy', 'host', 'ssl_verification'} & set(data):
        warnings = _proxy_warnings(mgr.config)
        if warnings:
            body['warnings'] = warnings
    return body


@bp.route('/api/clusters/<cluster_id>/config', methods=['PATCH'])
@require_auth(perms=['cluster.config'])
def update_cluster_config_live(cluster_id):
    """Update cluster configuration without restart"""
    # NS Jul 2026 (CodeAnt re-scan auth-bypass/IDOR) — cluster-scoped route was missing the tenant gate
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    data = request.json
    if not isinstance(data, dict):
        return jsonify({'error': 'Expected a JSON object'}), 400
    mgr = cluster_managers[cluster_id]
    _perr = _via_proxy_error(data, getattr(mgr, 'cluster_type', 'proxmox'),
                             via_proxy_of(getattr(mgr, 'config', None)))
    if _perr:
        return _perr
    if getattr(mgr, 'cluster_type', None) == 'incus':
        return _update_incus_config(mgr, data)

    # Reject non-boolean pin flags before any assignment, so a partial apply
    # can't leave mgr.config half-mutated.
    for _bk in BOOLEAN_CONFIG_FIELDS:
        if _bk in data and type(data[_bk]) is not bool:
            return jsonify({'error': f"'{_bk}' must be a boolean"}), 400
    _cd_err = _cooldown_error(data) or _check_interval_error(data)
    if _cd_err:
        return _cd_err
    _xn_err = _transfer_network_error(data, mgr) or _node_ui_suffix_error(data)
    if _xn_err:
        return _xn_err
    _ne_err = _node_endpoints_error(data)
    if _ne_err:
        return _ne_err
    _err, rebind = _config_edit_checks(mgr, data)
    if _err:
        return _err
    # as on PUT: a body that names via_proxy or moves the proxy under the lock, checked again
    # there; an edit of the proxy stored before it is answered or acts past its config
    locked = 'via_proxy' in data or _touches_proxy(mgr.config, data)
    with _adding if locked else nullcontext():
        _lerr, proxy_edit = _proxy_edit_checks(mgr, cluster_id, data, locked)
        if _lerr:
            return _lerr
        staged = _Staged(mgr.config) if proxy_edit else None
        if rebind:
            _rebind(mgr, rebind, cluster_id, staged)
        ep_cleared = [] if rebind or 'node_endpoints' not in data else _drop_moved_node_passwords(
            cluster_id, mgr.config.name, getattr(mgr.config, 'node_endpoints', None) or {}, data['node_endpoints'],
            staged)

        updated = []
        old_eps = dict(getattr(mgr.config, 'node_endpoints', None) or {})
        proxy_before = _proxy_state(mgr.config)
        for key, value in data.items():
            if key in ALLOWED_CONFIG_FIELDS and hasattr(mgr.config, key):
                setattr(mgr.config, key, value)
                updated.append(key)
        if 'node_endpoints' in updated:
            _once_stored(staged, lambda: _leave_a_dropped_endpoint(mgr, old_eps))

        if proxy_edit:
            _serr = _store_proxy_edit(cluster_id, staged, lambda: vars(mgr.config).update(staged.kept))
            if _serr:
                return _serr
        else:
            save_config()
    usr = getattr(request, 'session', {}).get('user', 'system')
    if rebind:
        log_audit(usr, 'cluster.endpoint_changed',
                  f"Cluster {mgr.config.name}: {', '.join(rebind['moved'])} changed with the "
                  f"credential re-entered")
    # MK Oct 2026 - the settings tab saves through here, and nothing of it reached the audit log
    if updated:
        log_audit(usr, 'cluster.config_changed', f"Cluster {mgr.config.name} config updated: "
                  f"{', '.join(updated)}")

    return jsonify(_proxy_edit_done(mgr, cluster_id, proxy_before, data, _with_cleared(
        {'message': 'Configuration updated successfully', 'updated_fields': updated}, rebind, ep_cleared)))


@bp.route('/api/clusters/<cluster_id>/cpu-compatibility', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_cpu_compatibility(cluster_id):
    """CPU compatibility matrix for EVC-like migration safety"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # every running guest of the cluster and the CPU of every node, one config read per
    # guest: not for a caller confined to some guests, and refused before that walk
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    mgr = cluster_managers[cluster_id]
    try:
        matrix = mgr._get_cpu_compatibility_matrix()
        return jsonify(matrix)
    except Exception as e:
        return jsonify({'error': safe_error(e)}), 500


@bp.route('/api/clusters/<cluster_id>/predictive-analysis', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_predictive_analysis(cluster_id):
    """Get predictive load analysis for all nodes"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # the load forecast of every node; balancing is cluster configuration
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    mgr = cluster_managers[cluster_id]
    result = mgr.get_predictive_analysis()
    return jsonify({
        'nodes': result,
        'enabled': getattr(mgr.config, 'predictive_balancing', False),
        'threshold': getattr(mgr.config, 'predictive_threshold', PREDICTIVE_THRESHOLD_DEFAULT),
    })


@bp.route('/api/clusters/<cluster_id>/excluded-nodes', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_excluded_nodes(cluster_id):
    """Get list of nodes excluded from balancing
    
    NS: Feature request - allow excluding specific nodes from VM balancing
    Similar to ProxLB's exclude hosts feature
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    excluded = getattr(mgr.config, 'excluded_nodes', []) or []
    
    return jsonify({
        'excluded_nodes': excluded,
        'cluster_id': cluster_id
    })


@bp.route('/api/clusters/<cluster_id>/excluded-nodes', methods=['PUT'])
@require_auth(perms=['cluster.config'])
def set_excluded_nodes(cluster_id):
    """Set list of nodes excluded from balancing
    
    NS: Feature request - allow excluding specific nodes from VM balancing
    Request body: { "excluded_nodes": ["node1", "node2"] }
    
    Excluded nodes will:
    - NOT be targets for automatic VM balancing
    - NOT be targets for balancing-related live migrations
    - NOT be included in balancing score calculations
    
    Note: Manual migrations TO excluded nodes are still allowed
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    data = request.get_json() or {}
    excluded_nodes = data.get('excluded_nodes', [])
    
    # same shape as fallback_hosts above: durable, reloaded at start, previously unbounded
    excluded_nodes, _lerr = bounded_list(excluded_nodes, max_items=512, max_length=253,
                                         name='excluded_nodes')
    if _lerr:
        return jsonify({'error': _lerr}), 400
    
    mgr = cluster_managers[cluster_id]
    mgr.config.excluded_nodes = excluded_nodes
    
    # Save to database
    try:
        db = get_db()
        cursor = db.conn.cursor()
        cursor.execute(
            'UPDATE clusters SET excluded_nodes = ? WHERE id = ?',
            (json.dumps(excluded_nodes), cluster_id)
        )
        db.conn.commit()
    except Exception as e:
        logging.error(f"Failed to save excluded_nodes: {e}")
        return jsonify({'error': safe_error(e, 'Database operation failed')}), 500
    
    log_audit(request.session['user'], 'cluster.excluded_nodes_changed', 
              f"Cluster {mgr.config.name}: excluded nodes set to {excluded_nodes}")
    
    return jsonify({
        'success': True,
        'excluded_nodes': excluded_nodes,
        'message': f'{len(excluded_nodes)} node(s) excluded from balancing'
    })


@bp.route('/api/clusters/<cluster_id>/excluded-nodes/<node>', methods=['POST'])
@require_auth(perms=['cluster.config'])
def add_excluded_node(cluster_id, node):
    """Add a single node to the exclusion list"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    excluded = getattr(mgr.config, 'excluded_nodes', []) or []
    
    if node not in excluded:
        excluded.append(node)
        mgr.config.excluded_nodes = excluded
        
        # Save to database
        try:
            db = get_db()
            cursor = db.conn.cursor()
            cursor.execute(
                'UPDATE clusters SET excluded_nodes = ? WHERE id = ?',
                (json.dumps(excluded), cluster_id)
            )
            db.conn.commit()
        except Exception as e:
            logging.error(f"Failed to save excluded_nodes: {e}")
            return jsonify({'error': safe_error(e, 'Database operation failed')}), 500
        
        log_audit(request.session['user'], 'cluster.node_excluded', 
                  f"Node {node} excluded from balancing in cluster {mgr.config.name}")
    
    return jsonify({
        'success': True,
        'excluded_nodes': excluded,
        'message': f'Node {node} excluded from balancing'
    })


@bp.route('/api/clusters/<cluster_id>/excluded-nodes/<node>', methods=['DELETE'])
@require_auth(perms=['cluster.config'])
def remove_excluded_node(cluster_id, node):
    """Remove a node from the exclusion list"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    excluded = getattr(mgr.config, 'excluded_nodes', []) or []
    
    if node in excluded:
        excluded.remove(node)
        mgr.config.excluded_nodes = excluded
        
        # Save to database
        try:
            db = get_db()
            cursor = db.conn.cursor()
            cursor.execute(
                'UPDATE clusters SET excluded_nodes = ? WHERE id = ?',
                (json.dumps(excluded), cluster_id)
            )
            db.conn.commit()
        except Exception as e:
            logging.error(f"Failed to save excluded_nodes: {e}")
            return jsonify({'error': safe_error(e, 'Database operation failed')}), 500
        
        log_audit(request.session['user'], 'cluster.node_included', 
                  f"Node {node} re-included in balancing for cluster {mgr.config.name}")
    
    return jsonify({
        'success': True,
        'excluded_nodes': excluded,
        'message': f'Node {node} re-included in balancing'
    })


# ============================================
# Excluded VMs from Balancing API
# MK: VMs that should not be auto-migrated
# ============================================

@bp.route('/api/clusters/<cluster_id>/excluded-vms', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_excluded_vms(cluster_id):
    """Get list of VMs excluded from load balancing"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    
    try:
        db = get_db()
        cursor = db.conn.cursor()
        
        # MK: Ensure table exists (migration for existing databases)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS balancing_excluded_vms (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cluster_id TEXT NOT NULL,
                vmid INTEGER NOT NULL,
                reason TEXT,
                created_by TEXT,
                created_at TEXT,
                UNIQUE(cluster_id, vmid)
            )
        ''')
        
        cursor.execute(
            'SELECT vmid, reason, created_by, created_at FROM balancing_excluded_vms WHERE cluster_id = ?',
            (cluster_id,)
        )
        excluded = []
        for row in cursor.fetchall():
            excluded.append({
                'vmid': row['vmid'],
                'reason': row['reason'],
                'created_by': row['created_by'],
                'created_at': row['created_at']
            })

        # sec (private disclosure Sep 2026 — audit LOW): confine the LB-excluded list to VMs the
        # caller can access (was every excluded VM cluster-wide). Admins/plain operators keep all.
        excluded = scope_vm_rows(cluster_id, excluded)

        # Get VM names for display
        vms = mgr.get_vm_resources() if mgr.is_connected else []
        vm_names = {vm['vmid']: vm.get('name', f"VM {vm['vmid']}") for vm in vms if vm.get('vmid')}
        
        for ex in excluded:
            ex['name'] = vm_names.get(ex['vmid'], f"VM {ex['vmid']}")
        
        return jsonify({
            'excluded_vms': excluded,
            'cluster_id': cluster_id
        })
    except Exception as e:
        logging.error(f"Error getting excluded VMs: {e}")
        return jsonify({'error': safe_error(e, 'Operation failed')}), 500


def _excluded_vm_authorized(cluster_id, vmid):
    """Per-VM gate for the balancing-exclusion writes (the read side uses scope_vm_rows)."""
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import user_can_access_vm
    try:
        return user_can_access_vm(
            build_authz_user(request.session.get('user', ''), request.session),
            cluster_id, int(vmid), 'vm.config')
    except (TypeError, ValueError):
        return False


@bp.route('/api/clusters/<cluster_id>/excluded-vms/<int:vmid>', methods=['POST'])
@require_auth(perms=['cluster.config'])
def add_excluded_vm(cluster_id, vmid):
    """Add a VM to the exclusion list for load balancing"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    # sec (audit): the GET sibling was scoped; these writes took the URL vmid on trust
    if not _excluded_vm_authorized(cluster_id, vmid):
        return jsonify({'error': 'Access denied to this VM'}), 403

    mgr = cluster_managers[cluster_id]
    data = request.json or {}
    reason = data.get('reason', 'Manually excluded')
    user = request.session.get('user', 'system')

    if mgr.set_vm_balancing_excluded(vmid, True, reason, user):
        log_audit(user, 'cluster.vm_excluded', 
                  f"VM {vmid} excluded from balancing for cluster {mgr.config.name} (reason: {reason})")
        return jsonify({
            'success': True,
            'vmid': vmid,
            'message': f'VM {vmid} excluded from balancing'
        })
    else:
        return jsonify({'error': 'Failed to exclude VM'}), 500


@bp.route('/api/clusters/<cluster_id>/excluded-vms/<int:vmid>', methods=['DELETE'])
@require_auth(perms=['cluster.config'])
def remove_excluded_vm(cluster_id, vmid):
    """Remove a VM from the exclusion list"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    if not _excluded_vm_authorized(cluster_id, vmid):
        return jsonify({'error': 'Access denied to this VM'}), 403
    
    mgr = cluster_managers[cluster_id]
    user = request.session.get('user', 'system')
    
    if mgr.set_vm_balancing_excluded(vmid, False, user=user):
        log_audit(user, 'cluster.vm_included', 
                  f"VM {vmid} re-included in balancing for cluster {mgr.config.name}")
        return jsonify({
            'success': True,
            'vmid': vmid,
            'message': f'VM {vmid} re-included in balancing'
        })
    else:
        return jsonify({'error': 'Failed to include VM'}), 500


# NS: Pool exclusion from auto-balancing
@bp.route('/api/clusters/<cluster_id>/excluded-pools', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_excluded_pools(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # the pools of every tenant on the cluster, as the excluded nodes above
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    mgr = cluster_managers.get(cluster_id)
    if not mgr: return jsonify({'error': 'Cluster not found'}), 404
    pools = mgr.get_balancing_excluded_pools()
    # get details from DB
    db = get_db()
    rows = db.query('SELECT pool_name, reason, created_by, created_at FROM balancing_excluded_pools WHERE cluster_id = ?', (cluster_id,)) or []
    return jsonify([dict(r) for r in rows])


@bp.route('/api/clusters/<cluster_id>/excluded-pools/<pool_name>', methods=['POST'])
@require_auth(perms=['cluster.config'])
def exclude_pool(cluster_id, pool_name):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    mgr = cluster_managers.get(cluster_id)
    if not mgr: return jsonify({'error': 'Cluster not found'}), 404
    data = request.json or {}
    user = getattr(request, 'session', {}).get('user', 'system')
    reason = data.get('reason', 'Manually excluded')
    if mgr.set_pool_balancing_excluded(pool_name, True, reason, user):
        log_audit(user, 'cluster.pool_excluded', f"Pool '{pool_name}' excluded from balancing")
        return jsonify({'success': True, 'message': f"Pool '{pool_name}' excluded"})
    return jsonify({'error': 'Failed'}), 500


@bp.route('/api/clusters/<cluster_id>/excluded-pools/<pool_name>', methods=['DELETE'])
@require_auth(perms=['cluster.config'])
def include_pool(cluster_id, pool_name):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    mgr = cluster_managers.get(cluster_id)
    if not mgr: return jsonify({'error': 'Cluster not found'}), 404
    user = getattr(request, 'session', {}).get('user', 'system')
    if mgr.set_pool_balancing_excluded(pool_name, False, user=user):
        log_audit(user, 'cluster.pool_included', f"Pool '{pool_name}' re-included in balancing")
        return jsonify({'success': True, 'message': f"Pool '{pool_name}' included"})
    return jsonify({'error': 'Failed'}), 500


@bp.route('/api/clusters/<cluster_id>/fallback-hosts', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_fallback_hosts(cluster_id):
    """Get list of fallback hosts for HA"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # the addresses of the nodes
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    fallback = getattr(mgr.config, 'fallback_hosts', []) or []
    
    return jsonify({
        'fallback_hosts': fallback,
        'cluster_id': cluster_id
    })


@bp.route('/api/clusters/<cluster_id>/fallback-hosts', methods=['PUT'])
@require_auth(perms=['cluster.config'])
def set_fallback_hosts(cluster_id):
    """Set list of fallback hosts for HA
    
    Request body: { "fallback_hosts": ["192.168.1.2", "192.168.1.3"] }
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    data = request.get_json() or {}
    fallback_hosts = data.get('fallback_hosts', [])
    
    # MK Sep 2026 - the type check was the whole validation, so one request could store
    # a million entries of a megabyte each. They are durable and get loaded back into
    # mgr.config on every start.
    fallback_hosts, _lerr = bounded_list(fallback_hosts, max_items=32, max_length=253,
                                         name='fallback_hosts')
    if _lerr:
        return jsonify({'error': _lerr}), 400
    
    mgr = cluster_managers[cluster_id]
    # a new fallback host gets the stored credential on the next reconnect
    edit = {'fallback_hosts': fallback_hosts,
            **{k: data[k] for k in ('pass', 'api_token_secret') if k in data}}
    _err, rebind = _config_edit_checks(mgr, edit)
    if _err:
        return _err
    fallback_hosts = edit['fallback_hosts']
    if rebind:
        _rebind(mgr, rebind, cluster_id)
    mgr.config.fallback_hosts = fallback_hosts
    
    # Save to database
    try:
        if rebind:
            # the credential changed with it, so the whole row
            save_config()
        db = get_db()
        cursor = db.conn.cursor()
        cursor.execute(
            'UPDATE clusters SET fallback_hosts = ? WHERE id = ?',
            (json.dumps(fallback_hosts), cluster_id)
        )
        db.conn.commit()
    except Exception as e:
        logging.error(f"Failed to save fallback_hosts: {e}")
        return jsonify({'error': safe_error(e, 'Database operation failed')}), 500
    
    log_audit(request.session['user'], 'cluster.fallback_hosts_changed', 
              f"Cluster {mgr.config.name}: fallback hosts set to {fallback_hosts}")
    
    return jsonify(_with_cleared({
        'success': True,
        'fallback_hosts': fallback_hosts,
        'message': f'{len(fallback_hosts)} fallback host(s) configured'
    }, rebind))


@bp.route('/api/clusters/<cluster_id>/migrations', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_migration_log(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    # sec (audit): rows are per-VM ({vm, vmid, from_node, to_node, success}) and vm.view is a
    # default viewer perm — the sibling /tasks route right below was scoped, this one wasn't.
    return jsonify(scope_vm_rows(cluster_id, cluster_managers[cluster_id].last_migration_log or []))


@bp.route('/api/clusters/<cluster_id>/tasks', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_cluster_tasks(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    
    if not mgr.is_connected:
        return jsonify([])

    limit = bounded_limit(request.args.get('limit'), 50, 1000)
    tasks = mgr.get_tasks(limit=limit) or []

    # sec (private disclosure Sep 2026 — audit M3): the task log carries per-VM UPIDs (vmid/node/type,
    # PVE user) and was returned to any cluster-reaching caller. Admins and plain cluster-wide operators
    # keep the full log; a pool-/ACL-scoped caller sees only tasks for VMs they can access (node/cluster
    # tasks are dropped for them). Mirrors the /resources confinement predicate.
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.api.helpers import caller_is_scoped
    authz = build_authz_user(request.session.get('user', ''), request.session)
    if not caller_is_scoped(authz, cluster_id):
        return jsonify(tasks)   # admin or plain cluster-wide operator → full log
    # one read of the account for up to 1000 rows (user_vm_access), not the per-VM gate per row
    may_view = user_vm_access(authz, cluster_id, 'vm.view')

    def _task_vmid(t):
        for k in ('vmid', 'id'):
            try:
                return int(t.get(k))
            except (TypeError, ValueError):
                continue
        return None

    # MK Dec 2026 - an Incus create, clone, pull or import of the caller's own that has no vmid
    # yet stays in its list too, as its status and log routes answer it (api/nodes.py)
    owner = getattr(mgr, 'new_task_owner', None) if getattr(mgr, 'cluster_type', None) == 'incus' else None
    from pegaprox.api.helpers import started_incus_task

    def _own_new(t):
        if not callable(owner):
            return False
        new, starter = owner(t.get('upid'))
        return bool(new) and started_incus_task(mgr, t.get('upid'), starter, authz)

    out = [t for t in tasks
           if ((_v := _task_vmid(t)) is not None and may_view(_v)) or (_v is None and _own_new(t))]
    return jsonify(out)


# MK May 2026 — Backup SLA tracking. For each VM/CT in the cluster, find the
# most recent backup across all backup-capable storages (vzdump on local/NFS/etc.
# + PBS via the matching pbs_managers entry if any). Compare age vs the
# configured cluster setting `backup_sla_max_age_hours`. Status:
#   ok        — last backup within 80% of the threshold
#   warning   — between 80% and 100% (approaching breach)
#   breached  — past the threshold
#   no-backup — never backed up
#   unknown   - no backup within the target was found while a node or a store a
#               newer one may lie on did not answer, for at most the target (#1416)
#   disabled  — SLA tracking is off for this cluster
@bp.route('/api/clusters/<cluster_id>/backup-sla', methods=['GET'])
@require_auth(perms=['backup.view'])
def get_backup_sla(cluster_id):
    import time
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    mgr = cluster_managers[cluster_id]
    if not mgr.is_connected:
        return jsonify({'enabled': False, 'error': 'cluster offline'}), 503

    max_age = int(getattr(mgr.config, 'backup_sla_max_age_hours', 0) or 0)
    # allow override via query for ad-hoc inspection without saving the setting
    try:
        override = int(request.args.get('max_age_hours', 0))
        if override > 0:
            max_age = override
    except (TypeError, ValueError):
        pass

    now = int(time.time())

    # 1) gather VMs from cluster
    try:
        # sec (private disclosure Sep 2026 — audit HIGH): this report emitted a per-VM row for
        # every guest (vmid, name, node, status, backup age) to any backup.view holder admitted by
        # the pool/ACL fallback — the most complete inventory of the report family, and it flags the
        # unbacked guests. Scope it per-VM like its costs/power/top-vms siblings.
        raw = mgr.get_vm_resources()
        # MK Nov 2026 - a guest list that did not answer is no cluster without guests
        if getattr(raw, 'unavailable', False):
            return jsonify({'error': 'Could not read the guests of this cluster', 'code': 'PVE_READ_FAILED'}), 502
        vms = scope_vm_rows(cluster_id, raw or [])
    except Exception as e:
        return jsonify({'error': f'failed to enumerate VMs: {e}'}), 502

    # 2) most-recent backup ts per (vmtype, vmid) across local backup storages
    base = f"https://{mgr.host}:{mgr.api_port}/api2/json"
    try:
        nodes_resp = mgr._create_session().get(f"{base}/nodes", timeout=10)
    except Exception as e:
        logging.warning(f"[BACKUP_SLA] node list of {cluster_id} not read: {e}")
        return pve_unreachable('the nodes of this cluster')
    # MK Nov 2026 - without the node list every guest read as never backed up
    if nodes_resp.status_code != 200:
        return pve_read_failed(nodes_resp.status_code, nodes_resp.text, 'the nodes of this cluster')
    listed = nodes_resp.json().get('data') or []
    nodes = [n['node'] for n in listed if n.get('status') == 'online']
    found, unread = _sla_scan(mgr, base, nodes)
    unread = _sla_offline(mgr, listed) + unread
    last_backup = _sla_newest(found)

    # 3) evaluate per VM
    out_vms = []
    counts = {'ok': 0, 'warning': 0, 'breached': 0, 'no_backup': 0, 'unknown': 0, 'disabled': 0}
    for r, status, info in _sla_judge(vms, last_backup, unread, max_age, now):
        ts = info['ts'] if info else 0
        counts[status.replace('-', '_')] = counts.get(status.replace('-', '_'), 0) + 1
        out_vms.append({
            'vmid': str(r.get('vmid', '')),
            'type': 'vm' if r.get('type') == 'qemu' else 'ct',
            'name': r.get('name', ''),
            'node': r.get('node', ''),
            'status': r.get('status', ''),
            'last_backup_ts': ts,
            'age_hours': round((now - ts) / 3600, 1) if ts else None,
            'sla_status': status,
            'backup_source': info['source'] if info else None,
        })

    # sort: breached > no-backup > warning > unknown > ok > disabled, then by age desc
    rank = {'breached': 0, 'no-backup': 1, 'warning': 2, 'unknown': 3, 'ok': 4, 'disabled': 5}
    out_vms.sort(key=lambda v: (rank.get(v['sla_status'], 6), -(v['age_hours'] or 0)))

    total = len(out_vms)
    # a guest whose backups were not read is neither in nor out of the target
    measurable = total - counts.get('disabled', 0) - counts.get('unknown', 0)
    pct = round(100 * counts.get('ok', 0) / measurable, 1) if measurable else None

    unread = [{'storage': u.get('storage'), 'node': u.get('node'), 'error': u.get('error')} for u in unread]

    # MK Nov 2026 - a pool or ACL confined caller learns how many stores were not read, not
    # their names or the nodes they sit on (it may see neither)
    if unread:
        from pegaprox.api.helpers import caller_is_scoped
        if caller_is_scoped(build_authz_user(request.session.get('user', ''), request.session), cluster_id):
            unread = [{'storage': None, 'node': None, 'error': u.get('error')} for u in unread]

    return jsonify({
        'enabled': max_age > 0,
        'max_age_hours': max_age,
        'now': now,
        'cluster_id': cluster_id,
        'summary': {
            'total': total,
            'ok': counts.get('ok', 0),
            'warning': counts.get('warning', 0),
            'breached': counts.get('breached', 0),
            'no_backup': counts.get('no_backup', 0),
            'unknown': counts.get('unknown', 0),
            'disabled': counts.get('disabled', 0),
            'compliance_pct': pct,
        },
        'vms': out_vms,
        # the storages and nodes whose backups are not in the ages above: a guest without a
        # backup within the target that may have one there is unknown, not breached
        'unread': unread,
    })


# MK Nov 2026 - the backup scan of the SLA read every backup storage on every node one after
# the other: a shared PBS store 200 times at 200 nodes, minutes for one answer. Now the node
# lists and then the stores are read this many at a time, a shared store once (from the next
# node that lists it when a read fails), and the whole scan ends within the deadline
_SLA_WORKERS = 8
_SLA_LIST_DEADLINE = 15
_SLA_DEADLINE = 60
_SLA_SHARED_TRIES = 3


def _sla_left(end, cap):
    """Seconds a request may still wait: at most `cap`, never past the monotonic `end`."""
    import time
    return cap if end is None else min(cap, end - time.monotonic())


def _sla_storages(mgr, base, node, end=None):
    """The backup storages `node` lists, or a str with why they could not be read."""
    if _sla_left(end, 1) <= 0:
        return 'the storage list did not answer in time'
    try:
        r = mgr._create_session().get(f"{base}/nodes/{node}/storage", timeout=_sla_left(end, 10))
        if r.status_code != 200:
            return f'the storage list answered HTTP {r.status_code}'
        return [st for st in (r.json().get('data') or []) if isinstance(st, dict) and st.get('storage')
                and 'backup' in (st.get('content') or '') and st.get('enabled', 1)]
    except Exception as e:
        return f'the storage list did not answer ({type(e).__name__})'


def _sla_content(mgr, base, nodes, storage, end=None):
    """(items, node, None) of the first of `nodes` that lists the backups of `storage`, or
    (None, last node tried, why)."""
    why, node = 'not read', None
    for node in nodes:
        if _sla_left(end, 1) <= 0:
            return None, node, 'did not answer in time'
        try:
            r = mgr._create_session().get(f"{base}/nodes/{node}/storage/{storage}/content",
                                          params={'content': 'backup'},
                                          timeout=(_sla_left(end, 5), _sla_left(end, 30)))
            if r.status_code == 200:
                return (r.json().get('data') or []), node, None
            why = f'HTTP {r.status_code}'
        except Exception as e:
            why = f'no answer ({type(e).__name__})'
    return None, node, why


def _sla_scan(mgr, base, nodes):
    """([(storage type, backup items)], unread) for the online `nodes`. unread: one
    {storage, node, error} per storage list or store that was not read, a store with
    shared: whether every node could have written to it."""
    import time
    from pegaprox.utils.concurrent import run_per_node, yield_to_hub
    yield_to_hub()   # the hub's clock, which the deadlines go by, is the one of its last turn
    started = time.monotonic()
    unread = []
    # each deadline holds for its whole step: no read starts after it, none waits past it
    lists_end = started + _SLA_LIST_DEADLINE
    lists = run_per_node({n: (lambda node: _sla_storages(mgr, base, node, lists_end)) for n in nodes},
                         max_concurrent=_SLA_WORKERS, timeout=_SLA_LIST_DEADLINE, whole=True)
    shared, local = {}, {}
    for node in nodes:
        got = lists.get(node)
        if not isinstance(got, list):
            unread.append({'storage': None, 'node': node, 'error': got or 'the storage list did not answer in time'})
            continue
        for st in got:
            if PegaProxManager._storage_is_shared(st):
                # the nodes that have it active first
                entry = shared.setdefault(st['storage'], {'type': st.get('type'), 'on': [], 'off': []})
                entry['on' if st.get('active', 1) else 'off'].append(node)
            else:
                local[(node, st['storage'])] = st.get('type')
    end = started + _SLA_DEADLINE
    jobs, types = {}, {}
    for name, entry in shared.items():
        tries = (entry['on'] + entry['off'])[:_SLA_SHARED_TRIES]
        jobs[('shared', name)] = (lambda key, tries=tries: _sla_content(mgr, base, tries, key[1], end))
        types[('shared', name)] = entry['type']
    for (node, name), st_type in local.items():
        jobs[('local', node, name)] = (lambda key: _sla_content(mgr, base, [key[1]], key[2], end))
        types[('local', node, name)] = st_type
    left = max(end - time.monotonic(), 0)
    done = run_per_node(jobs, max_concurrent=_SLA_WORKERS, timeout=left, whole=True) if left > 0 else {}
    found = []
    read = [(None, node) for node in nodes if isinstance(lists.get(node), list)]
    for key in jobs:
        items, node, why = done.get(key) or (None, key[1] if key[0] == 'local' else None, 'did not answer in time')
        if items is None:
            unread.append({'storage': key[-1], 'node': node, 'error': why, 'shared': key[0] == 'shared'})
        else:
            found.append((types[key], items))
            read.append((key[1], None) if key[0] == 'shared' else (key[2], key[1]))
    if unread:
        logging.warning(f"[BACKUP_SLA] {len(unread)} backup storage read(s) failed for {getattr(mgr, 'id', '?')}")
    return found, _sla_since(mgr, read, unread)


def _sla_offline(mgr, listed):
    """One unread entry per node of a /nodes answer that is not online: nothing on its own
    storages was read. A rebooting node is one of them (#1416)."""
    return _sla_since(mgr, (), [{'storage': None, 'node': n['node'], 'error': f"the node is {n.get('status') or 'not online'}"}
                                for n in listed if isinstance(n, dict) and n.get('node') and n.get('status') != 'online'])


# MK Dec 2026 (#1416) - a backup server that stays down kept every guest unknown, and so the
# alert quiet, for as long as it was down: the very outage the alert is there for. So this
# process keeps, per cluster, (first, last) of each node and store that does not answer: the
# scans that first and last found it failing. A scan that reads it drops the entry.
# Only hours the scans saw it down count. A cluster without an SLA alert rule is scanned only
# when its SLA page is opened: a node found rebooting there, up again, and found rebooting
# once more a day later read as lapsed at once, though it was no day down.
# Keyed (store, node): (None, node) for a node, (store, node) for the own store of a node,
# (store, None) for a shared store
_SLA_DOWN_SINCE = {}
# a failing scan longer than this after the last one that found the same node or store failing
# starts a new count, the node or store may have been up in between: three times the longest
# the alert loop keeps a scan (_SLA_SCAN_TTL in background/alerts.py). The loop looks at the
# scan of a cluster an enabled SLA rule watches on every pass, also while the rule is held
# back by the cooldown, so while it runs and keeps up its scans lie well within this; a pass
# that takes longer widens it (_sla_gap). A cluster only its page scans (no SLA rule, alerts
# off, or on an HA standby, which runs no loop) counts over page opens no more than this
# apart, two far apart are never one count
_SLA_DOWN_GAP = 30 * 60
# how long a cluster none of whose scans reads even its node list keeps its counts running
# (_sla_nothing_read): long enough for a restart of the PVE API or a short network cut, short
# enough that a day without a view never joins two outages into one
_SLA_NOTHING_READ_MAX = 2 * 3600
# cluster id -> since when no scan has read its node list
_SLA_NOTHING_READ_SINCE = {}


def _sla_gap(now):
    """_SLA_DOWN_GAP, or twice the longest of the last few passes of the alert loop when that is
    longer: a cluster the loop scanned early in one pass and late in the next one."""
    from pegaprox.background.alerts import longest_recent_pass
    return max(_SLA_DOWN_GAP, 2 * longest_recent_pass(now))


def _sla_since(mgr, read, unread):
    """Drops the entry of each key in `read` and gives each `unread` entry since: when a scan
    first found it not answering, of the scans since its last read that found it so with no
    more than _sla_gap between two of them. Only a scan that read the node list gets here."""
    import time
    now = int(time.time())
    _SLA_NOTHING_READ_SINCE.pop(getattr(mgr, 'id', None), None)
    gap = _sla_gap(now)
    down = _SLA_DOWN_SINCE.setdefault(getattr(mgr, 'id', None), {})
    for key in read:
        down.pop(key, None)
    for u in unread:
        key = (u.get('storage'), None if u.get('shared') else u.get('node'))
        first, last = down.get(key) or (now, now)
        if now - last > gap:
            first = now
        down[key] = (first, now)
        u['since'] = first
    return unread


def _sla_nothing_read(mgr):
    """A scan that read nothing of the cluster, not even its node list. Every node and store
    found failing went on failing as far as anyone can tell, so each count that still runs
    (last found failing no more than _sla_gap ago) runs on as if this scan had found it so
    too, up to _SLA_NOTHING_READ_MAX after the first scan that read nothing. None is dropped,
    nothing was read, and none starts, nothing was found failing either. A count that already
    ended stays ended: the next scan that finds it failing starts it anew, as it would have
    without this one. Past that time none is kept running, each ends by the gap: a node found
    rebooting before and again after a day without a view was not down all day."""
    import time
    now = int(time.time())
    cid = getattr(mgr, 'id', None)
    if now - _SLA_NOTHING_READ_SINCE.setdefault(cid, now) > _SLA_NOTHING_READ_MAX:
        return
    gap = _sla_gap(now)
    down = _SLA_DOWN_SINCE.get(cid) or {}
    for key, (first, last) in list(down.items()):
        if now - last <= gap:
            down[key] = (first, now)


def _sla_lapsed(unread, max_age, now):
    """The entries of `unread` that have not answered for the target or longer: they hold no
    guest back, whose backups went unseen as long as the target allows (the same bound as a
    guest's own backup, which is breached at an age of the target)."""
    return [u for u in unread if now - u.get('since', now) >= max_age * 3600]


def _sla_newest(found):
    """(type, vmid) -> {ts, source, volid} of the newest backup of each guest in what
    _sla_scan found."""
    newest = {}
    for st_type, items in found:
        for item in items:
            ts = int(item.get('ctime') or 0)
            if not ts:
                continue
            vmid = str(item.get('vmid') or '')
            if not vmid:
                continue
            # vmtype from volid prefix: "vzdump-qemu-100..." or "vzdump-lxc-..."
            # JB Nov 2026 - after the colon: a storage named lxc-backups made every VM on it a container
            volid = (item.get('volid') or '').split(':', 1)[-1]
            if 'qemu' in volid:
                vt = 'qemu'
            elif 'lxc' in volid or 'openvz' in volid:
                vt = 'lxc'
            else:
                # PBS volids: "<store>:backup/<type>/<id>/<time>"
                after = volid.split('backup/', 1)[1] if 'backup/' in volid else ''
                vt = 'qemu' if after.startswith('vm/') else 'lxc' if after.startswith('ct/') else ''
            if not vt:
                continue
            key = (vt, vmid)
            prev = newest.get(key)
            if not prev or ts > prev['ts']:
                newest[key] = {'ts': ts, 'source': 'pbs' if 'pbs' in (st_type or '').lower() else 'local', 'volid': volid}
    return newest


def _sla_judge(rows, newest, unread, max_age, now):
    """[(row, sla state, newest backup or None)] of the guests in `rows`.

    MK Dec 2026 (#1416) - a node that reboots answered no storage list, a backup server that
    runs on it no content, and every guest without a backup found read as breached: the
    alert of a 2 node cluster went off at 0 %. While anything in `unread` was not read, a
    guest without a backup within the target is unknown. A shared store could hold the
    backups of any guest, and so could the own store of any node: HA or an evacuation moves
    a guest off the node that reboots, and its newer backups stay behind on that node. Only
    a guest judged on everything read is breached or without a backup, and so is every one
    once all in `unread` has not answered for the target (_sla_lapsed).

    This is the strict rule, on purpose: one entry still within the target keeps every such
    guest unknown, also while another one has lapsed. A backup server down for two days
    fires, and a node that reboots meanwhile pauses that alert until the node is read again
    or lapses too: it has no value, or, when some guests have a recent backup on what was
    read, the value of those alone, none of them missed. It is not sent again and may
    resolve. Holding back only the guests that could have a newer backup on the entry within
    the target cannot be decided per guest: the scan never saw what that entry holds now,
    and a backup written there just before it stopped answering may be of any guest, by a
    job or a manual vzdump to that store, or of one HA moved off the node since."""
    max_s = max_age * 3600
    warn_at = int(max_s * 0.8)
    # strict: any entry within the target holds back every guest without a recent backup
    held = len(_sla_lapsed(unread, max_age, now)) < len(unread)
    out = []
    for r in rows:
        rtype = r.get('type')
        if rtype not in ('qemu', 'lxc'):
            continue
        info = newest.get((rtype, str(r.get('vmid', ''))))
        age = now - info['ts'] if info else None
        if max_age <= 0:
            state = 'disabled'
        elif age is not None and age < warn_at:
            state = 'ok'
        elif age is not None and age < max_s:
            state = 'warning'
        elif held:
            state = 'unknown'
        else:
            state = 'breached' if info else 'no-backup'
        out.append((r, state, info))
    return out


@bp.route('/api/clusters/<cluster_id>/backup-sla/config', methods=['PUT'])
@require_auth(perms=['cluster.config'])
def set_backup_sla_config(cluster_id):
    """Update the cluster-level Backup SLA target. Body: {max_age_hours: int}."""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    data = request.get_json(silent=True) or {}
    try:
        v = int(data.get('max_age_hours', 0) or 0)
        if v < 0 or v > 24 * 365:
            return jsonify({'error': 'max_age_hours must be 0..8760'}), 400
    except (TypeError, ValueError):
        return jsonify({'error': 'max_age_hours must be int'}), 400
    mgr = cluster_managers[cluster_id]
    mgr.config.backup_sla_max_age_hours = v
    try:
        from pegaprox.core.config import save_config
        save_config()
    except Exception as e:
        return jsonify({'error': f'persist failed: {e}'}), 500
    log_audit(request.session.get('user', 'admin'),
              'cluster.backup_sla_set',
              f'cluster={cluster_id} max_age_hours={v}')
    return jsonify({'ok': True, 'max_age_hours': v})


# MK Oct 2026 - the guests no backup job covers, on every cluster the caller reaches.
# Proxmox answers it in one call per cluster (/cluster/backup-info/not-backed-up); the
# read is shared with the backup_coverage alert (background/alert_events.py), so a page
# that stays open and the alert tick ask a cluster once between them.
COVERAGE_MAX_AGE = 120
COVERAGE_REFRESH_AGE = 10


@bp.route('/api/backup-coverage', methods=['GET'])
@require_auth(perms=['backup.view'])
def get_backup_coverage():
    import time
    from pegaprox.background import alert_events
    from pegaprox.utils.concurrent import run_concurrent
    max_age = COVERAGE_REFRESH_AGE if request.args.get('refresh') in ('1', 'true') else COVERAGE_MAX_AGE

    def _name(cid, mgr):
        name = getattr(getattr(mgr, 'config', None), 'name', None)
        return name if isinstance(name, str) and name else cid

    reach, out_clusters = [], []
    for cid, mgr in sorted(list(cluster_managers.items()), key=lambda kv: _name(*kv).lower()):
        if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
            continue
        ok, _err = check_cluster_access(cid)
        if not ok:
            continue
        entry = {'cluster_id': cid, 'cluster_name': _name(cid, mgr),
                 'state': 'ok', 'count': 0, 'checked_at': None}
        out_clusters.append(entry)
        if not mgr.is_connected:
            entry['state'] = 'offline'
            continue
        reach.append((cid, mgr, entry))

    def _read(cid, mgr):
        status, rows, at = alert_events.not_backed_up(cid, mgr, max_age=max_age)
        resources = []
        if rows:
            resources = mgr.get_vm_resources(max_age=60) or []
        return status, rows, at, resources

    results = run_concurrent([lambda c=cid, m=mgr: _read(c, m) for cid, mgr, _ in reach],
                             timeout=alert_events.BACKUP_TIMEOUT + 10)
    guests = []
    for (cid, mgr, entry), res in zip(reach, results):
        status, rows, at, resources = res if res else (0, None, None, [])
        if rows is None:
            entry['state'] = 'denied' if status == 403 else 'unreadable'
            continue
        entry['checked_at'] = int(at or time.time())
        by_id = {}
        for r in resources:
            if r.get('type') in ('qemu', 'lxc') and str(r.get('vmid', '')).isdigit():
                by_id[int(r['vmid'])] = r
        tags = alert_events.guest_tags(cid, resources) if rows else {}
        found = []
        for g in rows:
            r = by_id.get(g['vmid']) or {}
            found.append({
                'cluster_id': cid, 'cluster_name': entry['cluster_name'], 'vmid': g['vmid'],
                'name': r.get('name') or g['name'], 'type': r.get('type') or g['type'],
                'node': r.get('node') or '', 'status': r.get('status') or 'unknown',
                'template': bool(r.get('template')), 'tags': sorted(tags.get(g['vmid'], ())),
            })
        # per guest: a pool or ACL grant sees its own guests, another tenant none (#773)
        found = scope_vm_rows(cid, found)
        entry['count'] = len(found)
        guests += found
    guests.sort(key=lambda g: (g['cluster_name'].lower(), g['vmid']))
    return jsonify({'guests': guests, 'clusters': out_clusters})


def _overview_name(cid, mgr):
    name = getattr(getattr(mgr, 'config', None), 'name', None)
    return name if isinstance(name, str) and name else cid


def _overview_reach(only=None, types=('proxmox', 'xcpng')):
    """(cluster_id, manager, entry) of every Proxmox and XCP-ng cluster the caller reaches, by
    name, and the entries to answer with (state 'ok' until a read says otherwise). types:
    the cluster types to take (the storage overview takes Incus as well)."""
    out = []
    for cid, mgr in sorted(list(cluster_managers.items()), key=lambda kv: _overview_name(*kv).lower()):
        if only is not None and cid != only:
            continue
        if getattr(mgr, 'cluster_type', 'proxmox') not in types:
            continue
        ok, _err = check_cluster_access(cid)
        if ok:
            out.append((cid, mgr, {'cluster_id': cid, 'cluster_name': _overview_name(cid, mgr),
                                   'state': 'ok', 'count': 0}))
    return out


def _storage_overview_rows(resources):
    """Rows of the storage overview from /cluster/resources?type=storage: one per node and
    storage, and one per shared storage, which Proxmox lists once for every node. Figures
    of a storage that is not active there are pvestatd's last ones, so they are left out."""
    def _row(s, node, shared):
        return {'node': node, 'storage': s.get('storage'), 'type': s.get('plugintype') or '',
                'content': s.get('content') or '', 'shared': shared, 'used': None, 'total': None,
                'percent': None, 'active': False, 'nodes': 0, 'inactive_on': []}

    def _figures(row, s):
        used, total = int(s.get('disk') or 0), int(s.get('maxdisk') or 0)
        # a node that has not mounted it yet says 0: the largest figure counts
        if row['total'] is None or total > row['total']:
            row['used'], row['total'] = used, total
            row['percent'] = round(used * 100.0 / total, 1) if total > 0 else None

    rows, shared = [], {}
    for s in resources:
        if not s.get('storage'):
            continue
        up = s.get('status') == 'available'
        node = s.get('node') or ''
        if s.get('shared'):
            row = shared.get(s['storage'])
            if row is None:
                row = shared[s['storage']] = _row(s, '', True)
                rows.append(row)
            row['nodes'] += 1
            if not up:
                row['inactive_on'].append(node)
                continue
        else:
            row = _row(s, node, False)
            row['nodes'] = 1
            rows.append(row)
            if not up:
                continue
        row['active'] = True
        _figures(row, s)
    for row in shared.values():
        row['inactive_on'].sort()
    rows.sort(key=lambda r: (not r['shared'], r['node'], r['storage']))
    return rows


def _xcpng_storage_rows(cid, mgr):
    """The storage repositories of an XCP-ng pool as overview rows. XAPI does not say which
    host a local repository belongs to here, so node stays empty."""
    srs, hit = _health_storage_cache.get(cid, 'srs')
    if not hit:
        srs = [s for s in (mgr.get_storages() or []) if isinstance(s, dict)]
        _health_storage_cache.set(cid, 'srs', srs, ttl_seconds=_HEALTH_STORAGE_TTL)
    rows = []
    for s in srs:
        used, total = int(s.get('used') or 0), int(s.get('total') or 0)
        rows.append({'node': '', 'storage': s.get('storage') or '?', 'type': s.get('type') or '',
                     'content': s.get('content') or '', 'shared': bool(s.get('shared')),
                     'used': used, 'total': total,
                     'percent': round(used * 100.0 / total, 1) if total > 0 else None,
                     'active': s.get('status', 'available') == 'available', 'nodes': 0, 'inactive_on': [],
                     # every host's local SR is called "Local storage": the uuid tells them apart
                     'uuid': str(s.get('uuid') or '')})
    rows.sort(key=lambda r: (not r['shared'], r['storage']))
    return rows


def _incus_storage_rows(cid, mgr):
    """The pools of an Incus cluster as overview rows (IncusNodesMixin.get_storage_rows),
    from the manager's cache; None when they were not read. A row whose figures of its
    member were not read has active None: not known, not inactive. MK Dec 2026 - phase 4b"""
    fn = getattr(mgr, 'get_storage_rows', None)
    if not callable(fn):
        return None
    rows = fn()
    if getattr(rows, 'unavailable', False):
        return None
    return [dict(r) for r in rows]


# MK Oct 2026 - every storage of every cluster the caller reaches, in one table: Proxmox in
# one read per cluster from pvestatd's cache (the read the health check makes, shared with
# it), XCP-ng from its SR list. No node is asked on its own. MK Dec 2026 - Incus from the
# pools its manager holds (phase 4b)
@bp.route('/api/storage-overview', methods=['GET'])
@require_auth(perms=['storage.view'])
def get_storage_overview():
    from pegaprox.api.helpers import caller_is_scoped
    from pegaprox.utils.concurrent import run_concurrent
    user = build_authz_user(request.session.get('user', ''), request.session)
    reach, out_clusters = [], []
    for cid, mgr, entry in _overview_reach(types=('proxmox', 'xcpng', 'incus')):
        out_clusters.append(entry)
        # a pool or a guest grant is a claim on guests, not on the storage of the cluster
        if caller_is_scoped(user, cid):
            entry['state'] = 'confined'
        elif not mgr.is_connected:
            entry['state'] = 'offline'
        else:
            reach.append((cid, mgr, entry))

    def _read(cid, mgr):
        if getattr(mgr, 'cluster_type', 'proxmox') == 'xcpng':
            return _xcpng_storage_rows(cid, mgr)
        if getattr(mgr, 'cluster_type', None) == 'incus':
            return _incus_storage_rows(cid, mgr)
        rows = cluster_storage_resources(cid, mgr)
        return None if rows is None else _storage_overview_rows(rows)

    results = run_concurrent([lambda c=cid, m=mgr: _read(c, m) for cid, mgr, _ in reach], timeout=20)
    storages = []
    for (cid, _mgr, entry), rows in zip(reach, results):
        if rows is None:
            entry['state'] = 'unreadable'
            continue
        for row in rows:
            row['cluster_id'], row['cluster_name'] = cid, entry['cluster_name']
        entry['count'] = len(rows)
        storages += rows
    return jsonify({'storages': storages, 'clusters': out_clusters})


def _agent_cache(mgr, name):
    """A copy of one of the guest agent caches of a Proxmox manager, {(node, vmid): ...}."""
    cache = getattr(mgr, name, None)
    if not isinstance(cache, dict):
        return {}
    lock = getattr(mgr, name + '_lock', None)
    if lock is None:
        return dict(cache)
    with lock:
        return dict(cache)


def _inventory_guests(mgr):
    """The guests of one cluster for the inventory, None when they could not be read."""
    if getattr(mgr, 'cluster_type', 'proxmox') == 'proxmox':
        # not get_vm_resources: that puts the agent's filesystem figures over maxdisk, and the
        # inventory wants the size Proxmox has allocated
        url = f"https://{mgr.host}:{mgr.api_port}/api2/json/cluster/resources?type=vm"
        r = mgr._api_get(url, timeout=15)
        if r is None or r.status_code != 200:
            return None
        rows = r.json().get('data') or []
    else:
        rows = mgr.get_vm_resources(max_age=60) or []
    return [g for g in rows if isinstance(g, dict) and g.get('type') in ('qemu', 'lxc')
            and str(g.get('vmid', '')).isdigit()]


def _listed_guests(mgr):
    """(_inventory_guests, the moment the list came, time.monotonic()). The uptime a row
    shows is that of this moment, and the guest index judges the rows against it
    (stands_for), however long the reads of the export after it take."""
    import time
    rows = _inventory_guests(mgr)
    return rows, time.monotonic()


# MK Oct 2026 - the guest inventory behind the CSV export, of one cluster (?cluster=) or of
# all the caller reaches, guest by guest as far as they may see it. One read per cluster;
# addresses and the used disk come from the guest agent sweep where it has them.
# MK Dec 2026 (#1404) - ?disks=1 adds every volume of the Proxmox guests. /cluster/resources
# says only what a guest uses on all, so the volumes are what the guest search index read
# from each config; guests it holds no usable list of are read first, old ones after
# them, within the index's budget.
@bp.route('/api/inventory/guests', methods=['GET'])
@require_auth()
def get_guest_inventory():
    """The guests behind the inventory CSV

    Of one cluster (?cluster=<id>) or of every cluster the caller reaches, as far as
    they may see each guest. One read per cluster and nothing per guest, unless
    ?disks=1 (or true) asks for every volume of the Proxmox guests, EFI vars, TPM
    state and unused volumes included: each guest then carries `disks` (slot,
    storage, volume, size_bytes) and `disks_state` (ok, partial, pending or
    unsupported). partial: a volume whose name the export does not take is listed
    with volume null. `disks_pending` counts the guests without a list: not read yet,
    the read failed, their node is down and the index holds no list of them, or the
    list it holds may be another guest's. The lists come from the guest search index,
    as the index last read them. At most 100 configs are read per call: guests
    without a usable list first, then those read more than five minutes ago, the
    oldest first. A guest is normally read at most once in five minutes; one renamed
    or started since its read, or in another state now, is read at once. A guest
    whose config changed since the index read it is listed as it was, until it is
    read again. A guest that started more than two minutes after the read (a move to
    another node starts it anew), or is stopped now after running at the read, is
    not listed with those disks, for another guest may have its id now. A stopped
    guest whose id went to a new stopped guest outside PegaProx, under the same name
    or with neither named, keeps the old list until it is read again. A list holds
    at most 1024 volumes of a guest, more than any guest of Proxmox VE has; a list
    cut there is partial."""
    from pegaprox.background import alert_events, guest_index
    from pegaprox.utils.concurrent import run_concurrent
    only = request.args.get('cluster') or None
    with_disks = request.args.get('disks') in ('1', 'true')
    if only is not None:
        ok, err = check_cluster_access(only)
        if not ok:
            return err
        if only not in cluster_managers:
            return jsonify({'error': 'Cluster not found'}), 404

    reach, out_clusters = [], []
    for cid, mgr, entry in _overview_reach(only):
        out_clusters.append(entry)
        if mgr.is_connected:
            reach.append((cid, mgr, entry))
        else:
            entry['state'] = 'offline'

    results = run_concurrent([lambda m=mgr: _listed_guests(m) for _, mgr, _ in reach], timeout=30)
    scoped, due = [], []
    for (cid, mgr, entry), got in zip(reach, results):
        rows, listed_at = got or (None, None)
        if rows is None:
            entry['state'] = 'unreadable'
            continue
        # per guest: a pool or ACL grant sees its own guests, another tenant none (#773)
        rows = scope_vm_rows(cid, rows)
        scoped.append((cid, mgr, entry, rows, listed_at))
        # only guests of the export are read for their disks, never those of a confined
        # caller's cluster it may not see
        if with_disks and getattr(mgr, 'cluster_type', 'proxmox') == 'proxmox':
            # MK Dec 2026 (#1404) - judged against the moment the list came, here and where
            # the lists are handed out below: the reads in between do not turn a list found
            # good here into one held back there
            need = guest_index.due_disks(cid, rows, listed_at=listed_at)
            if need:
                # the rows come along: the state each guest is in is kept with its entry
                due.append((cid, mgr, need, rows))
    if due:
        guest_index.top_up(due)

    guests, pending = [], 0
    for cid, mgr, entry, rows, listed_at in scoped:
        ips, disks = _agent_cache(mgr, '_ip_cache'), _agent_cache(mgr, '_disk_cache')
        tags = alert_events.guest_tags(cid, rows)
        index = guest_index.snapshot(cid) if with_disks else {}
        for g in rows:
            vmid, node = int(g['vmid']), g.get('node') or ''
            running = g.get('status') == 'running'
            # the agent caches keep a guest that has stopped since
            agent_ips = ips.get((node, vmid)) if running else None
            if g.get('type') == 'lxc':
                used = int(g.get('disk') or 0) or None
            else:
                used = ((disks.get((node, vmid)) if running else None) or {}).get('used') or None
            row = {
                'cluster_id': cid, 'cluster_name': entry['cluster_name'], 'vmid': vmid,
                'name': g.get('name') or '', 'type': g['type'], 'node': node,
                'status': g.get('status') or 'unknown', 'template': bool(g.get('template')),
                'vcpus': int(g.get('maxcpu') or 0), 'cpu': float(g.get('cpu') or 0),
                'mem': int(g.get('mem') or 0), 'memory': int(g.get('maxmem') or 0),
                'disk_allocated': int(g.get('maxdisk') or 0), 'disk_used': used,
                'ip_addresses': list(agent_ips or g.get('ip_addresses') or []),
                'ha_state': g.get('hastate') or '', 'pool': g.get('pool') or '',
                'tags': sorted(tags.get(vmid, ())),
            }
            if with_disks:
                row['disks'], row['disks_state'] = _guest_disks(mgr, index, g, listed_at)
                pending += row['disks_state'] == 'pending'
            guests.append(row)
        entry['count'] = len(rows)
    guests.sort(key=lambda g: (g['cluster_name'].lower(), g['vmid']))
    body = {'guests': guests, 'clusters': out_clusters}
    if with_disks:
        body['disks_pending'] = pending
    return jsonify(body)


def _guest_disks(mgr, index, g, listed_at=None):
    """(disks, state) of one guest of the export with ?disks=1: 'ok' with the volumes the
    guest search index holds of its config, 'partial' where that list says less than the
    config (a volume listed without its name), 'pending' for a Proxmox guest it holds
    no usable list of (not read yet, the read failed, its node is down, or the list may
    be another guest's: read from a guest of another name, before this one started, or
    while it was in another state), 'unsupported' for a guest of any other kind of
    cluster. `listed_at` is the moment the list of `g` came (stands_for)."""
    from pegaprox.background import guest_index
    if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
        return None, 'unsupported'
    entry = index.get((g['type'], int(g['vmid'])))
    # MK Dec 2026 (#1404) - a list read before this guest started (a move to another node
    # starts it anew), or while it was in another state, is not handed out: the guest on
    # the id since may be another one, named the same or not named at all
    found = entry.get('disks') if entry and guest_index.stands_for(entry, g, listed_at) else None
    if found is None:
        return None, 'pending'
    return list(found), ('partial' if entry.get('disks_partial') else 'ok')


# MK Oct 2026 - the guest table of the All Guests page asks for one page at a time: filtered,
# sorted and cut here, so 10k guests never cross the wire at once. The rows come from the
# snapshot the guest list of a cluster reads (get_vm_resources, which the live loop keeps
# fresh), not from a walk of /cluster/resources per page, so the disk figures are that list's
# as well. Each row says which of the table's actions the caller may take on its guest; the
# actions go to the per-guest routes and the bulk migration, which ask again.
_GUEST_PAGE_MAX = 500
_GUEST_PAGE_AGE = 6
_GUEST_PAGE_TAGS = 500
_GUEST_PAGE_TEXT = 200
_GUEST_STATES = ('running', 'stopped', 'other')
_GUEST_KINDS = ('qemu', 'lxc', 'template')
_GUEST_SORTS = {
    'name': lambda g: g['name'].lower(),
    'vmid': lambda g: g['vmid'],
    'cluster': lambda g: g['cluster_name'].lower(),
    'node': lambda g: g['node'].lower(),
    'status': lambda g: g['status'],
    'type': lambda g: (g['template'], g['type']),
    'cpu': lambda g: g['cpu'],
    'mem': lambda g: g['mem'],
    'disk': lambda g: (g['disk_size'], g['disk']),
    'uptime': lambda g: g['uptime'],
    # MK Dec 2026 (#1225) - the Pool column sorts; guests in no pool come first going up
    'pool': lambda g: g['pool'].lower(),
}
_PAGE_NUMBER_RE = re.compile(r'[0-9]{1,9}')


def _guest_page_query(args):
    """The filters, order and window of a guest page as the query string gives them, or the
    400 a malformed one earns."""
    def number(name, default, low, high):
        raw = args.get(name)
        if raw in (None, ''):
            return default
        if not _PAGE_NUMBER_RE.fullmatch(raw) or not low <= int(raw) <= high:
            raise ValueError(f'{name} is a whole number from {low} to {high}')
        return int(raw)

    def choice(name, allowed, default=''):
        raw = args.get(name) or default
        if raw != default and raw not in allowed:
            raise ValueError(f"{name} is one of {', '.join(allowed)}")
        return raw

    def text(name, longest):
        raw = (args.get(name) or '').strip()
        if len(raw) > longest:
            raise ValueError(f'{name} is at most {longest} characters')
        return raw.lower()

    try:
        return {
            'limit': number('limit', 100, 1, _GUEST_PAGE_MAX),
            'offset': number('offset', 0, 0, 10_000_000),
            'q': text('q', _GUEST_PAGE_TEXT),
            # as typed: AND, OR and NOT are capitals
            'q_text': (args.get('q') or '').strip(),
            'tag': text('tag', 64),
            'status': choice('status', _GUEST_STATES),
            'type': choice('type', _GUEST_KINDS),
            'sort': choice('sort', tuple(_GUEST_SORTS), 'name'),
            'dir': choice('dir', ('asc', 'desc'), 'asc'),
            'notes': choice('notes', ('0', '1', 'true', 'false')) in ('1', 'true'),
        }, None
    except ValueError as e:
        return None, (jsonify({'error': str(e)}), 400)


def _guest_page_row(cid, cluster_name, g, ips, tags):
    vmid, node = int(g['vmid']), str(g.get('node') or '')
    running = g.get('status') == 'running'
    # the agent cache keeps a guest that has stopped since
    agent_ips = ips.get((node, vmid)) if running else None
    return {
        'cluster_id': cid, 'cluster_name': cluster_name, 'vmid': vmid, 'name': str(g.get('name') or ''),
        'type': g['type'], 'node': node, 'status': str(g.get('status') or 'unknown'),
        'template': bool(g.get('template')), 'vcpus': int(g.get('maxcpu') or 0),
        'cpu': float(g.get('cpu') or 0), 'mem': int(g.get('mem') or 0), 'memory': int(g.get('maxmem') or 0),
        'disk': int(g.get('disk') or 0), 'disk_size': int(g.get('maxdisk') or 0),
        'uptime': int(g.get('uptime') or 0) if running else 0,
        'ip_addresses': [str(a) for a in (agent_ips or (g.get('ip_addresses') if running else None) or [])],
        'pool': str(g.get('pool') or ''), 'tags': sorted(tags.get(vmid, ())),
        # PVE's config lock and HA state of the guest, '' for none (lock: and ha: of the filter)
        'lock': str(g.get('lock') or ''), 'ha_state': str(g.get('hastate') or ''),
    }


def _guest_state(g):
    return g['status'] if g['status'] in ('running', 'stopped') else 'other'


def _guest_kind_fits(g, kind):
    if not kind:
        return True
    if kind == 'template':
        return g['template']
    return g['type'] == kind and not g['template']


def _guest_text(g):
    return ' '.join([g['name'], str(g['vmid']), g['node'], g['cluster_name'], g['pool']]
                    + g['ip_addresses'] + g['tags']).lower()


def _guest_text_filter(rows, text):
    """The rows the text filter of the page keeps. Plain text is looked for in the row's
    text as before; a query with AND/OR/NOT, parentheses or quotes, and plain text that
    finds nothing that way, is an expression of the global search (utils/search_query),
    its free text still the row's text. Raises SearchSyntaxError."""
    from pegaprox.background import guest_index
    from pegaprox.utils import search_query
    if not text:
        return rows
    plain = None
    if not search_query.explicit(text):
        q = text.lower()
        plain = [g for g in rows if q in _guest_text(g)]
        if plain:
            return plain
    reading = search_query.parse(text)
    if plain is not None and reading.whole_text():
        return plain
    # MK Oct 2026 - MAC, notes and configured IPs from the guest search index, one copy
    # per cluster and only when a term asks for them
    indexes = {}
    wants_index = any(t.field in ('ip', 'mac', 'notes') for t in reading.terms)
    from pegaprox.utils.concurrent import HubTurns
    turns = HubTurns()         # as the global search: many terms over 10k guests take a while
    out = []
    for g in rows:
        turns.take()
        entry = None
        if wants_index:
            cid = g['cluster_id']
            if cid not in indexes:
                indexes[cid] = guest_index.snapshot(cid)
            entry = indexes[cid].get((g['type'], g['vmid']))
            if not guest_index.same_guest(entry, g['name']):
                entry = None    # read from the guest that had this id before
        ips = g['ip_addresses']
        facts = {
            'name': g['name'].lower(), 'vmid': str(g['vmid']), 'node': g['node'].lower(),
            'ip': (ips[0] if ips else '').lower(), 'ip_raw': ips[0] if ips else None,
            'tags': [t.lower() for t in g['tags']], 'status': g['status'].lower(), 'type': g['type'],
            'cluster_id': g['cluster_id'], 'cluster': g['cluster_name'].lower(), 'pool': g['pool'].lower(),
            'lock': str(g.get('lock') or '').lower(), 'ha': str(g.get('ha_state') or '').lower(),
            'entry': entry, 'live_ips': ips, 'text': _guest_text(g),
        }
        if reading.match(search_query.guest_hit, facts) is not None:
            out.append(g)
    return out


def _guest_page_can(user, cid, xen, g, may):
    """What the per-guest routes would let this caller do to the guest: the checks of
    vm_action_api, create_snapshot_api and bulk_migrate_api, without acting."""
    vmid, kind = g['vmid'], g['type']

    def vm(perm):
        return user_can_access_vm(user, cid, vmid, perm, kind)

    if xen:
        start = stop = reboot = vm('xapi.vm.power')
    else:
        start, stop, reboot = vm('vm.start'), vm('vm.stop'), vm('vm.restart')
    return {'start': start, 'stop': stop, 'reboot': reboot,
            'snapshot': may['vm.snapshot'] and (not xen or may['xapi.vm.snapshot']) and vm('vm.snapshot'),
            'migrate': may['vm.migrate'] and (not xen or may['xapi.vm.migrate']) and vm('vm.migrate')}


@bp.route('/api/inventory/guests/page', methods=['GET'])
@require_auth()
def get_guest_page():
    """One page of the guests of every cluster the caller reaches

    The guests the caller may see, of every Proxmox cluster and XCP-ng pool or of one
    (?cluster=), filtered, sorted and cut to a page. Query:
    - limit (1-500, default 100), offset (default 0)
    - q: text in the name, VMID, node, cluster, pool, IP addresses or tags
    - status: running, stopped or other; type: qemu, lxc or template; tag: one tag
    - sort: name, vmid, cluster, node, status, type, cpu, mem, disk, uptime or pool; dir: asc or desc
    - notes: 1 (or true) adds the PVE notes of the guests of the page

    The answer has the rows of the page (guests, each with lock and ha_state as Proxmox VE
    reports them, '' for none, and `can`: which of start, stop, reboot, snapshot and
    migrate the caller may do to it), total (the guests the filters
    leave), count (all the caller sees), status_counts (by status, the status filter aside),
    tags (every tag among the guests) and clusters (each with its state and guest count).
    The figures are those of the cluster's guest list, a few seconds old at most.
    q also takes the expressions of the global search (tag:web OR node:pve2, -status:running,
    lock:any, ha:error); one that cannot be read answers 400 with code SEARCH_SYNTAX.

    With notes=1 each row of the page carries notes, notes_state and notes_cut. The notes
    come from the guest search index, which reads the guest configs in the background, not
    from Proxmox VE per request: notes_state 'ok' with the notes as last read ('' for a guest
    without any, notes_cut true where only the first 2048 characters were kept), 'pending'
    with notes null where the config was not read yet, or was read before the guest last
    started, in another state, on another node or from a guest of another name (the guest
    on the id may be a new one; it is read again first), 'unsupported' for a guest of an
    XCP-ng pool. notes:<text> in q finds guests by their notes.
    """
    import time
    from pegaprox.background import alert_events
    from pegaprox.utils.concurrent import run_concurrent
    from pegaprox.utils.search_query import SearchSyntaxError
    want, err = _guest_page_query(request.args)
    if err:
        return err
    only = request.args.get('cluster') or None
    if only is not None:
        ok, err = check_cluster_access(only)
        if not ok:
            return err
        if only not in cluster_managers:
            return jsonify({'error': 'Cluster not found'}), 404

    reach, out_clusters = [], []
    for cid, mgr, entry in _overview_reach(only):
        out_clusters.append(entry)
        if mgr.is_connected:
            reach.append((cid, mgr, entry))
        else:
            entry['state'] = 'offline'

    def _read(mgr):
        xen = getattr(mgr, 'cluster_type', 'proxmox') == 'xcpng'
        rows = mgr.get_vm_resources(max_age=60 if xen else _GUEST_PAGE_AGE)
        if rows is None or getattr(rows, 'unavailable', False):
            return None
        # the moment the list came, which the Notes column judges the index against (#1225)
        return [g for g in rows if isinstance(g, dict) and g.get('type') in ('qemu', 'lxc')
                and str(g.get('vmid', '')).isdigit()], time.monotonic()

    results = run_concurrent([lambda m=mgr: _read(m) for _, mgr, _ in reach], timeout=20)
    seen, managers, listed = [], {}, {}
    for (cid, mgr, entry), got in zip(reach, results):
        if got is None:
            entry['state'] = 'unreadable'
            continue
        rows, listed[cid] = got
        rows = scope_vm_rows(cid, rows)
        ips, tags = _agent_cache(mgr, '_ip_cache'), alert_events.guest_tags(cid, rows)
        seen += [_guest_page_row(cid, entry['cluster_name'], g, ips, tags) for g in rows]
        entry['count'] = len(rows)
        managers[cid] = mgr

    all_tags = sorted({t for g in seen for t in g['tags']})[:_GUEST_PAGE_TAGS]
    tag, kind = want['tag'], want['type']
    left = [g for g in seen if _guest_kind_fits(g, kind) and (not tag or tag in g['tags'])]
    try:
        left = _guest_text_filter(left, want['q_text'])
    except SearchSyntaxError as e:
        return jsonify(e.to_json()), 400
    status_counts = {s: 0 for s in _GUEST_STATES}
    for g in left:
        status_counts[_guest_state(g)] += 1
    if want['status']:
        left = [g for g in left if _guest_state(g) == want['status']]
    # equal values keep cluster and VMID order either way: reverse keeps a sort stable
    left.sort(key=lambda g: (g['cluster_name'].lower(), g['vmid']))
    left.sort(key=_GUEST_SORTS[want['sort']], reverse=want['dir'] == 'desc')
    page = left[want['offset']:want['offset'] + want['limit']]

    if page:
        user = build_authz_user(request.session.get('user', ''), request.session)
        may = {p: has_permission(user, p) for p in
               ('vm.snapshot', 'vm.migrate', 'xapi.vm.snapshot', 'xapi.vm.migrate')}
        for g in page:
            xen = getattr(managers[g['cluster_id']], 'cluster_type', 'proxmox') == 'xcpng'
            g['can'] = _guest_page_can(user, g['cluster_id'], xen, g, may)
        if want['notes']:
            _page_notes(page, managers, listed)
    return jsonify({'guests': page, 'total': len(left), 'count': len(seen), 'offset': want['offset'],
                    'limit': want['limit'], 'status_counts': status_counts, 'tags': all_tags,
                    'clusters': out_clusters})


def _page_notes(rows, managers, listed):
    """MK Dec 2026 (#1225) - the Notes column of All Guests: the notes of the rows of one page,
    from the guest search index (guest_index.notes_of, each row judged against `listed`, the
    moment the list of its cluster came). One copy of the index per cluster and a lookup per
    row of the page, nothing asked of Proxmox VE. A guest of an XCP-ng pool is 'unsupported':
    the index reads Proxmox configs only."""
    from pegaprox.background import guest_index
    indexes = {}
    for g in rows:
        cid = g['cluster_id']
        if getattr(managers.get(cid), 'cluster_type', 'proxmox') != 'proxmox':
            g['notes'], g['notes_state'], g['notes_cut'] = None, 'unsupported', False
            continue
        if cid not in indexes:
            indexes[cid] = guest_index.snapshot(cid)
        state, text, cut = guest_index.notes_of(indexes[cid].get((g['type'], g['vmid'])), g, listed.get(cid))
        g['notes'], g['notes_state'], g['notes_cut'] = text, state, cut


# the Notes column of a cluster's guest list asks for the guests of the page it shows
_NOTES_IDS_MAX = 500
_NOTES_IDS_RE = re.compile(r'[0-9]{1,9}(?:,[0-9]{1,9}){0,499}')


@bp.route('/api/clusters/<cluster_id>/guest-notes', methods=['GET'])
@require_auth()
def get_guest_notes(cluster_id):
    """The PVE notes of guests of one cluster, for the Notes column of its guest list

    Query (one of the two at least):
    - vmids: the guests to answer for, comma separated, at most 500
    - q: text to look for in the notes of every guest, at most 200 characters, case
      ignored (what notes:<text> finds in the search field of the list)

    The notes come from the guest search index, which reads the guest configs in the
    background; nothing is asked of Proxmox VE per guest. The answer has supported (false
    for an XCP-ng pool, whose guests have no notes here) and, with vmids, notes: per VMID
    {state, text, cut}. state 'ok' with text as last read ('' for a guest without notes,
    cut true where only the first 2048 characters were kept), 'pending' with text null
    where the config was not read yet, or was read before the guest last started, in
    another state, on another node or from a guest of another name (the guest on the id
    may be a new one; it is read again first). A guest the caller may not see, or one the
    guest list of the cluster does not show, is left out. With q, matches (the VMIDs whose
    notes hold the text, ascending), pending (how many guests the caller sees whose notes
    are not read yet, so may hold it unseen) and cut (how many of the others do not hold it
    in the first 2048 characters, the part kept of notes that are longer, so may hold it
    further on). 503 where the cluster is not connected or its guest list cannot be read.
    """
    import time
    from pegaprox.background import guest_index
    from pegaprox.utils.concurrent import HubTurns
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    raw_ids = (request.args.get('vmids') or '').strip()
    q = (request.args.get('q') or '').strip().lower()
    if not raw_ids and not q:
        return jsonify({'error': 'vmids or q is required'}), 400
    if raw_ids and not _NOTES_IDS_RE.fullmatch(raw_ids):
        return jsonify({'error': f'vmids is a comma separated list of at most {_NOTES_IDS_MAX} VMIDs'}), 400
    if len(q) > _GUEST_PAGE_TEXT:
        return jsonify({'error': f'q is at most {_GUEST_PAGE_TEXT} characters'}), 400
    vmids = [int(v) for v in raw_ids.split(',')] if raw_ids else []

    mgr, err = get_connected_manager(cluster_id)
    if err:
        return err
    if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
        out = {'supported': False}
        if raw_ids:
            out['notes'] = {}
        if q:
            out['matches'], out['pending'], out['cut'] = [], 0, 0
        return jsonify(out)
    listed = mgr.get_vm_resources(max_age=_GUEST_PAGE_AGE)
    # the moment the list came: a guest is judged against the uptime it shows (stands_for)
    listed_at = time.monotonic()
    if listed is None or getattr(listed, 'unavailable', False):
        # which guests the caller may see is not known: nothing is handed out
        return jsonify({'error': 'The guest list of the cluster cannot be read', 'offline': True}), 503
    rows = scope_vm_rows(cluster_id, [g for g in listed if isinstance(g, dict) and g.get('type') in ('qemu', 'lxc')
                                      and str(g.get('vmid', '')).isdigit()])
    index = guest_index.snapshot(cluster_id)
    out = {'supported': True}
    if raw_ids:
        by_id = {int(g['vmid']): g for g in rows}
        notes = {}
        for vmid in vmids:
            g = by_id.get(vmid)
            if g is None:
                continue
            state, text, cut = guest_index.notes_of(index.get((g['type'], vmid)), g, listed_at)
            notes[str(vmid)] = {'state': state, 'text': text, 'cut': cut}
        out['notes'] = notes
    if q:
        turns = HubTurns()     # a substring per guest, 10k of them on a large cluster
        matches, pending, cut_off = [], 0, 0
        for g in rows:
            turns.take()
            vmid = int(g['vmid'])
            entry = index.get((g['type'], vmid))
            if guest_index.notes_of(entry, g, listed_at)[0] != 'ok':
                pending += 1
            elif q in (entry.get('notes_lc') or ''):
                matches.append(vmid)
            elif entry.get('notes_cut'):
                # only the start of these notes is known: the text may stand further on
                cut_off += 1
        out['matches'], out['pending'], out['cut'] = sorted(matches), pending, cut_off
    return jsonify(out)


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/tasks/<path:upid>', methods=['DELETE'])
@require_auth(perms=['vm.stop'])  # cancelling task is like stopping
def cancel_task(cluster_id, node, upid):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    # MK Oct 2026 - a Proxmox task id has no slash, nor does an XCP-ng task reference; the
    # id goes into the path of the cancel call
    if not task_ref_ok(getattr(mgr, 'cluster_type', 'proxmox'), node, upid):
        return jsonify({'error': 'Invalid node or task id'}), 400
    
    from pegaprox.utils.auth import build_authz_user
    _u = build_authz_user(request.session.get('user', ''), request.session)
    # the starter of an Incus create of ours (or an admin) cancels it before it has a vmid
    _starter_ok = False
    # NS Aug 2026 (Aikido #469089252) — the UPID encodes the task's VM; gate per-VM so a
    # pool-scoped user can't cancel another pool/tenant's VM task on a shared cluster.
    _p = str(upid).split(':')
    _tvmid = _p[6] if len(_p) > 6 and _p[6].isdigit() else None
    if _tvmid is None:
        # NS Aug 2026 (AI-pentest) — XCP-ng UPIDs aren't the PVE colon format, so the split yields no
        # vmid and the gate was skipped, letting a pool-scoped user cancel another VM's XAPI task.
        # Resolve the VM from the manager's tracked tasks.
        try:
            _tv = (getattr(mgr, '_active_tasks', {}) or {}).get(upid, {}).get('vmid')
            if _tv is not None:
                _tvmid = str(_tv)
        except Exception:
            pass
    if getattr(mgr, 'cluster_type', None) == 'incus':
        # MK Dec 2026 - an Incus operation names its guest in its resources (incus_tasks). One that
        # names no guest PegaProx knows is nobody's to cancel from here: it would pass without the
        # check of the guest below, and stop_task refuses it anyway (#542)
        _tv = mgr.task_vmid(upid)
        _tvmid = str(_tv) if _tv is not None else None
        # MK Dec 2026 (#542, phase 2) - but a create, clone, image pull
        # or ISO import of ours has no vmid while it runs: the account that started it, or an admin
        _new, _starter = mgr.new_task_owner(upid) if _tvmid is None else (False, None)
        if _new:
            from pegaprox.utils.rbac import acts_as_admin
            from pegaprox.api.helpers import started_incus_task
            if not (acts_as_admin(_u) or started_incus_task(mgr, upid, _starter, _u)):
                return jsonify({'error': 'Only the account that started this task, or an admin, cancels it'}), 403
            _starter_ok = True
        elif _tvmid is None:
            return jsonify({'error': 'This operation acts on no guest PegaProx knows, it is not cancelled '
                                     'from here', 'code': 'INCUS_TASK_NO_GUEST'}), 409
    if _tvmid is not None and str(_tvmid).isdigit():
        if not user_can_access_vm(_u, cluster_id, int(_tvmid), 'vm.stop'):
            return jsonify({'error': 'Access denied to this VM task'}), 403
    elif not _starter_ok:
        # MK Jan 2027 - a task of no one guest (a backup of several, an apt refresh, a download,
        # an XCP-ng task tracked without a vmid) belongs to the node or the cluster. It went past
        # the check above straight to stop_task, which cancels with the cluster's credentials,
        # for a caller held to some guests here; its log and status refuse them (nodes.py)
        _cerr = require_unconfined(cluster_id, user=_u)
        if _cerr:
            return _cerr

    try:
        result = mgr.stop_task(node, upid)
        if result:
            # Log the action
            log_audit(
                request.session.get('user', 'system'),
                'task.cancelled',
                f'Task {upid} on {node}',
                request.remote_addr,
                cluster=mgr.config.name
            )
            return jsonify({'success': True, 'message': 'Task cancelled'})
        else:
            return jsonify({'error': 'Failed to cancel task'}), 500
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Operation failed')}), 500



# High Availability (HA) API Routes
@bp.route('/api/clusters/<cluster_id>/ha', methods=['GET'])
@require_auth(perms=['ha.view'])
def get_ha_status(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    return ha_status_answer(cluster_id, cluster_managers[cluster_id])


@bp.route('/api/clusters/<cluster_id>/ha/status', methods=['GET'])
@require_auth(perms=['ha.view'])
def get_ha_status_detailed(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    return ha_status_answer(cluster_id, cluster_managers[cluster_id])


# what of PegaProx's HA status a caller confined to some guests gets besides the nodes
HA_STATUS_FOR_CONFINED = ('enabled', 'check_interval', 'failure_threshold', 'error')


def ha_status_answer(cluster_id, mgr):
    """PegaProx's HA status as the caller of this request may see it. Whole for the admin and
    an operator of the cluster. A caller confined to some guests gets whether HA is on, the
    nodes their guests run on (the dashboard raises its node alerts from these on every
    cluster switch) and, on XCP-ng, their own guests in HA. Fallback and quorum hosts, the
    fences, storages, agents and the recoveries of other nodes are the setup of the whole
    cluster. Asked before the manager, whose XCP-ng answer walks every guest."""
    try:
        mine = caller_guest_nodes(cluster_id)
    except Exception as e:
        logging.error(f"[HA] cannot read the caller's guests on {_sl(cluster_id)}: {e}")
        return jsonify({'error': 'Cannot read your guests on this cluster - check the server logs'}), 503
    status = mgr.get_ha_status()
    # MK Dec 2026 - phase 3b: the healing of an Incus cluster (core/incus_ha.py) that was not
    # read is an error, never the {} of "nothing set" (#542)
    if getattr(mgr, 'cluster_type', None) == 'incus':
        bad = unread_failure(status, 'the healing status of this cluster')
        if bad:
            return bad
    if mine is None or not isinstance(status, dict):
        return jsonify(status)
    out = {k: status[k] for k in HA_STATUS_FOR_CONFINED if k in status}
    if isinstance(status.get('nodes'), dict):
        out['nodes'] = {n: v for n, v in status['nodes'].items() if n in mine}
    if isinstance(status.get('recovery_in_progress'), list):
        # keyed by the node that failed
        out['recovery_in_progress'] = [n for n in status['recovery_in_progress'] if n in mine]
    if isinstance(status.get('healed'), list):
        # MK Dec 2026 - the members Incus healed, scoped the same way (#542)
        out['healed'] = [n for n in status['healed'] if n in mine]
    if isinstance(status.get('protected_vms'), list):
        out['protected_vms'] = scope_vm_rows(cluster_id, status['protected_vms'])
    elif getattr(mgr, 'cluster_type', None) == 'incus' and status.get('protected_error'):
        # MK Dec 2026 - unread stays unread for a confined caller too, with a reason of no pool or
        # project name (the manager's text names those of the whole cluster)
        out['protected_vms'] = None
        out['protected_error'] = 'The guests on the remote pools could not be read'
    if getattr(mgr, 'cluster_type', None) == 'incus' and isinstance(out.get('nodes'), dict):
        out['nodes'] = _incus_ha_nodes_of_caller(cluster_id, mgr, out['nodes'], out.get('protected_vms'))
    return jsonify(out)


def _incus_ha_nodes_of_caller(cluster_id, mgr, nodes, protected):
    """The members of an Incus HA status for a confined caller. MK Dec 2026 - phase 3b: guests
    and protected of a member count every guest on it, other tenants' as well; here they
    count the caller's own (the guest rows of the cache, scoped once), None where those were
    not read (#542)."""
    rows = mgr.get_vm_resources(max_age=1)
    own = None if getattr(rows, 'unavailable', False) else \
        scope_vm_rows(cluster_id, [r for r in rows if isinstance(r, dict)])
    counts, held = {}, {}
    for r in own or ():
        counts[r.get('node')] = counts.get(r.get('node'), 0) + 1
    for r in protected if isinstance(protected, list) else ():
        held[r.get('node')] = held.get(r.get('node'), 0) + 1
    out = {}
    for name, row in nodes.items():
        if isinstance(row, dict):
            row = dict(row)
            if 'guests' in row:
                row['guests'] = counts.get(name, 0) if own is not None and row['guests'] is not None else None
            if 'protected' in row:
                row['protected'] = held.get(name, 0) if isinstance(protected, list) and row['protected'] is not None \
                    else None
        out[name] = row
    return out


@bp.route('/api/clusters/<cluster_id>/ha/enable', methods=['POST'])
@require_auth(perms=['ha.config'])
def enable_ha(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    mgr.start_ha_monitor()
    mgr.config.ha_enabled = True
    save_config()
    
    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'ha.enabled', f"HA enabled for cluster {mgr.config.name}", cluster=mgr.config.name)
    
    return jsonify({
        'message': 'High availability enabled',
        'status': mgr.get_ha_status()
    })


@bp.route('/api/clusters/<cluster_id>/ha/disable', methods=['POST'])
@require_auth(perms=['ha.config'])
def disable_ha(cluster_id):
    # MK 2026-06-03 (Nico-reported HOCHGEFÄHRLICH bug): pre-fix this endpoint
    # only flipped `ha_enabled = False` and stopped the server-side monitor —
    # it never ran the SSH-side uninstaller for the agents that were deployed
    # to every cluster node during `_ha_install_*_on_all_nodes`. Both shapes
    # of agent (self-fence + node-agent/poison-pill) share `pegaprox-agent.
    # service` + `/usr/local/bin/pegaprox-agent.sh`, so an orphaned systemd
    # service kept running on the nodes silently. UI then claimed "HA off",
    # admin rebooted a node thinking it was safe, the orphan agent on that
    # node and/or its peers reached their ping-isolation threshold (15s),
    # called `stop_all_vms` locally, and the cluster lost every running VM.
    # `disable_ha` now actually tears down the systemd service + binary +
    # storage-heartbeat dir on every reachable node before flipping the flag.
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    mgr = cluster_managers[cluster_id]

    # Stop the server-side monitor first so it can't queue any
    # recovery actions while we're tearing down the on-node agents.
    mgr.stop_ha_monitor()

    # SSH-uninstall on every reachable node. MK Oct 2026 (#625) - the two agents have
    # their own names now (pegaprox-fence-agent.* and pegaprox-agent.*), so this takes
    # both off; the self-fence uninstall alone would leave the node agent running.
    uninstall_results = {}
    try:
        uninstall_results = mgr._ha_uninstall_agents_on_all_nodes() or {}
    except Exception as e:
        logging.error(f"[HA disable] agent teardown failed: {e}")

    # Best-effort cleanup of the storage-heartbeat `.pegaprox` dir so
    # stale `poison_<node>` / `heartbeat_<node>` files don't survive into
    # the next HA-enable cycle and trip the node-agent on first install.
    storage_cleanup = None
    try:
        if hasattr(mgr, '_ha_cleanup_storage_heartbeat'):
            storage_cleanup = mgr._ha_cleanup_storage_heartbeat()
    except Exception as e:
        logging.warning(f"[HA disable] storage heartbeat cleanup: {e}")

    # MK Oct 2026 (#625) - the cluster claim goes with HA: our file out of
    # /etc/pve/pegaprox, the switch off. It stayed on the cluster and in the
    # settings before.
    claim = _retire_cluster_claim(mgr)

    # Flip the flag + clear in-memory ha_config bookkeeping last so the
    # state we report back to the UI matches what's actually on disk.
    mgr.config.ha_enabled = False
    # MK Sep 2026 - this used to clear the whole map, including the nodes whose teardown had
    # just failed. The audit line below already says "manual cleanup required" for those, but
    # our own bookkeeping said the opposite, and the next HA-enable cycle reads the
    # bookkeeping. A node we believe has no agent, still running one, is a self-fence agent
    # acting on heartbeat state nobody is maintaining any more - it can reboot the node.
    # Keep the ones that did not come off; drop only what actually went.
    # MK Oct 2026 (#625) - a node leaves the books only when its own teardown answered.
    # When the cluster did not list its nodes nothing came off, and the empty result
    # read as a clean slate: the agents kept running with nothing left to stop them.
    nodes_gone = {n for n, ok in uninstall_results.items() if ok}
    nodes_failed = sorted(n for n, ok in uninstall_results.items() if not ok)
    had_node_agent = mgr.ha_config.get('node_agent_installed')
    had_node_agent = {n for n, v in had_node_agent.items() if v} if isinstance(had_node_agent, dict) else set()
    had_fence_agent = {n for n in (mgr.ha_config.get('self_fence_nodes') or []) if isinstance(n, str)}
    had_any = bool(mgr.ha_config.get('self_fence_installed') or had_fence_agent or had_node_agent)
    # on the books and not asked: the cluster did not list them, or listed nothing
    nodes_unconfirmed = sorted((had_fence_agent | had_node_agent) - set(uninstall_results))
    _still_there = {n: True for n in (had_node_agent - nodes_gone) | set(nodes_failed)}
    if _still_there:
        logging.warning(
            "[HA disable] agent still installed on %s - keeping it in node_agent_installed "
            "so the next enable does not assume a clean slate", sorted(_still_there))
    mgr.ha_config['node_agent_installed'] = _still_there
    # the self-fence agents went with it, except where the teardown failed or never ran
    mgr.ha_config['self_fence_nodes'] = sorted((had_fence_agent - nodes_gone) | set(nodes_failed))
    mgr.ha_config['self_fence_installed'] = bool(mgr.ha_config['self_fence_nodes']) or (
        not uninstall_results and bool(mgr.ha_config.get('self_fence_installed')))
    mgr.config.ha_settings = _ha_settings_of(mgr)
    save_config()

    nodes_ok = len(nodes_gone)
    nodes_total = len(uninstall_results)
    by_hand = ("`systemctl disable --now pegaprox-fence-agent.service pegaprox-agent.service; "
               "rm -f /usr/local/bin/pegaprox-fence-agent.sh /usr/local/bin/pegaprox-agent.sh "
               "/etc/systemd/system/pegaprox-fence-agent.service "
               "/etc/systemd/system/pegaprox-agent.service; systemctl daemon-reload`")

    user = getattr(request, 'session', {}).get('user', 'system')
    audit_detail = (f"HA disabled for cluster {mgr.config.name} — "
                    f"agents removed from {nodes_ok}/{nodes_total} nodes")
    warnings = []
    if nodes_failed:
        audit_detail += f" (teardown FAILED on: {', '.join(nodes_failed)} — manual cleanup required)"
        warnings.append(f"Could not tear down agents on {len(nodes_failed)} node(s): "
                        f"{', '.join(nodes_failed)}. SSH to those nodes manually and run {by_hand}")
    if not uninstall_results and had_any:
        where = ', '.join(nodes_unconfirmed) or 'every node of the cluster'
        audit_detail += (f" (the cluster did not list its nodes, NO agent was removed - "
                         f"manual cleanup required on: {where})")
        warnings.append(f"The cluster did not list its nodes, so no agent was stopped or removed. "
                        f"The agents keep running, and can still stop the guests of a node, on: {where}. "
                        f"Disable HA again once the cluster answers, or SSH to those nodes and run {by_hand}")
    elif nodes_unconfirmed:
        audit_detail += (f" (not listed by the cluster, agents may still run on: "
                         f"{', '.join(nodes_unconfirmed)} - manual cleanup required)")
        warnings.append(f"Not listed by the cluster, agents may still run on: "
                        f"{', '.join(nodes_unconfirmed)}. SSH to those nodes and run {by_hand}")
    if claim:
        audit_detail += f" (cluster claim switched off, our claim: {claim.get('state')})"
        if claim.get('warning'):
            warnings.append(claim['warning'])
    log_audit(user, 'ha.disabled', audit_detail, cluster=mgr.config.name)

    return jsonify({
        'message': 'HA disabled',
        'agents_uninstalled': nodes_ok,
        'agents_total': nodes_total,
        'agents_failed': nodes_failed,
        'agents_unconfirmed': nodes_unconfirmed,
        # what became of our claim in /etc/pve/pegaprox, null where the claim was off
        'claim': claim,
        'storage_cleanup': storage_cleanup,
        'status': mgr.get_ha_status(),
        'warning': ' '.join(warnings) or None,
    })


@bp.route('/api/clusters/<cluster_id>/ha/config', methods=['PUT'])
@require_auth(perms=['ha.config'])
def update_ha_config(cluster_id):
    """Update HA configuration including split-brain prevention settings"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    data = request.json or {}

    def _agents_decide_by():
        # what of the settings goes into the self-fence script: whether quorum gets
        # forced, and whether without a fence (the leader then decides for a node
        # that lost quorum)
        cfg = manager.ha_config
        return (bool(cfg.get('two_node_mode') or cfg.get('force_quorum_on_failure')),
                cfg.get('unsafe_two_node_recovery') is True)
    old_forces = _agents_decide_by()

    # MK Oct 2026 (#625) - forcing quorum without a fence that was read back. Setups
    # from before the safety rules have it on and may switch it off; switching it on
    # is a decision to run with the split-brain risk and has to be typed out. Asked
    # before anything of this request is applied. Stored on where nothing forces
    # quorum it is off (the status says so), and is switched on like any off switch.
    if (data.get('unsafe_two_node_recovery') is True and not all(old_forces)
            and data.get('confirm_unsafe_two_node') != UNSAFE_TWO_NODE_PHRASE):
        return jsonify({'error': f'Type {UNSAFE_TWO_NODE_PHRASE} to confirm: with this on, quorum '
                                 'is forced on the surviving node without proof that the failed '
                                 'node is off, and both can run the same VM in a network split',
                        'code': 'HA_UNSAFE_CONFIRM'}), 400
    # the fence of each node (#625): checked as a whole before anything is applied
    new_fencing = None
    if 'fencing' in data:
        if not hasattr(manager, '_fencing_from_request'):
            return jsonify({'error': 'Node fencing exists on Proxmox clusters only'}), 400
        try:
            new_fencing = manager._fencing_from_request(data['fencing'])
        except ValueError as e:
            return jsonify({'error': f'fencing: {e}', 'code': 'HA_FENCING_INVALID'}), 400
    # the two numbers the start of a recovery is worked out from (#625). They were
    # stored as sent: a JSON true or false counts as 1 or 0 where the recovery
    # waits, and took away the time a node's self-fence agent is given
    for key in ('recovery_delay', 'failure_threshold'):
        if key in data and not PegaProxManager._ha_countable(data[key]):
            return jsonify({'error': f'{key} must be a number, zero or more',
                            'code': 'HA_TIMING_INVALID'}), 400
    # MK Oct 2026 - the quorum check counts the hosts that answer plus its own vote
    # against this: 0 or true was quorate with every host down, a string raised in it
    if 'quorum_required_votes' in data and not PegaProxManager._ha_quorum_votes_ok(data['quorum_required_votes']):
        return jsonify({'error': 'quorum_required_votes must be a whole number from 1 to 64',
                        'code': 'HA_QUORUM_INVALID'}), 400
    _qh = data.get('quorum_hosts', [])
    if not isinstance(_qh, list) or not all(isinstance(h, str) for h in _qh):
        return jsonify({'error': 'quorum_hosts must be a list of host names or addresses',
                        'code': 'HA_QUORUM_INVALID'}), 400
    # a heartbeat younger than this counts as alive. 0, a negative or a string read
    # every node as having none
    _hbt = data.get('storage_heartbeat_timeout', 30)
    if not (PegaProxManager._ha_countable(_hbt) and _hbt > 0):
        return jsonify({'error': 'storage_heartbeat_timeout must be a number of seconds, more than zero',
                        'code': 'HA_TIMING_INVALID'}), 400

    # Update HA config
    if 'quorum_enabled' in data:
        manager.ha_config['quorum_enabled'] = data['quorum_enabled']
    if 'quorum_hosts' in data:
        manager.ha_config['quorum_hosts'] = data['quorum_hosts']
    if 'quorum_gateway' in data:
        manager.ha_config['quorum_gateway'] = data['quorum_gateway']
    if 'quorum_required_votes' in data:
        manager.ha_config['quorum_required_votes'] = data['quorum_required_votes']
    if 'self_fence_enabled' in data:
        manager.ha_config['self_fence_enabled'] = data['self_fence_enabled']
    if 'watchdog_enabled' in data:
        manager.ha_config['watchdog_enabled'] = data['watchdog_enabled']
    if 'verify_network' in data:
        manager.ha_config['verify_network_before_recovery'] = data['verify_network']
    if 'recovery_delay' in data:
        manager.ha_config['recovery_delay'] = data['recovery_delay']
    if 'failure_threshold' in data:
        manager.ha_failure_threshold = data['failure_threshold']
    
    # 2-Node Cluster Mode - NS Jan 2026
    if 'two_node_mode' in data:
        manager.ha_config['two_node_mode'] = data['two_node_mode']
    if 'force_quorum_on_failure' in data:
        manager.ha_config['force_quorum_on_failure'] = data['force_quorum_on_failure']
    if 'unsafe_two_node_recovery' in data:
        manager.ha_config['unsafe_two_node_recovery'] = data['unsafe_two_node_recovery'] is True
    # The switch only counts where quorum gets forced, and the status reports it as off
    # everywhere else. Kept on underneath, it came back without a word with the next
    # save of 2-node mode. A cluster this request leaves without forced quorum drops it,
    # and one it starts forcing quorum on is a new setup under the safety rules: unsafe
    # only when this request switches it on, with the phrase asked for above.
    forces = _agents_decide_by()[0]
    if not forces or (not old_forces[0] and data.get('unsafe_two_node_recovery') is not True):
        manager.ha_config['unsafe_two_node_recovery'] = False
    fencing_change = None
    if new_fencing is not None:
        old_fencing = manager.ha_config.get('fencing') or {}
        fencing_change = ', '.join(
            f"{n} ({(new_fencing.get(n) or {}).get('type') or 'removed'})"
            for n in sorted(set(old_fencing) | set(new_fencing)) if old_fencing.get(n) != new_fencing.get(n))
        manager.ha_config['fencing'] = new_fencing

    # Storage-based Split-Brain Protection - NS Jan 2026
    if 'storage_heartbeat_enabled' in data:
        manager.ha_config['storage_heartbeat_enabled'] = data['storage_heartbeat_enabled']
    
    if 'storage_heartbeat_path' in data:
        # sec (audit): this string is substituted into the node-agent script as
        # STORAGE_PATH="<value>" and that script runs as root on every node, so a quote in the
        # value breaks out of the assignment. Config is not code — constrain it to a plain
        # absolute path before it can reach the splice in manager._NODE_AGENT_SCRIPT.
        _shp = str(data['storage_heartbeat_path'] or '')
        if _shp and not PegaProxManager.HEARTBEAT_PATH_RE.fullmatch(_shp):
            return jsonify({'error': 'storage_heartbeat_path must be an absolute path '
                                     '(letters, digits and . _ @ + - / only)'}), 400
        # MK Jan 2027 - the same path is used on this host too: PegaProx creates .pegaprox
        # below it and puts its heartbeat, poison pills and recovery locks there under its
        # own account, and its own directories are served to any browser or read at start
        if _shp and PegaProxManager._ha_own_directory(_shp):
            return jsonify({'error': 'storage_heartbeat_path is a directory of PegaProx itself, '
                                     'not a shared storage'}), 400
        manager.ha_config['storage_heartbeat_path'] = _shp
        
        # Auto-enable storage heartbeat when path is provided
        if data['storage_heartbeat_path']:
            manager.ha_config['storage_heartbeat_enabled'] = True
            manager.ha_config['dual_network_mode'] = True
            
            # Auto-install node agents when storage path is configured
            def install_agents():
                try:
                    manager.logger.info("[HA] ═══════════════════════════════════════════════════════")
                    manager.logger.info("[HA] AUTO-INSTALLING NODE AGENTS FOR STORAGE HEARTBEAT")
                    manager.logger.info(f"[HA] Storage path: {_sl(data['storage_heartbeat_path'])}")
                    manager.logger.info("[HA] ═══════════════════════════════════════════════════════")
                    results = manager._ha_install_agents_on_all_nodes()
                    success_count = sum(1 for v in results.values() if v)
                    manager.logger.info(f"[HA] ✓ Agent installation complete: {success_count}/{len(results)} nodes")
                except Exception as e:
                    manager.logger.error(f"[HA] ✗ Agent installation failed: {e}")
            
            # user jobs over every node: each SSH step asks for the lease in an automatic group (#625)
            threading.Thread(target=ha.as_job(install_agents, 'node agent install'), daemon=True).start()
    
    if 'storage_heartbeat_timeout' in data:
        manager.ha_config['storage_heartbeat_timeout'] = data['storage_heartbeat_timeout']
    if 'poison_pill_enabled' in data:
        manager.ha_config['poison_pill_enabled'] = data['poison_pill_enabled']
    if 'strict_fencing' in data:
        manager.ha_config['strict_fencing'] = data['strict_fencing']

    # PegaProx VM auto-recovery - LW Mar 2026
    old_pegaprox_vmid = manager.ha_config.get('pegaprox_vmid', '')
    if 'pegaprox_vmid' in data:
        manager.ha_config['pegaprox_vmid'] = data['pegaprox_vmid']
    
    # Enable/disable HA if specified
    if 'enabled' in data:
        if data['enabled'] and not manager.ha_enabled:
            manager.start_ha_monitor()
        elif not data['enabled'] and manager.ha_enabled:
            manager.stop_ha_monitor()
    
    # Save to config
    # Store HA settings in cluster config for persistence
    manager.config.ha_settings = _ha_settings_of(manager)
    
    save_config()

    # re-deploy self-fence agents if pegaprox_vmid changed, or whether quorum gets
    # forced: the agents decide by quorum alone or ask for the leader depending on it
    new_pegaprox_vmid = manager.ha_config.get('pegaprox_vmid', '')
    vmid_changed = 'pegaprox_vmid' in data and str(old_pegaprox_vmid) != str(new_pegaprox_vmid)
    forces_changed = old_forces != _agents_decide_by()
    if (vmid_changed or forces_changed) and manager.ha_config.get('self_fence_installed'):
        def _reinstall():
            try:
                manager.logger.info(f"[HA] pegaprox_vmid ({old_pegaprox_vmid} -> {new_pegaprox_vmid}) or the "
                                    "two-node settings changed, re-deploying agents")
                # MK Oct 2026 (#625) - the v2 agents only. This installed on every node,
                # so saving a setting replaced the agent of an older PegaProx with v2.
                # That one stays as it is, with the settings it was installed with,
                # until the install from the HA settings; the status names the nodes.
                results = manager._ha_redeploy_fence_agents('the HA settings changed', wait=True)
                ok = sum(1 for v in results.values() if v)
                manager.logger.info(f"[HA] agent redeploy: {ok}/{len(results)} nodes")
                _save_ha_config_to_db(cluster_id, manager)
            except Exception as e:
                manager.logger.error(f"[HA] agent redeploy failed: {e}")
        # MK May 2026 (#371) — removed local `import threading`, the module-level
        # one at top of file is enough. Local re-import made `threading` a local
        # for the whole function and broke the earlier ref in the storage-heartbeat
        # branch with UnboundLocalError before save_config could even run.
        threading.Thread(target=ha.as_job(_reinstall, 'self-fence agents'), daemon=True).start()

    user = getattr(request, 'session', {}).get('user', 'system')
    log_audit(user, 'ha.config_updated', f"HA configuration updated for cluster {manager.config.name}", cluster=manager.config.name)
    if fencing_change:
        # which node and which kind, never the BMC password
        log_audit(user, 'ha.fencing_updated', f"Node fencing of cluster {manager.config.name} changed: "
                                              f"{fencing_change}", cluster=manager.config.name)

    return jsonify({
        'message': 'HA settings saved',
        'status': manager.get_ha_status()
    })


UNSAFE_TWO_NODE_PHRASE = 'UNSAFE'
CLAIM_ON_PHRASE = 'WRITE CLAIM'
CLAIM_RELEASE_PHRASE = 'RELEASE CLAIM'


def _ha_settings_of(manager):
    """A cluster's HA settings as they are stored, from the running manager.

    MK Oct 2026 (#625) - the one place that lists them. The config route used to
    rebuild the stored dict from its own form fields, which dropped what the agent
    installs had recorded (self_fence_installed, self_fence_nodes,
    node_agent_installed) at the next save; the install helper wrote the database
    row only, so the next save_config put the older copy back over it. A stored key
    that no route writes (node_ips, the timings) stays as it is."""
    cfg = manager.ha_config
    stored = getattr(manager.config, 'ha_settings', None)
    return dict(stored if isinstance(stored, dict) else {}, **{
        'quorum_enabled': cfg.get('quorum_enabled', True),
        'quorum_hosts': cfg.get('quorum_hosts', []),
        'quorum_gateway': cfg.get('quorum_gateway', ''),
        'quorum_required_votes': cfg.get('quorum_required_votes', 2),
        'self_fence_enabled': cfg.get('self_fence_enabled', True),
        'watchdog_enabled': cfg.get('watchdog_enabled', False),
        'verify_network': cfg.get('verify_network_before_recovery', True),
        'recovery_delay': cfg.get('recovery_delay', 30),
        'failure_threshold': manager.ha_failure_threshold,
        # 2-Node Cluster Mode
        'two_node_mode': cfg.get('two_node_mode', False),
        'force_quorum_on_failure': cfg.get('force_quorum_on_failure', False),
        'unsafe_two_node_recovery': cfg.get('unsafe_two_node_recovery') is True,
        # Storage-based Split-Brain Protection - NS Jan 2026
        'storage_heartbeat_enabled': cfg.get('storage_heartbeat_enabled', False),
        'storage_heartbeat_path': cfg.get('storage_heartbeat_path', ''),
        'storage_heartbeat_timeout': cfg.get('storage_heartbeat_timeout', 30),
        'poison_pill_enabled': cfg.get('poison_pill_enabled', True),
        'strict_fencing': cfg.get('strict_fencing', False),
        'pegaprox_vmid': cfg.get('pegaprox_vmid', ''),
        # what the installs recorded
        'self_fence_installed': cfg.get('self_fence_installed', False),
        'self_fence_nodes': cfg.get('self_fence_nodes', []),
        'node_agent_installed': cfg.get('node_agent_installed', {}),
        'fence_agent_versions': cfg.get('fence_agent_versions', {}),
        'agent_token': cfg.get('agent_token', ''),
        'claim_enabled': cfg.get('claim_enabled') is True,
        # per node, BMC password included: the column is encrypted like the token above
        'fencing': cfg.get('fencing') or {},
    })


# What only the HA routes put into the stored HA settings, each behind its own check:
# the two switches, the agent token, what the installs recorded, the node fences. A
# backup restore over a cluster that is there leaves them as they are.
HA_SETTINGS_GUARDED = frozenset({
    'claim_enabled', 'unsafe_two_node_recovery', 'agent_token', 'self_fence_installed',
    'self_fence_nodes', 'node_agent_installed', 'fence_agent_versions', 'fencing',
})


def _ha_settings_for_new_cluster():
    """The HA settings a cluster starts with when it is added: none from the request.
    The HA config route checks what it takes (the heartbeat path goes into a script
    that runs as root on the nodes), the body of the add route went in as it came.
    unsafe_two_node_recovery is written out as off: a missing key would read as a
    setup from before the safety rules (#625)."""
    return {'unsafe_two_node_recovery': False}


def _save_ha_config_to_db(cluster_id: str, manager):
    """Helper to persist ha_config changes to database
    
    NS: Called after self-fence install/uninstall so status survives restart
    """
    try:
        # the copy on the manager too: save_config writes that one over the row
        manager.config.ha_settings = _ha_settings_of(manager)
        db = get_db()
        cluster = db.get_cluster(cluster_id)
        if cluster:
            cluster['ha_settings'] = dict(manager.config.ha_settings)
            db.save_cluster(cluster_id, cluster)
            logging.info(f"[HA] Persisted ha_config to database for {cluster_id}")
    except Exception as e:
        logging.error(f"[HA] Failed to persist ha_config: {e}")


@bp.route('/api/clusters/<cluster_id>/ha/install-self-fence', methods=['POST'])
@require_auth(perms=['ha.config'])
def install_self_fence_agent(cluster_id):
    """Install self-fence agent on all cluster nodes"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    
    # Run installation in background
    def do_install():
        try:
            manager.logger.info("[HA] ═══════════════════════════════════════════════════════")
            manager.logger.info("[HA] INSTALLING SELF-FENCE AGENTS ON ALL NODES")
            manager.logger.info("[HA] ═══════════════════════════════════════════════════════")
            results = manager._ha_install_self_fence_on_all_nodes()
            success_count = sum(1 for v in results.values() if v)
            manager.logger.info(f"[HA] ✓ Self-fence installation complete: {success_count}/{len(results)} nodes")
            
            # Store installation status
            manager.ha_config['self_fence_installed'] = success_count > 0
            manager.ha_config['self_fence_nodes'] = [k for k, v in results.items() if v]
            
            # NS: Persist to database so it survives restart
            _save_ha_config_to_db(cluster_id, manager)
        except Exception as e:
            manager.logger.error(f"[HA] ✗ Self-fence installation failed: {e}")
    
    threading.Thread(target=ha.as_job(do_install, 'self-fence agents'), daemon=True).start()
    
    user = getattr(request, 'session', {}).get('user', 'system')
    log_audit(user, 'ha.self_fence_install', f"Self-fence agent installation started for cluster {manager.config.name}", cluster=manager.config.name)
    
    return jsonify({
        'message': 'Self-fence agent installation started',
        'status': 'installing'
    })


@bp.route('/api/clusters/<cluster_id>/ha/uninstall-self-fence', methods=['POST'])
@require_auth(perms=['ha.config'])
def uninstall_self_fence_agent(cluster_id):
    """Uninstall self-fence agent from all cluster nodes"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    
    # Run uninstallation in background
    def do_uninstall():
        try:
            manager.logger.info("[HA] ═══════════════════════════════════════════════════════")
            manager.logger.info("[HA] UNINSTALLING SELF-FENCE AGENTS FROM ALL NODES")
            manager.logger.info("[HA] ═══════════════════════════════════════════════════════")
            results = manager._ha_uninstall_self_fence_on_all_nodes()
            success_count = sum(1 for v in results.values() if v)
            manager.logger.info(f"[HA] ✓ Self-fence uninstallation complete: {success_count}/{len(results)} nodes")
            
            # Update status
            manager.ha_config['self_fence_installed'] = False
            manager.ha_config['self_fence_nodes'] = []
            
            # NS: Persist to database
            _save_ha_config_to_db(cluster_id, manager)
        except Exception as e:
            manager.logger.error(f"[HA] ✗ Self-fence uninstallation failed: {e}")
    
    threading.Thread(target=ha.as_job(do_uninstall, 'self-fence agents'), daemon=True).start()
    
    user = getattr(request, 'session', {}).get('user', 'system')
    log_audit(user, 'ha.self_fence_uninstall', f"Self-fence agent uninstallation started for cluster {manager.config.name}", cluster=manager.config.name)
    
    return jsonify({
        'message': 'Self-fence agent uninstallation started',
        'status': 'uninstalling'
    })


@bp.route('/api/clusters/<cluster_id>/ha/agent-check', methods=['POST'])
@require_auth(perms=['ha.config'])
def check_ha_agents(cluster_id):
    """The install check: which agents every node of the cluster runs (#625).

    Read over SSH from each node. For every node: the self-fence agent's version
    (0 none, 1 the agent that pings one PegaProx address, 2 quorum first), its mode,
    whether it runs and whether it is the script this instance would install now;
    whether the node agent is there; and, where the agents ask the PegaProx instances
    for the leader, the instances the node cannot reach. `outdated` names the nodes
    below the current version, `unreachable` the ones that did not answer. An outdated
    agent keeps running as it is: `outdated_warning` says so and that the install
    from the HA settings replaces it."""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    manager = cluster_managers[cluster_id]
    if not hasattr(manager, '_ha_check_agents'):
        return jsonify({'error': 'Node agents exist on Proxmox clusters only'}), 400
    try:
        report = manager._ha_check_agents()
    except Exception as e:
        return jsonify({'error': safe_error(e, 'The agent check failed')}), 502
    if report is None:
        return jsonify({'error': 'The cluster did not list its nodes'}), 502
    # the versions found are what the HA status reports from now on
    _save_ha_config_to_db(cluster_id, manager)

    nodes = report['nodes']
    report['unreachable'] = sorted(n for n, info in nodes.items() if info is None)
    report['outdated'] = sorted(n for n, info in nodes.items()
                                if info and 0 < info['fence_agent']['version'] < report['expected_version'])
    report['outdated_warning'] = (PegaProxManager.FENCE_AGENT_OUTDATED.format(
        nodes=', '.join(report['outdated']), version=report['expected_version'])
        if report['outdated'] else None)
    report['not_current'] = sorted(n for n, info in nodes.items()
                                   if info and info['fence_agent']['version'] == report['expected_version']
                                   and not info['fence_agent']['current'])
    return jsonify(report)


def _recovery_runs_asked():
    """The run ids of an interrupted-recoveries body, None when it is not a list of them."""
    data = request.get_json(silent=True)
    runs = data.get('runs') if isinstance(data, dict) else None
    if (not isinstance(runs, list) or not runs or len(runs) > ha.RECOVERY_KEEP
            or not all(isinstance(r, str) and 0 < len(r) <= 64 for r in runs)):
        return None
    return list(dict.fromkeys(runs))


@bp.route('/api/clusters/<cluster_id>/ha/interrupted-recoveries/start', methods=['POST'])
@require_auth(perms=['ha.config'])
def start_interrupted_recoveries(cluster_id):
    """Start the guests that node recoveries an automatic leader left half done moved and
    did not start (#625, design 5.6) - the one way on from there, nothing resumes them on
    its own. Body {runs: [run id]}, the runs of interrupted_recoveries in the HA status.

    A guest held on purpose (moved while its node was online) is not started: `held`
    names it with the reason. A run is forgotten once each of its moved guests started
    and nothing else is left in it; `unknown` are runs this cluster does not list."""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    manager = cluster_managers[cluster_id]
    if not hasattr(manager, 'ha_start_moved_vms'):
        return jsonify({'error': 'Node recoveries exist on Proxmox clusters only'}), 400
    runs = _recovery_runs_asked()
    if runs is None:
        return jsonify({'error': 'runs must be a list of run ids'}), 400

    asked = [r for r in manager.ha_interrupted_recoveries() if r['run'] in runs]
    user = getattr(request, 'session', {}).get('user', 'system')
    started = manager.ha_start_moved_vms(runs=[r['run'] for r in asked], listed=asked, user=user)
    held = [{'vmid': v, 'run': r['run'], 'node': r['node'], 'note': r['held_note']}
            for r in asked for v in r['held']]
    ok_ids = sorted(v for v, went in started.items() if went)
    failed = sorted(v for v, went in started.items() if not went)
    name = manager.config.name
    log_audit(user, 'ha.interrupted_recoveries_started',
              f"Cluster {name}: moved guests of interrupted recoveries started: "
              f"{', '.join(map(str, ok_ids)) or 'none'}; not started: {', '.join(map(str, failed)) or 'none'}; "
              f"held: {', '.join(str(h['vmid']) for h in held) or 'none'}", cluster=name)
    return jsonify({'started': ok_ids, 'failed': failed, 'held': held,
                    'unknown': sorted(set(runs) - {r['run'] for r in asked})})


@bp.route('/api/clusters/<cluster_id>/ha/interrupted-recoveries/dismiss', methods=['POST'])
@require_auth(perms=['ha.config'])
def dismiss_interrupted_recoveries(cluster_id):
    """An admin dealt with what these interrupted recoveries left (#625, design 5.6): they
    are not listed or said any more. Body {runs: [run id]}; runs of this cluster only,
    nothing on the cluster changes."""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    runs = _recovery_runs_asked()
    if runs is None:
        return jsonify({'error': 'runs must be a list of run ids'}), 400

    known = {r['run'] for r in ha.recovery_leftovers(cluster_id)}
    gone = [r for r in runs if r in known]
    ha.recovery_forget(gone)
    if gone:
        user = getattr(request, 'session', {}).get('user', 'system')
        name = cluster_managers[cluster_id].config.name
        log_audit(user, 'ha.interrupted_recoveries_dismissed',
                  f"Cluster {name}: interrupted recoveries dismissed: {', '.join(gone)}", cluster=name)
    return jsonify({'dismissed': gone, 'unknown': sorted(set(runs) - known)})


@bp.route('/api/clusters/<cluster_id>/ha/claim', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def set_cluster_claim(cluster_id):
    """Switch the cluster claim of one cluster on or off, or release a foreign claim (#625).

    The claim is off unless an admin switches it on. With it on, PegaProx writes
    /etc/pve/pegaprox/claim into the cluster's file system; node recovery then runs
    only while that file names this instance, and its SSH steps are refused at the
    node otherwise. The HA status of the cluster carries the full warning text.

    action "enable" wants confirm "WRITE CLAIM", "release" (write over the claim of
    another instance) wants "RELEASE CLAIM", "disable" removes our claim again. All
    three want user_password, like the instance HA routes; no API token."""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    from pegaprox.api.ha import _refuse_confined_admin, _refuse_without_reauth
    denied = _refuse_confined_admin()
    if denied:
        return denied

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    manager = cluster_managers[cluster_id]
    if not hasattr(manager, '_ha_claim_ensure'):
        return jsonify({'error': 'The cluster claim exists on Proxmox clusters only'}), 400
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    action = data.get('action')
    if action not in ('enable', 'disable', 'release'):
        return jsonify({'error': 'action must be enable, disable or release'}), 400
    phrase = {'enable': CLAIM_ON_PHRASE, 'release': CLAIM_RELEASE_PHRASE}.get(action)
    if phrase and data.get('confirm') != phrase:
        return jsonify({'error': f'Type {phrase} to confirm', 'code': 'HA_CLAIM_CONFIRM',
                        'warning': manager.CLAIM_WARNING}), 400
    if action == 'release' and not manager._ha_claim_enabled():
        return jsonify({'error': 'The cluster claim is off for this cluster'}), 409
    if action != 'disable' and manager.ssh_blocked_reason():
        return jsonify({'error': 'The cluster claim is written over SSH, which is not available '
                                 'for this cluster'}), 409
    denied = _refuse_without_reauth(f'the cluster claim of {manager.config.name} ({action})')
    if denied:
        return denied

    user = getattr(request, 'session', {}).get('user', 'system')
    name = manager.config.name
    if action == 'disable':
        # what became of the file, as HA disable and the delete report it: where it
        # may still be there this said the state and nothing else, with the switch
        # already off and no word on how to remove it
        removed = _retire_cluster_claim(manager, every_node=True) or {'state': 'off'}
        manager.ha_config['claim_enabled'] = False
        _save_ha_config_to_db(cluster_id, manager)
        log_audit(user, 'ha.claim_disabled', f"Cluster claim switched off for cluster {name} "
                                             f"(our claim: {removed.get('state')})", cluster=name)
        return jsonify({'claim': manager._ha_claim_status(), 'removed': removed.get('state'),
                        'warning': removed.get('warning'), 'by_hand': removed.get('by_hand')})

    if action == 'enable':
        manager.ha_config['claim_enabled'] = True
        _save_ha_config_to_db(cluster_id, manager)
        result = _ensure_cluster_claim(manager)
        log_audit(user, 'ha.claim_enabled', f"Cluster claim switched on for cluster {name}: PegaProx "
                                            f"writes /etc/pve/pegaprox/claim there ({result.get('state')})",
                  cluster=name)
        return jsonify({'claim': manager._ha_claim_status()})

    # release: whose claim it is goes into the audit trail before it is written over
    before = _ensure_cluster_claim(manager)
    if before.get('state') == 'ours':
        return jsonify({'error': 'The claim is this instance\'s already',
                        'claim': manager._ha_claim_status()}), 409
    result = _ensure_cluster_claim(manager, takeover=True)
    log_audit(user, 'ha.claim_released',
              f"Cluster {name}: claim of instance {before.get('instance') or '?'} (epoch "
              f"{before.get('epoch')}, {before.get('state')}) written over with ours "
              f"({result.get('state')})", cluster=name)
    return jsonify({'claim': manager._ha_claim_status()})


@bp.route('/api/clusters/<cluster_id>/ha', methods=['PUT'])
@require_auth(perms=['ha.config'])
def set_ha_status(cluster_id):
    # sec (audit): the legacy HA toggle. Its modern siblings (enable_ha / disable_ha /
    # update_ha_config) all got the confinement gate in this campaign and this one was missed —
    # it flips HA for the whole cluster.
    """Enable or disable HA for a cluster (legacy endpoint)"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    data = request.json or {}
    enable = data.get('enable', True)
    
    if enable:
        manager.start_ha_monitor()
        manager.config.ha_enabled = True
        save_config()
        # Audit log
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'ha.enabled', f"High Availability enabled for cluster {manager.config.name}", cluster=manager.config.name)
        return jsonify({
            'message': 'High availability enabled',
            'status': manager.get_ha_status()
        })
    else:
        manager.stop_ha_monitor()
        manager.config.ha_enabled = False
        save_config()
        # Audit log
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'ha.disabled', f"High Availability disabled for cluster {manager.config.name}", cluster=manager.config.name)
        return jsonify({
            'message': 'High Availability disabled',
            'status': manager.get_ha_status()
        })


def _ha_sid_authorized(cluster_id, sid, perm='vm.config', user=None):
    """sec (audit): the HA routes take a caller-supplied guest and had cluster-level gating only.
    ha.view and ha.config are BOTH granted by the shipped tenant_admin template, so a caller
    admitted by the #248/#555 fallbacks could enumerate every guest's HA state and add/remove
    foreign guests from HA (an availability lever). The plugin twin already filters its listing;
    this is the same question for the core routes.

    user: the identity of a filter over many sids, built once by the caller."""
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import user_can_access_vm
    _kind, _, _num = str(sid or '').partition(':')
    if _kind not in ('vm', 'ct') or not _num.isdigit():
        return False
    _u = user if user is not None else build_authz_user(request.session.get('user', ''), request.session)
    return user_can_access_vm(_u, cluster_id, int(_num), perm,
                              'lxc' if _kind == 'ct' else 'qemu')


# Proxmox Native HA API Routes
@bp.route('/api/clusters/<cluster_id>/proxmox-ha/resources', methods=['GET'])
@require_auth(perms=['ha.view'])
def get_proxmox_ha_resources(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    _res = cluster_managers[cluster_id].get_proxmox_ha_resources(strict=True)
    # an empty list would read as "no guest in HA" and the views would offer to add one
    if _res is None:
        return jsonify({'error': 'Could not read the Proxmox HA resources'}), 502
    if isinstance(_res, list):
        _res = [r for r in _res if _ha_sid_authorized(cluster_id, r.get('sid'), 'vm.view')]
    return jsonify(_res)


@bp.route('/api/clusters/<cluster_id>/proxmox-ha/groups', methods=['GET'])
@require_auth(perms=['ha.view'])
def get_proxmox_ha_groups(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # the groups (PVE 9: the node affinity rules with the guests in them) of the whole
    # cluster; a guest's own HA state is per guest in /proxmox-ha/resources
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    return jsonify(cluster_managers[cluster_id].get_proxmox_ha_groups())


# MK: Create HA Group
@bp.route('/api/clusters/<cluster_id>/proxmox-ha/groups', methods=['POST'])
@require_auth(perms=['ha.config'])
def create_proxmox_ha_group(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    data = request.json or {}
    group_name = data.get('group')
    nodes = data.get('nodes')
    
    if not group_name or not nodes:
        return jsonify({'error': 'group and nodes required'}), 400
    # MK Nov 2026 - PVE 9.3 node-affinity rules can be negative: the nodes are the ones the
    # guests avoid. positive is the default and is not sent, an older PVE does not know the key
    affinity = str(data.get('affinity') or 'positive').strip().lower()
    if affinity not in ('positive', 'negative'):
        return jsonify({'error': 'affinity must be positive or negative'}), 400
    
    try:
        host, port = manager.host, manager.api_port
        # MK May 2026 — PVE 9.1.x replaced /cluster/ha/groups with /cluster/ha/rules.
        # Try rules-shape POST first (translated from group fields). On 404/501
        # fall back to the legacy groups endpoint for PVE 8.x.
        rules_payload = {
            'rule': group_name,
            'type': 'node-affinity',
            'nodes': nodes,
            # /rules requires non-empty resources. Caller can specify them
            # via 'resources' on the request body; otherwise PegaProx passes
            # whatever the resource picker collected.  If empty PVE will
            # reject with a clear message, which we surface to the user.
            'resources': data.get('resources', '') or '',
        }
        if data.get('restricted'):
            rules_payload['strict'] = 1
        if affinity == 'negative':
            rules_payload['affinity'] = 'negative'
        if data.get('comment'):
            rules_payload['comment'] = data['comment']

        rules_url = f"https://{host}:{port}/api2/json/cluster/ha/rules"
        resp = manager._api_post(rules_url, data=rules_payload)

        if resp.status_code in (404, 501) and affinity == 'negative':
            # a PVE 8 group only lists the nodes a guest goes to, it would read the other way round
            return jsonify({'error': 'This Proxmox VE version has no negative node affinity'}), 400
        if resp.status_code in (404, 501):
            # PVE 8.x — legacy groups path
            legacy_url = f"https://{host}:{port}/api2/json/cluster/ha/groups"
            legacy_payload = {
                'group': group_name,
                'nodes': nodes,
            }
            if data.get('restricted'):
                legacy_payload['restricted'] = 1
            if data.get('nofailback'):
                legacy_payload['nofailback'] = 1
            if data.get('comment'):
                legacy_payload['comment'] = data['comment']
            resp = manager._api_post(legacy_url, data=legacy_payload)

        if resp.status_code == 200:
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'ha.group_created', f"HA group '{group_name}' created", cluster=manager.config.name)
            return jsonify({'success': True})
        else:
            # Pass PVE's own error through — usually informative enough
            # ("no resources were specified", "duplicate rule name", etc.)
            return jsonify({'error': resp.text}), 400
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Operation failed')}), 500


# MK: Delete HA Group
@bp.route('/api/clusters/<cluster_id>/proxmox-ha/groups/<group_name>', methods=['DELETE'])
@require_auth(perms=['ha.config'])
def delete_proxmox_ha_group(cluster_id, group_name):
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
        # MK May 2026 — same rules-first/groups-fallback as the create path.
        rules_url = f"https://{host}:{port}/api2/json/cluster/ha/rules/{group_name}"
        resp = manager._api_delete(rules_url)
        if resp.status_code in (404, 501) or (resp.status_code == 500 and 'no such ha rule' in (resp.text or '').lower()):
            legacy_url = f"https://{host}:{port}/api2/json/cluster/ha/groups/{group_name}"
            resp = manager._api_delete(legacy_url)

        if resp.status_code == 200:
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'ha.group_deleted', f"HA group '{group_name}' deleted", cluster=manager.config.name)
            return jsonify({'success': True})
        else:
            return jsonify({'error': resp.text}), 400
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Operation failed')}), 500


@bp.route('/api/clusters/<cluster_id>/proxmox-ha/resources', methods=['POST'])
@require_auth(perms=['ha.config'])
def add_to_proxmox_ha(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    data = request.json or {}
    
    logging.debug(f"[HA] Add resource request: {data}")
    
    # MK: Support both sid format (vm:100) and separate vmid/type
    sid = data.get('sid', '').strip()
    if sid and ':' in sid:
        parts = sid.split(':')
        vm_type = parts[0]  # vm or ct
        vmid = parts[1]
    else:
        vmid = data.get('vmid')
        vm_type = data.get('type', 'vm')
    
    group = data.get('group')
    max_restart = data.get('max_restart', 1)
    max_relocate = data.get('max_relocate', 1)
    state = data.get('state', 'started')
    comment = data.get('comment', '')
    # MK May 2026 (PVE 9.2) — per-resource auto-rebalance opt-out. None means
    # caller didn't specify, leave PVE defaults alone; True/False = explicit.
    auto_rebalance = data.get('auto_rebalance')
    if auto_rebalance is not None:
        auto_rebalance = bool(auto_rebalance)

    if not vmid:
        logging.warning(f"[HA] Add resource failed: no vmid/sid in request data: {_sl(data)}")
        return jsonify({'error': 'vmid or sid required (format: vm:100 or ct:101)'}), 400
    if not _ha_sid_authorized(cluster_id, f"{vm_type}:{vmid}"):
        return jsonify({'error': 'Access denied to this VM'}), 403

    result = mgr.add_vm_to_proxmox_ha(vmid, vm_type, group, max_restart, max_relocate, state, comment,
                                       auto_rebalance=auto_rebalance)
    
    if result['success']:
        usr = getattr(request, 'session', {}).get('user', 'system')
        log_audit(usr, 'ha.vm_added', f"{vm_type.upper()} {vmid} added to HA" + (f" (group: {group})" if group else ""), cluster=mgr.config.name)
        return jsonify(result)
    else:
        return jsonify(result), 400


@bp.route('/api/clusters/<cluster_id>/proxmox-ha/resources/<vm_type>:<int:vmid>', methods=['DELETE'])
@require_auth(perms=['ha.config'])
def remove_from_proxmox_ha(cluster_id, vm_type, vmid):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    if not _ha_sid_authorized(cluster_id, f"{vm_type}:{vmid}"):
        return jsonify({'error': 'Access denied to this VM'}), 403

    mgr = cluster_managers[cluster_id]
    result = mgr.remove_vm_from_proxmox_ha(vmid, vm_type)
    
    if result['success']:
        usr = getattr(request, 'session', {}).get('user', 'system')
        log_audit(usr, 'ha.vm_removed', f"{vm_type.upper()} {vmid} removed from HA", cluster=mgr.config.name)
        return jsonify(result)
    else:
        return jsonify(result), 400


# MK: Alternative DELETE endpoint that accepts full sid string like "vm:100"
@bp.route('/api/clusters/<cluster_id>/proxmox-ha/resources/<sid>', methods=['DELETE'])
@require_auth(perms=['ha.config'])
def remove_from_proxmox_ha_by_sid(cluster_id, sid):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    
    # Parse sid (vm:100 or ct:101)
    if ':' in sid:
        vm_type, vmid = sid.split(':', 1)
        try:
            vmid = int(vmid)
        except ValueError:
            return jsonify({'error': f'Invalid VMID in sid: {sid}'}), 400
    else:
        return jsonify({'error': f'Invalid sid format: {sid}. Expected vm:VMID or ct:VMID'}), 400

    if not _ha_sid_authorized(cluster_id, f"{vm_type}:{vmid}"):
        return jsonify({'error': 'Access denied to this VM'}), 403

    result = mgr.remove_vm_from_proxmox_ha(vmid, vm_type)

    if result['success']:
        usr = getattr(request, 'session', {}).get('user', 'system')
        log_audit(usr, 'ha.vm_removed', f"{vm_type.upper()} {vmid} removed from HA", cluster=mgr.config.name)
        return jsonify(result)
    else:
        return jsonify(result), 400


# LW: Mar 2026 - manual balance trigger (#149)
@bp.route('/api/clusters/<cluster_id>/balance-now', methods=['POST'])
@require_auth(perms=['cluster.config'])
def trigger_balance_now(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    # NS Aug 2026 (Aikido 469089250) — balance-now spawns cluster-wide node-to-node VM migrations, so
    # confine it to clusters the caller's TENANT owns; a user who reached this cluster only via a
    # single VM-ACL / pool grant (the #248/#555 fallbacks in check_cluster_access) must not rebalance
    # VMs outside their scope. Admins / default-tenant (get_user_clusters None) unaffected. Mirrors
    # the cluster-group balance guard in groups.py.
    _sess = getattr(request, 'session', {})
    _usr = _sess.get('user', 'system')
    # sec (audit): the open-coded form here did NOT do what the comment above says. get_user_clusters
    # defaults to include_pools=True, so a pool-scoped caller's cluster IS in _allowed and the check
    # passed — the #555 fallback it was meant to close walked straight through it, and a VM-ACL
    # caller inside an owning tenant did too. caller_is_scoped is the predicate that asks the
    # question correctly.
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        log_audit(_usr, 'balance.manual_denied', f"Denied balance-now on {cluster_id} (caller is confined)")
        return _cerr

    mgr = cluster_managers.get(cluster_id)
    if not mgr:
        return jsonify({'error': 'Cluster not found'}), 404
    if not mgr.is_connected:
        return jsonify({'error': 'Cluster not connected'}), 503
    # MK Dec 2026 - phase 3b: an Incus cluster says before the check why it is not balanced at
    # all (Incus balances it itself, a restricted certificate, a standalone server), the
    # check would only log it (core/incus_balancer.py, #542)
    if getattr(mgr, 'cluster_type', None) == 'incus':
        from pegaprox.api.helpers import IncusMissing, incus_failed, incus_method, incus_missing
        try:
            why = incus_method(mgr, 'balance_refusal')()
        except IncusMissing:
            return incus_missing()
        if why:
            return incus_failed(why)

    import gevent
    gevent.spawn(mgr.run_balance_check, force=True)

    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'balance.manual', f"Manual balance check triggered for {mgr.config.name}", cluster=mgr.config.name)

    return jsonify({'message': 'Balance check started'})


@bp.route('/api/clusters/<cluster_id>/proxlb-pins/violations', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_proxlb_pin_violations(cluster_id):
    """Guests running somewhere their plb_pin_<node> tag does not allow.

    Read-only. A pin only vetoes moves the balancer proposes, so this is the
    only way to see a guest that ended up off its pinned node and stayed there.
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    mgr = cluster_managers[cluster_id]
    # MK Oct 2026 - plb_ tags are PVE tags; an XCP-ng pool or ESXi host has none to report
    if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
        return jsonify({'enabled': False, 'auto_migrate': False, 'violations': [], 'unresolved': [],
                        'can_reconcile': False})
    # the "move back now" button asks what the reconcile route asks: vm.migrate AND
    # the whole cluster. The permission list in the browser only knows the first half,
    # a pool or VM-ACL scoped caller holds vm.migrate and is still turned away there.
    from pegaprox.api.helpers import caller_is_scoped
    _user = build_authz_user(request.session.get('user', ''), request.session)
    can_reconcile = has_permission(_user, 'vm.migrate') and not caller_is_scoped(_user, cluster_id)
    try:
        return jsonify({
            'enabled': bool(getattr(mgr.config, 'proxlb_tags_enabled', False)),
            'auto_migrate': bool(getattr(mgr.config, 'proxlb_pins_auto_migrate', False)),
            'can_reconcile': bool(can_reconcile),
            # Both lists are per-VM rows (vmid / name / node / pinned nodes) for
            # every guest on the cluster, and check_cluster_access only gates
            # cluster REACHABILITY - its pool/ACL fallbacks admit a caller who may
            # see one VM. Same #773 class of leak as the other per-VM reads, so
            # the same filter: admins and cluster-wide operators keep every row.
            'violations': scope_vm_rows(cluster_id, mgr.get_pin_violations()),
            # a pin naming a node this cluster does not have is the most common
            # reason a pin looks like it does nothing at all
            'unresolved': scope_vm_rows(cluster_id, mgr.get_unresolved_pins()),
        })
    except Exception as e:
        logging.error(f"proxlb pin scan failed: {_sl(str(e))}")
        return jsonify({'error': 'Failed to scan pins'}), 500


@bp.route('/api/clusters/<cluster_id>/proxlb-pins/reconcile', methods=['POST'])
@require_auth(perms=['vm.migrate'])
def reconcile_proxlb_pins_api(cluster_id):
    """Migrate guests that drifted off their pinned node back onto it.

    Honours config.proxlb_pins_auto_migrate unless the body sets force=true,
    which is the manual "do it now" button - it still refuses under dry_run.
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err

    # Same gate as /balance-now (Aikido 469089250): this migrates guests across the
    # whole cluster, so a caller who reached it through a single VM-ACL / pool grant
    # (the #248/#555 fallbacks in check_cluster_access) must not be able to move
    # other guests. require_unconfined is the predicate that asks that correctly -
    # the open-coded get_user_clusters form does NOT, because it defaults to
    # include_pools=True and a pool-scoped caller's cluster is in the result.
    _sess = getattr(request, 'session', {})
    _usr = _sess.get('user', 'system')
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        log_audit(_usr, 'balance.pin_reconcile_denied',
                  f"Denied pin reconcile on {cluster_id} (caller is confined)")
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    mgr = cluster_managers[cluster_id]
    if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
        return jsonify({'error': 'plb_pin_ tags are read on Proxmox VE clusters only',
                        'code': 'PVE_ONLY'}), 400
    body = request.get_json(silent=True)
    if body is None:
        body = {}
    if not isinstance(body, dict):
        return jsonify({'error': 'Request body must be a JSON object'}), 400
    force = body.get('force', False)
    if not isinstance(force, bool):
        return jsonify({'error': "'force' must be a boolean"}), 400
    try:
        result = mgr.reconcile_proxlb_pins(force=force)
    except Exception as e:
        logging.error(f"proxlb pin reconcile failed: {_sl(str(e))}")
        return jsonify({'error': 'Reconciliation failed'}), 500

    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'balance.pin_reconcile',
              f"Cluster {mgr.config.name}: {len(result['migrated'])} guest(s) returned to their "
              f"pinned node, {len(result['failed'])} failed"
              + (' (forced)' if force else ''),
              cluster=mgr.config.name)
    return jsonify(result)
