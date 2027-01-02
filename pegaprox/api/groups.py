# -*- coding: utf-8 -*-
"""cluster groups & rename routes - NS jan 2026"""

import logging
import re
import uuid
from datetime import datetime
from flask import Blueprint, jsonify, request

from pegaprox.constants import *
from pegaprox.globals import *
from pegaprox.models.permissions import *
from pegaprox.core.db import get_db

from pegaprox.utils.auth import require_auth, load_users, build_authz_user
from pegaprox.utils.audit import log_audit
# MK 2026-06-04 (CWE-117): group_id from URL path goes into the logger below.
from pegaprox.utils.sanitization import sanitize_log_message as _sl
from pegaprox.utils.rbac import (DEFAULT_TENANT_ID, UNRESOLVED_TENANT, acting_tenant, get_user_clusters,
                                 has_permission, load_tenants, store_unavailable)
from pegaprox.api.helpers import (load_server_settings, save_server_settings, check_cluster_access, require_unconfined,
                                  caller_guest_nodes, scope_vm_rows)
from pegaprox.api.helpers import is_incus, incus_member_refusal, incus_read, incus_missing, incus_failed

bp = Blueprint('groups', __name__)

# =============================================================================
# CLUSTER GROUPS & RENAME - NS: Jan 2026
# Organize clusters into collapsible groups with tenant assignment
# =============================================================================

def _authz_caller():
    """The identity to authorize, resolved through build_authz_user.

    MK Sep 2026 - most handlers in this file used load_users()[name], which is the stored
    account. An API token presents its owner's name, so a token capped at viewer read back
    as its admin owner and walked straight through the tenant gates. Three routes here had
    already been moved over one at a time; this is the rest of them.
    """
    sess = getattr(request, 'session', {}) or {}
    return build_authz_user(sess.get('user', ''), sess)



def _group_denied_as_missing(group, user):
    """True when this caller must not learn that `group` exists.

    NS Sep 2026 (audit) — every group route looked the record up, answered 404 when it
    was absent, and 403 when it belonged to another tenant. The pair is the leak: a
    tenant-scoped caller could walk group ids and read the status code to learn which
    ones exist, without ever being allowed to see one.

    The rule itself is unchanged and stays where the earlier hardening put it: a
    tenant-scoped caller may act on their own tenant's groups only, and a global
    (tenant_id NULL) group is admin-only. What changes is what the CALLER is told —
    routes now answer the same 404 either way. The audit entry still records the denial,
    because that is about what we keep, not about what we disclose (_group_refusal).
    """
    _ut = _user_tenant(user)
    if not _ut:
        return False                      # global admin / default tenant with every cluster: unscoped
    tid = group['tenant_id'] if 'tenant_id' in group.keys() else group.get('tenant_id')
    return tid is None or tid != _ut


_GROUP_MISSING = ({'error': 'Group not found'}, 404)


def _asked_id(value):
    """A group id as the request sent it, fit for an audit line."""
    return _sl(str(value))[:64]


def _group_refusal(group, user, usr, action, details, ip=None):
    """None when this caller may use `group`, else the 404 of a group that is not there.

    MK Jan 2027 - `group` is what the lookup found, None for an id nobody has. The refused
    caller reads its own rows back (GET /api/audit, and a cluster route files the row in the
    cluster's trail), and the row of a foreign group named that group while a missing id left
    none. A tenant-scoped caller now leaves the same row for both, so `details` names the id
    that was sent and nothing from the row. An unscoped caller is never refused a group, it
    only misses one, and that is not recorded.
    """
    if group and not _group_denied_as_missing(group, user):
        return None
    if _user_tenant(user):
        log_audit(usr, action, details, ip_address=ip)
    return jsonify(_GROUP_MISSING[0]), _GROUP_MISSING[1]


def _confined_in_member(group_id, user, also=()):
    """The 403 of require_unconfined for the first cluster of the group (and of `also`) that
    confines `user` to some of its guests, else None.

    MK Jan 2027 - the tenant check settles whose group it is, not what the caller may touch
    in its clusters, and a write to the group reaches them whole: balance-now and the
    balancer settings move any guest of a member, a delete ungroups them all. The members
    are read as the balancer reads them."""
    members = get_db().query('SELECT id FROM clusters WHERE group_id = ?', (group_id,)) or []
    for cid in [m['id'] for m in members] + [c for c in also if c]:
        _cerr = require_unconfined(cid, user=user)
        if _cerr:
            return _cerr
    return None


# MK Jan 2027 - the cross-cluster balancer of a group runs on a timer and knows no caller:
# with the clusters' own credentials it moves a running guest of one member to another
# cluster and deletes it at the source. Asked for directly that is vm.migrate and vm.delete
# (POST /api/cross-cluster-migrate), one run of it or the balancer of a single cluster is
# cluster.config. Setting it takes all three, admin.groups alone names and colors a folder
_XCLB_PERMS = ('cluster.config', 'vm.migrate', 'vm.delete')
# (default, lowest, highest) of its numbers: what the dialog offers, with room either side
_XCLB_BOUNDS = {'cross_cluster_threshold': (30, 1, 100),
                'cross_cluster_interval': (600, 60, 86400),
                'cross_cluster_max_migrations': (1, 1, 100)}


def _whole(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and re.fullmatch(r'\s*-?[0-9]{1,9}\s*', value):
        return int(value)
    return None


def _xclb_settings(data, group):
    """The eight balancer values in the column order of the UPDATE: from the body, else from
    the group, normalised as they are stored and as the balancer reads them (1/0, int, an
    empty bridge is vmbr0), so two of these compare as the rows they make. A number that is
    none is None here, _xclb_bounds_error answers it."""
    def num(key):
        stored = group.get(key)
        return _whole(data.get(key, _XCLB_BOUNDS[key][0] if stored is None else stored))
    return (
        1 if data.get('cross_cluster_lb_enabled', group.get('cross_cluster_lb_enabled', 0)) else 0,
        num('cross_cluster_threshold'),
        num('cross_cluster_interval'),
        1 if data.get('cross_cluster_dry_run', group.get('cross_cluster_dry_run', 1)) else 0,
        data.get('cross_cluster_target_storage', group.get('cross_cluster_target_storage', '')) or '',
        data.get('cross_cluster_target_bridge', group.get('cross_cluster_target_bridge', 'vmbr0')) or 'vmbr0',
        num('cross_cluster_max_migrations'),
        1 if data.get('cross_cluster_include_containers', group.get('cross_cluster_include_containers', 0)) else 0,
    )


def _xclb_bounds_error(data, group):
    """A 400 for a number of the body that is none, or one it changes to outside _XCLB_BOUNDS.
    One stored from before passes as it is (the balancer holds it to the bounds)."""
    for key, (default, low, high) in _XCLB_BOUNDS.items():
        stored = group.get(key)
        stored = default if stored is None else stored
        value = _whole(data.get(key, stored))
        if value is None or (value != stored and not low <= value <= high):
            return jsonify({'error': f"'{key}' must be a whole number from {low} to {high}",
                            'code': 'INVALID_FIELD', 'field': key}), 400
    return None


def _xclb_arms(new, old):
    """Whether balancer settings `new` do more than `old` would: anything but switching the
    balancer off or to dry run, which moves nothing and stays admin.groups'."""
    if new == old:
        return False
    rest = [i for i in range(len(new)) if i not in (0, 3)]
    return not (all(new[i] == old[i] for i in rest) and new[0] <= old[0] and new[3] >= old[3])


def _xclb_refused(user, group_id, joining=None):
    """None when `user` may let the balancer of the group loose on its members (and on
    `joining`, a cluster about to join), else the 403: MISSING_PERMISSION as require_auth
    answers it, or require_unconfined's for a member that confines the caller."""
    for perm in _XCLB_PERMS:
        if not has_permission(user, perm):
            return jsonify({'error': 'Permission denied', 'code': 'MISSING_PERMISSION', 'required': perm}), 403
    return _confined_in_member(group_id, user, also=(joining,))


def _is_admin(user) -> bool:
    from pegaprox.utils.rbac import acts_as_admin
    return acts_as_admin(user)


def _user_tenant(user: dict):
    """Scoping tenant for `user`, or None for unscoped (admin / default tenant).

    NS 2026-06-05 (audit M-3): the whole file used to read user.get('tenant'),
    but db.get_user()/get_all_users() map the SQLite `tenant` column to the dict
    key `tenant_id` (never `tenant`), so that was ALWAYS None — every tenant user
    fell into the admin branch and saw every other tenant's groups/metrics.
    Admin + the implicit 'default' tenant stay unscoped (None = see all) so
    single-tenant installs are unaffected; a real tenant gets scoped. The default
    tenant only while it reaches every cluster (below).
    """
    # MK Sep 2026 - effective_role, not role. An API token restricted to viewer/user but
    # owned by an administrator carries role='admin' in the stored record, so reading the
    # raw field here returned None ("unscoped") and every tenant check in this file was
    # skipped for exactly the identity that is supposed to be the most confined one.
    # NS Oct 2026 (#1008) - and the tenant its role puts it in, not the stored one: a
    # default-tenant account on another tenant's role acts in that tenant's clusters
    # (get_user_clusters) and read here as unscoped, so it edited every tenant's groups.
    tid = acting_tenant(user)
    if tid is None:
        return None
    # MK Jan 2027 - a default tenant given a cluster list (or a group of its own with a
    # cluster in it) is held to those clusters by get_user_clusters like any tenant. Read as
    # unscoped here it changed every tenant's groups, joined a global group and armed its
    # balancer, which then moved another tenant's guests onto its cluster
    if tid == DEFAULT_TENANT_ID and get_user_clusters(user, include_pools=False) is None:
        return None
    return tid

def get_user_tenant(username: str) -> str:
    """Get scoping tenant_id for a username, None for admins/default/no tenant"""
    return _user_tenant(load_users().get(username, {}))


def _group_tenant(value):
    """(tenant id or None, refusal or None) for the tenant an admin gives a group.

    MK Dec 2026 - this was stored as sent. The default tenant cannot own a group: its accounts
    see every cluster only while no group names it (rbac._role_clusters), and one group of its
    own cuts them down to that group's clusters. An id that names no tenant went through as
    well, only the foreign key stopped it with a 500. Empty or null is still a global group.
    Tenants we cannot read refuse the write.
    """
    if value is None or value == '':
        return None, None
    if not isinstance(value, str):
        return None, ({'error': 'tenant_id is a tenant id or empty'}, 400)
    if value == DEFAULT_TENANT_ID:
        return None, ({'error': 'The default tenant sees every cluster and cannot own a group - '
                                'leave the tenant empty for a global group'}, 400)
    tenants = load_tenants()
    if store_unavailable(tenants):
        return None, ({'error': 'The tenants cannot be read right now - try again'}, 503)
    if value not in tenants:
        return None, ({'error': 'Tenant not found'}, 400)
    return value, None


@bp.route('/api/cluster-groups', methods=['GET'])
@require_auth()
def get_cluster_groups():
    """Get all cluster groups (filtered by tenant)"""
    try:
        db = get_db()
        user = _authz_caller()
        tenant_id = _user_tenant(user)

        # Admins see all groups, tenant users only see their tenant's groups + global groups
        if _is_admin(user) or not tenant_id:
            groups = db.query('SELECT * FROM cluster_groups ORDER BY sort_order, name')
        else:
            # Tenant users see: their tenant's groups + groups without tenant (global)
            groups = db.query(
                'SELECT * FROM cluster_groups WHERE tenant_id = ? OR tenant_id IS NULL ORDER BY sort_order, name',
                (tenant_id,)
            )
        
        return jsonify([dict(g) for g in groups] if groups else [])
    except Exception as e:
        logging.error(f"Error loading cluster groups: {e}")
        return jsonify([])


@bp.route('/api/cluster-groups', methods=['POST'])
@require_auth(perms=['admin.groups'])
def create_cluster_group():
    """Create a new cluster group - requires admin.groups permission"""
    data = request.json or {}
    
    if not data.get('name'):
        return jsonify({'error': 'Name required'}), 400
    
    usr = getattr(request, 'session', {}).get('user', 'system')
    user = _authz_caller()
    ip = request.remote_addr
    
    # Non-admins can only create groups for their own tenant
    tenant_id = data.get('tenant_id')
    if not _is_admin(user):
        tenant_id = _user_tenant(user)  # Force to user's tenant
        if tenant_id == UNRESOLVED_TENANT:
            return jsonify({'error': 'Your role does not resolve to one tenant'}), 403
        # MK Jan 2027 - a default tenant held to a cluster list is scoped above, and the
        # default tenant owns no group (_group_tenant): one of its own keeps every account of
        # it on that group's clusters once the list is emptied. A global one would be out of
        # this caller's reach right after it is made
        if tenant_id == DEFAULT_TENANT_ID:
            return jsonify({'error': 'The default tenant cannot own a group - '
                                     'ask an administrator to create a global group'}), 403
    else:
        tenant_id, refused = _group_tenant(tenant_id)
        if refused:
            return jsonify(refused[0]), refused[1]

    db = get_db()
    group_id = str(uuid.uuid4())[:8]
    now = datetime.now().isoformat()
    
    db.execute('''
        INSERT INTO cluster_groups (id, name, description, color, tenant_id, sort_order, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        group_id,
        data.get('name'),
        data.get('description', ''),
        data.get('color', '#E86F2D'),
        tenant_id,
        data.get('sort_order', 0),
        now, now
    ))
    
    tenant_info = f" (Tenant: {tenant_id})" if tenant_id else " (Global)"
    log_audit(usr, 'cluster_group.created', f"Created cluster group '{data.get('name')}' (ID: {group_id}){tenant_info}", ip_address=ip)
    
    return jsonify({'success': True, 'id': group_id})


@bp.route('/api/cluster-groups/<group_id>', methods=['PUT'])
@require_auth(perms=['admin.groups'])
def update_cluster_group(group_id):
    """Update a cluster group - requires admin.groups permission"""
    data = request.json or {}
    db = get_db()
    
    row = db.query_one('SELECT * FROM cluster_groups WHERE id = ?', (group_id,))

    usr = getattr(request, 'session', {}).get('user', 'system')
    user = _authz_caller()
    ip = request.remote_addr

    # Check tenant access - non-admins can only edit their tenant's groups
    # NS Aug 2026 (Aikido pentest) - a global (tenant_id NULL) group is admin-only for writes;
    # the old `group['tenant_id'] and ...` let any admin.groups holder edit a global group
    # (and flip its cross-cluster live-migration settings). NULL now denies non-admins too.
    refused = _group_refusal(row, user, usr, 'cluster_group.update_denied',
                             f"Access denied to group (ID: {_asked_id(group_id)}) - no such group for this caller", ip)
    if refused:
        return refused
    group = dict(row)
    # MK Jan 2027 - both dialogs send the balancer fields with every save, a rename too: what
    # counts is whether the row would balance more than it does, and the tuple checked here
    # is the one written below
    xclb = _xclb_settings(data, group)
    if _xclb_arms(xclb, _xclb_settings({}, group)):
        _perr = _xclb_refused(user, group_id)
        if _perr:
            log_audit(usr, 'cluster_group.update_denied', f"Access denied to change the cross-cluster balancer of group '{group['name']}' (ID: {group_id}) - a permission is missing or the account is confined in a member cluster", ip_address=ip)
            return _perr
    _verr = _xclb_bounds_error(data, group)
    if _verr:
        return _verr
    
    # Non-admins cannot change tenant_id
    tenant_id = data.get('tenant_id', group['tenant_id'])
    if not _is_admin(user):
        tenant_id = group['tenant_id']  # Keep original tenant
    elif tenant_id != group['tenant_id']:
        # only a changed one is checked: a group that names the default tenant from before
        # keeps it through an edit of its name or balancing, nobody's clusters change with that
        tenant_id, refused = _group_tenant(tenant_id)
        if refused:
            return jsonify(refused[0]), refused[1]

    # NS: Feb 2026 - added cross-cluster LB fields to group update
    db.execute('''
        UPDATE cluster_groups SET
            name = ?,
            description = ?,
            color = ?,
            tenant_id = ?,
            sort_order = ?,
            collapsed = ?,
            cross_cluster_lb_enabled = ?,
            cross_cluster_threshold = ?,
            cross_cluster_interval = ?,
            cross_cluster_dry_run = ?,
            cross_cluster_target_storage = ?,
            cross_cluster_target_bridge = ?,
            cross_cluster_max_migrations = ?,
            cross_cluster_include_containers = ?,
            updated_at = ?
        WHERE id = ?
    ''', (
        data.get('name', group['name']),
        data.get('description', group['description']),
        data.get('color', group['color']),
        tenant_id,
        data.get('sort_order', group['sort_order']),
        1 if data.get('collapsed') else 0,
        *xclb,
        datetime.now().isoformat(),
        group_id
    ))
    
    log_audit(usr, 'cluster_group.updated', f"Updated cluster group '{data.get('name', group['name'])}' (ID: {group_id})", ip_address=ip)
    
    return jsonify({'success': True})


@bp.route('/api/cluster-groups/<group_id>', methods=['DELETE'])
@require_auth(perms=['admin.groups'])
def delete_cluster_group(group_id):
    """Delete a cluster group (clusters will become ungrouped) - requires admin.groups permission"""
    db = get_db()
    
    group = db.query_one('SELECT * FROM cluster_groups WHERE id = ?', (group_id,))
    
    usr = getattr(request, 'session', {}).get('user', 'system')
    user = _authz_caller()
    ip = request.remote_addr
    
    # Check tenant access
    # NS Aug 2026 (Aikido pentest) - a global (tenant_id NULL) group is admin-only for
    # writes; the old `group['tenant_id'] and ...` let any admin.groups holder delete a
    # global group (which the background balancer acts on across ALL tenants' clusters).
    refused = _group_refusal(group, user, usr, 'cluster_group.delete_denied',
                             f"Access denied to delete group (ID: {_asked_id(group_id)}) - no such group for this caller", ip)
    if refused:
        return refused
    # MK Jan 2027 - it ungroups every member at once, what assign_cluster_to_group refuses a
    # confined caller for one of them. Asked while they are still members
    _cerr = _confined_in_member(group_id, user)
    if _cerr:
        log_audit(usr, 'cluster_group.delete_denied', f"Access denied to delete group '{group['name']}' (ID: {group_id}) - the account is confined in a member cluster", ip_address=ip)
        return _cerr
    
    # Count affected clusters for audit
    affected = db.query_one('SELECT COUNT(*) as cnt FROM clusters WHERE group_id = ?', (group_id,))
    affected_count = affected['cnt'] if affected else 0
    
    # Remove group assignment from all clusters in this group
    db.execute('UPDATE clusters SET group_id = NULL WHERE group_id = ?', (group_id,))
    
    # Delete the group
    db.execute('DELETE FROM cluster_groups WHERE id = ?', (group_id,))
    
    log_audit(usr, 'cluster_group.deleted', f"Deleted cluster group '{group['name']}' (ID: {group_id}) - {affected_count} clusters ungrouped", ip_address=ip)
    
    return jsonify({'success': True, 'ungrouped_clusters': affected_count})


@bp.route('/api/clusters/<cluster_id>/rename', methods=['PUT'])
@require_auth(perms=['admin.groups'])
def rename_cluster(cluster_id):
    """Rename a cluster (set display_name) - requires admin.groups permission"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    data = request.json or {}
    new_name = data.get('display_name', '').strip() if data.get('display_name') is not None else None

    if new_name is None:
        return jsonify({'error': 'display_name required'}), 400

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    db = get_db()
    usr = getattr(request, 'session', {}).get('user', 'system')
    ip = request.remote_addr

    # NS Jul 2026 (CodeAnt exploitation) — defense-in-depth: same source-cluster ownership gate
    # as assign_cluster_to_group. Lower impact (display-name only) but the same permissive
    # check_cluster_access gate, so a VM-ACL-reach actor with admin.groups shouldn't rename a
    # cluster they don't tenant-own.
    _owned = get_user_clusters(_authz_caller(), include_pools=False)
    if _owned is not None and cluster_id not in _owned:
        log_audit(usr, 'cluster.rename_denied', f"Access denied to rename cluster {cluster_id} — not tenant-owned", ip_address=ip)
        return jsonify({'error': 'Access denied - you do not own this cluster'}), 403

    cluster = db.query_one('SELECT name, display_name FROM clusters WHERE id = ?', (cluster_id,))
    old_name = cluster['display_name'] or cluster['name'] if cluster else cluster_id

    # empty string = reset to original name
    db.execute('''
        UPDATE clusters SET display_name = ?, updated_at = ? WHERE id = ?
    ''', (new_name or '', datetime.now().isoformat(), cluster_id))

    action = 'cluster.renamed' if new_name else 'cluster.name_reset'
    msg = f"Renamed cluster from '{old_name}' to '{new_name}'" if new_name else f"Reset cluster name to original (was '{old_name}')"
    log_audit(usr, action, f"{msg} (ID: {cluster_id})", ip_address=ip)

    return jsonify({'success': True})


@bp.route('/api/clusters/<cluster_id>/group', methods=['PUT'])
@require_auth(perms=['admin.groups'])
def assign_cluster_to_group(cluster_id):
    """Assign a cluster to a group (or remove from group with null) - requires admin.groups permission"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    data = request.json or {}
    group_id = data.get('group_id')  # Can be None to ungroup
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    db = get_db()
    usr = getattr(request, 'session', {}).get('user', 'system')
    user = _authz_caller()
    ip = request.remote_addr

    # NS Jul 2026 (CodeAnt exploitation — cross-tenant cluster hijack) — check_cluster_access
    # above passes on mere VM-ACL/pool reach into the SOURCE cluster (#248/#555 fallbacks), so
    # a non-admin with admin.groups + one additive VM grant on a foreign cluster could move it
    # into their own group and gain cluster-wide tenant membership over it (get_user_clusters'
    # unconditional group-reachback). Require real TENANT ownership of the source cluster
    # (include_pools=False strips the pool/ACL reach) before re-grouping. admin/default-tenant
    # → get_user_clusters None → skipped. Evaluated pre-write, so an owned cluster still passes.
    _owned = get_user_clusters(user, include_pools=False)
    if _owned is not None and cluster_id not in _owned:
        log_audit(usr, 'cluster.group_assign_denied', f"Access denied to re-group cluster {cluster_id} — not tenant-owned", ip_address=ip)
        return jsonify({'error': 'Access denied - you do not own this cluster'}), 403

    # MK Jan 2027 - the group the cluster is in now is a grant of that group's tenant
    # (rbac._role_clusters): taking the cluster out of it, into another group or none, takes
    # the cluster from that tenant. Only who manages that group does it, and an unscoped
    # account of the default tenant stays out of a tenant's group on this side too
    old_group = db.query_one('''
        SELECT cg.id, cg.name, cg.tenant_id FROM clusters c
        LEFT JOIN cluster_groups cg ON c.group_id = cg.id
        WHERE c.id = ?
    ''', (cluster_id,))
    if old_group and old_group['id'] and not _is_admin(user) and (
            _group_denied_as_missing(old_group, user)
            or (old_group['tenant_id'] and old_group['tenant_id'] != acting_tenant(user))):
        log_audit(usr, 'cluster.group_assign_denied', f"Access denied to take cluster {cluster_id} out of group (ID: {old_group['id']}) - not a group of this caller", ip_address=ip)
        return jsonify({'error': 'Access denied - the cluster is in a group you do not manage'}), 403

    # Verify group exists and user has access to it
    if group_id:
        group = db.query_one('SELECT name, tenant_id, cross_cluster_lb_enabled, cross_cluster_dry_run '
                             'FROM cluster_groups WHERE id = ?', (group_id,))
        # NS Oct 2026 - the check below lets a NULL (global) group through, and a global
        # group is admin-only for a tenant-scoped caller, as in update/delete: a tenant
        # could put its own cluster into one, where a live cross-cluster balance of that
        # group moves other tenants' guests onto it (#986)
        # MK Jan 2027 - the row goes into this cluster's trail, which the caller reads: the id
        # as sent, cut, and never the name of the group
        refused = _group_refusal(group, user, usr, 'cluster.group_assign_denied',
                                 f"Access denied to assign cluster {cluster_id} to group (ID: {_asked_id(group_id)}) - no such group for this caller", ip)
        if refused:
            return refused

        # Check tenant access to target group
        if not _is_admin(user):
            user_tenant = _user_tenant(user)
            if group['tenant_id'] and group['tenant_id'] != user_tenant:
                log_audit(usr, 'cluster.group_assign_denied', f"Access denied to assign cluster {cluster_id} to group (ID: {_asked_id(group_id)}) - tenant mismatch", ip_address=ip)
                return jsonify({'error': 'Access denied - group belongs to different tenant'}), 403
        # MK Jan 2027 - a group that balances for real takes this cluster's guests and sends the
        # other members' guests onto it: no less than arming it. Off or in dry run it moves nothing
        if group['cross_cluster_lb_enabled'] and not group['cross_cluster_dry_run']:
            _perr = _xclb_refused(user, group_id, joining=cluster_id)
            if _perr:
                log_audit(usr, 'cluster.group_assign_denied', f"Access denied to assign cluster {cluster_id} to group '{group['name']}' - its cross-cluster balancer is live", ip_address=ip)
                return _perr
        
        group_name = group['name']
    else:
        group_name = 'Ungrouped'
    
    # old group for audit, read above
    old_group_name = old_group['name'] if old_group and old_group['name'] else 'Ungrouped'
    
    db.execute('''
        UPDATE clusters SET group_id = ?, updated_at = ? WHERE id = ?
    ''', (group_id, datetime.now().isoformat(), cluster_id))
    
    cluster = db.query_one('SELECT name, display_name FROM clusters WHERE id = ?', (cluster_id,))
    cluster_name = cluster['display_name'] or cluster['name'] if cluster else cluster_id
    
    log_audit(usr, 'cluster.group_changed', f"Moved cluster '{cluster_name}' from '{old_group_name}' to '{group_name}'", ip_address=ip)
    
    return jsonify({'success': True})


@bp.route('/api/cluster-groups/<group_id>/collapse', methods=['PUT'])
@require_auth()
def toggle_group_collapse(group_id):
    """Toggle collapsed state of a group (user preference, no audit needed)"""
    data = request.json or {}
    db = get_db()
    
    # Verify group exists
    group = db.query_one('SELECT id, tenant_id FROM cluster_groups WHERE id = ?', (group_id,))
    if not group:
        return jsonify({'error': 'Group not found'}), 404
    # sec (audit): this writes the same column update_cluster_group guards behind admin.groups,
    # but had no tenant check at all — any account could flip any group, and the 404/200 split
    # was a group-id oracle. Same rule as update_cluster_group.
    _ut = _user_tenant(_authz_caller())
    if _ut and (group['tenant_id'] is None or group['tenant_id'] != _ut):
        return jsonify({'error': 'Group not found'}), 404

    db.execute('''
        UPDATE cluster_groups SET collapsed = ? WHERE id = ?
    ''', (1 if data.get('collapsed') else 0, group_id))
    
    return jsonify({'success': True})


# NS: Feb 2026 - cross-cluster LB status endpoint
# MK: aggregates across all clusters in the group
# MK Jan 2027 - the member clusters and the load of their nodes: cluster.view, as the
# lb-history below and /metrics ask
@bp.route('/api/cluster-groups/<group_id>/status', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_cluster_group_status(group_id):
    """Get aggregated metrics for a cluster group, including xclb status"""
    try:
        db = get_db()
        group = db.query_one('SELECT * FROM cluster_groups WHERE id = ?', (group_id,))
        if not group:
            return jsonify({'error': 'Group not found'}), 404

        # tenant check - same logic as the list endpoint
        # sec (audit): three defects here. The identity was the raw stored record (an admin-owned
        # scoped token read as admin, so _user_tenant returned None and the check was skipped);
        # `group['tenant_id'] and ...` let ANY tenant through a global (NULL-tenant) group, the
        # exact form update/delete_cluster_group were hardened away from; and the member clusters
        # were aggregated with no per-cluster access check at all.
        user = _authz_caller()
        if _group_denied_as_missing(group, user):
            # same answer as a group that does not exist - see _group_denied_as_missing
            return jsonify(_GROUP_MISSING[0]), _GROUP_MISSING[1]

        clusters = db.query('SELECT id FROM clusters WHERE group_id = ?', (group_id,))
        cluster_ids = [c['id'] for c in clusters] if clusters else []
        # only aggregate the members this caller can actually reach
        cluster_ids = [cid for cid in cluster_ids if check_cluster_access(cid)[0]]

        # aggregate stats across all clusters in group
        total_nodes_online = 0
        total_nodes_offline = 0
        total_vms_running = 0
        total_vms_stopped = 0
        total_cpu = 0.0
        total_mem_used = 0
        total_mem_total = 0
        total_disk_used = 0
        total_disk_total = 0
        cluster_details = []

        for cid in cluster_ids:
            c_info = {'id': cid, 'connected': False, 'nodes_online': 0, 'nodes_offline': 0,
                       'vms_running': 0, 'vms_stopped': 0}

            if cid not in cluster_managers:
                cluster_details.append(c_info)
                continue

            mgr = cluster_managers[cid]
            if not mgr.is_connected:
                cluster_details.append(c_info)
                continue

            c_info['connected'] = True
            # MK Nov 2026 (#1218) - a caller confined to some guests of a member counts the
            # nodes those run on and their own guests; none of it while those cannot be read
            try:
                mine = caller_guest_nodes(cid, user=user)
            except Exception as e:
                logging.warning(f"[GROUPS] guests on {cid} unread, not counted for this caller: {e}")
                cluster_details.append(c_info)
                continue

            # node stats
            try:
                nodes = mgr.get_node_status()
                for nname, ndata in nodes.items():
                    if mine is not None and nname not in mine:
                        continue
                    if ndata.get('offline') or ndata.get('status') == 'offline':
                        total_nodes_offline += 1
                        c_info['nodes_offline'] += 1
                    else:
                        total_nodes_online += 1
                        c_info['nodes_online'] += 1
                        total_cpu += ndata.get('cpu_percent', 0)
                        total_mem_used += ndata.get('mem_used', 0)
                        total_mem_total += ndata.get('mem_total', 0)
                        total_disk_used += ndata.get('disk_used', 0)
                        total_disk_total += ndata.get('disk_total', 0)
            except Exception:
                pass  # don't break if one cluster fails

            # vm stats
            try:
                vms = mgr.get_vm_resources()
                if mine is not None:
                    vms = scope_vm_rows(cid, vms)
                for vm in vms:
                    # #749: only count a guest as stopped when it actually is —
                    # paused/suspended/templates would otherwise inflate the stopped
                    # tally via the old catch-all else.
                    if vm.get('status') == 'running':
                        total_vms_running += 1
                        c_info['vms_running'] += 1
                    elif vm.get('status') == 'stopped':
                        total_vms_stopped += 1
                        c_info['vms_stopped'] += 1
            except Exception:
                pass

            cluster_details.append(c_info)

        # build result - include xclb config from group row
        group_dict = dict(group)
        result = {
            'group_id': group_id,
            'group_name': group_dict.get('name', ''),
            'clusters': cluster_details,
            'totals': {
                'nodes_online': total_nodes_online,
                'nodes_offline': total_nodes_offline,
                'vms_running': total_vms_running,
                'vms_stopped': total_vms_stopped,
                'cpu_avg': round(total_cpu / total_nodes_online, 1) if total_nodes_online > 0 else 0,
                'mem_used': total_mem_used,
                'mem_total': total_mem_total,
                'mem_percent': round((total_mem_used / total_mem_total) * 100, 1) if total_mem_total > 0 else 0,
                'disk_used': total_disk_used,
                'disk_total': total_disk_total,
                'disk_percent': round((total_disk_used / total_disk_total) * 100, 1) if total_disk_total > 0 else 0,
            },
            'cross_cluster_lb': {
                'enabled': bool(group_dict.get('cross_cluster_lb_enabled', 0)),
                'threshold': group_dict.get('cross_cluster_threshold', 30),
                'interval': group_dict.get('cross_cluster_interval', 600),
                'dry_run': bool(group_dict.get('cross_cluster_dry_run', 1)),
                'target_storage': group_dict.get('cross_cluster_target_storage', ''),
                'target_bridge': group_dict.get('cross_cluster_target_bridge', 'vmbr0'),
                'max_migrations': group_dict.get('cross_cluster_max_migrations', 1),
                'last_run': group_dict.get('cross_cluster_last_run', ''),
            }
        }

        return jsonify(result)
    except Exception as e:
        logging.error(f"Error getting group status for {_sl(group_id)}: {_sl(str(e))}")
        return jsonify({'error': 'Failed to get group status'}), 500


# NS: cross-cluster LB audit trail
@bp.route('/api/cluster-groups/<group_id>/lb-history', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_cluster_group_lb_history(group_id):
    """Returns the last 50 xclb-related audit events for this group"""
    db = get_db()

    group = db.query_one('SELECT id, tenant_id FROM cluster_groups WHERE id = ?', (group_id,))
    if not group:
        return jsonify({'error': 'Group not found'}), 404

    # M-3: don't leak another tenant's xclb audit trail. Admins/default unscoped.
    # sec (audit): raw record + the NULL-tenant short-circuit, same as the status route above.
    user = _authz_caller()
    if _group_denied_as_missing(group, user):
        return jsonify(_GROUP_MISSING[0]), _GROUP_MISSING[1]

    # MK Dec 2026 - the tenant check passes every account of the default tenant. The rows
    # name guests and clusters of every member, so a caller confined to some guests on one
    # of them (or who does not reach one) is refused
    _cerr = _confined_in_member(group_id, user)
    if _cerr:
        return _cerr

    # MK Jan 2027 - a row of this group opens with "[group:<id>] ", written by the server
    # ahead of any name. "(group:<id>)" anywhere in it was matched before, and group and guest
    # names stand in that text: a tenant's group named after a global group's id (every
    # tenant is listed those) had the balancer's rows about it shown as that group's history.
    # The second pattern is a migration logged before, which closes with the id.
    # Not who ran it nor from where
    tag = group_id.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
    events = db.query(
        "SELECT timestamp, action, details FROM audit_log WHERE action LIKE 'xclb.%' "
        "AND (details LIKE ? ESCAPE '\\' OR details LIKE ? ESCAPE '\\') ORDER BY timestamp DESC LIMIT 50",
        (f'[group:{tag}] %', f'Cross-cluster LB: Migrated %(group:{tag})')
    )

    return jsonify([dict(e) for e in events] if events else [])


@bp.route('/api/cluster-groups/<group_id>/balance-now', methods=['POST'])
@require_auth(perms=['cluster.config'])
def trigger_xclb_balance_now(group_id):
    """Manual cross-cluster balance trigger (#149)"""
    db = get_db()
    row = db.query_one('SELECT * FROM cluster_groups WHERE id = ?', (group_id,))

    # M-3 (BOLA): this spawns REAL cross-cluster VM migrations — gate it on group
    # ownership, not just the cluster.config perm. A tenant user must not trigger
    # rebalancing on another tenant's group. Admins/default tenant unscoped.
    usr = getattr(request, 'session', {}).get('user', 'system')
    # NS Aug 2026 (Aikido pentest) — a tenant-scoped user (_ut set) must not trigger balancing
    # on a global (tenant_id NULL) group either; treat NULL-tenant as admin-only for this write.
    # the denial is still recorded; only what the caller is told changes
    refused = _group_refusal(row, _authz_caller(), usr, 'xclb.manual_denied',
                             f"Denied cross-cluster balance on group (ID: {_asked_id(group_id)}) - no such group for this caller")
    if refused:
        return refused
    group = dict(row)
    # MK Jan 2027 - the run spawned below knows no caller and moves whichever guest of the
    # busiest member it picks: a caller confined in a member is stopped as trigger_balance_now
    # stops one for a single cluster, balancer on or off
    _cerr = _confined_in_member(group_id, _authz_caller())
    if _cerr:
        log_audit(usr, 'xclb.manual_denied',
                  f"Denied cross-cluster balance on group (ID: {_asked_id(group_id)}) (confined in a member cluster)")
        return _cerr

    if not group.get('cross_cluster_lb_enabled'):
        return jsonify({'error': 'Cross-cluster LB is not enabled for this group'}), 400

    from pegaprox.background.cross_cluster_lb import run_cross_cluster_balance_check
    import gevent
    gevent.spawn(run_cross_cluster_balance_check, group)

    # lb-history finds the row by the id it opens with, before the name and before what
    # log_audit adds at the end for a forwarded request
    log_audit(usr, 'xclb.manual', f"[group:{group_id}] Manual cross-cluster balance triggered for group {group.get('name', group_id)}")

    return jsonify({'message': 'Cross-cluster balance check started'})


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/options', methods=['GET'])
@require_auth(perms=['node.view'])
def get_node_options_api(cluster_id, node):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # the host's configuration (wake-on-LAN address, ACME domains), read like it is changed
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    return jsonify(cluster_managers[cluster_id].get_node_options(node))


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/options', methods=['PUT'])
# NS Jan 2027 - node options are node.config ("Change node options"); node.maintenance is the
# maintenance mode, and its holders rewrote the node's config with it
@require_auth(perms=['node.config'])
def update_node_options_api(cluster_id, node):
    """Update node options"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    result = manager.update_node_options(node, request.json or {})
    
    if result['success']:
        return jsonify({'message': result['message']})
    return jsonify({'error': result['error']}), 500


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/apt/updates', methods=['GET'])
@require_auth(perms=['node.view'])
def get_node_apt_updates_api(cluster_id, node):
    """Get available APT updates"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # the host's packages and their versions
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    if is_incus(manager):
        # MK Dec 2026 - phase 3a (#542): the packages of a member over SSH, a member only; a list
        # that was not read is an error, not "up to date"
        refused = incus_member_refusal(manager, node)
        if refused:
            return refused
        got, bad = incus_read(manager, 'get_node_apt_updates', (node,), f'the updates of {node}')
        return bad or jsonify(got)
    try:
        return jsonify(manager.get_node_apt_updates(node))
    except Exception as e:
        logging.error(f"[API] Failed to check updates: {e}")
        return jsonify({'error': 'Failed to check updates', 'updates': []}), 500


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/apt/refresh', methods=['POST'])
@require_auth(perms=['node.update'])
def refresh_node_apt_api(cluster_id, node):
    """Refresh APT package database"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    if is_incus(manager):
        # MK Dec 2026 - apt-get update on a member over SSH, it is over when this answers (#542)
        refused = incus_member_refusal(manager, node)
        if refused:
            return refused
        refresh = getattr(manager, 'refresh_node_apt', None)
        if not callable(refresh):
            return incus_missing()
        result = refresh(node)
        ok = isinstance(result, dict) and result.get('success') is True
        # an apt-get update ran on the member (or was refused there): who asked is in the audit log
        said = '' if ok else str(result.get('error') if isinstance(result, dict) else '')[:200]
        log_audit(getattr(request, 'session', {}).get('user', 'system'), 'node.apt_refresh',
                  f"Package lists of {node} refreshed" if ok else f"Package lists of {node} not refreshed: {said}",
                  ip_address=request.remote_addr, cluster=getattr(manager.config, 'name', None) or cluster_id,
                  cluster_id=cluster_id, severity='info' if ok else 'warning')
        if ok:
            return jsonify(result)
        return incus_failed(result, 'The package lists could not be refreshed')
    result = manager.refresh_node_apt(node)
    
    if result['success']:
        return jsonify(result)
    return jsonify({'error': result['error']}), 500


# ==================== NODE DISK MANAGEMENT ====================

