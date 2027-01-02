# -*- coding: utf-8 -*-
"""pool management & permissions routes - split from monolith dec 2025, NS"""

import logging
import re
from flask import Blueprint, jsonify, request

from pegaprox.constants import *
from pegaprox.globals import *
from pegaprox.models.permissions import *
from pegaprox.core.db import get_db

from pegaprox.utils.auth import require_auth, load_users, save_single_user
from pegaprox.api.federation import refuse_foreign
from pegaprox.utils.audit import log_audit
# MK 2026-06-04 (CWE-117 log-injection): user-input from URL params + request
# body lands in the four loggers below — wrap with _sl so CRLF can't forge new
# log lines.
from pegaprox.utils.sanitization import sanitize_log_message as _sl
from pegaprox.utils.rbac import (
    get_user_permissions, get_vm_acls, acl_grants_user,
    get_pool_membership_cache, invalidate_pool_cache,
    get_user_effective_role, get_role_permissions_for_user,
    DEFAULT_TENANT_ID, acts_as_admin, get_acting_role,
)
from pegaprox.api.helpers import check_cluster_access, safe_error, parse_pve_error, caller_acts_as_admin, find_user_key, unambiguous_account

bp = Blueprint('static_files', __name__)


# Pool Management API - NS Jan 2026
# Create, edit, delete pools and manage pool members directly from PegaProx
# ============================================================================

def _pool_write_denied(cluster_id):
    """Pool create/update is grant-level: a pool's membership is what user_can_access_vm reads."""
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.api.helpers import caller_is_scoped
    user = build_authz_user(request.session.get('user', ''), request.session)
    if caller_is_scoped(user, cluster_id):
        return jsonify({'error': 'Access denied: you cannot manage pools on this cluster'}), 403
    return None


@bp.route('/api/clusters/<cluster_id>/pools', methods=['POST'])
@require_auth(perms=['admin.users'])
def create_pool(cluster_id):
    """Create a new resource pool in Proxmox"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # sec (audit): duplicate of users.create_pool_api / update_pool_api — that blueprint wins
    # at registration so this is currently unreachable, but an unguarded second implementation
    # of a grant-level action is not something to leave lying around.
    _perr = _pool_write_denied(cluster_id)
    if _perr:
        return _perr
    
    data = request.get_json() or {}
    poolid = data.get('poolid', '').strip()
    comment = data.get('comment', '').strip()
    
    if not poolid:
        return jsonify({'error': 'Pool ID is required'}), 400
    
    # validate pool ID
    if not re.match(r'^[a-zA-Z0-9_-]+$', poolid):
        return jsonify({'error': 'Pool ID can only contain letters, numbers, dashes and underscores'}), 400
    
    manager = cluster_managers.get(cluster_id)
    if not manager:
        return jsonify({'error': 'Cluster not found'}), 404
    
    # Ensure connected
    if not manager.is_connected:
        if not manager.connect_to_proxmox():
            return jsonify({'error': 'Failed to connect to Proxmox cluster'}), 503
    
    try:
        # Create pool via Proxmox API
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/pools"
        
        api_data = {'poolid': poolid}
        if comment:
            api_data['comment'] = comment
        
        response = manager._api_post(url, data=api_data)
        
        if response.status_code not in [200, 201]:
            error_text = response.text
            if 'already exists' in error_text.lower():
                return jsonify({'error': f'Pool "{poolid}" already exists'}), 409
            return jsonify({'error': f'Proxmox API error: {error_text}'}), 500
        
        # Invalidate cache
        invalidate_pool_cache(cluster_id)
        
        log_audit(request.session.get('user'), 'pool.create', f'Created pool {poolid}', cluster=cluster_id)
        
        return jsonify({'success': True, 'poolid': poolid, 'message': f'Pool "{poolid}" created successfully'})
    except Exception as e:
        if 'already exists' in str(e).lower():
            return jsonify({'error': f'Pool "{poolid}" already exists'}), 409
        logging.error(f"[API] Failed to create pool: {e}")
        return jsonify({'error': 'Failed to create pool'}), 500


# sec (private disclosure Sep 2026): PUT and DELETE on /pools/<id> were registered here AND in
# users.py. The users blueprint registers first, so these copies never served a request — and
# they lacked the per-object write + pool-visibility checks the live handlers carry, so the two
# could drift apart with nobody able to tell which was in force. Removed; users.py owns both
# verbs. The members routes below stay here, they have no twin.


def _authorize_pool_assignment(cluster_id, pool_id, vmid, vm_type=None, removing=False):
    """sec (private disclosure Sep 2026 — regression of #766): the pool-member add/remove gate was
    lowered from admin.users to pool.assign (a DEFAULT ROLE_USER perm). Without a per-object check a
    pool.assign holder could re-pool a FOREIGN VM into a pool they control and self-grant access to it
    (pool membership drives user_can_access_vm), or detach any VM from any reachable pool. Require BOTH:
    (1) the caller can ALREADY manage the VM (so assigning cannot CONFER new access), and (2) the caller
    manages the target pool — admins and plain cluster-wide operators manage all pools on an owned
    cluster; a pool-scoped caller only pools they hold a grant on. Returns (ok, error_response)."""
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import user_can_access_vm, _pool_perms_for, get_user_clusters, pool_move_gains
    try:
        _vid = int(vmid)
    except (TypeError, ValueError):
        return False, (jsonify({'error': 'Invalid VMID'}), 400)
    user = build_authz_user(request.session.get('user', ''), request.session)
    # (1) assigning/removing must not itself grant access — the caller must already be able to reach
    # the VM. vm.view is the access floor: a foreign VM the caller can't see is blocked (kills the
    # self-grant escalation), while a VM already in the caller's scope stays assignable (#766 intact).
    if not user_can_access_vm(user, cluster_id, _vid, 'vm.view', vm_type):
        return False, (jsonify({'error': 'Access denied to this VM'}), 403)
    if acts_as_admin(user):
        return True, None
    # (2) confine a scoped caller to pools they manage; a plain cluster-wide operator keeps all
    from pegaprox.api.helpers import caller_is_scoped
    if not caller_is_scoped(user, cluster_id):
        return True, None
    _granted = {pid for pid, perms in (_pool_perms_for(cluster_id, user.get('username', ''),
                                                        user.get('groups', [])) or {}).items() if perms}
    if pool_id not in _granted:
        return False, (jsonify({'error': 'Access denied to this pool'}), 403)
    # MK Sep 2026 (Aikido 700487364) — the source side. Seeing a guest is enough to add it to
    # the pool it is ALREADY in (that is #766's own case and a no-op for authorization), but
    # not to MOVE it somewhere else. A caller holding a read-only grant on the pool a guest
    # sits in, plus a managing grant on another pool, passed the vm.view floor above and could
    # re-pool the guest into the wider pool — handing themselves exactly the rights check (1)
    # exists to withhold. For a real move, ask for a management permission on the guest.
    #
    # An unresolvable current pool counts as a move and so fails CLOSED. That is safe rather
    # than disruptive here: a pool-scoped caller's access to the guest comes from the same
    # membership data, so if it cannot be read they were already refused by the vm.view check
    # above; and admins and cluster-wide operators returned earlier and never reach this.
    from pegaprox.utils.rbac import get_pool_membership_cache
    _members = get_pool_membership_cache(cluster_id) or {}
    _current = _members.get(f"{_vid}:{vm_type}") if vm_type else None
    if _current is None:
        # remove_pool_member has no vm_type to give us — its route is
        # DELETE /pools/<pool>/members/<vmid>, no type in the path — and a container is
        # keyed "<vmid>:lxc". Defaulting the lookup to qemu therefore read every LXC as
        # "in no pool", i.e. as a move, and a pool-scoped caller lost the ability to take
        # their own container out of their own pool. VMIDs are unique per cluster, so the
        # type is not needed to identify the guest.
        _current = next((_p for _k, _p in _members.items()
                         if _k.split(':', 1)[0] == str(_vid)), None)
    # NS Oct 2026 - taking a guest out of the pool it is in is no no-op either: whoever reached
    # it through that pool loses it. A read-only grant on the pool removed it all the same.
    if (removing or _current != pool_id) and not user_can_access_vm(
            user, cluster_id, _vid, 'vm.config', vm_type):
        what = 'removed from its pool' if removing else 'moved between pools'
        return False, (jsonify({
            'error': f'You can see this VM but not manage it, so it cannot be {what}'
        }), 403)
    # NS Jan 2027 - and the destination side: of the grant there only its being empty was
    # asked, so vm.config where the guest sits and a wider grant on the target pool moved
    # the guest under that grant. A move now passes when the target grant holds nothing the
    # caller lacks on the guest today; an equal or a narrower one moves as before
    if not removing and _current != pool_id and pool_move_gains(user, cluster_id, _vid, pool_id, vm_type):
        return False, (jsonify({
            'error': 'Your permissions in the target pool exceed those you hold on this VM, '
                     'so it cannot be moved there'
        }), 403)
    return True, None


@bp.route('/api/clusters/<cluster_id>/pools/<pool_id>/members', methods=['POST'])
@require_auth(perms=['pool.assign'])   # #766 (cybrwerk) — was admin.users; the granular perm for this action is pool.assign
def add_pool_member(cluster_id, pool_id):
    """Add a VM/CT to a pool"""
    logging.info(f"add_pool_member called: cluster={_sl(cluster_id)}, pool={_sl(pool_id)}")
    
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    data = request.get_json() or {}
    vmid = data.get('vmid')
    vm_type = data.get('type', 'qemu')  # qemu or lxc
    
    logging.info(f"Request data: vmid={_sl(vmid)}, type={_sl(vm_type)}")
    
    if not vmid:
        return jsonify({'error': 'VMID is required'}), 400

    ok, err = _authorize_pool_assignment(cluster_id, pool_id, vmid, vm_type)
    if not ok: return err

    manager = cluster_managers.get(cluster_id)
    if not manager:
        logging.error(f"Cluster {_sl(cluster_id)} not found in cluster_managers")
        return jsonify({'error': 'Cluster not found'}), 404
    
    logging.info(f"Manager found: is_connected={manager.is_connected}")
    
    # Ensure connected
    if not manager.is_connected:
        logging.info("Manager not connected, attempting to connect...")
        if not manager.connect_to_proxmox():
            logging.error("Failed to connect to Proxmox")
            return jsonify({'error': 'Failed to connect to Proxmox cluster'}), 503
    
    try:
        # Add VM to pool - Proxmox uses 'vms' parameter
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/pools/{pool_id}"

        logging.info(f"Adding VM {_sl(vmid)} to pool {_sl(pool_id)} on {_sl(host)}")

        # Proxmox expects form data with string values.
        # MK Apr 2026 (#349) — `allow-move=1` lets us re-pool a VM that's already
        # a member of another pool (PVE 8+ rejects without it). Without that flag
        # the call fails AFTER the second toggle and the previous toggle's
        # success line has already fired in cache, leading the UI to believe a
        # silent fail when it actually worked.
        response = manager._api_put(url, data={
            'vms': str(vmid),
            'allow-move': '1',
        })

        logging.info(f"Proxmox response: {response.status_code} - {response.text[:200] if response.text else 'empty'}")

        if response.status_code != 200:
            error_text = response.text or ''
            try:
                error_json = response.json()
                error_text = (error_json.get('errors', {}) or {}).get('vms') or error_json.get('message') or error_text
            except Exception:
                pass

            # NS Apr 2026 — idempotency: PVE returns "already a pool member" when
            # the same VM is added twice. From the user's point of view the
            # post-condition holds (VM is in the pool), so report success and
            # let the caller move on instead of forcing a UI error.
            if 'already a pool member' in (error_text or '').lower():
                invalidate_pool_cache(cluster_id)
                return jsonify({'success': True, 'message': f'VM {vmid} already in pool "{pool_id}"', 'idempotent': True})

            return jsonify({'error': f'Proxmox API error: {error_text}'}), 500

        invalidate_pool_cache(cluster_id)
        log_audit(request.session.get('user'), 'pool.member.add', f'Added VM {vmid} to pool {pool_id}', cluster=cluster_id)
        return jsonify({'success': True, 'message': f'VM {vmid} added to pool "{pool_id}"'})
    except Exception as e:
        # Surface the actual exception class/message so the UI doesn't have to
        # guess. The previous flat "Failed to add VM to pool" hid PVE-side
        # rejections behind a generic 500 (issue #349).
        logging.error(f"[API] add VM to pool failed: {type(e).__name__}: {e}")
        return jsonify({'error': f'Failed to add VM to pool: {type(e).__name__}: {e}'}), 500


@bp.route('/api/clusters/<cluster_id>/pools/<pool_id>/members/<int:vmid>', methods=['DELETE'])
@require_auth(perms=['pool.assign'])   # #766 — same as add: removing a VM from a pool is pool.assign, not admin.users
def remove_pool_member(cluster_id, pool_id, vmid):
    """Remove a VM/CT from a pool"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    ok, err = _authorize_pool_assignment(cluster_id, pool_id, vmid, removing=True)
    if not ok: return err

    manager = cluster_managers.get(cluster_id)
    if not manager:
        return jsonify({'error': 'Cluster not found'}), 404
    
    # Ensure connected
    if not manager.is_connected:
        if not manager.connect_to_proxmox():
            return jsonify({'error': 'Failed to connect to Proxmox cluster'}), 503
    
    try:
        # Remove VM from pool using DELETE parameter
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/pools/{pool_id}"
        response = manager._api_put(url, data={
            'vms': str(vmid),
            'delete': 1
        })
        
        if response.status_code != 200:
            return jsonify({'error': f'Proxmox API error: {parse_pve_error(response.text)}'}), 500
        
        # Invalidate cache
        invalidate_pool_cache(cluster_id)
        
        log_audit(request.session.get('user'), 'pool.member.remove', f'Removed VM {vmid} from pool {pool_id}', cluster=cluster_id)
        
        return jsonify({'success': True, 'message': f'VM {vmid} removed from pool "{pool_id}"'})
    except Exception as e:
        logging.error(f"[API] Failed to remove VM from pool: {e}")
        return jsonify({'error': 'Failed to remove VM from pool'}), 500


@bp.route('/api/clusters/<cluster_id>/vms-without-pool', methods=['GET'])
@require_auth()
def get_vms_without_pool(cluster_id):
    """Get all VMs that are not in any pool - useful for pool assignment UI"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    manager = cluster_managers.get(cluster_id)
    if not manager:
        return jsonify({'error': 'Cluster not found'}), 404
    
    try:
        # Get all VMs
        all_vms = manager.get_vm_resources()
        
        # Get pool membership
        membership = get_pool_membership_cache(cluster_id)

        # NS Aug 2026 (Aikido #469089182) — only list unpooled VMs the caller may actually see.
        # A pool-scoped user reaches the cluster via the pool fallback but must not enumerate
        # every unpooled VM's metadata; admins pass user_can_access_vm unchanged.
        from pegaprox.utils.auth import build_authz_user
        from pegaprox.utils.rbac import user_can_access_vm
        _user = build_authz_user(request.session.get('user', ''), request.session)

        # Filter VMs not in any pool
        vms_without_pool = []
        for vm in all_vms:
            vmid = vm.get('vmid')
            vm_type = vm.get('type', 'qemu')
            key = f"{vmid}:{vm_type}"

            try:
                vmid_int = int(vmid)
            except (TypeError, ValueError):
                continue  # a single malformed vmid must skip this row, not 500 the whole endpoint

            if key not in membership and user_can_access_vm(_user, cluster_id, vmid_int, 'vm.view'):
                vms_without_pool.append({
                    'vmid': vmid,
                    'name': vm.get('name', f'VM {vmid}'),
                    'type': vm_type,
                    'status': vm.get('status', 'unknown'),
                    'node': vm.get('node', '')
                })
        
        return jsonify(vms_without_pool)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'File operation failed')}), 500


def check_pool_permission(cluster_id: str, vmid: int, vm_type: str, required_perm: str, user: str = None) -> bool:
    """Check if user has permission for a VM via pool permissions
    
    Returns True if user has the required permission through pool membership
    """
    if user is None:
        user = getattr(request, 'session', {}).get('user')
    
    if not user:
        return False
    
    # Admins always have access
    users = load_users()
    user_data = users.get(user, {})
    if acts_as_admin(user_data):
        return True
    
    # Get the pool this VM belongs to
    if cluster_id not in cluster_managers:
        return False
    
    mgr = cluster_managers[cluster_id]
    pool_id = mgr.get_vm_pool(vmid, vm_type)
    
    if not pool_id:
        return False  # VM not in any pool
    
    # Get user's groups
    user_groups = user_data.get('groups', [])
    
    # Get user's pool permissions
    db = get_db()
    user_pool_perms = db.get_user_pool_permissions(cluster_id, user, user_groups)
    
    # Check if user has required permission for this pool
    pool_perms = user_pool_perms.get(pool_id, [])
    
    # pool.admin grants all permissions
    if 'pool.admin' in pool_perms:
        return True
    
    return required_perm in pool_perms


def _vm_access_lister():
    """caller_sees(cluster_id, vmid) for the VM access list: whether the caller may read that
    guest's ACL row, as the ACL routes of the cluster answer it (cluster reach, and the guest
    itself when the caller is confined there; an ESXi server's guest as its gate has it). A
    global admin sees every row. Each cluster is weighed once. MK Dec 2026 (#635)"""
    if caller_acts_as_admin():
        return lambda cluster_id, vmid: True
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import user_vm_access, vmware_vm_access
    from pegaprox.api.helpers import caller_is_scoped
    caller = build_authz_user(request.session.get('user', ''), request.session)
    per_cluster = {}

    def _weigh(cluster_id):
        try:
            if cluster_id.startswith('vmware:'):
                may = vmware_vm_access(caller, cluster_id[len('vmware:'):], 'vmware.vm.view')
                return lambda vmid: may(str(vmid))
            if not check_cluster_access(cluster_id)[0]:
                return None
            if not caller_is_scoped(caller, cluster_id):
                return lambda vmid: True
            may = user_vm_access(caller, cluster_id, 'vm.view')
            return lambda vmid: str(vmid).lstrip('-').isdigit() and may(int(vmid))
        except Exception as e:
            logging.error(f"[VM-ACL] the caller's reach on {cluster_id} did not read: {e}")
            return None

    def caller_sees(cluster_id, vmid):
        if cluster_id not in per_cluster:
            per_cluster[cluster_id] = _weigh(str(cluster_id))
        weigh = per_cluster[cluster_id]
        return bool(weigh and weigh(vmid))
    return caller_sees


@bp.route('/api/users/<path:username>/vm-access', methods=['GET'])
@require_auth(perms=['admin.users'])
@unambiguous_account
def get_user_vm_access(username):
    """Get all VMs a user has explicit access to: the VM ACL rows that name the account, a
    group of it (as its last sign-in stored them) or '*'. Each entry says which by `via`:
    'user', 'group' (with the row's `groups` that matched) or 'wildcard'. A caller who is no
    global admin gets the rows of the guests they may look up themselves."""
    users = load_users()
    username = find_user_key(users, username)  # exact key, then lower-cased (#1141)
    if username is None:
        return jsonify({'error': 'User not found'}), 404
    # sec (private disclosure Sep 2026 — audit): a tenant-scoped admin.users holder must not read a
    # user's VM-ACL grants in ANOTHER tenant (cross-tenant disclosure). Mirror get_user_perms.
    if not caller_acts_as_admin():
        # MK Jan 2027 - the tenant the caller acts in, as the account routes read it
        from pegaprox.api.users import _caller_tenant_or_none
        if users[username].get('tenant_id', DEFAULT_TENANT_ID) != _caller_tenant_or_none():
            return jsonify({'error': 'Access denied'}), 403

    acls = get_vm_acls()
    access = []
    # MK Dec 2026 - the rows naming one of the account's directory groups as well. A list
    # without them because the groups could not be read would say less than the account holds (#635)
    from pegaprox.utils.rbac import acl_row_groups, acl_group_keys_for
    try:
        gkeys = acl_group_keys_for([a for rows in acls.values() for a in (rows or {}).values()],
                                   username)
    except Exception as e:
        logging.error(f"[VM-ACL] directory groups of '{username}' unread: {e}")
        return jsonify({'error': 'The directory groups of this account could not be read',
                        'code': 'GROUPS_UNREAD'}), 503

    # MK Dec 2026 - and only the guests the caller could look up themselves. The tenant of the
    # account was the whole check, and a row on another tenant's cluster naming the account, or
    # now a group of it, came back with its cluster, guest and rights to a tenant admin. (#635)
    caller_sees = _vm_access_lister()

    for cluster_id, cluster_acls in acls.items():
        for vmid, acl in cluster_acls.items():
            if acl_grants_user(acl, username, gkeys) and caller_sees(cluster_id, vmid):
                entry = {
                    'cluster_id': cluster_id,
                    # an ESXi guest's id is no number
                    'vmid': int(vmid) if str(vmid).lstrip('-').isdigit() else vmid,
                    'permissions': acl.get('permissions', []),
                    'inherit_role': acl.get('inherit_role', True),
                    'via': 'user',
                }
                if username not in (acl.get('users') or []):
                    matched = [g for g in acl_row_groups(acl) if g.strip().lower() in gkeys]
                    entry['via'] = 'group' if matched else 'wildcard'
                    if matched:
                        entry['groups'] = matched
                access.append(entry)
    
    return jsonify(access)


# ==================== PER-TENANT USER PERMISSIONS ====================

@bp.route('/api/users/<path:username>/permissions', methods=['GET'])
@require_auth(perms=['admin.users'])
@unambiguous_account
def get_user_perms(username):
    """Get effective permissions for a user"""
    users = load_users()

    # NS Aug 2026 (AI-pentest) — a tenant-scoped admin.users holder must not read RBAC metadata for a
    # user in ANOTHER tenant (cross-tenant disclosure + existence oracle). Mirror the user PUT/DELETE
    # siblings; a global admin still sees everyone.
    # NS Sep 2026 — and answer 404, not 403, for a user outside the caller's tenant: the missing-user
    # branch used to run first, so 404-vs-403 still told a tenant admin whether a name existed
    # elsewhere. Both cases now look identical from outside.
    username = find_user_key(users, username)
    user = users.get(username) if username is not None else None
    if user is not None and not caller_acts_as_admin():
        from pegaprox.api.users import _caller_tenant_or_none
        if user.get('tenant_id', DEFAULT_TENANT_ID) != _caller_tenant_or_none():
            user = None
    if user is None:
        return jsonify({'error': 'User not found'}), 404
    tenant_id = request.args.get('tenant_id', user.get('tenant_id', DEFAULT_TENANT_ID))
    tenant_perms = user.get('tenant_permissions', {})
    # MK Oct 2026 - a tenant-scoped caller sees the user from their own tenant only. The
    # tenant_id from the query and the overrides held for other tenants went out as they
    # were, so a tenant admin could read how another tenant's roles resolve.
    if not caller_acts_as_admin():
        tenant_id = user.get('tenant_id', DEFAULT_TENANT_ID)
        tenant_perms = {t: o for t, o in (tenant_perms or {}).items() if t == tenant_id}
    
    effective = get_user_permissions(user, tenant_id)
    effective_role = get_user_effective_role(user, tenant_id)
    
    return jsonify({
        'username': username,
        'role': user.get('role'),
        'effective_role': effective_role,
        'tenant_id': tenant_id,
        'tenant_permissions': tenant_perms,
        'role_permissions': get_role_permissions_for_user(user, tenant_id),
        'extra_permissions': user.get('permissions', []),
        'denied_permissions': user.get('denied_permissions', []),
        'effective_permissions': effective
    })

def _role_resolves(role, tenant_id):
    """Whether a tenant override for `tenant_id` naming `role` resolves to a role, the way
    get_user_permissions will look it up."""
    if role in BUILTIN_ROLES:
        return True
    from pegaprox.utils.rbac import get_custom_roles, store_unavailable, _tenant_defining_role
    custom = get_custom_roles()
    if store_unavailable(custom):
        return False
    tid = _tenant_defining_role(role, tenant_id)
    return role in (custom.get('tenants', {}).get(tid) or {}) or role in (custom.get('global') or {})


def _override_refused(username, target, tenant_id, override):
    """A tenant delegate writing `override` into `target`'s tenant_permissions[tenant_id], or
    removing it (override None). An error response, or None when allowed.

    NS Oct 2026 (#998) - this asked only what the request itself would confer. So a delegate
    could write {'role': <anything unknown>} over a same-tenant global admin: the name resolves
    to no permissions, nothing was "conferred", and the admin was left holding nothing - which
    then let the same delegate reset the password (_caller_can_manage_user weighed what the
    target holds) and DELETE the override again, unweighed, to log in as a full admin. The
    target as it stands has to be one the caller may manage, and what it holds afterwards,
    either way, must stay within what the caller holds.

    MK Jan 2027 - and it has to act in the caller's tenant afterwards. The override of an
    account's own tenant picks its clusters too (rbac._cluster_role), and a custom role on
    a default-tenant account resolves to the tenant that defines it: a delegate could put
    another tenant's role in the override of an account it made and have it act on that
    tenant's clusters, with the delegate's own permissions in `extra`. The account as the
    write leaves it is asked, so an override without a role and a removal count as well."""
    from pegaprox.api.users import _caller_can_manage_user, _caller_tenant_or_none
    from pegaprox.utils.rbac import has_permission, acting_tenant
    from pegaprox.utils.auth import build_authz_user
    caller_name = request.session.get('user', '')
    if username == caller_name:
        return jsonify({'error': 'Access denied: you cannot change your own permissions'}), 403
    if not _caller_can_manage_user(target):
        log_audit(caller_name, 'security.tenant_access_denied',
                  f"Denied changing tenant permissions of {username}: target outranks the caller")
        return jsonify({'error': 'Access denied: target has privileges beyond your own'}), 403
    tp = {t: o for t, o in (target.get('tenant_permissions') or {}).items() if t != tenant_id}
    if override is not None:
        tp[tenant_id] = override
    where = acting_tenant(dict(target, tenant_permissions=tp, username=username))
    if where is not None and where != _caller_tenant_or_none():
        log_audit(caller_name, 'security.tenant_access_denied',
                  f"Denied tenant permissions that leave {username} acting in another tenant")
        return jsonify({'error': 'Access denied: the account would act in another tenant'}), 403
    after = get_user_permissions(dict(target, tenant_permissions=tp), tenant_id)
    caller = build_authz_user(caller_name, request.session)
    over = [p for p in after if not has_permission(caller, p)]
    if over:
        log_audit(caller_name, 'security.grant_ceiling_denied',
                  f"Denied leaving {username} with {len(over)} permission(s) beyond own")
        return jsonify({'error': 'Cannot grant permissions you do not hold: '
                                 + ', '.join(sorted(set(over))[:8])}), 403
    return None


def _permission_list(value):
    """A permission list from a request body: absent is empty, a list of strings is itself
    with each name once, anything else is None.

    MK Oct 2026 - the lists went into `extra + denied` unchecked, so a string or an object
    answered 500 instead of saying what was wrong, and a string was walked letter by letter.
    MK Jan 2027 - a name repeated for megabytes made an account's row too heavy to travel
    to the other sites of a federation (federation.MAX_IDENTITY_VALUE)."""
    if value is None:
        return []
    if isinstance(value, list) and all(isinstance(p, str) for p in value):
        return list(dict.fromkeys(value))
    return None


@bp.route('/api/users/<path:username>/permissions', methods=['PUT'])
@require_auth(perms=['admin.users'])
@unambiguous_account
def set_user_perms(username):
    """Set user-specific permissions (global or per-tenant)"""
    global users_db
    
    # MK Jan 2027 - the body first: it arrives when the client sends it, and the accounts read
    # before it went back whole, undoing whatever other requests had done meanwhile
    data = request.json or {}

    users_db = load_users()
    username = find_user_key(users_db, username)
    
    if username is None:
        return jsonify({'error': 'User not found'}), 404
    
    # Federation Phase 2: a mirrored user's permissions are the home's to set
    denied = refuse_foreign('users', (username,), f'User {username}')
    if denied:
        return denied
    
    tenant_id = data.get('tenant_id')  # if set, update tenant-specific perms
    _global = caller_acts_as_admin()

    from pegaprox.utils.rbac import UNRESOLVED_TENANT
    if tenant_id == UNRESOLVED_TENANT:
        return jsonify({'error': 'Invalid tenant_id'}), 400
    if tenant_id:
        # MK Jun 2026 (sec-review): only a global admin may set perms in any tenant; a
        # tenant-scoped admin is confined to their own tenant
        # MK Jan 2027 - the one it acts in, as the account routes read it
        if not _global:
            from pegaprox.api.users import _caller_tenant_or_none
            if tenant_id != _caller_tenant_or_none():
                log_audit(request.session.get('user', ''), 'security.tenant_access_denied',
                          f"Denied setting {username} perms in tenant {tenant_id}")
                return jsonify({'error': 'Access denied: cannot manage permissions for other tenants'}), 403

        # per-tenant permissions
        role = data.get('role')
        extra = _permission_list(data.get('extra'))
        denied = _permission_list(data.get('denied'))
        if extra is None or denied is None:
            return jsonify({'error': 'extra and denied must be lists of permission names'}), 400

        # NS Jul 2026 (CodeAnt re-scan — tenant->global privilege escalation) — a non-global-admin
        # delegating tenant admin must NOT grant the global admin role or any admin.* permission:
        # a tenant_permissions entry resolves to the target's EFFECTIVE GLOBAL perms because
        # has_permission() runs with no tenant_id (auth.py) and get_user_permissions falls back to
        # the target's own tenant. (The 'role' field was also previously stored unvalidated.)
        if not _global and (
                (role or '') == ROLE_ADMIN or any(str(p).startswith('admin.') for p in extra)):
            log_audit(request.session.get('user', ''), 'security.privilege_amplification_denied',
                      f"Denied tenant-admin granting admin-level role/perms to {username}")
            return jsonify({'error': 'Access denied: tenant admins cannot grant admin-level role or permissions'}), 403

        # validate
        for p in extra + denied:
            if p not in PERMISSIONS:
                return jsonify({'error': f'Invalid permission: {p}'}), 400
        if role and not _role_resolves(role, tenant_id):
            return jsonify({'error': f'Invalid role: {role}'}), 400

        override = {
            'role': role or users_db[username].get('role', ROLE_VIEWER),
            'extra': extra,
            'denied': denied
        }
        # MK Sep 2026 - the admin.* prefix check above stops the obvious escalation and
        # nothing else: a permission without the prefix, or a custom role carrying admin.*,
        # walked past it. Weigh what the account would hold, not the prefix.
        if not _global:
            _refused = _override_refused(username, users_db[username], tenant_id, override)
            if _refused:
                return _refused

        if 'tenant_permissions' not in users_db[username]:
            users_db[username]['tenant_permissions'] = {}
        
        users_db[username]['tenant_permissions'][tenant_id] = override
        
        log_audit(request.session['user'], 'user.tenant_perms_changed', 
                  f"Changed tenant permissions for {username} in {tenant_id}")
    else:
        # global permissions (old behavior)
        # NS Jul 2026 (CodeAnt priv-esc) — GLOBAL permissions may ONLY be set by a GLOBAL admin.
        # admin.users alone (which a tenant-scoped admin can hold) gated the tenant branch above
        # but NOT this one, so a tenant admin could grant themselves/anyone global admin-equivalent
        # perms. Mirror the tenant-branch check: non-global-admins are confined to tenant_permissions.
        if not _global:
            log_audit(request.session.get('user', ''), 'security.global_perms_denied',
                      f"Denied setting GLOBAL permissions for {username} (caller is not a global admin)")
            return jsonify({'error': 'Access denied: only a global admin may set global permissions'}), 403
        extra = _permission_list(data.get('permissions'))
        denied = _permission_list(data.get('denied_permissions'))
        if extra is None or denied is None:
            return jsonify({'error': 'permissions and denied_permissions must be lists of '
                                     'permission names'}), 400

        for p in extra + denied:
            if p not in PERMISSIONS:
                return jsonify({'error': f'Invalid permission: {p}'}), 400
        
        users_db[username]['permissions'] = extra
        users_db[username]['denied_permissions'] = denied
        
        log_audit(request.session['user'], 'user.permissions_changed', 
                  f"Changed permissions for: {username}")
    
    # the account the checks were about, not every row the read above left
    if not save_single_user(username, users_db[username]):
        return jsonify({'error': 'The account was not stored'}), 500
    
    return jsonify({
        'success': True,
        'effective_permissions': get_user_permissions(users_db[username], tenant_id)
    })


@bp.route('/api/users/<path:username>/tenant-permissions/<tenant_id>', methods=['DELETE'])
@require_auth(perms=['admin.users'])
@unambiguous_account
def remove_user_tenant_perms(username, tenant_id):
    """Remove tenant-specific permissions for a user (revert to global)"""
    global users_db
    users_db = load_users()
    username = find_user_key(users_db, username)
    
    if username is None:
        return jsonify({'error': 'User not found'}), 404

    # Federation Phase 2: a mirrored user's permissions are the home's to change
    denied = refuse_foreign('users', (username,), f'User {username}')
    if denied:
        return denied

    # MK Jun 2026 (sec-review): tenant-scoped admins can only touch their own tenant
    # MK Jan 2027 - the one it acts in, as the account routes read it
    if not caller_acts_as_admin():
        from pegaprox.api.users import _caller_tenant_or_none
        if tenant_id != _caller_tenant_or_none():
            log_audit(request.session.get('user', ''), 'security.tenant_access_denied',
                      f"Denied removing {username} perms in tenant {tenant_id}")
            return jsonify({'error': 'Access denied: cannot manage permissions for other tenants'}), 403
        # removing an override raises the account back to its own role (#998)
        _refused = _override_refused(username, users_db[username], tenant_id, None)
        if _refused:
            return _refused

    tp = users_db[username].get('tenant_permissions', {})
    if tenant_id in tp:
        del tp[tenant_id]
        if not save_single_user(username, users_db[username]):
            return jsonify({'error': 'The account was not stored'}), 500
        log_audit(request.session['user'], 'user.tenant_perms_removed', 
                  f"Removed tenant permissions for {username} in {tenant_id}")
    
    return jsonify({'success': True})

@bp.route('/api/me/permissions', methods=['GET'])
@require_auth()
def get_my_permissions():
    """Get current user's permissions"""
    from pegaprox.utils.auth import build_authz_user
    # sec (audit): was the raw stored record, so an admin-owned viewer token was told it had
    # the owner's role and the UI offered actions the backend then refused.
    user = build_authz_user(request.session.get('user', ''), request.session)
    tenant_id = request.args.get('tenant_id', user.get('tenant_id', DEFAULT_TENANT_ID))
    # For an API-token session, report the TOKEN's role everywhere. Swapping user['role'] for
    # the token's was not enough: get_user_effective_role reads the owner's tenant override
    # first, so a viewer token of an owner with an admin override was told 'admin' here.
    is_token = bool(user.get('_token_owner_capped'))

    return jsonify({
        'role': user.get('effective_role', user.get('role')),
        'effective_role': get_acting_role(user, tenant_id),
        'tenant_id': tenant_id,
        # the owner's overrides are the owner's, a token does not act with them
        'tenant_permissions': {} if is_token else user.get('tenant_permissions', {}),
        'permissions': get_user_permissions(user, tenant_id)
    })



