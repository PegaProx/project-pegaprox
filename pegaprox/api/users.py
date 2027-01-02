# -*- coding: utf-8 -*-
"""user management, tenants, roles & ACL routes - split from monolith dec 2025, NS/MK"""

import json
import time
import logging
import re
import base64
from datetime import datetime, timedelta
from flask import Blueprint, jsonify, request

from pegaprox.constants import *
from pegaprox.globals import *
from pegaprox.models.permissions import *
from pegaprox.core.db import get_db, current_ui_layout, VmAclChanged
from pegaprox.utils.sanitization import sanitize_username, sanitize_log_message as _sl

from pegaprox.utils.auth import (
    hash_password, verify_password, validate_password_policy,
    load_users, save_users, save_single_user, require_auth, ARGON2_AVAILABLE,
    mark_admin_initialized, invalidate_all_user_sessions, revoke_user_api_tokens,
    build_authz_user,
)
from pegaprox.utils.audit import log_audit, is_audit_pseudo_actor
from pegaprox.utils.oidc import OIDC_AUTH_SOURCES, oidc_key_names_a_subject
from pegaprox.api.federation import refuse_foreign, refuse_mirror_caller
from pegaprox.utils.rbac import (
    invalidate_tenants_cache,
    load_custom_roles, save_custom_roles, get_custom_roles, invalidate_roles_cache,
    get_role_permissions_for_user, load_tenants, save_tenants,
    get_user_permissions, has_permission, get_user_effective_role, get_acting_role,
    get_user_clusters, filter_clusters_for_user,
    load_vm_acls, save_vm_acls, get_vm_acls, invalidate_vm_acls_cache,
    user_can_access_vm, get_user_vms,
    get_pool_membership_cache, invalidate_pool_cache, get_vm_pool_cached,
    DEFAULT_TENANT_ID, ROLE_TEMPLATES, acts_as_admin, acting_tenant, UNRESOLVED_TENANT,
)
from pegaprox.api.helpers import load_server_settings, save_server_settings, get_login_settings, check_cluster_access, safe_error, caller_acts_as_admin, find_user_key, unambiguous_account, ui_lock, ui_lock_holds, UI_LOCKED, refuse_confined, acting_user

bp = Blueprint('users', __name__)

ALLOWED_AVATAR_MIMES = {'image/png', 'image/jpeg', 'image/webp', 'image/gif'}
MAX_AVATAR_BYTES = 512 * 1024


def _build_avatar_url(user: dict) -> str:
    avatar_mime = user.get('avatar_mime', '') or ''
    avatar_data = user.get('avatar_data', '') or ''
    if avatar_mime and avatar_data:
        return f"data:{avatar_mime};base64,{avatar_data}"
    return ''


def _caller_tenant_or_none():
    # MK Jun 2026 (sec-review): a global admin manages every tenant; a tenant-scoped admin
    # (custom role carrying admin.users) is confined to their own tenant. Returns the tenant
    # to scope to, or None when the caller is a global admin (no restriction).
    if caller_acts_as_admin():
        return None
    # MK Dec 2026 - the tenant the caller acts in, as its permissions and clusters resolve it
    # (rbac.acting_tenant). The stored one made an account of the default tenant holding a role
    # another tenant defines a delegate of the default tenant and of its global admins. A role
    # that resolves nowhere acts in no tenant, so it manages nobody
    return acting_tenant(dict(acting_user() or {})) or UNRESOLVED_TENANT


_ROLE_LEVEL = {ROLE_ADMIN: 3, ROLE_USER: 2, ROLE_VIEWER: 1}


def _role_at_or_below_caller(target_role):
    # MK: stop a delegate holding admin.users from minting/assigning a role above their own
    # tier. Unknown/custom roles map to the 'user' level.
    caller_lvl = _ROLE_LEVEL.get(request.session.get('effective_role', request.session.get('role')), 2)
    return _ROLE_LEVEL.get(target_role, 2) <= caller_lvl


def _role_permissions(role):
    """All permissions a role grants — builtin (ROLE_PERMISSIONS) or custom (load_custom_roles).

    MK Sep 2026 (audit) — a custom role id can live in BOTH namespaces, and the two
    functions that resolve one walked them in opposite orders: this one took the global
    definition first, while rbac.get_role_permissions_for_user — the one that decides what
    the account may actually do — takes the tenant's. So with a harmless global `ops` and a
    powerful tenant `ops`, the ceiling check in _caller_can_grant_role weighed ['vm.view']
    and the account received admin.users and admin.settings.

    For a ceiling check the only safe reading of an ambiguous name is the UNION: cover both
    or assign neither. That holds however the runtime resolves it downstream, which is the
    point — matching the other order would just move the disagreement.
    """
    if role in ROLE_PERMISSIONS:
        return list(ROLE_PERMISSIONS.get(role, []))
    cr = load_custom_roles()
    perms = set((cr.get('global', {}).get(role) or {}).get('permissions', []) or [])
    for _tid, _roles in cr.get('tenants', {}).items():
        if role in _roles:
            perms.update((_roles.get(role) or {}).get('permissions', []) or [])
    return sorted(perms)


def _caller_confined(caller):
    """Whether a VM ACL row or a pool grant holds the caller to some guests of a cluster of
    its own tenant (rbac.held_to_some_guests).

    MK Jan 2027 - the ceilings below weigh permission names, and those name no guest: a
    delegate held to guest 100 holds vm.stop by name. An account it creates or takes over has
    no such row, so it reached every guest of the tenant's clusters. A delegate held like that
    authors no grant (grant_refusal), and no account either."""
    clusters = get_user_clusters(caller, include_pools=False)
    if clusters is None:
        clusters = list(cluster_managers)
    from pegaprox.utils.rbac import held_to_some_guests
    return any(held_to_some_guests(caller, cid) for cid in clusters)


def _caller_can_grant_role(target_role):
    # NS Aug 2026 (Aikido pentest) — the tier map above collapses every custom role to the 'user'
    # level, so a custom role carrying admin.* perms would pass _role_at_or_below_caller for a
    # user-tier delegate. Require a non-global-admin caller to actually hold every permission the
    # role grants before assigning it. Global admins keep full delegation.
    if caller_acts_as_admin():
        return True
    from pegaprox.utils.auth import build_authz_user
    caller = build_authz_user(request.session.get('user', ''), request.session)
    if _caller_confined(caller):
        return False
    return all(has_permission(caller, p) for p in _role_permissions(target_role))


def _caller_can_grant_perms(permissions):
    # NS Aug 2026 (audit) — a non-global-admin defining/editing a custom role (or applying a
    # template) must not grant it permissions the caller doesn't hold; otherwise an admin.roles
    # delegate could rewrite its own tenant role to admin.settings/admin.users and self-escalate to
    # global-admin-equivalent. Global admins keep full delegation.
    if caller_acts_as_admin():
        return True
    from pegaprox.utils.auth import build_authz_user
    caller = build_authz_user(request.session.get('user', ''), request.session)
    if _caller_confined(caller):
        return False
    return all(has_permission(caller, p) for p in (permissions or []))


def _authz_object_write(cluster_id, subjects=(), permissions=(), groups=()):
    """sec (audit): vm-acls, pool permissions and the pools themselves are the authorization
    objects the per-VM gate
    consults — writing them IS granting access, so cluster reach is nowhere near enough. Every
    other grant path in this file already asks these questions; these routes asked none of them.
    Returns an error response, or None when the write is allowed.

    Global admins pass. Otherwise the caller must not be confined on this cluster (a pool-/ACL-
    scoped caller has no business authoring grants at all), the subjects must be inside their
    tenant, and they may not hand out permissions they do not hold themselves."""
    from pegaprox.utils.auth import build_authz_user
    why = grant_refusal(build_authz_user(request.session.get('user', ''), request.session), cluster_id,
                        subjects=subjects, permissions=permissions, groups=groups)
    return (jsonify({'error': why}), 403) if why else None


def grant_refusal(caller, cluster_id, subjects=(), permissions=(), groups=()):
    """_authz_object_write without a request: why `caller` (the identity build_authz_user
    makes) may not write this grant, or None.

    MK Dec 2026 - a blueprint deploy writes the VM ACL row it was asked for in its job, once
    the VM is there, and asks this again right before (#1220); one copy of the rules, so the
    job cannot weigh a grant differently from the routes."""
    from pegaprox.api.helpers import caller_is_scoped
    if acts_as_admin(caller):
        return None
    if caller_is_scoped(caller, cluster_id):
        return 'Access denied: you cannot manage access rules on this cluster'
    # the caller's own tenant, as _caller_tenant_or_none reads it for one below a global admin
    # (MK Dec 2026 - the one it acts in, no longer the one stored on its account)
    _ct = acting_tenant(caller) or UNRESOLVED_TENANT
    # MK Sep 2026 - a GROUP subject is the wildcard case wearing a different hat. Group
    # names come from LDAP or OIDC and carry no tenant association at all; the grant is
    # matched by name, so a delegate can hand pool permissions to a group whose members
    # sit in somebody else's tenant, and neither they nor we can see how far it reaches.
    # Members who have never logged in are not even in our user table, so counting them
    # would only look like a check. Same answer as the wildcard below: not a tenant-scoped
    # decision.
    for g in groups:
        if g:
            return 'Access denied: group-based grants require a global admin'
    _users = load_users()
    for s in subjects:
        if not s or s == '*':
            # A wildcard row reaches every account, including other tenants'. That
            # holds whichever direction the write goes: creating one grants across the
            # boundary, deleting one revokes across it. Either way it is not a
            # tenant-scoped decision.
            return 'Access denied: wildcard rules require a global admin'
        _t = (_users.get(s) or {}).get('tenant_id', DEFAULT_TENANT_ID)
        if _t != _ct:
            return f'Access denied: {s} is not in your tenant'
    _over = [p for p in (permissions or []) if not has_permission(caller, p)]
    if _over:
        return 'Cannot grant permissions you do not hold: ' + ', '.join(_over)
    return None


# MK Dec 2026 - what a VM ACL row may name as a directory group. A DN runs long, a
# row with dozens of groups is a pool grant's job (#635)
_ACL_GROUP_MAX_LEN = 1024
_ACL_GROUPS_PER_ROW = 50


def _acl_group_names(value):
    """(groups, error) for the `groups` of a VM ACL write: names as the directory spells them,
    stripped, each once (case does not count, as the match ignores it). Refused: no list, a
    name that is no text, empty, longer than _ACL_GROUP_MAX_LEN or with a control character,
    '*' (the wildcard is a user entry, a group of that name would read as one), more than
    _ACL_GROUPS_PER_ROW. `groups: null` is no list either: it cleared the row's groups, where
    users and permissions refuse it."""
    if not isinstance(value, list):
        return None, 'groups must be a list of group names'
    out, seen = [], set()
    for g in value:
        if not isinstance(g, str):
            return None, 'groups must be a list of group names'
        name = g.strip()
        if not name:
            return None, 'A group name must not be empty'
        if name == '*':
            return None, "'*' is no group name - put it under users to grant everyone"
        if len(name) > _ACL_GROUP_MAX_LEN:
            return None, f'A group name has at most {_ACL_GROUP_MAX_LEN} characters'
        if any(ord(c) < 32 or ord(c) == 127 for c in name):
            return None, 'A group name must not contain control characters'
        if name.lower() in seen:
            continue
        seen.add(name.lower())
        out.append(name)
        # MK Dec 2026 - refused at the first name over the cap, not after reading them all
        if len(out) > _ACL_GROUPS_PER_ROW:
            return None, f'At most {_ACL_GROUPS_PER_ROW} groups per VM - grant a pool to more'
    return out, None


# MK Dec 2026 - how many names of a row an audit line spells out; the rest go by count (#635)
_AUDIT_NAMES_MAX = 20


def _acl_audit_names(row) -> str:
    """' (users: a, b; groups: X)' for the accounts and groups a VM ACL row names, '' for none."""
    if not isinstance(row, dict):
        return ''
    parts = []
    for label, names in (('users', row.get('users')), ('groups', row.get('groups'))):
        names = [n for n in (names or []) if isinstance(n, str)]
        if not names:
            continue
        text = ', '.join(names[:_AUDIT_NAMES_MAX])
        if len(names) > _AUDIT_NAMES_MAX:
            text += f' and {len(names) - _AUDIT_NAMES_MAX} more'
        parts.append(f'{label}: {text}')
    return f" ({'; '.join(parts)})" if parts else ''


def _acl_row_is(seen, stored) -> bool:
    """Whether `seen`, a VM ACL row as an editor showed it (None: no row), is the row
    `stored` as get_vm_acl reads it. The order of the names does not count."""
    if seen is None or stored is None:
        return seen is None and stored is None
    for key in ('users', 'groups', 'permissions'):
        names = seen.get(key, [])
        if not isinstance(names, list) or not all(isinstance(x, str) for x in names):
            return False
        if set(names) != set(stored.get(key) or []):
            return False
    return seen.get('inherit_role', True) == bool(stored.get('inherit_role', True))


def _caller_can_manage_user(target_user, caller=None):
    # NS Aug 2026 (audit re-verify) — for account-takeover-capable ops (password reset, 2FA clear) the
    # guard must weigh the target's EFFECTIVE permissions (role + direct permissions +
    # tenant_permissions), not just the role label: a global admin can legitimately give a low-role
    # user direct admin.* grants, and a lesser delegate must not be able to reset such a peer and
    # inherit those grants. Global admins pass; otherwise the caller must hold every effective perm
    # the target has.
    if caller_acts_as_admin():
        return True
    # MK Dec 2026 - nor an administrator by its own role, whatever tenant it is stored in or an
    # override lowers it in (one DELETE away, #998): a tenant admin holds every permission name
    # there, and the comparison below took the account for its peer
    if (target_user or {}).get('role') == ROLE_ADMIN:
        return False
    if caller is None:
        # a caller asking about many accounts at once builds itself once (the token list)
        from pegaprox.utils.auth import build_authz_user
        caller = build_authz_user(request.session.get('user', ''), request.session)
    if _caller_confined(caller):
        return False
    return all(has_permission(caller, p) for p in _account_reach(target_user))


def _role_holder_outranks_caller(role_id, tenant_id):
    """Whether an account holding `tenant_id`'s custom role `role_id` (the global one for
    None) is one the caller may not manage.

    MK Jan 2027 - a new permission list re-roles every holder at once, and update_user lets a
    caller re-role one account only when it outranks the account as it stands. The holders
    are found the way the resolver finds them: in the account's own tenant and in every
    tenant it holds an override for, an override without a role leaving the account's own,
    and a default-tenant account reaching a tenant's role by its name. Each is weighed by
    _account_reach and by what it holds where the role applies. A user table that could not
    be read refuses."""
    if caller_acts_as_admin():
        return False
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import _tenant_defining_role
    caller = build_authz_user(request.session.get('user', ''), request.session)
    users = load_users()
    if not users:
        # the caller has an account, so a table without one did not load
        return True
    for name, rec in users.items():
        rec = dict(rec or {}, username=name)
        home = rec.get('tenant_id', DEFAULT_TENANT_ID)
        held_in = [t for t in {home, *(rec.get('tenant_permissions') or {})}
                   if (get_user_effective_role(rec, t) == role_id
                       or (t == home and rec.get('role') == role_id))
                   and (tenant_id is None or _tenant_defining_role(role_id, t) == tenant_id)]
        if not held_in:
            continue
        if not _caller_can_manage_user(rec, caller):
            return True
        theirs = set()
        for t in held_in:
            theirs.update(get_user_permissions(rec, t))
        if not all(has_permission(caller, p) for p in theirs):
            return True
    return False


def _local_admin_count(users, enabled_only=True):
    """The admins this instance can count on: its own accounts only. A mirror of a
    federation member is not one - removing that member drops it, and an instance that
    counted it could lose its last own admin first."""
    return sum(1 for u in users.values()
               if u.get('role') == ROLE_ADMIN and not u.get('fed_home')
               and (u.get('enabled', True) or not enabled_only))


def _federation_sites(users):
    """{member id: site label} for the mirrors in `users`; asked only when one is there
    and the federation runs."""
    if not any(u.get('fed_home') for u in users.values()):
        return {}
    try:
        from pegaprox.core import federation
        if not federation.enabled():
            return {}
        return {iid: rec.get('site') or '' for iid, rec in federation.members().items()}
    except Exception as e:
        logging.warning(f"[FED] could not name the sites of the mirrored accounts: {e}")
        return {}


def _account_reach(target_user):
    """Every permission an account holds or is one override removal away from holding."""
    target = target_user or {}
    theirs = set(get_user_permissions(target))
    # NS Oct 2026 (#998) - and as the account stands without the override of its own tenant.
    # That override is one DELETE away, so an administrator lowered there (by a directory
    # mapping, or by whoever wrote it) is still an administrator to take over.
    _tp = target.get('tenant_permissions') or {}
    _home = target.get('tenant_id', DEFAULT_TENANT_ID)
    if _home in _tp:
        theirs.update(get_user_permissions(
            dict(target, tenant_permissions={t: o for t, o in _tp.items() if t != _home})))
    return theirs


def _parse_avatar_data_url(value: str):
    """Validate avatar data URL and return (mime, base64-data)."""
    if not isinstance(value, str) or not value.startswith('data:'):
        return None, None, 'Avatar must be a valid image data URL'

    match = re.fullmatch(r'data:(image/[a-zA-Z0-9.+-]+);base64,([A-Za-z0-9+/=\s]+)', value.strip())
    if not match:
        return None, None, 'Avatar must be a base64-encoded PNG, JPEG, GIF, or WebP image'

    avatar_mime = match.group(1).lower()
    avatar_data = re.sub(r'\s+', '', match.group(2))
    if avatar_mime not in ALLOWED_AVATAR_MIMES:
        return None, None, 'Unsupported avatar format. Use PNG, JPEG, GIF, or WebP'

    try:
        raw = base64.b64decode(avatar_data, validate=True)
    except Exception:
        return None, None, 'Avatar image is not valid base64 data'

    if not raw:
        return None, None, 'Avatar image is empty'

    if len(raw) > MAX_AVATAR_BYTES:
        return None, None, f'Avatar image must be {MAX_AVATAR_BYTES // 1024} KB or smaller'

    return avatar_mime, avatar_data, None

@bp.route('/api/user/preferences', methods=['GET'])
@require_auth()
def get_user_preferences():
    """Get current user's preferences (theme, language, ui_layout, taskbar_auto_expand)"""
    username = request.session['user']
    users_db = load_users()
    
    if username not in users_db:
        return jsonify({'error': 'User not found'}), 404
    
    user = users_db[username]
    settings = load_server_settings()
    default_theme = settings.get('default_theme', 'proxmoxDark')
    
    return jsonify({
        'theme': user.get('theme', '') or default_theme,
        'language': user.get('language', ''),
        'ui_layout': user.get('ui_layout', 'modern'),
        'taskbar_auto_expand': user.get('taskbar_auto_expand', True),  # NS: Default true for backward compat
        'sidebar_show_vmid': user.get('sidebar_show_vmid', False),  # NS Jul 2026 — corporate sidebar VMIDs
        'default_theme': default_theme
    })


@bp.route('/api/user/list-columns', methods=['GET'])
@require_auth()
def get_list_columns():
    """The columns the current account picked for the guest lists

    lists: {list: {view: {column: shown}}} for every list and view the account chose
    for. The lists are all_guests (the All Guests page) and resources (the guest list of
    a cluster); a view is all (every guest), qemu (filtered to virtual machines) or lxc
    (to containers). A list or view without a choice is not in it and shows its defaults,
    a view of its own falling back to all. columns names the optional columns of each list,
    views the views. The account's own choice only, whoever else signs in.
    """
    from pegaprox.core import list_columns
    return jsonify({'lists': list_columns.load(request.session['user']),
                    'columns': {k: list(v) for k, v in list_columns.LISTS.items()},
                    'views': list(list_columns.VIEWS)})


@bp.route('/api/user/list-columns', methods=['PUT'])
@require_auth()
def put_list_columns():
    """Keep the columns the current account shows in one guest list

    Body: {"list": "all_guests" | "resources", "view": "all" | "qemu" | "lxc" (all when left
    out), "columns": {column: true or false}} with columns of that list only (GET names
    them), or {"list", "view", "reset": true} to drop the view's own choice, so it shows
    what all shows (all itself then shows the defaults). Answers the account's lists as
    GET does; 400 for a list, view or column it does not know, 500 where the database does
    not take it (nothing is kept then). Audited.
    """
    from pegaprox.core import list_columns
    username = request.session['user']
    try:
        list_id, view, columns = list_columns.parse(request.get_json(silent=True))
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    try:
        list_columns.save(username, list_id, view, columns)
    except Exception as e:
        logging.error(f"[list-columns] choice of {_sl(username)} not kept: {e}")
        return jsonify({'error': 'The column choice could not be saved'}), 500
    if columns is None:
        what = f'{list_id}/{view}: back to the default'
    else:
        what = f"{list_id}/{view}: {', '.join(k for k, on in columns.items() if on) or 'no optional column'}"
    log_audit(username, 'user.list_columns_updated', f'Guest list columns {what}')
    return jsonify({'success': True, 'lists': list_columns.load(username)})


@bp.route('/api/user/avatar', methods=['PUT'])
@require_auth()
def update_user_avatar():
    """Upload or replace the current user's avatar."""
    username = request.session['user']
    data = request.get_json() or {}

    avatar_mime, avatar_data, error = _parse_avatar_data_url(data.get('avatar'))
    if error:
        return jsonify({'error': error}), 400

    users_db = load_users()
    if username not in users_db:
        return jsonify({'error': 'User not found'}), 404

    user = users_db[username]
    user['avatar_mime'] = avatar_mime
    user['avatar_data'] = avatar_data

    db = get_db()
    db.save_user(username, user)

    logging.info(f"User '{username}' updated avatar")
    log_audit(username, 'user.avatar_updated', 'Updated profile avatar')

    return jsonify({'success': True, 'avatar_url': _build_avatar_url(user)})


@bp.route('/api/user/avatar', methods=['DELETE'])
@require_auth()
def delete_user_avatar():
    """Remove the current user's avatar."""
    username = request.session['user']
    users_db = load_users()
    if username not in users_db:
        return jsonify({'error': 'User not found'}), 404

    user = users_db[username]
    user['avatar_mime'] = ''
    user['avatar_data'] = ''

    db = get_db()
    db.save_user(username, user)

    logging.info(f"User '{username}' removed avatar")
    log_audit(username, 'user.avatar_removed', 'Removed profile avatar')

    return jsonify({'success': True, 'avatar_url': ''})


@bp.route('/api/user/preferences', methods=['PUT'])
@require_auth()
def update_user_preferences():
    """Update current user's preferences (theme, language, ui_layout)"""
    global users_db
    
    username = request.session['user']
    data = request.get_json() or {}
    if not isinstance(data, dict):
        return jsonify({'error': 'Expected a JSON object'}), 400
    
    logging.info(f"update_user_preferences: user={_sl(username)}, data={_sl(data)}")
    
    users_db = load_users()
    
    if username not in users_db:
        return jsonify({'error': 'User not found'}), 404
    
    user = users_db[username]
    
    logging.info(f"update_user_preferences: user before update: ui_layout={user.get('ui_layout')}")

    # MK Dec 2026 - classic Corporate is gone with 1.6. A request for it (an older page, an
    # API script) gets the redesign, also where a lock pins that
    if 'ui_layout' in data:
        data['ui_layout'] = current_ui_layout(data['ui_layout'])
    
    # MK Oct 2026 (#1189, #1167) - a layout or language the admin pinned for everyone. The
    # whole request is refused before anything is saved; sending the pinned value is fine.
    # What the user picked before stays stored, so lifting the lock gives it back. The lock
    # goes along, so a page that could not read it follows it without asking again
    lock = ui_lock()
    if ui_lock_holds(user.get('role', request.session.get('role')), lock):
        for field, pinned, what in (('ui_layout', lock['layout'], 'layout'),
                                    ('language', lock['language'], 'language')):
            if pinned and field in data and data[field] != pinned:
                return jsonify({'error': f'The {what} is set by your administrator',
                                'code': UI_LOCKED, 'field': field, 'lock': lock}), 403
    
    # Only allow specific fields to be updated
    allowed_themes = [
        'proxmoxDark', 'proxmoxLight', 'midnight', 'forest', 'rose', 'ocean',
        'highContrast', 'dracula', 'nord', 'monokai', 'matrix', 'sunset',
        'cyberpunk', 'github', 'solarizedDark', 'gruvbox',
        'corporateDark', 'corporateLight', 'enterpriseBlue',  # NS: Corporate themes
        'cloud',  # NS 2026-06-05: Cloud skin (Preview)
        'system'  # MK Sep 2026 (#743): resolves to a real palette in the browser
    ]
    
    if 'theme' in data:
        theme = data['theme']
        if theme == '' or theme in allowed_themes:
            user['theme'] = theme
        else:
            return jsonify({'error': f'Invalid theme: {theme}'}), 400
    
    if 'language' in data:
        # Allow common language codes
        lang = data['language']
        if lang == '' or lang in ['en', 'de', 'es', 'fr', 'it', 'pt', 'nl', 'pl', 'ru', 'zh', 'ja', 'ko']:
            user['language'] = lang
        else:
            return jsonify({'error': f'Invalid language: {lang}'}), 400
    
    # NS: UI Layout - Jan 2026
    if 'ui_layout' in data:
        layout = data['ui_layout']
        # MK Oct 2026 - corporate-redesigned is a skin over Corporate. A lock may name it
        # (UI_LAYOUT_LOCKS). 'corporate' was turned into it above
        if layout in ['modern', 'classic', 'corporate-redesigned', 'cloud']:
            user['ui_layout'] = layout
            logging.info(f"update_user_preferences: Setting ui_layout to '{_sl(layout)}' for user '{_sl(username)}'")
        else:
            return jsonify({'error': f'Invalid layout: {layout}'}), 400
    
    # NS: TaskBar auto-expand preference - Feb 2026
    if 'taskbar_auto_expand' in data:
        user['taskbar_auto_expand'] = bool(data['taskbar_auto_expand'])

    # NS Jul 2026 — opt-in VMIDs in the corporate sidebar tree.
    # Strict coercion so a stringy "false"/"0" doesn't flip the pref on (bool("false") is True).
    if 'sidebar_show_vmid' in data:
        user['sidebar_show_vmid'] = str(data['sidebar_show_vmid']).strip().lower() in ('true', '1', 'yes', 'on')

    # LW: Mar 2026 - track if user has explicitly chosen a layout
    if 'layout_chosen' in data:
        user['layout_chosen'] = bool(data['layout_chosen'])
    
    # Save only this user, not all users
    db = get_db()
    db.save_user(username, user)
    
    logging.info(f"User '{_sl(username)}' updated preferences: theme={_sl(user.get('theme'))}, language={_sl(user.get('language'))}, ui_layout={_sl(user.get('ui_layout'))}, taskbar_auto_expand={user.get('taskbar_auto_expand')}")
    log_audit(username, 'user.preferences_updated', f"Updated preferences: theme={user.get('theme')}, layout={user.get('ui_layout')}")
    
    settings = load_server_settings()
    default_theme = settings.get('default_theme', 'proxmoxDark')
    
    return jsonify({
        'success': True,
        'theme': user.get('theme', '') or default_theme,
        'language': user.get('language', ''),
        'ui_layout': user.get('ui_layout', 'modern'),
        'taskbar_auto_expand': user.get('taskbar_auto_expand', True),
        'sidebar_show_vmid': user.get('sidebar_show_vmid', False),
        'layout_chosen': user.get('layout_chosen', False),
        'default_theme': default_theme
    })


@bp.route('/api/users/<path:username>/2fa', methods=['DELETE'])
@require_auth(perms=['admin.users'])
@unambiguous_account
def admin_disable_2fa(username):
    """Admin: Disable 2FA for a user"""
    global users_db
    
    users_db = load_users()
    username = find_user_key(users_db, username)  # exact key first (#1141)
    
    if username is None:
        return jsonify({'error': 'User not found'}), 404
    
    # Federation Phase 2: the home of a mirrored user owns its second factor
    denied = refuse_foreign('users', (username,), f'User {username}')
    if denied:
        return denied
    
    user = users_db[username]
    _ct = _caller_tenant_or_none()
    if _ct is not None and user.get('tenant_id', DEFAULT_TENANT_ID) != _ct:
        return jsonify({'error': 'Access denied: cannot manage 2FA for users in other tenants'}), 403
    # NS Aug 2026 (audit) — a same-tenant delegate must not clear 2FA on a peer whose EFFECTIVE perms
    # (role + direct grants) exceed the delegate's; combined with a password reset that is a takeover.
    if not _caller_can_manage_user(user):
        return jsonify({'error': 'Access denied: target has privileges beyond your own'}), 403
    user['totp_enabled'] = False
    user.pop('totp_secret', None)
    user.pop('totp_pending_secret', None)
    # MK Jan 2027 - the account checked, not the table it was read with
    if not save_single_user(username, user):
        return jsonify({'error': 'The account was not stored'}), 500
    
    logging.info(f"Admin '{_sl(request.session['user'])}' disabled 2FA for user '{_sl(username)}'")
    log_audit(request.session['user'], '2fa.admin_disabled', f"Admin disabled 2FA for user: {username}")
    
    return jsonify({'success': True, 'message': f'2FA for {username} disabled'})


@bp.route('/api/users/<path:username>/oidc-binding', methods=['DELETE'])
@require_auth(perms=['admin.users'])
@unambiguous_account
def reset_oidc_binding(username):
    """Admin: forget the identity provider subject an OIDC / Entra account is bound to.

    MK Nov 2026 - such an account signs in only for the subject stored with it (see
    oidc_subject_refusal). After a move to another identity provider, or a provider that
    hands out new subject ids, the admin clears it here and the next sign-in through the
    provider under exactly this name binds the account again.

    Not for an account keyed on its subject (a sign-in without a name made it): it is found
    by the stored sub alone, so it is deleted instead and the next sign-in makes it again.
    An account keyed on the part before the @ of an address (releases that cut the name
    there) is found by its sub too, and cannot be told from a provider username without
    an @: the admin is told in the confirmation to delete such an account instead.

    With the federation on, a caller whose account is mirrored from another site resets
    no binding here (403 FED_MIRROR_ADMIN), and a mirrored account is reset at its home
    (409 FED_FOREIGN).
    """
    users_db = load_users()
    username = find_user_key(users_db, username)
    if username is None:
        return jsonify({'error': 'User not found'}), 404
    # whoever signs in next under this name gets the account: not a mirrored admin's call
    denied = refuse_foreign('users', (username,), f'User {username}')
    if denied:
        return denied

    user = users_db[username]
    _ct = _caller_tenant_or_none()
    if _ct is not None and user.get('tenant_id', DEFAULT_TENANT_ID) != _ct:
        return jsonify({'error': 'Access denied: cannot modify users in other tenants'}), 403
    # whoever signs in next under this name gets the account and what it holds, so the
    # same tier guard as a password reset
    if not _caller_can_manage_user(user):
        return jsonify({'error': 'Access denied: target has privileges beyond your own'}), 403
    if user.get('auth_source', 'local') not in OIDC_AUTH_SOURCES:
        return jsonify({'error': 'Only OIDC and Entra ID accounts are bound to an identity provider subject'}), 400
    if oidc_key_names_a_subject(username, user):
        return jsonify({'error': 'This account is named after its identity provider subject, not after a name: '
                                 'after a reset its owner would not find it again, and a sign-in that spells '
                                 'the name would get it. Delete the account instead; the next sign-in of its '
                                 'owner creates it again.'}), 400

    user['oidc_sub'] = ''
    try:
        get_db().save_user(username, user)
    except Exception as e:
        logging.error(f"Failed to reset the sign-in binding of '{_sl(username)}': {e}")
        return jsonify({'error': 'Failed to reset the sign-in binding'}), 500

    logging.info(f"Admin '{_sl(request.session['user'])}' reset the sign-in binding of '{_sl(username)}'")
    log_audit(request.session['user'], 'user.oidc_binding_reset',
              f"Reset the identity provider sign-in binding of user: {username} - the next "
              f"sign-in under this name binds it again")
    return jsonify({'success': True})


@bp.route('/api/users/<path:username>/password', methods=['PUT'])
@require_auth(perms=['admin.users'])
@unambiguous_account
def admin_change_password(username):
    """Admin: Change password for any user
    
    MK: Important - this invalidates ALL sessions for the user
    Even if admin is resetting their own password (edge case but possible)
    """
    global users_db
    
    # MK Jan 2027 - what takes time comes before the accounts are read: the body, which
    # arrives when the client sends it, and the hash. A copy read before either and saved
    # after undid what other requests did meanwhile, a demotion or a deletion
    data = request.get_json()
    new_password = data.get('password', '')
    
    # Validate password policy
    is_valid, error_msg = validate_password_policy(new_password)
    if not is_valid:
        return jsonify({'error': error_msg}), 400
    salt, password_hash = hash_password(new_password)

    users_db = load_users()
    username = find_user_key(users_db, username)
    
    if username is None:
        return jsonify({'error': 'User not found'}), 404
    
    # Federation Phase 2: the home of a mirrored user owns its password
    denied = refuse_foreign('users', (username,), f'User {username}')
    if denied:
        return denied
    
    user = users_db[username]
    _ct = _caller_tenant_or_none()
    if _ct is not None and user.get('tenant_id', DEFAULT_TENANT_ID) != _ct:
        return jsonify({'error': 'Access denied: cannot change passwords for users in other tenants'}), 403
    # NS Aug 2026 (audit) — a delegate must not reset the password of a same-tenant peer whose
    # EFFECTIVE perms (role + direct grants) exceed the delegate's; that is a vertical privesc
    # (reset, then log in as them).
    if not _caller_can_manage_user(user):
        return jsonify({'error': 'Access denied: target has privileges beyond your own'}), 403

    # NS: Block password reset for LDAP/OIDC users - their password is managed externally
    if user.get('auth_source', 'local') in ('ldap', 'oidc', 'entra'):
        provider_name = {'ldap': 'LDAP/Active Directory', 'oidc': 'OIDC provider', 'entra': 'Microsoft Entra ID'}.get(user['auth_source'], 'identity provider')
        return jsonify({'error': f"This user authenticates via {provider_name}. Password must be changed there, or switch auth source to 'local' first."}), 400
    
    user['password_salt'] = salt
    user['password_hash'] = password_hash
    user['password_changed_at'] = datetime.now().isoformat()  # LW: reset expiry
    
    # Mark that admin has been customized (prevents reset on restart)
    if user.get('is_default'):
        user['is_default'] = False
        mark_admin_initialized()
    
    # NS Jan 2027 - a password that was not stored is no reset (the old one still works)
    if not save_single_user(username, user):
        return jsonify({'error': 'The account was not stored'}), 500
    
    # Invalidate ALL sessions for this user (security: force re-login)
    sessions_removed = invalidate_all_user_sessions(username)
    tokens_revoked = revoke_user_api_tokens(username)  # sec (audit): revoke API tokens too, not just sessions
    from pegaprox.utils.realtime import invalidate_user_sse_tokens
    invalidate_user_sse_tokens(username)               # ...and the SSE stream token

    admin_username = request.session['user']
    logging.info(f"Admin '{admin_username}' changed password for user '{username}' — {tokens_revoked} token(s) revoked")
    log_audit(admin_username, 'user.password_reset', f"Admin reset password for user: {username} ({sessions_removed} sessions invalidated)")

    # NS 2026-04-24 — if admin reset their OWN password, their session just died too
    # and the frontend needs to redirect to /login.
    relogin_required = (admin_username == username)
    resp = jsonify({
        'success': True,
        'message': f'Password for {username} changed',
        'sessions_invalidated': sessions_removed,
        'relogin_required': relogin_required,
    })
    if relogin_required:
        resp.delete_cookie('session_id')
    return resp


# ============================================

# ============================================

@bp.route('/api/users', methods=['GET'])
@require_auth(perms=['admin.users'])
def get_users():
    """Get list of all users (admin only)"""
    users_db = load_users()
    _ct = _caller_tenant_or_none()  # tenant-scoped admins only see their own tenant

    # Return users without password info
    users_list = []
    _sites = _federation_sites(users_db)
    for username, user in users_db.items():
        if _ct is not None and user.get('tenant_id', DEFAULT_TENANT_ID) != _ct:
            continue
        users_list.append({
            'username': username,
            'role': user['role'],
            'display_name': user.get('display_name', username),
            'email': user.get('email', ''),
            'avatar_url': _build_avatar_url(user),
            'enabled': user.get('enabled', True),
            'totp_enabled': user.get('totp_enabled', False),
            'created_at': user.get('created_at'),
            'last_login': user.get('last_login'),
            'tenant_id': user.get('tenant_id', DEFAULT_TENANT_ID),  # MK: Added for tenant display
            'auth_source': user.get('auth_source', 'local'),  # NS: For LDAP/Entra/OIDC badge in user list
            # whether the account is tied to an identity provider subject; the sub stays here
            'oidc_bound': bool(user.get('oidc_sub')),
            # and whether the binding reset takes it (not for an account keyed on its subject)
            'oidc_resettable': (user.get('auth_source', 'local') in OIDC_AUTH_SOURCES
                                and bool(user.get('oidc_sub'))
                                and not oidc_key_names_a_subject(username, user)),
            'permissions': user.get('permissions', []),  # LW: For permission display
            'portal_only': user.get('portal_only', False),
            'user_folder': user.get('user_folder', ''),
            # a mirror of a federation member, and that member's site label when known:
            # the home changes it, this instance refuses every edit
            'fed_home': user.get('fed_home', ''),
            'fed_site': _sites.get(user.get('fed_home', ''), ''),
        })
    
    return jsonify(users_list)


# ============================================
# Locked IPs Management (Brute Force Protection)
# ============================================

@bp.route('/api/security/locked-ips', methods=['GET'])
@require_auth(perms=['security.lockout.view'])
def get_locked_ips():
    """Get list of currently locked IPs and usernames (admin only)
    
    MK: Updated to show both IP and username lockouts
    """
    current_time = time.time()
    locked_ips = []
    locked_users = []
    _ct = _caller_tenant_or_none()
    _users_db = load_users() if _ct is not None else {}

    # Get locked IPs. MK Oct 2026 - an IP entry belongs to no tenant, and the OIDC callback
    # limit is kept in the same store, so a tenant-scoped caller is shown none of them.
    for ip, info in (login_attempts_by_ip.items() if _ct is None else ()):
        locked_until = info.get('locked_until', 0)
        if locked_until > current_time:
            locked_ips.append({
                'ip': ip,
                'locked_until': locked_until,
                'remaining_seconds': int(locked_until - current_time),
                'attempt_count': len(info.get('attempts', []))
            })
    
    # Get locked usernames (tenant-scoped admins only see their own tenant's users)
    for username, info in login_attempts_by_user.items():
        locked_until = info.get('locked_until', 0)
        if locked_until > current_time:
            if _ct is not None and _users_db.get(username, {}).get('tenant_id', DEFAULT_TENANT_ID) != _ct:
                continue
            locked_users.append({
                'username': username,
                'locked_until': locked_until,
                'remaining_seconds': int(locked_until - current_time),
                'attempt_count': len(info.get('attempts', []))
            })
    
    return jsonify({
        'locked_ips': locked_ips,
        'locked_users': locked_users,
        'total_tracked_ips': len(login_attempts_by_ip) if _ct is None else 0,
        'total_tracked_users': len(login_attempts_by_user)
    })


@bp.route('/api/security/locked-ips/<ip_address>', methods=['DELETE'])
@require_auth(perms=['security.lockout.manage'])
def unlock_ip(ip_address):
    # NS: admin-only endpoint to unlock IPs manually
    global login_attempts_by_ip

    # MK Oct 2026 - an IP lockout holds back every account tried from that address, in
    # every tenant. A tenant delegate cannot lift one for its own tenant only, so it is
    # left to a global admin. Same for the bulk route below.
    if _caller_tenant_or_none() is not None:
        return jsonify({'error': 'Access denied: IP lockouts are managed by a global administrator'}), 403
    
    # Normalize IP (replace URL-encoded dots if needed)
    ip_address = ip_address.replace('%2E', '.')
    
    if ip_address in login_attempts_by_ip:
        del login_attempts_by_ip[ip_address]
        logging.info(f"Admin manually unlocked IP: {_sl(ip_address)}")
        # MK Sep 2026 (audit) — the actor used to come from an X-Username REQUEST HEADER,
        # which the caller sets and which app.py even lists in the CORS allow-list. The other
        # 24 log_audit calls in this file read request.session. Practical effect without any
        # attacker: every "manually unlocked IP" line in the trail said 'admin', the default.
        log_audit(request.session.get('user', 'admin'), 'security.unlock_ip', f"Manually unlocked IP: {ip_address}")
        return jsonify({'success': True, 'message': f'IP {ip_address} unlocked'})
    else:
        return jsonify({'error': 'IP not found in locked list'}), 404


@bp.route('/api/security/locked-users/<username>', methods=['DELETE'])
@require_auth(perms=['security.lockout.manage'])
def unlock_user(username):
    """Unlock a specific username (admin only)
    
    MK: New endpoint for username-based lockout management
    """
    global login_attempts_by_user

    # the login path keys a lockout by the lower-cased name, so take the entry first and
    # check the tenant of the account behind it - not of another row a case apart (#1141)
    if username not in login_attempts_by_user:
        username = username.lower()

    _ct = _caller_tenant_or_none()
    if _ct is not None:
        _target = load_users().get(username, {})
        if _target and _target.get('tenant_id', DEFAULT_TENANT_ID) != _ct:
            return jsonify({'error': 'Access denied: cannot unlock users in other tenants'}), 403

    if username in login_attempts_by_user:
        del login_attempts_by_user[username]
        logging.info(f"Admin manually unlocked user: {_sl(username)}")
        log_audit(request.session.get('user', 'admin'), 'security.unlock_user', f"Manually unlocked user: {username}")
        return jsonify({'success': True, 'message': f'User {username} unlocked'})
    else:
        return jsonify({'error': 'User not found in locked list'}), 404


@bp.route('/api/security/locked-ips', methods=['DELETE'])
@require_auth(perms=['security.lockout.manage'])
def unlock_all_ips():
    """Unlock all IP addresses (admin only)"""
    # MK: clear() the store, never rebind it. `global` here names THIS module's
    # copy of the import, so `= {}` left api/auth.py — the module the login path
    # reads — holding the old dict with every lockout still in it, and pointed the
    # listing and single-unlock routes at a detached empty one.
    if _caller_tenant_or_none() is not None:
        return jsonify({'error': 'Access denied: IP lockouts are managed by a global administrator'}), 403
    count = len(login_attempts_by_ip)
    login_attempts_by_ip.clear()
    
    logging.info(f"Admin manually unlocked all IPs ({count} entries cleared)")
    log_audit(request.session.get('user', 'admin'), 'security.unlock_all_ips', f"Cleared all {count} locked IPs")
    
    return jsonify({'success': True, 'message': f'All {count} IPs unlocked'})


@bp.route('/api/security/locked-users', methods=['DELETE'])
@require_auth(perms=['security.lockout.manage'])
def unlock_all_users():
    """Unlock all usernames (admin only)
    
    MK: New endpoint for clearing all username lockouts
    """
    _ct = _caller_tenant_or_none()
    if _ct is None:
        count = len(login_attempts_by_user)
        login_attempts_by_user.clear()
    else:
        # NS Oct 2026 - a tenant delegate clears what the lockout list shows them (their own
        # tenant's accounts), not every tenant's lockouts
        _users_db = load_users()
        mine = [u for u in list(login_attempts_by_user)
                if _users_db.get(u, {}).get('tenant_id', DEFAULT_TENANT_ID) == _ct]
        for u in mine:
            login_attempts_by_user.pop(u, None)
        count = len(mine)

    logging.info(f"Admin manually unlocked all users ({count} entries cleared)")
    log_audit(request.session.get('user', 'admin'), 'security.unlock_all_users', f"Cleared all {count} locked users")
    
    return jsonify({'success': True, 'message': f'All {count} users unlocked'})


# LW: Reset password expiry for all users - Dec 2025
# NS: Requested by admins who want to force everyone to change passwords after a breach
@bp.route('/api/security/password-expiry/reset-all', methods=['POST'])
@require_auth(perms=['security.lockout.manage'])
def reset_all_password_expiry():
    """Reset password_changed_at for all users, forcing everyone to change passwords
    
    MK: This is useful after a security incident or when rotating passwords company-wide
    Can include admins too if the admin explicitly asks for it
    """
    denied = refuse_mirror_caller()
    if denied:
        return denied
    data = request.json or {}
    include_admins = data.get('include_admins', False)  # opt-in for admins
    
    users_db = load_users()
    reset_count = 0
    skipped_admins = 0
    not_stored = []

    # NS Oct 2026 - a tenant delegate holding security.lockout.manage expired every tenant's
    # passwords, global admins' with include_admins. Their own tenant's accounts now, and of
    # those only the ones they could reset a password for (_caller_can_manage_user).
    _ct = _caller_tenant_or_none()
    _held = None
    if _ct is not None:
        from pegaprox.utils.auth import build_authz_user
        _held = set(get_user_permissions(build_authz_user(request.session.get('user', ''),
                                                          request.session)))

    # Set password_changed_at to a date far in the past
    # this makes all passwords appear expired
    old_date = (datetime.now() - timedelta(days=9999)).isoformat()

    for username, user in users_db.items():
        if _ct is not None and (user.get('tenant_id', DEFAULT_TENANT_ID) != _ct
                                or not _account_reach(user) <= _held):
            continue
        if user.get('role') == ROLE_ADMIN and not include_admins:
            skipped_admins += 1
            continue
        if not user.get('enabled', True):
            continue  # skip disabled users
        if user.get('fed_home'):
            continue  # a mirror of a federation member: its home's policy holds
        user['password_changed_at'] = old_date
        # NS Jan 2027 - the rows this changed, not every account as the read left it. An
        # account counts once its row is stored: on a full volume all of them were answered
        # and audited as expired, and every old password went on working
        if save_single_user(username, user):
            reset_count += 1
        else:
            not_stored.append(username)

    admin_user = request.session.get('user', 'unknown')
    log_audit(admin_user, 'security.password_reset_all',
              f"Reset password expiry for {reset_count} users (include_admins={include_admins}, skipped={skipped_admins})"
              + (f", not stored for {len(not_stored)}" if not_stored else ''))
    logging.info(f"Admin {admin_user} reset password expiry for {reset_count} users")
    if not_stored:
        return jsonify({'error': f'The password expiry of {len(not_stored)} accounts was not stored',
                        'reset_count': reset_count, 'not_stored': not_stored}), 500

    return jsonify({
        'success': True,
        'reset_count': reset_count,
        'skipped_admins': skipped_admins,
        'message': f'Password expiry reset for {reset_count} users' + (f' ({skipped_admins} admins skipped)' if skipped_admins > 0 else '')
    })


@bp.route('/api/clusters/<cluster_id>/security/audit', methods=['GET'])
@require_auth(perms=['admin.audit'])
def get_security_audit(cluster_id):
    """Get security audit info for a cluster"""
    # NS Jul 2026 (CodeAnt re-scan auth-bypass/IDOR) — cluster-scoped route was missing the tenant gate
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    # MK Sep 2026 (audit) — and reachability is not enough for this one. It enumerates every
    # online node, the cluster firewall state, pending security updates, sshd findings and
    # fail2ban bans: whole-cluster posture with no per-object notion, which is exactly what
    # require_unconfined() exists for. A pool-/ACL-scoped caller holding admin.audit reached
    # it through the #248/#555 fallbacks.
    from pegaprox.api.helpers import require_unconfined
    _uerr = require_unconfined(cluster_id)
    if _uerr:
        return _uerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    
    try:
        host, port = manager.host, manager.api_port
        session = manager._create_session()
        # MK Nov 2026 - the port PegaProx dials the nodes on, not a fixed '22'
        from pegaprox.utils.ssh import node_ssh_port
        ssh_port = str(node_ssh_port(manager.config))
        
        # Get nodes
        nodes_url = f"https://{host}:{port}/api2/json/nodes"
        nodes_resp = session.get(nodes_url, timeout=10)
        nodes = [n.get('node') for n in nodes_resp.json().get('data', []) if n.get('status') == 'online']
        
        result = {
            'firewall': {
                'cluster_enabled': False,
                'nodes': {}
            },
            'updates': {
                'total_security': 0,
                'nodes': {}
            },
            'ssh': {
                'issues': [],
                'nodes': {}
            },
            'fail2ban': {
                'total_banned': 0,
                'nodes': {}
            },
            'twoFactor': {
                'enabled': False
            }
        }
        
        # Check cluster firewall
        try:
            fw_url = f"https://{host}:{port}/api2/json/cluster/firewall/options"
            fw_resp = session.get(fw_url, timeout=5)
            if fw_resp.status_code == 200:
                fw_data = fw_resp.json().get('data', {})
                result['firewall']['cluster_enabled'] = fw_data.get('enable', 0) == 1
        except Exception as e:
            logging.debug(f"Could not get cluster firewall: {e}")
        
        # Check each node
        for node in nodes:
            # Node firewall
            try:
                node_fw_url = f"https://{host}:{port}/api2/json/nodes/{node}/firewall/options"
                node_fw_resp = session.get(node_fw_url, timeout=5)
                if node_fw_resp.status_code == 200:
                    node_fw_data = node_fw_resp.json().get('data', {})
                    
                    # Count rules
                    rules_url = f"https://{host}:{port}/api2/json/nodes/{node}/firewall/rules"
                    rules_resp = session.get(rules_url, timeout=5)
                    rules_count = len(rules_resp.json().get('data', [])) if rules_resp.status_code == 200 else 0
                    
                    result['firewall']['nodes'][node] = {
                        'enabled': node_fw_data.get('enable', 0) == 1,
                        'rules': rules_count
                    }
            except Exception as e:
                logging.debug(f"Could not get firewall for {node}: {e}")
                result['firewall']['nodes'][node] = {'enabled': False, 'rules': 0}
            
            # Security updates
            try:
                updates = manager.get_node_apt_updates(node)
                security_pkgs = [
                    u.get('Package') for u in updates 
                    if u.get('Origin', '').lower().find('security') >= 0 or
                       u.get('Section', '').lower().find('security') >= 0 or
                       'security' in u.get('Package', '').lower()
                ]
                result['updates']['nodes'][node] = {
                    'total_updates': len(updates),
                    'security_updates': len(security_pkgs),
                    'security_packages': security_pkgs[:10]  # Limit to 10
                }
                result['updates']['total_security'] += len(security_pkgs)
            except Exception as e:
                logging.debug(f"Could not get updates for {node}: {e}")
                result['updates']['nodes'][node] = {'total_updates': 0, 'security_updates': 0, 'security_packages': []}
            
            # SSH config (via execute - requires SSH access)
            result['ssh']['nodes'][node] = {
                'permit_root_login': 'unknown',
                'password_auth': 'unknown',
                'port': ssh_port,
                'pubkey_auth': 'unknown'
            }
            
            # Fail2ban status
            result['fail2ban']['nodes'][node] = {
                'installed': False,
                'jails': [],
                'total_banned': 0
            }
        
        # Check 2FA status
        try:
            tfa_url = f"https://{host}:{port}/api2/json/access/tfa"
            tfa_resp = session.get(tfa_url, timeout=5)
            if tfa_resp.status_code == 200:
                tfa_data = tfa_resp.json().get('data', [])
                result['twoFactor']['enabled'] = len(tfa_data) > 0
                result['twoFactor']['users_with_2fa'] = len(tfa_data)
        except Exception as e:
            logging.debug(f"Could not get 2FA status: {e}")
        
        # Aggregate SSH issues
        for node, ssh_config in result['ssh']['nodes'].items():
            if ssh_config.get('permit_root_login') not in ['no', 'unknown']:
                if 'PermitRootLogin enabled' not in result['ssh']['issues']:
                    result['ssh']['issues'].append('PermitRootLogin enabled')
        
        return jsonify(result)
        
    except Exception as e:
        logging.error(f"Security audit error: {e}")
        return jsonify({'error': safe_error(e, 'User operation failed')}), 500


def is_valid_role(role_id):
    """Check if a role is valid (builtin or custom)
    
    LW: Added to support custom roles in user management
    MK: Always reload from disk to avoid cache issues
    """
    # check builtin roles first
    if role_id in BUILTIN_ROLES:
        return True
    
    # check custom roles - reload fresh to avoid stale cache
    custom = load_custom_roles()
    
    # global custom roles
    if role_id in custom.get('global', {}):
        return True
    
    # tenant-specific custom roles
    for tenant_roles in custom.get('tenants', {}).values():
        if role_id in tenant_roles:
            return True

    return False


def _role_home_tenant(role_id, tenant_id):
    """The tenant an account holding custom role `role_id` belongs in.

    NS Oct 2026 (#1013) - create_user and update_user took the first tenant whose table
    held the name, in whatever order the store returned them. With the same name in two
    tenants, or a global role beside a tenant one, the account landed in a tenant nobody
    chose. `tenant_id` when it defines the role or the role is global, else the single
    tenant defining it; None when several do and the request does not say which."""
    custom = load_custom_roles()
    tenants = custom.get('tenants', {}) or {}
    if role_id in (tenants.get(tenant_id) or {}) or role_id in (custom.get('global') or {}):
        return tenant_id
    owners = [tid for tid, roles in tenants.items() if role_id in (roles or {})]
    return owners[0] if len(owners) == 1 else None


def _role_id_clash(custom, role_id, tenant_id):
    """Why `role_id` cannot be created in `tenant_id` (None = global), or None. A name lives in
    the global namespace or in tenant tables, never both, so a tenant cannot shadow a global
    role (see rbac._tenant_defining_role). NS Oct 2026 (#1013)

    The default tenant's own table goes with the global one. A default-tenant account looks
    its role up in every tenant table that has the name, so a second tenant taking a name the
    default tenant defines, or the reverse, left those accounts with no permissions at all."""
    tenants = custom.get('tenants') or {}
    if tenant_id:
        if role_id in (custom.get('global') or {}):
            return 'A global role with this ID already exists'
        others = [t for t, r in tenants.items() if t != tenant_id and role_id in (r or {})]
        if DEFAULT_TENANT_ID in others:
            return 'The default tenant has a role with this ID'
        if tenant_id == DEFAULT_TENANT_ID and others:
            return 'Another tenant has a role with this ID'
    elif any(role_id in (r or {}) for r in tenants.values()):
        return 'A tenant role with this ID already exists'
    return None


# MK Jan 2027 - the display name and the mail address are stored as sent, shown in every
# account list and, in a federation, sent to each other site with the account
MAX_PROFILE_TEXT = 256


def _profile_text_refused(data):
    """The answer for a body whose display name or mail address is no text of at most
    MAX_PROFILE_TEXT characters, None otherwise. Absent or null passes, as before."""
    for field in ('display_name', 'email'):
        value = data.get(field)
        if value is not None and not (isinstance(value, str) and len(value) <= MAX_PROFILE_TEXT):
            return jsonify({'error': f'{field} must be a text of at most {MAX_PROFILE_TEXT} '
                                     'characters'}), 400
    return None


@bp.route('/api/users', methods=['POST'])
@require_auth(perms=['admin.users'])
def create_user():
    """Create a new user (admin only)"""
    global users_db
    
    data = request.get_json()
    username = sanitize_username(data.get('username', '').strip().lower())
    password = data.get('password', '')
    role = data.get('role', ROLE_USER)
    display_name = data.get('display_name', username)
    email = data.get('email', '')
    tenant_id = data.get('tenant_id', DEFAULT_TENANT_ID)
    permissions = data.get('permissions', [])  # extra perms
    denied_permissions = data.get('denied_permissions', [])  # denied perms
    
    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400
    
    if len(username) < 3:
        return jsonify({'error': 'Username must be at least 3 characters'}), 400
    refused = _profile_text_refused(data)
    if refused:
        return refused
    # the background jobs write their audit entries under these names, and an account
    # holding one would read them as its own
    if is_audit_pseudo_actor(username):
        return jsonify({'error': f"The username '{username}' is reserved for entries PegaProx "
                                 f"writes itself - choose another"}), 400
    
    # Federation Phase 2: the name may be a mirror of another member's user - saving
    # over it would take the row as ours while the next sync still lists it there
    denied = refuse_foreign('users', (username,), f'A user named {username}')
    if denied:
        return denied
    
    # Validate password policy
    is_valid, error_msg = validate_password_policy(password)
    if not is_valid:
        return jsonify({'error': error_msg}), 400
    
    # NS: Updated to support custom roles
    if not is_valid_role(role):
        return jsonify({'error': 'Invalid role'}), 400
    
    # MK: Auto-set tenant_id if role belongs to a specific tenant
    if role not in BUILTIN_ROLES:
        tenant_id = _role_home_tenant(role, tenant_id)
        if tenant_id is None:
            return jsonify({'error': 'More than one tenant defines this role - set tenant_id'}), 400

    # validate tenant exists
    tenants = load_tenants()
    if tenant_id not in tenants:
        return jsonify({'error': 'Invalid tenant_id'}), 400

    # tenant-scoped admins create only inside their own tenant, and nobody can mint a
    # user that outranks them
    _ct = _caller_tenant_or_none()
    if _ct is not None and tenant_id != _ct:
        return jsonify({'error': 'Access denied: cannot create users in other tenants'}), 403
    # MK Jan 2027 - a delegate held to some guests by a VM ACL row or a pool grant would make
    # an account without one, which reaches every guest of the tenant (_caller_confined)
    if _ct is not None:
        from pegaprox.utils.auth import build_authz_user
        if _caller_confined(build_authz_user(request.session.get('user', ''), request.session)):
            return jsonify({'error': 'Access denied: an account held to some guests creates no accounts'}), 403
    if not _role_at_or_below_caller(role):
        return jsonify({'error': 'Cannot create a user with a role higher than your own'}), 403
    if not _caller_can_grant_role(role):
        return jsonify({'error': 'Cannot assign a role that grants permissions beyond your own'}), 403

    # validate permissions are valid
    for p in permissions + denied_permissions:
        if p not in PERMISSIONS:
            return jsonify({'error': f'Invalid permission: {p}'}), 400
    # a name given twice adds nothing, and each list is stored as it stands here
    permissions = list(dict.fromkeys(permissions))
    denied_permissions = list(dict.fromkeys(denied_permissions))
    # NS Aug 2026 (Aikido pentest) — a non-global-admin may only grant permissions it holds itself,
    # else admin.users lets a tenant delegate mint accounts with admin.roles/tenants/settings/etc.
    if _ct is not None:
        from pegaprox.utils.auth import build_authz_user
        _caller = build_authz_user(request.session.get('user', ''), request.session)
        _over = [p for p in permissions if not has_permission(_caller, p)]
        if _over:
            return jsonify({'error': 'Cannot grant permissions you do not hold: ' + ', '.join(_over)}), 403

    # MK Jan 2027 - the hash takes time and other requests run meanwhile, so it comes before
    # the accounts are read, and only the new one is written
    salt, password_hash = hash_password(password)
    users_db = load_users()
    
    if username in users_db:
        return jsonify({'error': 'Username already exists'}), 409
    
    # Create user
    users_db[username] = {
        'password_salt': salt,
        'password_hash': password_hash,
        'password_changed_at': datetime.now().isoformat(),  # LW: for expiry tracking
        'role': role,
        'display_name': display_name,
        'email': email,
        'enabled': True,
        'created_at': datetime.now().isoformat(),
        'last_login': None,
        'tenant_id': tenant_id,
        'permissions': permissions,
        'denied_permissions': denied_permissions,
        'portal_only': data.get('portal_only', False) if role != ROLE_ADMIN else False,
    }

    if not save_single_user(username, users_db[username]):
        return jsonify({'error': 'The account was not stored'}), 500

    logging.info(f"Admin '{request.session['user']}' created user '{username}' with role '{role}'")
    log_audit(request.session['user'], 'user.created', f"Created user: {username} (role: {role}, tenant: {tenant_id})")
    
    return jsonify({
        'success': True,
        'user': {
            'username': username,
            'role': role,
            'display_name': display_name,
            'email': email,
            'tenant_id': tenant_id,
            'permissions': permissions,
            'denied_permissions': denied_permissions,
        }
    })

# JB Nov 2026 (#1367) - path: the pre-#1141 OIDC keys carry a '/' from the sub. The rules with
# a static tail (/password, /2fa, /permissions ...) still match first; unambiguous_account
# refuses an address that names two accounts
@bp.route('/api/users/<path:username>', methods=['PUT'])
@require_auth(perms=['admin.users'])
@unambiguous_account
def update_user(username):
    """Update a user (admin only)"""
    global users_db
    
    # MK Jan 2027 - the body and the hash of a new password take time, so both come before
    # the accounts are read (admin_change_password), and only this account is written
    data = request.get_json()
    _new_pw = data.get('password') if isinstance(data, dict) else None
    _hashed = None
    if isinstance(_new_pw, str) and _new_pw and validate_password_policy(_new_pw)[0]:
        _hashed = hash_password(_new_pw)

    users_db = load_users()
    username = find_user_key(users_db, username)
    
    if username is None:
        return jsonify({'error': 'User not found'}), 404
    
    # Federation Phase 2: a mirrored user is the home's to change
    denied = refuse_foreign('users', (username,), f'User {username}')
    if denied:
        return denied
    
    user = users_db[username]

    # tenant-scoped admins can only touch users in their own tenant, and can't move a user
    # out of it
    _ct = _caller_tenant_or_none()
    if _ct is not None:
        if user.get('tenant_id', DEFAULT_TENANT_ID) != _ct:
            return jsonify({'error': 'Access denied: cannot modify users in other tenants'}), 403
        if data.get('tenant_id', _ct) != _ct:
            return jsonify({'error': 'Access denied: cannot move users to other tenants'}), 403

    refused = _profile_text_refused(data)
    if refused:
        return refused

    # Update fields
    if 'role' in data:
        # NS: Updated to support custom roles
        if not is_valid_role(data['role']):
            return jsonify({'error': 'Invalid role'}), 400
        # can't escalate yourself, and can't hand out a role above your own tier
        if username == request.session.get('user'):
            return jsonify({'error': 'Cannot modify your own role'}), 403
        if not _role_at_or_below_caller(data['role']):
            return jsonify({'error': 'Cannot assign a role with higher privileges than your own'}), 403
        if not _caller_can_grant_role(data['role']):
            return jsonify({'error': 'Cannot assign a role that grants permissions beyond your own'}), 403
        # MK Sep 2026 (audit) — and the caller has to outrank the target AS IT STANDS, not as
        # it will stand. Disabling an account already asks this question; re-roling one is the
        # stronger operation and asked nothing, so a delegate could demote an administrator it
        # could not touch and then reset that account's password on the next request. The same
        # gap in one request: the `enabled` branch below calls _caller_can_manage_user on the
        # dict this block has already mutated, and so does the last-admin check under it.
        if not _caller_can_manage_user(user):
            return jsonify({'error': 'Access denied: target has privileges beyond your own'}), 403
        # Prevent last admin from losing admin role
        if user['role'] == ROLE_ADMIN and data['role'] != ROLE_ADMIN:
            admin_count = _local_admin_count(users_db)
            if admin_count <= 1:
                return jsonify({'error': 'Cannot remove admin role from last admin'}), 400
        user['role'] = data['role']
        # clear portal_only if promoted to admin
        if data['role'] == ROLE_ADMIN and user.get('portal_only'):
            user['portal_only'] = False

        # MK: Auto-set tenant_id when assigning a tenant-specific role
        # This ensures the user is properly associated with the tenant
        if data['role'] not in BUILTIN_ROLES:
            # a global role keeps the tenant, a tenant role moves the account into its tenant
            _tid = _role_home_tenant(data['role'],
                                     data.get('tenant_id', user.get('tenant_id', DEFAULT_TENANT_ID)))
            if _tid is None:
                return jsonify({'error': 'More than one tenant defines this role - set tenant_id'}), 400
            # NS Aug 2026 (Aikido pentest) — a tenant-scoped admin must not assign a role
            # owned by another tenant; it would silently move the account into that tenant.
            if _ct is not None and _tid != _ct:
                return jsonify({'error': 'Cannot assign a role from another tenant'}), 403
            if _tid != user.get('tenant_id', DEFAULT_TENANT_ID):
                user['tenant_id'] = _tid
                logging.info(f"Auto-set tenant_id={_tid} for user with role {data['role']}")

    if 'display_name' in data:
        user['display_name'] = data['display_name']
    
    if 'email' in data:
        user['email'] = data['email']
    
    _disabled = False
    if 'enabled' in data:
        # sec (audit): same tier guard as the password/2FA paths — disabling is an availability
        # attack a delegate must not be able to run against a peer who outranks them.
        if not _caller_can_manage_user(user):
            return jsonify({'error': 'Access denied: target has privileges beyond your own'}), 403
        # Prevent disabling last admin
        if user['role'] == ROLE_ADMIN and not data['enabled']:
            admin_count = _local_admin_count(users_db)
            if admin_count <= 1:
                return jsonify({'error': 'Cannot disable last admin'}), 400
        # NS Aug 2026 (audit) — capture the enabled→disabled transition so we can drop live sessions
        # after save; validate_session (used by the decorator-less shell/VNC auth endpoints) has no
        # enabled recheck, so a stale session otherwise keeps node-shell access until it expires.
        _disabled = user.get('enabled', True) and not data['enabled']
        user['enabled'] = data['enabled']
    
    # NS: Apr 2026 — portal_only flag (user can only log in via /portal)
    if 'portal_only' in data:
        # MK: admins must never be portal_only — they'd lock themselves out of the dashboard
        if bool(data['portal_only']) and user.get('role') == ROLE_ADMIN:
            return jsonify({'error': 'Admin users cannot be set to portal-only'}), 400
        user['portal_only'] = bool(data['portal_only'])

    if 'user_folder' in data:
        user['user_folder'] = str(data['user_folder'] or '')

    # NS: Added tenant_id update support
    if 'tenant_id' in data:
        tenants = load_tenants()
        if data['tenant_id'] not in tenants:
            return jsonify({'error': 'Invalid tenant_id'}), 400
        user['tenant_id'] = data['tenant_id']
    
    _password_changed = False
    if 'password' in data and data['password']:
        # NS Aug 2026 (audit re-verify) — same tier guard as admin_change_password: a delegate must
        # not reset a same-tenant peer whose role grants perms beyond the delegate's (takeover). The
        # role-branch guard above only fires when 'role' is in the body, so a password-only PUT would
        # otherwise slip through this second-order path.
        if not _caller_can_manage_user(user):
            return jsonify({'error': 'Access denied: target has privileges beyond your own'}), 403
        # NS: Block password change for LDAP/OIDC users
        if user.get('auth_source', 'local') in ('ldap', 'oidc', 'entra'):
            return jsonify({'error': f"Cannot set password for {user['auth_source']} user. Password is managed by external identity provider."}), 400
        # Validate password policy
        is_valid, error_msg = validate_password_policy(data['password'])
        if not is_valid:
            return jsonify({'error': error_msg}), 400
        salt, password_hash = _hashed
        user['password_salt'] = salt
        user['password_hash'] = password_hash
        user['password_changed_at'] = datetime.now().isoformat()  # LW: reset expiry
        _password_changed = True

    # NS Jan 2027 - on a full volume a disabled account went on signing in while the
    # answer said it was done: a change that is not stored is answered as not made
    if not save_single_user(username, user):
        return jsonify({'error': 'The account was not stored'}), 500

    # NS Jul 2026 (CodeAnt session handling) — an admin password reset must invalidate the
    # target user's live sessions (mirrors admin_change_password); otherwise a stolen/old
    # session survives the reset. Scoped to the password branch so role/email/tenant edits
    # don't needlessly log the user out.
    if _password_changed:
        from pegaprox.utils.auth import invalidate_all_user_sessions
        invalidate_all_user_sessions(username)
        # sec (audit): the dedicated reset route revokes API tokens too; this one didn't, so an
        # exfiltrated pgx_ token survived the standard "lock the intruder out" action for up to a year.
        _revoked = revoke_user_api_tokens(username)
        from pegaprox.utils.realtime import invalidate_user_sse_tokens
        invalidate_user_sse_tokens(username)
        log_audit(request.session['user'], 'user.sessions_invalidated',
                  f"Invalidated sessions after password change for {username} "
                  f"({_revoked} API token(s) revoked)")

    # NS Aug 2026 (audit) — disabling an account must immediately drop its live sessions (root cause
    # of the "disabled operator keeps node-shell" gap); the enabled recheck added to the WS-auth
    # endpoints is the defence-in-depth backstop.
    if _disabled:
        from pegaprox.utils.auth import invalidate_all_user_sessions
        from pegaprox.utils.realtime import invalidate_user_ws_tokens, invalidate_user_sse_tokens
        invalidate_all_user_sessions(username)
        invalidate_user_ws_tokens(username)   # a pre-minted ws_token must not outlive the disable
        invalidate_user_sse_tokens(username)  # ...nor a pre-minted SSE token (audit)
        log_audit(request.session['user'], 'user.sessions_invalidated',
                  f"Invalidated sessions after disabling {username}")

    logging.info(f"Admin '{request.session['user']}' updated user '{username}'")
    log_audit(request.session['user'], 'user.updated', f"Updated user: {username}")
    
    return jsonify({'success': True})

@bp.route('/api/users/<path:username>', methods=['DELETE'])
@require_auth(perms=['admin.users'])
@unambiguous_account
def delete_user(username):
    """Delete a user (admin only)"""
    global users_db
    
    users_db = load_users()
    username = find_user_key(users_db, username)
    
    if username is None:
        return jsonify({'error': 'User not found'}), 404
    
    # Prevent deleting self
    if username == request.session['user']:
        return jsonify({'error': 'Cannot delete your own account'}), 400
    
    # Federation Phase 2: a mirrored user is the home's to delete
    denied = refuse_foreign('users', (username,), f'User {username}')
    if denied:
        return denied
    
    # Prevent deleting last admin
    user = users_db[username]
    _ct = _caller_tenant_or_none()
    if _ct is not None and user.get('tenant_id', DEFAULT_TENANT_ID) != _ct:
        return jsonify({'error': 'Access denied: cannot delete users in other tenants'}), 403
    # sec (audit): same tier guard the password-reset and 2FA-clear paths use — a delegate must
    # not be able to remove a same-tenant peer whose grants exceed their own.
    if not _caller_can_manage_user(user):
        return jsonify({'error': 'Access denied: target has privileges beyond your own'}), 403
    if user['role'] == ROLE_ADMIN:
        admin_count = _local_admin_count(users_db, enabled_only=False)
        if admin_count <= 1:
            return jsonify({'error': 'Cannot delete last admin'}), 400
    
    # Mark admin initialized if deleting the default admin
    if user.get('is_default') or username == 'pegaprox':
        mark_admin_initialized()
    
    # NS: Fix - actually delete from database! Jan 2026
    try:
        db = get_db()
        # MK Sep 2026 (audit) — revoke the API tokens FIRST and treat a failure as a failed
        # deletion. This used to run after the account row was already gone, inside a
        # try/except that only warned, so a revocation error left live pgx_ bearer tokens
        # behind for a username that no longer existed. Tokens are keyed by username, and
        # the name is free again the moment the row goes: recreating it re-activated
        # somebody else's old tokens against the new account. Failing here leaves an
        # account whose tokens are revoked, which is the harmless direction.
        db.execute('UPDATE api_tokens SET revoked = 1 WHERE username = ?', (username,))
        db.delete_user(username)
        logging.info(f"Deleted user '{_sl(username)}' from database")
    except Exception as e:
        logging.error(f"Failed to delete user from DB: {e}")
        return jsonify({'error': 'Failed to delete user'}), 500
    
    # Also remove from memory
    del users_db[username]

    # NS Jul 2026 (CodeAnt exploitation) — the previous inline purge mutated a STALE
    # `active_sessions` binding: auth.load_sessions() rebinds that module global to a fresh
    # dict after startup, so this imported name no longer points at the live store and the
    # loop removed 0 live sessions (validate_session kept accepting the deleted user's
    # cookie/token until it expired). Use the canonical helper, which locks + mutates the
    # LIVE store and persists. Also revoke the user's API tokens so a long-lived pgx_ token
    # can't outlive the account.
    from pegaprox.utils.auth import invalidate_all_user_sessions
    from pegaprox.utils.realtime import invalidate_user_ws_tokens, invalidate_user_sse_tokens
    invalidate_all_user_sessions(username)
    invalidate_user_ws_tokens(username)   # drop any pre-minted console/shell ws_token too
    invalidate_user_sse_tokens(username)  # and the SSE stream token (audit)

    logging.info(f"Admin '{_sl(request.session['user'])}' deleted user '{_sl(username)}'")
    log_audit(request.session['user'], 'user.deleted', f"Deleted user: {username}")
    
    return jsonify({'success': True})


# ============================================
# Tenant Management API Routes
# Multi-tenancy - most requested feature on reddit
# on Reddit. MSPs use this to manage multiple customers separately.
# ============================================

# NS Sep 2026 — the tenant limit fields are all "non-negative int, 0 = unlimited/none". They used
# to be read as int(data.get(k, 0) or 0), which raises on a non-numeric value and returns a bare
# 500; the update path swallowed it to 0 instead, which is worse for a LIMIT — a typo silently
# removed the ceiling. Parse once, refuse loudly. Found by the scan on this change: both routes
# were reachable with {"vmid_range_start": "abc"} and answered 500.
_TENANT_INT_FIELDS = ('quota_max_vms', 'quota_max_cores', 'quota_max_memory_gb',
                      'quota_max_disk_gb', 'vmid_range_start', 'vmid_range_end')


def _tenant_ints(data):
    """Return (values, error_response). values holds only the keys actually present."""
    out = {}
    for k in _TENANT_INT_FIELDS:
        if k not in data:
            continue
        v = data[k]
        if v in (None, ''):
            out[k] = 0
            continue
        try:
            iv = int(v)
        except (TypeError, ValueError):
            return None, (jsonify({'error': f'{k} must be a whole number'}), 400)
        if iv < 0:
            return None, (jsonify({'error': f'{k} must not be negative'}), 400)
        out[k] = iv
    return out, None


@bp.route('/api/tenants', methods=['GET'])
@require_auth()
def get_tenants():
    """Get tenants - admin sees all, users see only their tenant
    
    NS: Updated Dec 2025 - filter based on user role
    MK: Fixed session access, added fallback for edge cases
    """
    global tenants_db
    tenants_db = load_tenants()

    # admin always sees all tenants - no filtering
    if caller_acts_as_admin():
        result = []
        for tid, t in tenants_db.items():
            result.append({
                'id': tid,
                'name': t.get('name', tid),
                'clusters': t.get('clusters', []),
                'created': t.get('created', ''),
                'quota_max_vms': t.get('quota_max_vms', 0),
                'quota_max_cores': t.get('quota_max_cores', 0),
                'quota_max_memory_gb': t.get('quota_max_memory_gb', 0),
                'quota_max_disk_gb': t.get('quota_max_disk_gb', 0),
                'quota_enforcement': t.get('quota_enforcement', 'block'),
                'vmid_range_start': t.get('vmid_range_start', 0),
                'vmid_range_end': t.get('vmid_range_end', 0),
                'user_count': sum(1 for u in load_users().values() if u.get('tenant_id') == tid)
            })
        return jsonify(result)
    
    # non-admin: the tenant it acts in (MK Jan 2027 - not the one stored on the account)
    users = load_users()
    user_tenant = _caller_tenant_or_none()
    
    result = []
    for tid, t in tenants_db.items():
        # user sees only their tenant + default tenant
        if tid != user_tenant and tid != DEFAULT_TENANT_ID:
            continue
        
        result.append({
            'id': tid,
            'name': t.get('name', tid),
            'clusters': t.get('clusters', []),
            'created': t.get('created', ''),
            'quota_max_vms': t.get('quota_max_vms', 0),
            'quota_max_cores': t.get('quota_max_cores', 0),
            'quota_max_memory_gb': t.get('quota_max_memory_gb', 0),
            'quota_max_disk_gb': t.get('quota_max_disk_gb', 0),
            'quota_enforcement': t.get('quota_enforcement', 'block'),
            'vmid_range_start': t.get('vmid_range_start', 0),
            'vmid_range_end': t.get('vmid_range_end', 0),
            'user_count': sum(1 for u in users.values() if u.get('tenant_id') == tid)
        })

    return jsonify(result)


@bp.route('/api/me/tenants', methods=['GET'])
@require_auth()
def get_my_tenants():
    """The tenants the caller can act in — home tenant plus any they hold tenant_permissions for.

    NS Sep 2026 — /api/tenants answers "which tenants exist that you may SEE", and for a non-admin
    that is their home tenant plus default. It does not know about tenant_permissions, so someone
    delegated into a second tenant had no way to tell the UI about it. This is that list.

    Presentational ONLY. It grants nothing and no endpoint consumes it for a decision: everything
    downstream still derives the acting tenant from the session user, as it did before. Read this
    as "what should the switcher offer", never as "what is this caller allowed to do" — the moment
    something authorises off a client-chosen tenant id we are back to the class of bug the pool
    and ACL scoping already cost us twice."""
    from pegaprox.utils.auth import build_authz_user
    tenants = load_tenants() or {}
    user = build_authz_user(request.session.get('user', ''), request.session)
    home = user.get('tenant_id') or DEFAULT_TENANT_ID
    is_admin = acts_as_admin(user)

    if is_admin:
        ids = list(tenants.keys())
    else:
        ids = [home] + [t for t in (user.get('tenant_permissions') or {}) if t != home]

    out = []
    for tid in ids:
        t = tenants.get(tid)
        if t is None:
            continue          # a stale tenant_permissions entry must not invent a tenant
        out.append({
            'id': tid,
            'name': t.get('name', tid),
            'is_home': tid == home,
            # an API token's own role there, not its owner's
            'effective_role': get_acting_role(user, tid),
        })
    return jsonify({'tenants': out, 'home': home})


@bp.route('/api/tenants', methods=['POST'])
@require_auth(perms=['admin.tenants'])
def create_tenant():
    """Create new tenant
    
    MK: Improved to handle duplicate names by adding suffix
    """
    global tenants_db
    # MK Nov 2026 - accounts, tenants and roles here are administered by this instance's
    # own accounts, never by one mirrored from another federation member
    denied = refuse_mirror_caller()
    if denied:
        return denied

    # NS Oct 2026 (#1060) - admin.tenants inside a tenant edits that tenant (update_tenant).
    # A new tenant names its clusters, which only a global admin assigns.
    if not caller_acts_as_admin():
        return jsonify({'error': 'Only a global admin can create tenants'}), 403

    data = request.json
    name = data.get('name', '').strip()
    clusters = data.get('clusters', [])
    
    if not name:
        return jsonify({'error': 'Name required'}), 400

    _ints, _ierr = _tenant_ints(data)
    if _ierr:
        return _ierr

    # generate ID from name
    import re
    base_tid = re.sub(r'[^a-z0-9]', '-', name.lower())
    base_tid = re.sub(r'-+', '-', base_tid).strip('-')
    
    if not base_tid:
        base_tid = 'tenant'
    
    tenants_db = load_tenants()
    
    # if ID exists, add numeric suffix
    tid = base_tid
    counter = 1
    while tid in tenants_db:
        tid = f"{base_tid}-{counter}"
        counter += 1
        if counter > 100:  # safety limit
            return jsonify({'error': 'Too many tenants with similar names'}), 409
    
    tenants_db[tid] = {
        'id': tid,
        'name': name,
        'clusters': clusters,
        'created': datetime.now().isoformat(),
        # NS #502 — resource quotas (0 = unlimited); enforcement 'block' | 'warn'
        'quota_max_vms': _ints.get('quota_max_vms', 0),
        'quota_max_cores': _ints.get('quota_max_cores', 0),
        'quota_max_memory_gb': _ints.get('quota_max_memory_gb', 0),
        'quota_max_disk_gb': _ints.get('quota_max_disk_gb', 0),
        'quota_enforcement': data.get('quota_enforcement') or 'block',
        # NS Sep 2026 — 0/0 = no range, which is every tenant that does not ask for one
        'vmid_range_start': _ints.get('vmid_range_start', 0),
        'vmid_range_end': _ints.get('vmid_range_end', 0),
    }
    
    save_tenants(tenants_db)
    
    # new tenant, so the cached copy in rbac is stale either way
    invalidate_tenants_cache()
    log_audit(request.session['user'], 'tenant.created', f"Created tenant: {name} (id={tid})")
    
    return jsonify({'success': True, 'tenant': tenants_db[tid]})

@bp.route('/api/tenants/<tenant_id>', methods=['PUT'])
@require_auth(perms=['admin.tenants'])
def update_tenant(tenant_id):
    """Update tenant"""
    global tenants_db
    denied = refuse_mirror_caller()
    if denied:
        return denied
    
    tenants_db = load_tenants()
    
    if tenant_id not in tenants_db:
        return jsonify({'error': 'Tenant not found'}), 404

    # snapshot before anything below writes into the dict — the range guard further down has to
    # compare against the STORED value, not against what the quota loop just put there
    _before = dict(tenants_db[tenant_id])

    # NS Aug 2026 (Aikido pentest) — mirror get_tenant_quota: a tenant-scoped admin.tenants holder
    # may only edit its OWN tenant, else one tenant rewrites another's name/clusters/quota.
    _global = caller_acts_as_admin()
    if not _global:
        # MK Jan 2027 - the tenant the caller acts in, as the account routes read it
        if tenant_id != _caller_tenant_or_none():
            return jsonify({'error': 'Access denied to this tenant'}), 403

    data = request.json

    # NS Sep 2026 — the VMID range is a boundary the PROVIDER draws between customers, so it sits
    # with `clusters` below rather than with the quotas: only a global admin may move it. A tenant
    # admin who could widen their own slice to 100-999999 would simply erase the separation the
    # range exists for. Checked BEFORE anything is written, so a refusal leaves the in-memory
    # tenants_db untouched rather than half-updated.
    _ints, _ierr = _tenant_ints(data)
    if _ierr:
        return _ierr
    for _rk in ('vmid_range_start', 'vmid_range_end'):
        if _rk in _ints and _ints[_rk] != int(_before.get(_rk, 0) or 0):
            if not _global:
                return jsonify({'error': 'Only a global admin can change a tenant\'s VMID range'}), 403

    if 'name' in data:
        tenants_db[tenant_id]['name'] = data['name']
    if 'clusters' in data:
        # sec (audit): tenant['clusters'] IS the list get_user_clusters reads, so a non-global
        # admin.tenants holder could append arbitrary cluster ids to their own tenant and become
        # a cluster-wide operator there. Only a global admin may change the cluster set.
        # Compare VALUES, not key presence — the tenant edit form posts the whole object every
        # time, so keying on presence 403'd a group_manager renaming a tenant or editing a quota.
        _cur = list(tenants_db[tenant_id].get('clusters') or [])
        _new = list(data['clusters'] or [])
        if sorted(map(str, _cur)) != sorted(map(str, _new)):
            if not _global:
                return jsonify({'error': 'Only a global admin can change a tenant\'s clusters'}), 403
            tenants_db[tenant_id]['clusters'] = _new
    # NS #502 — quota fields
    for _qk, _qv in _ints.items():
        tenants_db[tenant_id][_qk] = _qv
    # NS Sep 2026 — reject an inverted or reserved range rather than storing it: tenant_vmid_range
    # treats anything malformed as "no range", so a silently accepted 5000-100 would look saved in
    # the UI while enforcing nothing. PVE keeps VMIDs below 100 for itself.
    _rs = int(tenants_db[tenant_id].get('vmid_range_start', 0) or 0)
    _re_ = int(tenants_db[tenant_id].get('vmid_range_end', 0) or 0)
    if (_rs or _re_):
        if _rs < 100 or _re_ < 100:
            return jsonify({'error': 'VMID range must start at 100 or above'}), 400
        if _re_ < _rs:
            return jsonify({'error': 'VMID range end must not be below its start'}), 400
    if 'quota_enforcement' in data:
        tenants_db[tenant_id]['quota_enforcement'] = data['quota_enforcement'] or 'block'

    save_tenants(tenants_db)

    # a cluster removed here must stop being reachable now, not after the next restart
    invalidate_tenants_cache()
    log_audit(request.session['user'], 'tenant.updated', f"Updated tenant: {tenant_id}")
    
    return jsonify({'success': True, 'tenant': tenants_db[tenant_id]})

@bp.route('/api/tenants/<tenant_id>/quota', methods=['GET'])
@require_auth(perms=['admin.tenants'])
def get_tenant_quota(tenant_id):
    """#502 — live resource usage vs configured quota for a tenant"""
    try:
        # MK Jun 2026 (sec-review) — admin.tenants can be held by a tenant-scoped
        # custom role, so scope to the caller's own tenant unless a real admin —
        # otherwise one tenant could read another's live usage (BOLA).
        if not caller_acts_as_admin():
            if tenant_id != _caller_tenant_or_none():
                return jsonify({'error': 'Access denied to this tenant'}), 403
        from pegaprox.utils.rbac import check_tenant_quota
        return jsonify(check_tenant_quota(tenant_id, add_cores=0, add_mem_gb=0, add_vms=0, force=True))
    except Exception as e:
        logging.error(f"tenant quota fetch failed: {e}")
        return jsonify({'usage': {}, 'quota': {}, 'enforce': 'block'})

@bp.route('/api/tenants/<tenant_id>', methods=['DELETE'])
@require_auth(perms=['admin.tenants'])
def delete_tenant(tenant_id):
    """Delete tenant"""
    global tenants_db
    denied = refuse_mirror_caller()
    if denied:
        return denied

    # same as create_tenant: a tenant-scoped admin.tenants holder deleted any tenant that had
    # no accounts yet, another one's included (#1060)
    if not caller_acts_as_admin():
        return jsonify({'error': 'Only a global admin can delete tenants'}), 403

    if tenant_id == DEFAULT_TENANT_ID:
        return jsonify({'error': 'Cannot delete default tenant'}), 400
    
    tenants_db = load_tenants()
    
    if tenant_id not in tenants_db:
        return jsonify({'error': 'Tenant not found'}), 404
    
    # check if users still assigned to this tenant
    users = load_users()
    users_in_tenant = [u for u, d in users.items() if d.get('tenant_id') == tenant_id]
    if users_in_tenant:
        return jsonify({'error': f'Tenant has {len(users_in_tenant)} users assigned. Reassign them first.'}), 400
    
    # Delete from database directly
    try:
        db = get_db()
        db.delete_tenant(tenant_id)
    except Exception as e:
        logging.error(f"Error deleting tenant from database: {e}")
        return jsonify({'error': 'Database error'}), 500
    
    # Update cache — this module's copy AND rbac's, which is the one get_user_clusters reads
    if tenant_id in tenants_db:
        del tenants_db[tenant_id]
    invalidate_tenants_cache()

    log_audit(request.session['user'], 'tenant.deleted', f"Deleted tenant: {tenant_id}")
    
    return jsonify({'success': True})


# ============================================
# Permission Management API Routes
# LW: For fine-grained access control
# ============================================

@bp.route('/api/permissions', methods=['GET'])
@require_auth()
def get_all_permissions():
    """Get all available permissions"""
    from pegaprox.models.permissions import PERMISSION_WARNINGS
    result = []
    for perm, desc in PERMISSIONS.items():
        category = perm.split('.')[0]
        result.append({
            'permission': perm,
            'description': desc,
            'category': category,
            # MK Sep 2026 (#818) - '' for almost everything; the grid only renders a
            # warning line when there is one to render.
            'warning': PERMISSION_WARNINGS.get(perm, ''),
        })
    return jsonify(result)

@bp.route('/api/permissions/roles', methods=['GET'])
@require_auth()
def get_role_permissions():
    """Get all roles - builtin + custom"""
    # MK Sep 2026 (audit) — this handed back the whole custom-roles tree to ANY authenticated
    # caller: every tenant's roles, their full permission lists, and the username that created
    # each one. list_all_roles() right below has filtered tenant roles to the caller's own
    # tenant since the multi-tenancy work; this endpoint never learned about tenants at all.
    custom = get_custom_roles()
    _u = build_authz_user(request.session.get('user', ''), request.session)
    if not acts_as_admin(_u):
        _ut = acting_tenant(_u)
        custom = {
            'global': custom.get('global', {}),
            'tenants': {t: r for t, r in (custom.get('tenants', {}) or {}).items() if t == _ut},
        }
    # builtin
    result = {
        'builtin': ROLE_PERMISSIONS,
        'custom': custom
    }
    return jsonify(result)


# ==================== CUSTOM ROLES API ====================
# custom role management

@bp.route('/api/roles', methods=['GET'])
@require_auth()
def list_all_roles():
    """List all available roles (builtin + custom)"""
    custom = get_custom_roles()
    
    # Get user's tenant for filtering
    user = build_authz_user(request.session.get('user', ''), request.session)
    # MK Jan 2027 - the tenant it acts in, not the one stored on the account
    user_tenant = acting_tenant(user)
    is_admin = acts_as_admin(user)
    
    roles = []
    # builtins
    for role_id in BUILTIN_ROLES:
        roles.append({
            'id': role_id,
            'name': role_id.capitalize(),
            'builtin': True,
            'permissions': ROLE_PERMISSIONS.get(role_id, []),
            'scope': 'global'
        })
    
    # global custom
    for role_id, data in custom.get('global', {}).items():
        roles.append({
            'id': role_id,
            'name': data.get('name', role_id),
            'builtin': False,
            'permissions': data.get('permissions', []),
            'scope': 'global',
            'created_by': data.get('created_by')
        })
    
    # tenant-specific - filter by user's tenant unless admin
    for tenant_id, tenant_roles in custom.get('tenants', {}).items():
        # Non-admins can only see roles from their own tenant
        if not is_admin and tenant_id != user_tenant:
            continue
        for role_id, data in tenant_roles.items():
            roles.append({
                'id': role_id,
                'name': data.get('name', role_id),
                'builtin': False,
                'permissions': data.get('permissions', []),
                'scope': 'tenant',
                'tenant_id': tenant_id,
                'created_by': data.get('created_by')
            })
    
    return jsonify(roles)


@bp.route('/api/roles', methods=['POST'])
@require_auth(perms=['admin.roles'])
def create_custom_role():
    """Create a new custom role"""
    denied = refuse_mirror_caller()
    if denied:
        return denied
    data = request.json or {}
    
    role_id = data.get('id', '').lower().strip()
    name = data.get('name', role_id)
    permissions = data.get('permissions', [])
    tenant_id = data.get('tenant_id')  # None = global role
    
    if not role_id:
        return jsonify({'error': 'Role ID required'}), 400

    # cant use builtin names
    if role_id in BUILTIN_ROLES:
        return jsonify({'error': 'Cannot use builtin role name'}), 400
    
    # validate role_id format
    if not role_id.replace('_', '').replace('-', '').isalnum():
        return jsonify({'error': 'Role ID must be alphanumeric'}), 400
    
    # validate perms
    for p in permissions:
        if p not in PERMISSIONS:
            return jsonify({'error': f'Invalid permission: {p}'}), 400
    
    # Tenant validation: non-admins can only create roles for their own tenant
    user = build_authz_user(request.session.get('user', ''), request.session)
    if not acts_as_admin(user):
        # MK Jan 2027 - the tenant it acts in, as the account routes read it
        user_tenant = acting_tenant(user)
        if user_tenant == UNRESOLVED_TENANT:
            return jsonify({'error': 'Your role does not resolve to one tenant'}), 403
        if tenant_id and tenant_id != user_tenant:
            log_audit(request.session['user'], 'role.create_denied',
                     f"Access denied: attempted to create role '{role_id}' in tenant '{tenant_id}' (user tenant: '{user_tenant}')",
                     ip_address=request.remote_addr)
            return jsonify({'error': 'Access denied - cannot create roles in other tenants'}), 403
        # pin to own tenant — a non-admin must not create a global (cross-tenant) role
        tenant_id = user_tenant
        # NS Aug 2026 (audit) — and it must not mint a role granting perms it doesn't hold itself
        if not _caller_can_grant_perms(permissions):
            return jsonify({'error': 'Cannot grant permissions beyond your own'}), 403

    custom = get_custom_roles()
    
    # Ensure tenants dict exists
    if 'tenants' not in custom:
        custom['tenants'] = {}
    if 'global' not in custom:
        custom['global'] = {}
    _clash = _role_id_clash(custom, role_id, tenant_id)
    if _clash:
        return jsonify({'error': _clash}), 400

    if tenant_id:
        # tenant-specific role
        if tenant_id not in custom['tenants']:
            custom['tenants'][tenant_id] = {}
        if role_id in custom['tenants'][tenant_id]:
            return jsonify({'error': 'Role already exists in this tenant'}), 400
        custom['tenants'][tenant_id][role_id] = {
            'name': name,
            'permissions': permissions,
            'created_by': request.session['user'],
            'created': datetime.now().isoformat()
        }
    else:
        # global role
        if role_id in custom['global']:
            return jsonify({'error': 'Global role already exists'}), 400
        custom['global'][role_id] = {
            'name': name,
            'permissions': permissions,
            'created_by': request.session['user'],
            'created': datetime.now().isoformat()
        }
    
    _saved = save_custom_roles(custom)
    # `custom` IS the live cached dict (get_custom_roles hands it back by reference)
    # and the edits above already went into it, so the cache has to go either way -
    # otherwise a refused write leaves a role that was never persisted sitting in
    # memory, granting permissions.
    invalidate_roles_cache()
    if not _saved:
        # save_custom_roles clears the table before rewriting it, so it refuses a
        # snapshot that never loaded. Do not audit this as done or report success.
        return jsonify({'error': 'Could not save the role - check the server logs',
                        'code': 'ROLE_WRITE_FAILED'}), 500
    
    usr = request.session['user']
    scope = f"tenant:{tenant_id}" if tenant_id else "global"
    log_audit(usr, 'role.created', f"Created custom role: {role_id} ({scope})")
    
    return jsonify({'success': True, 'role_id': role_id})


@bp.route('/api/roles/<role_id>', methods=['PUT'])
@require_auth(perms=['admin.roles'])
def update_custom_role(role_id):
    """Update a custom role"""
    denied = refuse_mirror_caller()
    if denied:
        return denied
    if role_id in BUILTIN_ROLES:
        return jsonify({'error': 'Cannot modify builtin roles'}), 400

    data = request.json or {}
    name = data.get('name')
    permissions = data.get('permissions')
    tenant_id = data.get('tenant_id')  # which tenant's role to update

    # Tenant validation: non-admins can only update roles in their own tenant
    user = build_authz_user(request.session.get('user', ''), request.session)
    if not acts_as_admin(user):
        user_tenant = acting_tenant(user)
        # Check if trying to update a role in a different tenant
        if tenant_id and tenant_id != user_tenant:
            log_audit(request.session['user'], 'role.update_denied',
                     f"Access denied: attempted to update role '{role_id}' in tenant '{tenant_id}' (user tenant: '{user_tenant}')",
                     ip_address=request.remote_addr)
            return jsonify({'error': 'Access denied - cannot update roles in other tenants'}), 403
        # pin to own tenant — a non-admin can't reach a global role this way
        tenant_id = user_tenant
        # NS Aug 2026 (audit) — a non-admin must not raise a role's perms above what it holds
        # itself; without this an admin.roles delegate rewrites its own role to admin.* and
        # self-escalates on the next request (require_auth re-resolves perms live).
        if permissions is not None and not _caller_can_grant_perms(permissions):
            return jsonify({'error': 'Cannot grant permissions beyond your own'}), 403

    # validate before touching anything: get_custom_roles hands back the live cached dict, and
    # the name used to be written into it before the permission list was checked — so a request
    # rejected with 400 still renamed the role for the rest of the process's life
    if permissions is not None:
        for p in permissions:
            if p not in PERMISSIONS:
                return jsonify({'error': f'Invalid permission: {p}'}), 400

    custom = get_custom_roles()
    roles = (custom.get('tenants', {}).get(tenant_id, {}) if tenant_id
             else custom.get('global', {}))
    if role_id not in roles:
        return jsonify({'error': 'Role not found'}), 404

    # MK Jan 2027 - a new list re-roles every holder, and the check above weighed only the
    # list it is to get. The role as it stands has to be one the caller could hand out (a
    # directory mapping or an API token holds a role with no account to weigh), and every
    # account holding it one the caller may manage
    if permissions is not None and not _caller_can_grant_perms(roles[role_id].get('permissions')):
        log_audit(request.session['user'], 'role.update_denied',
                  f"Denied rewriting role '{role_id}': it grants permissions beyond the caller's",
                  ip_address=request.remote_addr)
        return jsonify({'error': 'Cannot rewrite a role that grants permissions beyond your own'}), 403
    if permissions is not None and _role_holder_outranks_caller(role_id, tenant_id):
        log_audit(request.session['user'], 'role.update_denied',
                  f"Denied rewriting role '{role_id}': a holder outranks the caller",
                  ip_address=request.remote_addr)
        return jsonify({'error': 'Access denied: the role is held by an account with '
                                 'privileges beyond your own'}), 403

    if name:
        roles[role_id]['name'] = name
    if permissions is not None:
        roles[role_id]['permissions'] = permissions
    roles[role_id]['modified'] = datetime.now().isoformat()
    
    _saved = save_custom_roles(custom)
    invalidate_roles_cache()   # `custom` is the live cache - drop it either way
    if not _saved:
        return jsonify({'error': 'Could not save the role - check the server logs',
                        'code': 'ROLE_WRITE_FAILED'}), 500
    
    log_audit(request.session['user'], 'role.updated', f"Updated role: {role_id}")
    return jsonify({'success': True})


@bp.route('/api/roles/<role_id>', methods=['DELETE'])
@require_auth(perms=['admin.roles'])
def delete_custom_role(role_id):
    """Delete a custom role"""
    denied = refuse_mirror_caller()
    if denied:
        return denied
    if role_id in BUILTIN_ROLES:
        return jsonify({'error': 'Cannot delete builtin roles'}), 400
    
    tenant_id = request.args.get('tenant_id')
    
    # Tenant validation: non-admins can only delete roles in their own tenant
    user = build_authz_user(request.session.get('user', ''), request.session)
    if not acts_as_admin(user):
        user_tenant = acting_tenant(user)
        # Check if trying to delete a role in a different tenant
        if tenant_id and tenant_id != user_tenant:
            log_audit(request.session['user'], 'role.delete_denied',
                     f"Access denied: attempted to delete role '{role_id}' in tenant '{tenant_id}' (user tenant: '{user_tenant}')",
                     ip_address=request.remote_addr)
            return jsonify({'error': 'Access denied - cannot delete roles in other tenants'}), 403
        # pin to own tenant — a non-admin can't delete a global role this way
        tenant_id = user_tenant

    custom = get_custom_roles()
    # look it up before touching anything: get_custom_roles hands back the live cached dict,
    # so deleting first and deciding afterwards drops the role out of the running process even
    # on a path that returns an error and never saves
    if tenant_id:
        found = role_id in custom.get('tenants', {}).get(tenant_id, {})
    else:
        found = role_id in custom.get('global', {})

    if not found:
        return jsonify({'error': 'Role not found'}), 404

    # MK Jan 2027 - the ceiling of update_custom_role: a DELETE and a POST of the same id
    # rewrite the role just the same, in two requests
    _role = ((custom['tenants'][tenant_id] if tenant_id else custom['global']).get(role_id)) or {}
    if not _caller_can_grant_perms(_role.get('permissions')):
        log_audit(request.session['user'], 'role.delete_denied',
                  f"Denied deleting role '{role_id}': it grants permissions beyond the caller's",
                  ip_address=request.remote_addr)
        return jsonify({'error': 'Cannot delete a role that grants permissions beyond your own'}), 403

    # sec (audit): deleting a role does not revoke it from the accounts holding it, and
    # get_role_permissions_for_user falls back to the ROLE_VIEWER defaults for a name it can no
    # longer resolve. So removing a deliberately narrow role WIDENED its holders — a role
    # granting vm.view left them with 31 permissions including the whole node, cluster and PBS
    # read surface. An admin deleting a role means "revoke this", never "promote them".
    # MK Sep 2026 (audit) — ask who holds THIS role, not who holds a role by this name.
    # The bare string was matched across every account, so deleting tenant A's 'ops' listed
    # the holders of tenant B's unrelated 'ops' — other tenants' usernames handed to the
    # caller, and a 409 blocking the delete over accounts they cannot see.
    def _holds(rec):
        rec = rec or {}
        _tp = rec.get('tenant_permissions', {}) or {}
        if tenant_id:
            # A tenant role lives in one namespace, so there are exactly two ways to hold
            # it: sit in that tenant, or carry an explicit override FOR that tenant from
            # anywhere else. The override is the one that is easy to miss — the account's
            # own tenant_id says nothing about it.
            if (_tp.get(tenant_id) or {}).get('role') == role_id:
                return True
            # MK Jan 2027 - or in the default tenant, holding it by its name (rbac
            # _tenant_defining_role), as a directory mapping leaves an account
            from pegaprox.utils.rbac import _tenant_defining_role
            _home = rec.get('tenant_id', DEFAULT_TENANT_ID)
            return rec.get('role') == role_id and (
                _home == tenant_id or _tenant_defining_role(role_id, _home) == tenant_id)
        # a global role resolves for anyone, by role or by any override
        return (rec.get('role') == role_id
                or any((_ov or {}).get('role') == role_id for _ov in _tp.values()))

    _holders = sorted(u for u, rec in (load_users() or {}).items() if _holds(rec))
    if _holders:
        return jsonify({
            'error': 'Role still assigned',
            'detail': f"{len(_holders)} account(s) still hold '{role_id}' — reassign them "
                      f"before deleting, or they would silently fall back to viewer access.",
            'users': _holders[:20],
        }), 409

    if tenant_id:
        del custom['tenants'][tenant_id][role_id]
    else:
        del custom['global'][role_id]

    _saved = save_custom_roles(custom)
    invalidate_roles_cache()   # `custom` is the live cache - drop it either way
    if not _saved:
        return jsonify({'error': 'Could not save the role - check the server logs',
                        'code': 'ROLE_WRITE_FAILED'}), 500
    log_audit(request.session['user'], 'role.deleted', f"Deleted role: {role_id}")
    return jsonify({'success': True})


# ==================== ROLE TEMPLATES API ====================
# predefined role configs for easy setup

@bp.route('/api/roles/templates', methods=['GET'])
@require_auth()
def get_role_templates():
    """Get available role templates"""
    templates = []
    for tid, tpl in ROLE_TEMPLATES.items():
        templates.append({
            'id': tid,
            'name': tpl['name'],
            'description': tpl.get('description', ''),
            'permissions': tpl['permissions'],
            'permission_count': len(tpl['permissions'])
        })
    return jsonify(templates)


@bp.route('/api/roles/templates/<template_id>/apply', methods=['POST'])
@require_auth(perms=['admin.roles'])
def apply_role_template(template_id):
    """Create a new role from a template"""
    denied = refuse_mirror_caller()
    if denied:
        return denied
    if template_id not in ROLE_TEMPLATES:
        return jsonify({'error': 'Template not found'}), 404
    
    data = request.json or {}
    role_id = data.get('role_id', template_id)
    role_name = data.get('name', ROLE_TEMPLATES[template_id]['name'])
    tenant_id = data.get('tenant_id')  # None = global
    
    # validate role_id
    if role_id in BUILTIN_ROLES:
        return jsonify({'error': 'Cannot use builtin role name'}), 400

    # NS Aug 2026 (audit) — mirror create_custom_role's boundary: a non-admin admin.roles delegate
    # must not inject a role into another tenant, create a global role, or mint a role granting
    # perms it doesn't hold (templates carry admin.* perms). create_custom_role guards this; the
    # template path did not.
    # sec (audit): read the role the way the create sibling does. request.session['role'] is the
    # value cached when the session was minted, so a demoted admin kept the old answer here until
    # they logged out — build_authz_user resolves it live and applies a token's floor.
    _caller = build_authz_user(request.session.get('user', ''), request.session)
    if not acts_as_admin(_caller):
        _caller_tenant = _caller_tenant_or_none()
        if _caller_tenant == UNRESOLVED_TENANT:
            return jsonify({'error': 'Your role does not resolve to one tenant'}), 403
        if tenant_id and tenant_id != _caller_tenant:
            return jsonify({'error': 'Access denied - cannot create roles in other tenants'}), 403
        tenant_id = _caller_tenant  # pin; no global roles for a non-admin
        if not _caller_can_grant_perms(ROLE_TEMPLATES[template_id]['permissions']):
            return jsonify({'error': 'Cannot grant permissions beyond your own'}), 403

    custom = get_custom_roles()
    _clash = _role_id_clash(custom, role_id, tenant_id)
    if _clash:
        return jsonify({'error': _clash}), 400

    template = ROLE_TEMPLATES[template_id]
    role_data = {
        'name': role_name,
        'permissions': template['permissions'].copy(),
        'created_by': request.session['user'],
        'created': datetime.now().isoformat(),
        'from_template': template_id
    }
    
    if tenant_id:
        if 'tenants' not in custom:
            custom['tenants'] = {}
        if tenant_id not in custom['tenants']:
            custom['tenants'][tenant_id] = {}
        if role_id in custom['tenants'][tenant_id]:
            return jsonify({'error': 'Role already exists'}), 400
        custom['tenants'][tenant_id][role_id] = role_data
    else:
        if 'global' not in custom:
            custom['global'] = {}
        if role_id in custom['global']:
            return jsonify({'error': 'Role already exists'}), 400
        custom['global'][role_id] = role_data
    
    _saved = save_custom_roles(custom)
    invalidate_roles_cache()   # `custom` is the live cache - drop it either way
    if not _saved:
        return jsonify({'error': 'Could not save the role - check the server logs',
                        'code': 'ROLE_WRITE_FAILED'}), 500
    
    usr = request.session['user']
    scope = f"tenant:{tenant_id}" if tenant_id else "global"
    log_audit(usr, 'role.created_from_template', f"Created {role_id} from template {template_id} ({scope})")
    
    return jsonify({'success': True, 'role_id': role_id})


# ==================== VM ACCESS CONTROL API ====================
# per-VM permissions

@bp.route('/api/clusters/<cluster_id>/vm-acls', methods=['GET'])
@require_auth(perms=['admin.users'])
def get_cluster_vm_acls(cluster_id):
    """Get VM ACLs for a cluster: one row per VM with the users and the directory groups
    (LDAP / OIDC, `groups`) it grants the VM to, and what it grants."""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    acls = get_vm_acls()
    cluster_acls = acls.get(cluster_id, {})
    
    # enrich with VM names if possible
    result = []
    for vmid, acl in cluster_acls.items():
        result.append({
            'vmid': int(vmid),
            'users': acl.get('users', []),
            'groups': acl.get('groups', []),
            'permissions': acl.get('permissions', []),
            'inherit_role': acl.get('inherit_role', True)
        })

    # MK Sep 2026 (audit) — set_vm_acl got the per-VM gate; the reads beside it did not, and
    # this one returns the cluster's whole access map: which accounts reach which VM. An
    # ACL-scoped caller arrives here through the #248 fallback in check_cluster_access, so
    # cluster reach proves nothing. A plain cluster-wide operator still sees every row.
    from pegaprox.api.helpers import caller_is_scoped, scope_vm_rows
    _caller = build_authz_user(request.session.get('user', ''), request.session)
    if caller_is_scoped(_caller, cluster_id):
        result = scope_vm_rows(cluster_id, result)

    return jsonify(result)


@bp.route('/api/clusters/<cluster_id>/vm-acls/<int:vmid>', methods=['GET'])
@require_auth(perms=['admin.users'])
def get_vm_acl(cluster_id, vmid):
    """Get ACL for a specific VM: its users, its directory groups (`groups`), what it grants"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # same gap as the list route above, one object at a time
    from pegaprox.api.helpers import caller_is_scoped
    _caller = build_authz_user(request.session.get('user', ''), request.session)
    if caller_is_scoped(_caller, cluster_id) and not user_can_access_vm(
            _caller, cluster_id, vmid, 'vm.view'):
        return jsonify({'error': 'Access denied to this VM'}), 403

    acls = get_vm_acls()
    cluster_acls = acls.get(cluster_id, {})
    vm_acl = cluster_acls.get(str(vmid), {})
    
    return jsonify({
        'vmid': vmid,
        'users': vm_acl.get('users', []),
        'groups': vm_acl.get('groups', []),
        'permissions': vm_acl.get('permissions', []),
        'inherit_role': vm_acl.get('inherit_role', True),
        'exists': bool(vm_acl)
    })


@bp.route('/api/clusters/<cluster_id>/vm-acls/<int:vmid>', methods=['PUT'])
@require_auth(perms=['admin.users'])
def set_vm_acl(cluster_id, vmid):
    """Set ACL for a specific VM.

    Body: users (account names, '*' for everyone), groups (directory group names from LDAP
    or OIDC: every member gets the VM with what the row grants, matched against the groups
    of their last sign-in, a bare name matching the group's DN or path as well), inherit_role
    and permissions. Without a `groups` key the row keeps the groups it has.

    inherit_role true hands out a fixed set, whatever the account's role: vm.view, vm.start,
    vm.stop, vm.restart, vm.console, vm.snapshot, vm.migrate, vm.clone, vm.config and
    vm.backup. false hands out `permissions` and nothing else. Left out, it is true only when
    no permissions are sent: a row sent with permissions of its own is those permissions.

    A group, and a change to a row that names one, needs a global admin: a group carries no
    tenant. The same holds for a row that names an account of another tenant or '*'.

    The row is written only while it is the one these checks read: 409 with code ACL_CHANGED,
    and nothing written, when another write changed it meanwhile. `expected`, the row as the
    caller read it (null for none), makes it the one the caller saw as well."""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    data = request.json or {}
    users = data.get('users', [])
    permissions = data.get('permissions', [])
    # MK Dec 2026 - permissions sent without inherit_role are the row's permissions. The
    # default true handed out the fixed full-access set instead, the list sent went unused,
    # and a row meant for vm.view let its accounts reconfigure and migrate the VM
    inherit_role = data.get('inherit_role', not permissions)

    # NS Oct 2026 (#1085) - one reading of each field for the ceiling below and the row the
    # DB stores. inherit_role=[] was weighed as false here and stored as true, a string of
    # users matched any name inside it (acl_grants_user asks `in`).
    if not isinstance(inherit_role, bool):
        return jsonify({'error': 'inherit_role must be true or false'}), 400
    for _name, _val in (('users', users), ('permissions', permissions)):
        if not isinstance(_val, list) or not all(isinstance(x, str) for x in _val):
            return jsonify({'error': f'{_name} must be a list of names'}), 400

    # validate permissions
    for p in permissions:
        if p not in PERMISSIONS:
            return jsonify({'error': f'Invalid permission: {p}'}), 400
    _seen = data.get('expected')
    if _seen is not None and not isinstance(_seen, dict):
        return jsonify({'error': 'expected must be the row as it was read, or null'}), 400

    # MK Dec 2026 - the row as it stands: a change to it revokes what it grants now,
    # which is weighed below as the grant is. Read from the database, and the write further
    # down goes through only while the row still stands so (#635)
    try:
        _stored = get_db().get_vm_acl(cluster_id, vmid)
    except Exception as e:
        logging.error(f"[VM-ACL] the row of {cluster_id}/{vmid} did not read: {e}")
        return jsonify({'error': 'The VM ACLs could not be read - try again',
                        'code': 'ACL_READ_FAILED'}), 503
    _existing = _stored or {}
    _had_groups = list(_existing.get('groups') or [])
    if 'groups' in data:
        groups, _gerr = _acl_group_names(data.get('groups'))
        if _gerr:
            return jsonify({'error': _gerr}), 400
    else:
        groups = list(_had_groups)

    # sec (Sep 2026): weigh what the row ACTUALLY hands out. inherit_role is the default
    # and grants a fixed ten-permission set (vm.config and vm.migrate among them) while
    # `permissions` goes unused - so the ceiling check was reading the wrong list, and a
    # delegate holding only vm.view could grant full VM control by leaving the default on.
    # MK Jan 2027 - which fixed set depends on the key: the row of an ESXi guest is read by
    # vmware_vm_access, where inheriting grants ACL_INHERITED_VMWARE_PERMISSIONS. It was
    # weighed by the ten vm.* names here, so a delegate holding none of the ESXi permissions
    # wrote itself the migrate of an ESXi guest (what /api/xhm/migrate asks before it copies
    # the disks)
    from pegaprox.utils.rbac import ACL_INHERITED_VM_PERMISSIONS, ACL_INHERITED_VMWARE_PERMISSIONS
    _vmware_id = cluster_id[len('vmware:'):] if cluster_id.startswith('vmware:') else None
    _inherited = ACL_INHERITED_VM_PERMISSIONS if _vmware_id is None else ACL_INHERITED_VMWARE_PERMISSIONS
    _effective = list(_inherited) if inherit_role else list(permissions)
    # MK Dec 2026 - the members the row has now count as well: replacing the row takes the
    # VM from them, the way the delete route already weighs them (#635)
    _had_users = list(_existing.get('users') or [])
    _err = _authz_object_write(cluster_id,
                               subjects=list(dict.fromkeys(list(users) + _had_users)),
                               groups=list(dict.fromkeys(groups + _had_groups)),
                               permissions=_effective)
    if _err:
        return _err
    # and the caller must actually control the VM they are writing a rule for
    from pegaprox.utils.auth import build_authz_user as _bau
    from pegaprox.utils.rbac import user_can_access_vm as _ucav
    _caller = _bau(request.session.get('user', ''), request.session)
    if _vmware_id is None:
        _controls = _ucav(_caller, cluster_id, vmid, 'vm.config')
    else:
        # vm.config is a Proxmox VE permission: an ESXi guest is controlled through its own gate
        from pegaprox.utils.rbac import user_can_access_vmware_vm
        _controls = user_can_access_vmware_vm(_caller, _vmware_id, str(vmid), 'vmware.vm.manage')
    if not _controls:
        return jsonify({'error': 'Access denied to this VM'}), 403
    # MK Dec 2026 - and the row the caller's editor showed, when it says which: weighed only
    # against the row as it stood here, an editor opened before another admin took a group
    # off wrote that group back with an unrelated change (#635)
    if 'expected' in data and not _acl_row_is(_seen, _stored):
        invalidate_vm_acls_cache()
        return jsonify({'error': 'The permissions of this VM changed meanwhile - reload them and '
                                 'try again', 'code': 'ACL_CHANGED'}), 409

    # MK Dec 2026 - this row and no other, and only while it is the one weighed above. The
    # whole cached table was written back here, so a row another admin had just changed came
    # back as it was (#635)
    try:
        get_db().save_vm_acl_if(cluster_id, str(vmid), _stored, {
            'users': users,
            'groups': groups,
            'permissions': permissions,
            'inherit_role': inherit_role,
        })
    except VmAclChanged:
        invalidate_vm_acls_cache()
        return jsonify({'error': 'The permissions of this VM changed meanwhile - reload them and '
                                 'try again', 'code': 'ACL_CHANGED'}), 409
    except Exception as e:
        logging.error(f"Failed to save the VM ACL of {cluster_id}/{vmid}: {e}")
        invalidate_vm_acls_cache()
        return jsonify({'error': 'Could not save the VM ACL - check the server logs',
                        'code': 'ACL_WRITE_FAILED'}), 500
    invalidate_vm_acls_cache()
    
    cluster_name = cluster_managers[cluster_id].config.name if cluster_id in cluster_managers else cluster_id
    _gnote = f", groups: {', '.join(groups)}" if groups else ''
    # what the row hands out: the count of a list that inherit_role leaves unused said nothing
    _grant = 'full VM access (the fixed set)' if inherit_role else f"{len(permissions)} perms"
    log_audit(request.session['user'], 'vm.acl_updated', 
              f"VM {vmid} ACL updated: {len(users)} users, {len(groups)} groups, "
              f"{_grant}{_gnote}",
              cluster=cluster_name)
    
    return jsonify({'success': True})


@bp.route('/api/clusters/<cluster_id>/vm-acls/<int:vmid>', methods=['DELETE'])
@require_auth(perms=['admin.users'])
def delete_vm_acl(cluster_id, vmid):
    """Remove VM-specific ACL (use default permissions). The audit line names the accounts and
    groups the row granted the VM to. A row naming a group needs a global admin. 409 with code
    ACL_CHANGED, and nothing removed, when the row changed after it was checked."""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # sec (Sep 2026): same gap as the pool-permission delete - the row's own members were
    # never weighed, so a tenant-scoped admin could drop an ACL granting access to another
    # tenant's user. Read the row first and hand its members to the gate.
    try:
        _stored = get_db().get_vm_acl(cluster_id, vmid)
    except Exception as e:
        logging.error(f"[VM-ACL] the row of {cluster_id}/{vmid} did not read: {e}")
        return jsonify({'error': 'The VM ACLs could not be read - try again',
                        'code': 'ACL_READ_FAILED'}), 503
    _existing = _stored or {}
    # and its groups: dropping a group's row revokes across every tenant its members are in
    _err = _authz_object_write(cluster_id, subjects=list(_existing.get('users') or []),
                               groups=list(_existing.get('groups') or []))
    if _err:
        return _err
    
    # NS: Fixed - was only deleting from dict, not from DB!
    # Now we delete directly from DB
    try:
        db = get_db()
        # MK Dec 2026 - only while the row is the one weighed above: a group put on it
        # meanwhile is no tenant admin's to take away (#635)
        try:
            deleted = db.delete_vm_acl_if(cluster_id, vmid, _stored)
        except VmAclChanged:
            invalidate_vm_acls_cache()
            return jsonify({'error': 'The permissions of this VM changed meanwhile - reload them '
                                     'and try again', 'code': 'ACL_CHANGED'}), 409
        
        if deleted:
            invalidate_vm_acls_cache()
            cluster_name = cluster_managers[cluster_id].config.name if cluster_id in cluster_managers else cluster_id
            # MK Dec 2026 - whom the removal took the VM from, as the update line says it (#635)
            log_audit(request.session['user'], 'vm.acl_deleted',
                      f"VM {vmid} ACL removed{_acl_audit_names(_existing)}", cluster=cluster_name)
        
        return jsonify({'success': True, 'deleted': deleted})
    except Exception as e:
        logging.error(f"Failed to delete VM ACL: {e}")
        return jsonify({'error': safe_error(e, 'User operation failed')}), 500


# ==================== RESOURCE POOLS - MK Jan 2026 ====================

# Available pool permissions
POOL_PERMISSIONS = [
    'pool.view',        # View pool and members
    'vm.start',         # Start VMs in pool
    'vm.stop',          # Stop VMs in pool
    'vm.restart',       # Reboot or reset VMs in pool
    'vm.console',       # Access VM console
    'vm.config',        # Modify VM config
    'vm.snapshot',      # Create/delete snapshots
    'vm.backup',        # Create/restore backups
    'vm.migrate',       # Migrate VMs
    'vm.clone',         # Clone VMs
    'vm.delete',        # Delete VMs
    'pool.admin',       # Full admin access to pool
]


def _pool_permissions_of(cluster_id):
    """What a pool grant of this cluster may carry: POOL_PERMISSIONS, and on an Incus cluster
    (where a project is the pool) vm.create besides, the making of guests in that project
    (core/incus_projects.py). MK Dec 2026 - phase 3b"""
    from pegaprox.api.helpers import is_incus
    if is_incus(cluster_managers.get(cluster_id)):
        from pegaprox.core.incus_projects import POOL_PERMISSIONS_EXTRA
        return POOL_PERMISSIONS + [p for p in POOL_PERMISSIONS_EXTRA if p not in POOL_PERMISSIONS]
    return POOL_PERMISSIONS


def _incus_project_refusal(mgr, pool_id):
    """None when `pool_id` is a project the Incus cluster's certificate sees, else the
    response: 503 while the projects were not read, 404 for one there is not."""
    from pegaprox.api.helpers import unread_failure
    from pegaprox.core.incus_client import valid_project
    if not valid_project(pool_id):
        return jsonify({'error': 'Invalid project', 'code': 'INCUS_BAD_REQUEST'}), 400
    pools = mgr.get_pools()
    bad = unread_failure(pools, 'the projects of this cluster')
    if bad:
        return bad
    if pool_id not in {p.get('poolid') for p in pools if isinstance(p, dict)}:
        return jsonify({'error': f'This cluster has no project {pool_id}', 'code': 'INCUS_NO_PROJECT'}), 404
    return None


def _incus_grant_claim(mgr, cluster_id, pool_id):
    """MK Dec 2026 - phase 4b: a grant on a project holds the project's claim while it is
    stored, the one a create, rename or delete of the project holds from its check of the
    grants to its outcome (core/incus_projects.py), and goes only on a project Incus has
    now (the list of the last pass may still have one a delete took). (None, True) with the
    claim held, or (the response, False)."""
    from pegaprox.core import incus_storage
    from pegaprox.core.incus_projects import PROJECT_CLAIM
    if not incus_storage.claim(cluster_id, PROJECT_CLAIM, pool_id):
        return (jsonify({'error': f'Project {pool_id} is being made, renamed or deleted, or the outcome of such a '
                                  f'write is not known yet: grant it once that is done',
                         'code': 'INCUS_PROJECT_BUSY'}), 409), False
    there = None
    granted = False
    try:
        # a rename started before a stop of PegaProx left no claim (a restricted certificate
        # renames none). Asked before the project: one that ends after this read has moved
        # it before the read below.
        moving = False if mgr.restricted else mgr.project_renaming()
        there = mgr.project_exists(pool_id) if moving is False else 'moving' if moving else None
        granted = there is True
    finally:
        # any way out but a grant, an exception too, lets go
        if not granted:
            incus_storage.release(cluster_id, PROJECT_CLAIM, pool_id)
    if there is True:
        return None, True
    if there == 'moving':
        return (jsonify({'error': 'Incus is renaming a project of this cluster: grant it once that is done',
                         'code': 'INCUS_PROJECT_BUSY'}), 409), False
    if there is None:
        return (jsonify({'error': f'Whether project {pool_id} is there, and whether a project of this cluster is '
                                  f'being renamed, could not be read from Incus: nothing was granted',
                         'code': 'INCUS_UNREAD'}), 503), False
    return (jsonify({'error': f'This cluster has no project {pool_id}', 'code': 'INCUS_NO_PROJECT'}), 404), False


def _incus_pool_details(mgr, pool_id):
    """The Incus arm of get_pool_details: the guests of a project, 503 while they cannot
    be told (no answer is no empty pool), 404 for no project of that name."""
    from pegaprox.core.incus_projects import ProjectUnread
    try:
        got = mgr.get_pool_members(pool_id)
    except ProjectUnread as e:
        return jsonify({'error': f'The guests of project {_sl(pool_id)[:64]} cannot be told now: {e}',
                        'code': 'INCUS_UNREAD'}), 503
    if not got:
        return jsonify({'error': 'Pool not found'}), 404
    return jsonify(got)


def _pool_visibility(cluster_id):
    """sec (private disclosure Sep 2026 — audit H3): pool list/detail were gated only by
    check_cluster_access (cluster reach), whose #555 pool fallback admits a pool-scoped user to the
    whole cluster — so they enumerated every pool's members, and /pools/<id> was a straight IDOR
    (pool-A user read pool-B). Gate at the POOL level: an admin or a plain cluster-wide operator sees
    all pools; a pool-/ACL-scoped caller sees only pools they hold a grant on. A pool grant authorizes
    viewing that pool's membership, so no per-member scoping is needed once the pool gate passes.

    Returns (confined, granted_pools): confined=True means restrict to granted_pools."""
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import _pool_perms_for
    user = build_authz_user(request.session.get('user', ''), request.session)
    if acts_as_admin(user):
        return False, set()
    _pp = _pool_perms_for(cluster_id, user.get('username', ''), user.get('groups', []))
    granted = {pid for pid, perms in (_pp or {}).items() if perms}
    # shared predicate — also catches the VM-ACL-scoped (Client Portal) caller the old inline
    # check missed; a plain cluster-wide operator on an owned cluster still keeps every pool.
    from pegaprox.api.helpers import caller_is_scoped
    return caller_is_scoped(user, cluster_id), granted


@bp.route('/api/clusters/<cluster_id>/pools', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_cluster_pools(cluster_id):
    """Get all resource pools from Proxmox

    Each pool with its members. ?members=0: poolid and comment only, without the request per
    pool the members take (the pool picker of the create dialog). A pool- or ACL-scoped caller
    sees the pools they hold a grant on either way."""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    mgr = cluster_managers[cluster_id]
    pools = mgr.get_pools()
    # MK Dec 2026 - Incus phase 3b: the projects are the pools; a list not read is no "no pools"
    from pegaprox.api.helpers import is_incus, unread_failure
    _incus = is_incus(mgr)
    if _incus:
        _bad = unread_failure(pools, 'the projects of this cluster')
        if _bad:
            return _bad

    _confined, _granted = _pool_visibility(cluster_id)
    if _confined:
        pools = [p for p in pools if p.get('poolid') in _granted]

    # MK Dec 2026 - a picker needs the names; one PVE request per pool for the members was
    # 200 of them on a cluster with 200 pools, each time the create dialog opened
    names_only = request.args.get('members') == '0'
    if names_only:
        pools = [{'poolid': p.get('poolid'), 'comment': p.get('comment') or ''}
                 for p in pools if isinstance(p, dict)]
    # Add pool member details
    for pool in ([] if names_only else pools):
        try:
            details = mgr.get_pool_members(pool['poolid'])
            members = details.get('members', [])
            pool['members'] = members  # Include full members list for UI
            pool['member_count'] = len(members)
            pool['vms'] = len([m for m in members if m.get('type') in ('qemu', 'lxc')])
            pool['storage'] = len([m for m in members if m.get('type') == 'storage'])
            if _incus and details.get('refused'):
                pool['refused'] = True      # Incus refuses the certificate this project's list
        except:
            pool['members'] = []
            pool['member_count'] = 0
            pool['vms'] = 0
            pool['storage'] = 0
            if _incus:
                # its guests cannot be told now: no empty project
                pool['members_unread'] = True
    
    # NS: Prevent caching to ensure fresh data after pool modifications
    response = jsonify(pools)
    response.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '0'
    return response


@bp.route('/api/clusters/<cluster_id>/pools/<pool_id>', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_pool_details(cluster_id, pool_id):
    """Get pool details including members"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    # sec (private disclosure Sep 2026 — audit H3): this was an IDOR — a pool-scoped caller could read
    # ANY pool's members by naming its id. Confine to pools the caller holds a grant on.
    _confined, _granted = _pool_visibility(cluster_id)
    if _confined and pool_id not in _granted:
        return jsonify({'error': 'Access denied to this pool'}), 403

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    mgr = cluster_managers[cluster_id]
    from pegaprox.api.helpers import is_incus
    if is_incus(mgr):
        return _incus_pool_details(mgr, pool_id)
    pool_data = mgr.get_pool_members(pool_id)
    
    if not pool_data:
        return jsonify({'error': 'Pool not found'}), 404
    
    return jsonify(pool_data)


@bp.route('/api/clusters/<cluster_id>/pools/<pool_id>/permissions', methods=['GET'])
@require_auth(perms=['admin.users'])
def get_pool_permissions_api(cluster_id, pool_id):
    """Get permissions for a pool"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # MK Sep 2026 (audit) — the H3 disclosure gave get_pool_details() the pool-level gate
    # because check_cluster_access's #555 fallback admits a pool-scoped caller to the whole
    # cluster. This route sits directly beside it, answers for the same object, and was left
    # on cluster reach alone: pool-A's admin could read who holds what on pool B.
    _confined, _granted = _pool_visibility(cluster_id)
    if _confined and pool_id not in _granted:
        return jsonify({'error': 'Access denied to this pool'}), 403

    db = get_db()
    perms = db.get_pool_permissions(cluster_id, pool_id)
    
    return jsonify({
        'pool_id': pool_id,
        'permissions': perms,
        'available_permissions': _pool_permissions_of(cluster_id)
    })


@bp.route('/api/clusters/<cluster_id>/pools/<pool_id>/permissions', methods=['POST'])
@require_auth(perms=['admin.users'])
def add_pool_permission_api(cluster_id, pool_id):
    """Add or update pool permission"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    data = request.json or {}
    subject_type = data.get('subject_type')  # 'user' or 'group'
    subject_id = data.get('subject_id')      # username or group name
    permissions = data.get('permissions', [])
    
    if not subject_type or not subject_id:
        return jsonify({'error': 'subject_type and subject_id required'}), 400
    
    if subject_type not in ('user', 'group'):
        return jsonify({'error': 'subject_type must be "user" or "group"'}), 400
    
    # Validate permissions
    invalid_perms = [p for p in permissions if p not in _pool_permissions_of(cluster_id)]
    if invalid_perms:
        return jsonify({'error': f'Invalid permissions: {invalid_perms}'}), 400

    # sec (audit): pool_id and subject_id are attacker-chosen and POOL_PERMISSIONS includes
    # pool.admin, which short-circuits the per-VM gate for every VM in the pool — this is the
    # strongest grant primitive in the product and it had no object gate. _pool_visibility (the
    # H3 fix, ~100 lines up) gates pool READS; apply the same confinement to the write.
    # sec (Sep 2026): `permissions=[]` meant the ceiling check ran over nothing, so a
    # delegate could hand out pool permissions they do not hold - pool.admin included,
    # which short-circuits the per-VM gate for every VM in the pool.
    _err = _authz_object_write(cluster_id,
                               subjects=[subject_id] if subject_type == 'user' else [],
                               groups=[subject_id] if subject_type == 'group' else [],
                               permissions=permissions)
    if _err:
        return _err
    _confined, _granted = _pool_visibility(cluster_id)
    if _confined and pool_id not in _granted:
        return jsonify({'error': 'Access denied to this pool'}), 403
    # MK Dec 2026 - Incus phase 3b: a grant on a project the cluster has (D10)
    from pegaprox.api.helpers import is_incus
    _claimed = False
    if is_incus(cluster_managers.get(cluster_id)):
        _bad = _incus_project_refusal(cluster_managers[cluster_id], pool_id)
        if _bad:
            return _bad
        _bad, _claimed = _incus_grant_claim(cluster_managers[cluster_id], cluster_id, pool_id)
        if _bad:
            return _bad

    try:
        # inside the try: a database that does not open lets go of the claim too
        success = get_db().save_pool_permission(cluster_id, pool_id, subject_type, subject_id, permissions)
    finally:
        if _claimed:
            from pegaprox.core import incus_storage
            from pegaprox.core.incus_projects import PROJECT_CLAIM
            incus_storage.release(cluster_id, PROJECT_CLAIM, pool_id)

    if success:
        cluster_name = cluster_managers[cluster_id].config.name if cluster_id in cluster_managers else cluster_id
        log_audit(request.session['user'], 'pool.permission_updated', 
                  f"Pool {pool_id}: {subject_type} '{subject_id}' permissions set to {permissions}", 
                  cluster=cluster_name)
        return jsonify({'success': True})
    else:
        return jsonify({'error': 'Failed to save permission'}), 500


@bp.route('/api/clusters/<cluster_id>/pools/<pool_id>/permissions/<subject_type>/<subject_id>', methods=['DELETE'])
@require_auth(perms=['admin.users'])
def delete_pool_permission_api(cluster_id, pool_id, subject_type, subject_id):
    """Delete pool permission"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # sec (Sep 2026): the subject was not passed, so a tenant-scoped admin could revoke
    # a grant belonging to another tenant's principal. Revoking is not granting, but it
    # is still reaching across the boundary - and it is how you lock a rival out.
    _err = _authz_object_write(cluster_id,
                               subjects=[subject_id] if subject_type == 'user' else [],
                               groups=[subject_id] if subject_type == 'group' else [])
    if _err:
        return _err
    _confined, _granted = _pool_visibility(cluster_id)
    if _confined and pool_id not in _granted:
        return jsonify({'error': 'Access denied to this pool'}), 403

    db = get_db()
    deleted = db.delete_pool_permission(cluster_id, pool_id, subject_type, subject_id)
    
    if deleted:
        cluster_name = cluster_managers[cluster_id].config.name if cluster_id in cluster_managers else cluster_id
        log_audit(request.session['user'], 'pool.permission_deleted', 
                  f"Pool {pool_id}: {subject_type} '{subject_id}' permission removed", 
                  cluster=cluster_name)
    
    return jsonify({'success': True, 'deleted': deleted})


@bp.route('/api/clusters/<cluster_id>/pool-permissions', methods=['GET'])
@require_auth(perms=['admin.users'])
def get_all_pool_permissions_api(cluster_id):
    """Get all pool permissions for a cluster"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # MK Nov 2026 - the per-pool route above answers a pool- or ACL-scoped caller for its
    # own pools only. This one handed the same caller every pool's grants at once
    _confined, _granted = _pool_visibility(cluster_id)
    
    db = get_db()
    perms = db.get_pool_permissions(cluster_id)
    
    # Group by pool
    by_pool = {}
    for p in perms:
        pool_id = p['pool_id']
        if _confined and pool_id not in _granted:
            continue
        if pool_id not in by_pool:
            by_pool[pool_id] = []
        by_pool[pool_id].append(p)
    
    return jsonify({
        'permissions': by_pool,
        'available_permissions': _pool_permissions_of(cluster_id)
    })


@bp.route('/api/clusters/<cluster_id>/pools/refresh-cache', methods=['POST'])
@require_auth(perms=['admin.users'])
def refresh_pool_cache_api(cluster_id):
    """Manually refresh the pool membership cache for a cluster
    
    MK: Useful when pools have been modified in Proxmox
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _perr = _authz_object_write(cluster_id)
    if _perr:
        return _perr
    # MK Dec 2026 - Incus phase 3b: projects that were not read are no pools without guests
    from pegaprox.api.helpers import is_incus, unread_failure
    if is_incus(cluster_managers.get(cluster_id)):
        _bad = unread_failure(cluster_managers[cluster_id].get_pools(), 'the projects of this cluster')
        if _bad:
            return _bad
    
    # Invalidate and refresh
    invalidate_pool_cache(cluster_id)
    membership = get_pool_membership_cache(cluster_id)
    
    return jsonify({
        'success': True,
        'vms_in_pools': len(membership),
        'message': f'Cache refreshed - {len(membership)} VMs found in pools'
    })


# ============================================================================
# Pool Management API - NS Jan 2026
# MK: Mar 2026 - finally implemented the actual CRUD endpoints

# NS: Mar 2026 - pool CRUD endpoints
@bp.route('/api/clusters/<cluster_id>/pools', methods=['POST'])
@require_auth(perms=['admin.users'])
def create_pool_api(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _perr = _authz_object_write(cluster_id)
    if _perr:
        return _perr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    data = request.json or {}
    poolid = data.get('poolid', '').strip()
    comment = data.get('comment', '').strip()
    if not poolid:
        return jsonify({'error': 'poolid is required'}), 400

    # proxmox pool IDs: alphanumeric + dash/underscore only
    if not re.match(r'^[a-zA-Z0-9_-]+$', poolid):
        return jsonify({'error': 'Pool ID: only letters, numbers, dash, underscore'}), 400

    mgr = cluster_managers[cluster_id]
    result = mgr.create_pool(poolid, comment)
    if not result.get('success'):
        return jsonify({'error': result.get('error', 'Failed')}), 400

    log_audit(request.session['user'], 'pool.created', f"Created pool '{poolid}'", cluster=mgr.config.name)
    invalidate_pool_cache(cluster_id)
    return jsonify({'success': True, 'message': f"Pool '{poolid}' created"})


def _pool_members_refusal(cluster_id, pool_id, data):
    """Why add_members / remove_members of a pool edit may not go to the manager, as an
    error response, or None.

    MK Jan 2027 - a grant on a pool reaches every guest in it, so a guest that goes into a
    pool is handed to whoever holds a grant there and one that leaves is taken from them.
    The members routes (static_files.py) ask pool.assign and put each guest through
    _authorize_pool_assignment; this edit took whole lists on admin.users and asked about no
    guest, so a delegate put a guest it could not even see into a pool another account
    holds pool.admin on. It asks what those routes ask now. A comment alone needs neither."""
    from pegaprox.api.static_files import _authorize_pool_assignment
    caller = build_authz_user(request.session.get('user', ''), request.session)
    for key in ('add_members', 'remove_members'):
        # an empty value is what the managers skip as well
        members = data.get(key) or []
        if not isinstance(members, list):
            return jsonify({'error': f'{key} must be a list'}), 400
        if members and not has_permission(caller, 'pool.assign'):
            return jsonify({'error': 'Permission denied', 'code': 'MISSING_PERMISSION',
                            'required': 'pool.assign'}), 403
        for member in members:
            # a guest is what either manager reads as one: XCP-ng's update_pool takes int() of
            # every entry, the Proxmox VE one sends an int or a digit string as a vmid and the
            # rest as storage ids. Only an entry that neither reads as a guest is passed over.
            try:
                int(member)
            except (TypeError, ValueError, OverflowError):
                if not str(member).isdigit():
                    continue
            ok, err = _authorize_pool_assignment(cluster_id, pool_id, member,
                                                 removing=key == 'remove_members')
            if not ok:
                return err
    return None


@bp.route('/api/clusters/<cluster_id>/pools/<pool_id>', methods=['PUT'])
@require_auth(perms=['admin.users'])
def update_pool_api(cluster_id, pool_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _perr = _authz_object_write(cluster_id)
    if _perr:
        return _perr
    _confined, _granted = _pool_visibility(cluster_id)
    if _confined and pool_id not in _granted:
        return jsonify({'error': 'Access denied to this pool'}), 403
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    data = request.json or {}
    if not isinstance(data, dict):
        return jsonify({'error': 'The body must be an object'}), 400
    _merr = _pool_members_refusal(cluster_id, pool_id, data)
    if _merr:
        return _merr
    mgr = cluster_managers[cluster_id]
    result = mgr.update_pool(pool_id, comment=data.get('comment', ''),
                             members_to_add=data.get('add_members'),
                             members_to_remove=data.get('remove_members'))
    if not result.get('success'):
        return jsonify({'error': result.get('error', 'Update failed')}), 400

    log_audit(request.session['user'], 'pool.updated', f"Updated pool '{pool_id}'", cluster=mgr.config.name)
    invalidate_pool_cache(cluster_id)
    return jsonify({'success': True})


@bp.route('/api/clusters/<cluster_id>/pools/<pool_id>', methods=['DELETE'])
@require_auth(perms=['admin.users'])
def rm_pool(cluster_id, pool_id):
    # LW: intentionally different name than the others, we're not consistent lol
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _perr = _authz_object_write(cluster_id)
    if _perr:
        return _perr
    _confined, _granted = _pool_visibility(cluster_id)
    if _confined and pool_id not in _granted:
        return jsonify({'error': 'Access denied to this pool'}), 403
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    mgr = cluster_managers[cluster_id]
    result = mgr.delete_pool(pool_id)
    if not result.get('success'):
        return jsonify({'error': result.get('error', 'Delete failed')}), 400

    log_audit(request.session['user'], 'pool.deleted', f"Deleted pool '{pool_id}'", cluster=mgr.config.name)
    invalidate_pool_cache(cluster_id)
    # clean up our permission records for this pool
    try:
        db = get_db()
        for p in db.get_pool_permissions(cluster_id, pool_id):
            db.delete_pool_permission(cluster_id, pool_id, p['subject_type'], p['subject_id'])
    except Exception as e:
        # MK Sep 2026 (audit) — "orphaned perms don't hurt" is not true: grants are keyed by
        # (cluster, pool_id) and a pool id is free to reuse, so a pool recreated under the same
        # name silently inherits whoever was granted on the old one. We cannot undo the PVE
        # delete at this point, so the honest thing is to say so loudly rather than swallow it.
        logging.error(f"[POOL] deleted pool '{_sl(pool_id)}' on {_sl(cluster_id)} but could not "
                      f"remove its permission rows - a pool recreated under this id would "
                      f"inherit them: {e}")
    return jsonify({'success': True})


# ─── User Folders ─── LW Apr 2026
# simple grouping for the user management UI
# MK Dec 2026 - one list for every tenant (no tenant column), and a delete clears the folder
# on every account that has it: changed by an account that sees the whole installation


def _refuse_confined_folders():
    return refuse_confined('Changing the user folders')


@bp.route('/api/user-folders', methods=['GET'])
@require_auth(perms=['admin.users'])
def list_user_folders():
    db = get_db()
    try:
        rows = db.conn.execute("SELECT * FROM user_folders ORDER BY sort_order, name").fetchall()
        return jsonify([dict(r) for r in rows])
    except:
        return jsonify([])


@bp.route('/api/user-folders', methods=['POST'])
@require_auth(perms=['admin.users'])
def create_user_folder():
    import uuid
    refused = _refuse_confined_folders()
    if refused:
        return refused
    data = request.get_json() or {}
    name = data.get('name', '').strip()
    if not name:
        return jsonify({'error': 'Folder name required'}), 400
    fid = uuid.uuid4().hex[:10]
    db = get_db()
    try:
        db.conn.execute(
            "INSERT INTO user_folders (id, name, color, sort_order, created_at) VALUES (?,?,?,?,?)",
            (fid, name, data.get('color', '#6b7280'), data.get('sort_order', 0), datetime.now().isoformat())
        )
        db.conn.commit()
        return jsonify({'success': True, 'id': fid})
    except Exception as e:
        return jsonify({'error': safe_error(e)}), 500


@bp.route('/api/user-folders/<folder_id>', methods=['PUT'])
@require_auth(perms=['admin.users'])
def update_user_folder(folder_id):
    refused = _refuse_confined_folders()
    if refused:
        return refused
    data = request.get_json() or {}
    db = get_db()
    sets, vals = [], []
    for k in ['name', 'color', 'sort_order']:
        if k in data:
            sets.append(f"{k} = ?")
            vals.append(data[k])
    if not sets:
        return jsonify({'error': 'No fields to update'}), 400
    vals.append(folder_id)
    try:
        db.conn.execute(f"UPDATE user_folders SET {', '.join(sets)} WHERE id = ?", vals)
        db.conn.commit()
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': safe_error(e)}), 500


@bp.route('/api/user-folders/<folder_id>', methods=['DELETE'])
@require_auth(perms=['admin.users'])
def delete_user_folder(folder_id):
    refused = _refuse_confined_folders()
    if refused:
        return refused
    db = get_db()
    try:
        users_db = load_users()
        changed = False
        for u in users_db.values():
            if u.get('user_folder') == folder_id:
                u['user_folder'] = ''
                changed = True
        if changed:
            save_users(users_db)
        db.conn.execute("DELETE FROM user_folders WHERE id = ?", (folder_id,))
        db.conn.commit()
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': safe_error(e)}), 500
