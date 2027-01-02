# -*- coding: utf-8 -*-
"""
PegaProx RBAC - Layer 4
Custom roles, tenants, VM ACLs, pool membership cache.
"""

import os
import re
import json
import time
import logging
import threading
import uuid
from datetime import datetime

from pegaprox.constants import CONFIG_DIR, CUSTOM_ROLES_FILE
from pegaprox.globals import (
    cluster_managers, _custom_roles_cache, _custom_roles_cache_time,
    _vm_acls_cache, _vm_acls_cache_time,
    _pool_cache, _pool_cache_lock, _pool_cache_time,
)
from pegaprox.models.permissions import (
    ROLE_ADMIN, ROLE_USER, ROLE_VIEWER, BUILTIN_ROLES,
    PERMISSIONS, ROLE_PERMISSIONS,
)
from pegaprox.core.db import get_db

class _Snapshot(dict):
    """A snapshot of a store that knows whether it is real.

    Both loaders in this file answered `{}` for two different things: "this install
    has none configured" and "the store did not load". Read as the former, an empty
    answer WIDENS - an ACL-scoped user falls through to their role on the whole
    cluster - and, worse, the writers here start with a DELETE and hand that empty
    answer straight back to the table. MK Sep 2026
    """
    __slots__ = ('unavailable',)

    def __init__(self, *args, unavailable=False, **kwargs):
        super().__init__(*args, **kwargs)
        self.unavailable = unavailable


def store_unavailable(snapshot) -> bool:
    """True when this is an "I could not read it", not an empty store.

    Tolerates a plain dict from a caller that built one itself.
    """
    return bool(getattr(snapshot, 'unavailable', False))


# the ACL paths were written against this name first; keep it reading naturally there
acls_unavailable = store_unavailable


def load_custom_roles() -> dict:
    """Load custom roles from SQLite database
    
    moved to SQLite
    
    Structure:
    {
        "global": {
            "role_id": {"name": "...", "permissions": [...], "created_by": "..."}
        },
        "tenants": {
            "tenant_id": {
                "role_id": {"name": "...", "permissions": [...]}
            }
        }
    }
    """
    try:
        db = get_db()
        cursor = db.conn.cursor()
        cursor.execute('SELECT * FROM custom_roles')
        
        global_roles = {}
        tenant_roles = {}
        
        for row in cursor.fetchall():
            # #167: name column = role ID (dict key), description = display name
            role_data = {
                'name': row['description'] or row['name'],
                'permissions': json.loads(row['permissions'] or '[]'),
                'description': ''
            }
            
            # Check if role has tenant_id (might not exist in old schema)
            tenant_id = None
            try:
                tenant_id = row['tenant_id']
            except (IndexError, KeyError):
                pass
            
            # Empty string or None means global role
            if tenant_id and tenant_id != '':
                # Tenant-specific role
                if tenant_id not in tenant_roles:
                    tenant_roles[tenant_id] = {}
                tenant_roles[tenant_id][row['name']] = role_data
            else:
                # Global role
                global_roles[row['name']] = role_data
        
        return _Snapshot({'global': global_roles, 'tenants': tenant_roles})
    except Exception as e:
        logging.error(f"Error loading custom roles from database: {e}")
        # NS May 2026 - plain-JSON CUSTOM_ROLES_FILE fallback removed (encrypted DB only).

    # NOT "this install has no custom roles" - we could not read them.
    return _Snapshot({'global': {}, 'tenants': {}}, unavailable=True)


def save_custom_roles(roles: dict):
    """Save custom roles to SQLite database. True when the table was rewritten.
    
    uses SQLite now
    """
    if store_unavailable(roles):
        # this starts with a DELETE; writing back a snapshot that never loaded would
        # drop every custom role in the installation, in every tenant, and leave the
        # accounts bound to them with nothing to resolve against.
        logging.error("[RBAC] refusing to rewrite custom_roles from a snapshot that "
                      "failed to load")
        return False
    try:
        db = get_db()
        cursor = db.conn.cursor()
        
        # Clear existing roles
        cursor.execute('DELETE FROM custom_roles')
        
        now = datetime.now().isoformat()
        
        # Save global roles (use empty string for tenant_id to work with composite key)
        for role_id, role_data in roles.get('global', {}).items():
            cursor.execute('''
                INSERT INTO custom_roles (name, permissions, description, tenant_id, created_at)
                VALUES (?, ?, ?, ?, ?)
            ''', (
                role_id,
                json.dumps(role_data.get('permissions', [])),
                role_data.get('name', role_id),
                '',  # Empty string for global roles
                now
            ))
        
        # Save tenant-specific roles
        for tenant_id, tenant_roles in roles.get('tenants', {}).items():
            for role_id, role_data in tenant_roles.items():
                cursor.execute('''
                    INSERT INTO custom_roles (name, permissions, description, tenant_id, created_at)
                    VALUES (?, ?, ?, ?, ?)
                ''', (
                    role_id,
                    json.dumps(role_data.get('permissions', [])),
                    role_data.get('name', role_id),
                    tenant_id,
                    now
                ))
        
        db.conn.commit()
        return True
    except Exception as e:
        try:
            get_db().conn.rollback()
        except Exception:
            pass
        logging.error(f"Failed to save custom roles: {e}")
        return False

# cache
_custom_roles_cache = None

def get_custom_roles():
    global _custom_roles_cache
    if _custom_roles_cache is None:
        fresh = load_custom_roles()
        if store_unavailable(fresh):
            # this cache has no TTL - it is filled once and kept until something
            # invalidates it. Pinning a failed load here would leave every
            # custom-role account with no permissions until the next restart, and
            # hand the empty snapshot to the next writer.
            return fresh
        _custom_roles_cache = fresh
    return _custom_roles_cache

def invalidate_roles_cache():
    global _custom_roles_cache
    _custom_roles_cache = None

def get_role_permissions_for_user(user: dict, tenant_id: str = None) -> list:
    """Get permissions for a role, considering custom roles
    
    Priority:
    1. Builtin role (admin/user/viewer)
    2. Tenant-specific custom role
    3. Global custom role
    """
    role = user.get('role', ROLE_VIEWER)
    
    # builtin role?
    if role in ROLE_PERMISSIONS:
        return ROLE_PERMISSIONS[role].copy()
    
    # check custom roles
    custom = get_custom_roles()
    
    # tenant specific first
    if tenant_id:
        tenant_roles = custom.get('tenants', {}).get(tenant_id, {})
        if role in tenant_roles:
            return tenant_roles[role].get('permissions', []).copy()
    
    # global custom role
    global_roles = custom.get('global', {})
    if role in global_roles:
        return global_roles[role].get('permissions', []).copy()

    # NS Sep 2026 (audit) — this used to fall back to the ROLE_VIEWER set, which is 31
    # permissions covering vm.view, cluster.view, node.view and the whole PBS read
    # surface. A custom role exists precisely because somebody wanted something NARROWER
    # than that, so an unresolvable role handed its holders MORE than the role ever
    # granted: delete a role that allowed only vm.view and its accounts silently gained
    # thirty permissions. Deleting a role means "revoke this", never "promote them".
    #
    # Both ways of getting here deserve the same answer. A genuinely deleted role is
    # gone, and an unreadable role store is a failure we must not resolve in the
    # caller's favour - store_unavailable() keeps that case out of the cache so it
    # retries, and until it succeeds nobody should be inheriting a default.
    logging.warning(
        f"[RBAC] role {role!r} did not resolve for "
        f"{user.get('username', '?')!r} (tenant={tenant_id!r}) - granting nothing. "
        f"Either the role was deleted while accounts still held it, or the custom-role "
        f"store could not be read."
    )
    return []

# =============================================================================
# MULTI-TENANCY
# Feature requested on Reddit (r/selfhosted) - MSPs wanted to manage multiple 
# customers from one PegaProx instance without them seeing each others VMs.
# Took about a weekend to implement properly.
#
# Tenants are like organizations - users belong to tenants
# Each tenant can only see clusters assigned to them
# =============================================================================

TENANTS_FILE = os.path.join(CONFIG_DIR, 'tenants.json')  # legacy, kept for migration
DEFAULT_TENANT_ID = 'default'  # fallback tenant for existing users
# MK Jan 2027 - the entry a tenant's cluster list holds when it is limited to no cluster at
# all (cluster ids are 8 hex digits, so none is ever this). The default tenant needs it: its
# empty list means every cluster
NO_CLUSTER = '-'

def load_tenants() -> dict:
    """Load tenants from SQLite database
    
    SQLite backend
    """
    try:
        db = get_db()
        tenants_list = db.get_all_tenants()
    except Exception as e:
        logging.error(f"Error loading tenants from database: {e}")
        # NS May 2026 - plain-JSON TENANTS_FILE fallback removed (encrypted DB only).
        # MK Sep 2026 - this used to fall through to "create the default tenant", and the
        # default tenant's empty cluster list is the one that means ALL clusters. So a
        # single unreadable row handed every default-tenant user the whole estate, and
        # then SAVED that invented tenant over whatever an operator had confined it to.
        # Unreadable is not empty. Say which one it was and let the callers decide.
        return _Snapshot(unavailable=True)

    if tenants_list:
        # Convert list to dict format
        return _Snapshot({t['id']: t for t in tenants_list})

    # nothing stored and the read succeeded, so this really is a fresh install
    default = {
        DEFAULT_TENANT_ID: {
            'id': DEFAULT_TENANT_ID,
            'name': 'Default',
            'clusters': [],  # empty = all clusters (for backwards compat)
            'created': datetime.now().isoformat(),
        }
    }
    save_tenants(default)
    return _Snapshot(default)


def save_tenants(tenants: dict):
    """Save tenants to SQLite database
    
    SQLite migration
    """
    try:
        db = get_db()
        # Convert dict to list format
        tenants_list = list(tenants.values())
        db.save_all_tenants(tenants_list)
    except Exception as e:
        logging.error(f"Failed to save tenants: {e}")

# tenant cache - reloaded on changes
tenants_db = {}

# No tenant id can contain a NUL, so this never collides with a real one. It is a
# tenant that does not exist on purpose — see the ambiguity branch below.
_AMBIGUOUS_ROLE_TENANT = '\x00ambiguous'
# what a role resolving to no single tenant acts in, for callers outside this module
UNRESOLVED_TENANT = _AMBIGUOUS_ROLE_TENANT


def _tenant_defining_role(role: str, tenant_id: str) -> str:
    """The tenant whose custom-role table defines `role`, or `tenant_id` unchanged.

    A user — or an API token — can sit in the default tenant while carrying a tenant-scoped
    custom role; get_user_clusters has remapped for that since Dec 2025. get_user_permissions
    never did, so the role resolved to nothing there and fell through to the VIEWER defaults:
    a custom role written to grant three permissions handed out the full viewer set of 31
    instead, which is the opposite of what someone builds a restrictive role for.

    Deliberately narrow, matching the remap it is factored out of: only a caller sitting in
    the DEFAULT tenant is remapped. A user placed in tenant A keeps tenant A's answer even if
    some other tenant happens to define a role by the same name. A name defined by two or
    more tenants has no single answer and is refused outright rather than guessed at."""
    if not role or role in BUILTIN_ROLES or tenant_id != DEFAULT_TENANT_ID:
        return tenant_id
    custom = get_custom_roles()
    # NS Oct 2026 (#1013) - a GLOBAL role of this name is the one a default-tenant caller
    # holds. Remapping past it let any tenant that defined the same name take over every
    # default-tenant holder: their permissions and their clusters became that tenant's.
    if role in (custom.get('global') or {}):
        return tenant_id
    owners = [tid for tid, roles in custom.get('tenants', {}).items()
              if role in roles]
    if len(owners) == 1:
        return owners[0]
    if owners:
        # MK Sep 2026 — more than one tenant defines this name, so "the tenant that
        # defines it" has no answer. The loop this replaces took whichever one dict
        # iteration happened to reach first, which made both the caller's permissions
        # and their cluster list depend on insertion order: the same account could
        # resolve into tenant A today and tenant B after a restart. Two tenants each
        # having an "ops" role is an ordinary thing for an MSP to do, so this is a
        # configuration to report, not a case to guess at.
        #
        # Answering with the DEFAULT tenant would be the wrong direction: an empty
        # cluster list there means "all clusters", so the ambiguous caller would come
        # out wider than either candidate. Hand back an id no tenant can hold instead —
        # the role then fails to resolve (get_role_permissions_for_user grants nothing
        # and says so) and the cluster lookup lands on the non-default empty branch,
        # which is []. The operator's fix is to put the account in the tenant they
        # meant; that takes the early return above and resolves cleanly.
        logging.warning(
            f"[RBAC] custom role {role!r} is defined by {len(owners)} tenants "
            f"({', '.join(sorted(owners))}) — refusing to guess which one a "
            f"default-tenant caller meant. Granting nothing; place the account in "
            f"the intended tenant to resolve it."
        )
        return _AMBIGUOUS_ROLE_TENANT
    # NS Oct 2026 - and a name nobody defines (a role deleted while held, or a role store
    # that did not load) has no tenant either. It grants nothing, and the default tenant
    # it fell back to answered every cluster when that tenant has no list (#1061).
    return _AMBIGUOUS_ROLE_TENANT


def get_user_permissions(user: dict, tenant_id: str = None) -> list:
    """Get effective permissions for a user
    
    NS: Updated Dec 2025 - now supports tenant-specific permissions
    
    User can have different permissions per tenant via 'tenant_permissions' field:
    {
        "tenant_permissions": {
            "tenant_a": {"role": "custom_role", "extra": [...], "denied": [...]},
            "tenant_b": {"role": "viewer"}
        }
    }
    """
    # figure out which tenant we're checking for
    if not tenant_id:
        tenant_id = user.get('tenant_id', DEFAULT_TENANT_ID)
    
    if user.get('_token_owner_capped'):
        return _token_permissions(user, tenant_id)

    # check if user has tenant-specific settings
    tenant_perms = user.get('tenant_permissions', {})
    
    if tenant_id in tenant_perms:
        # use tenant-specific role/permissions
        tp = tenant_perms[tenant_id]
        role = tp.get('role', user.get('role', ROLE_VIEWER))
        extra = tp.get('extra', [])
        # sec (audit): the user's GLOBAL denies were dropped entirely in this branch, so an
        # explicit deny stopped applying the moment the user gained a tenant override — a
        # silent un-deny. They compose; a tenant override may add, never un-forbid.
        denied = list(tp.get('denied', []) or []) + list(user.get('denied_permissions', []) or [])
    else:
        # use global user settings — effective_role wins when set (API-token scoping)
        role = user.get('effective_role', user.get('role', ROLE_VIEWER))
        extra = user.get('permissions', [])
        denied = user.get('denied_permissions', [])
    
    # get base permissions from role (supports custom roles now)
    base_perms = get_role_permissions_for_user({'role': role}, _tenant_defining_role(role, tenant_id))
    
    # add extra
    for p in extra:
        if p not in base_perms:
            base_perms.append(p)
    
    # remove denied
    base_perms = [p for p in base_perms if p not in denied]

    # sec (audit): an API token must never out-grant its own role — but the tenant-override
    # branch above reads tp['role'] and never looked at effective_role, so an admin-owned
    # viewer-scoped token inherited the full tenant role wherever the owner had an override.
    # Cap the result by what the token's own role grants. Unset for session auth, so this is
    # a no-op there; an admin effective_role caps to everything, i.e. also a no-op.
    _eff = user.get('effective_role')
    if _eff and _eff != role:
        _cap = set(get_role_permissions_for_user({'role': _eff}, _tenant_defining_role(_eff, tenant_id)))
        base_perms = [p for p in base_perms if p in _cap]

    return base_perms


def _token_permissions(user: dict, tenant_id: str) -> list:
    """What an API token may do in `tenant_id`: its own role, of what its owner holds today.

    MK Sep 2026 - the owner half: a token bound to a custom role never went through the
    numeric floor, so demoting its owner, stripping one of their permissions, or editing
    the custom role itself left the token resolving through the old, larger set.

    NS Oct 2026 (#1014) - and the token half has to be the role alone. The cap above only
    ran when the tenant override named another role than the token's, so the owner's
    extra grants - global or in a tenant override naming that same role - came along
    unasked. Every identity apply_token_role builds lands here, the route gate in
    require_auth included, so both answer alike. Per tenant, because that is where the
    owner's side is decidable.
    """
    eff = user.get('effective_role') or ROLE_VIEWER
    own = get_role_permissions_for_user({'role': eff}, _tenant_defining_role(eff, tenant_id))
    owner = {k: v for k, v in user.items() if k not in ('effective_role', '_token_owner_capped')}
    held = set(get_user_permissions(owner, tenant_id))
    return [p for p in own if p in held]

def _admin_is_capped_in_own_tenant(user: dict) -> bool:
    """True when a tenant override governs this caller's own tenant and downgrades them.

    tenant_permissions is written by the LDAP group mappings (utils/ldap.py), so an
    account whose global role is admin really can be mapped down to viewer or a custom
    role inside the tenant it lives in. get_user_permissions has always honoured that —
    it defaults tenant_id to the caller's own tenant and takes the override branch. The
    two admin fast paths below never looked, so the two disagreed: the permission list
    said viewer while the yes/no gate in front of it said admin, and the gate is the one
    routes actually ask. Same for the cluster scope. Only skip the shortcut when the
    override genuinely lowers them — an override that re-states admin is not a downgrade,
    and an account with no override at all (nearly all of them) takes the same path it
    always did. MK Sep 2026, Aikido 700487698.
    """
    tp = (user.get('tenant_permissions') or {}).get(user.get('tenant_id', DEFAULT_TENANT_ID))
    if not isinstance(tp, dict):
        return False
    return tp.get('role', user.get('role')) != ROLE_ADMIN


def acts_as_admin(user: dict) -> bool:
    """The admin fast path of a gate: the role (an API token's effective one) is admin and
    no tenant override lowers the account inside its own tenant.

    NS Oct 2026 (#1028, #1031) - has_permission and get_user_clusters have asked both since
    Aikido 700487698, the other shortcuts compared the role alone. An admin mapped down to
    viewer where they live then still passed caller_is_scoped, the per-VM gates and the PBS
    checks, and so reached every tenant's guests and backups. Every admin shortcut asks this.
    """
    if not user or user.get('effective_role', user.get('role')) != ROLE_ADMIN:
        return False
    return not _admin_is_capped_in_own_tenant(user)


def acts_as_account(user: dict) -> bool:
    """Whether the caller stands for the account whose name it carries: a session does, and
    an API token minted on that account's own role does.

    MK Jan 2027 - a token given a role of its own carries its owner's name with only that
    role's reach. Where a thing is the caller's because their name is on it (a blueprint
    they saved, their audit rows, their change plans, their runs), the name alone let such
    a token act as the owner. Those checks ask this next to the name. It reads the same
    effective_role against role that get_user_clusters and acting_tenant read."""
    eff = (user or {}).get('effective_role')
    return not eff or eff == user.get('role')


def portal_only_holds(user: dict) -> bool:
    """Whether portal_only keeps this account to the Client Portal.

    MK Oct 2026 - never an administrator's account. users.py refuses the flag on an admin
    and clears it on promotion, but a directory group mapping makes an account admin at
    sign-in without passing there, and the portal turns admins away: held to it, that
    account could use nothing at all. Goes by the stored role, so an API token of such
    an account follows its owner and not its own (lower) role.
    """
    return bool(user and user.get('portal_only')) and user.get('role') != ROLE_ADMIN


def has_permission(user: dict, permission: str, tenant_id: str = None) -> bool:
    """check if user has a specific permission
    
    NS: now tenant-aware
    """
    if not user:
        return False
    # admin always has access (safety net) - unless checking tenant-specific, or a
    # tenant override has downgraded them where they live
    if (user.get('effective_role', user.get('role')) == ROLE_ADMIN and not tenant_id
            and not _admin_is_capped_in_own_tenant(user)):
        return True
    return permission in get_user_permissions(user, tenant_id)

def get_user_effective_role(user: dict, tenant_id: str = None) -> str:
    """Get the effective role for a user in a specific tenant"""
    if not tenant_id:
        tenant_id = user.get('tenant_id', DEFAULT_TENANT_ID)
    
    tenant_perms = user.get('tenant_permissions', {})
    if tenant_id in tenant_perms:
        return tenant_perms[tenant_id].get('role', user.get('role', ROLE_VIEWER))
    return user.get('role', ROLE_VIEWER)


def get_acting_role(user: dict, tenant_id: str = None) -> str:
    """The role a caller is told it holds in `tenant_id` (/api/me/permissions, /api/me/tenants).

    A session user: get_user_effective_role. An API token acts with its own role, of
    what its owner holds there (_token_permissions), so the answer is the owner's role
    in that tenant where that role grants nothing the token's role does not, and the
    token's role otherwise. Roles are compared by what they grant, so this covers a
    custom role on either side; the builtins nest, so for them it is the lower one.
    get_user_effective_role cannot answer for a token: it reads the owner's tenant
    override before any role, and the record of an API token still carries the owner's
    tenant_permissions.
    """
    if not user.get('_token_owner_capped'):
        return get_user_effective_role(user, tenant_id)
    if not tenant_id:
        tenant_id = user.get('tenant_id', DEFAULT_TENANT_ID)
    token_role = user.get('effective_role') or ROLE_VIEWER
    owner = {k: v for k, v in user.items() if k not in ('effective_role', '_token_owner_capped')}
    held = get_user_effective_role(owner, tenant_id)
    if held == token_role:
        return token_role

    def _grants(role):
        return set(get_role_permissions_for_user({'role': role}, _tenant_defining_role(role, tenant_id)))
    return held if _grants(held) <= _grants(token_role) else token_role

def invalidate_tenants_cache():
    """sec (audit): tenants_db is the cache get_user_clusters reads, and it was only ever
    populated (`if not tenants_db`) — never invalidated. So removing a cluster from a tenant
    did not revoke anything until the process restarted; the tenant's users kept working.
    costs.py already reloaded it inline for exactly this reason. Call this after every
    tenant write."""
    global tenants_db
    tenants_db = {}


def get_user_clusters(user: dict, include_pools: bool = True) -> list:
    """Get list of cluster IDs user can access based on tenant
    
    NS: Dec 2025 - Also checks role's tenant for tenant-specific roles
    NS: Jan 2026 - Added group-based access (tenant can be assigned to groups)
    """
    # NS Oct 2026 - an API token resolves its own role, which a builtin never remaps and a
    # custom one may remap elsewhere than its owner's. Its permissions were capped to the
    # owner's already, its clusters were not: a token reaches none its owner cannot (#1049).
    eff = user.get('effective_role')
    if eff and eff != user.get('role'):
        owner = {k: v for k, v in user.items() if k not in ('effective_role', '_token_owner_capped')}
        own = get_user_clusters(owner, include_pools)
        mine = _role_clusters(user, include_pools)
        if own is None:
            return mine
        if mine is None:
            return list(own)
        return [c for c in mine if c in own]
    return _role_clusters(user, include_pools)


def _cluster_role(user: dict) -> str:
    """The role whose tenant an account's clusters come from.

    NS Oct 2026 (#992) - the override of the tenant an account lives in is the role it acts
    under there: get_user_permissions takes its permissions from it, so a custom role named
    there has to pick the clusters too. Only a lowered admin read it here, anyone else in the
    default tenant got another tenant's permissions on the default tenant's scope, all
    clusters when it has no list. An override naming a builtin remaps nothing and leaves the
    account's own role to decide. A token acting under a role of its own keeps that one;
    get_user_clusters holds it inside its owner's clusters.
    """
    own = user.get('role', ROLE_VIEWER)
    role = user.get('effective_role') or own
    if role not in (ROLE_ADMIN, own):
        return role
    tp = (user.get('tenant_permissions') or {}).get(user.get('tenant_id', DEFAULT_TENANT_ID))
    home = tp.get('role', own) if isinstance(tp, dict) else own
    if role == ROLE_ADMIN or home not in BUILTIN_ROLES:
        return home
    return role


def acting_tenant(user: dict):
    """The tenant whose clusters `user` acts on, or None for an administrator.

    Its own tenant, or for a default-tenant account the one its role is defined by, as
    get_user_clusters resolves it. A token acting under a role of its own answers for its
    owner as well: the narrower of the two, and where they name two different tenants
    UNRESOLVED_TENANT, which owns nothing. NS Oct 2026 (#1008)
    """
    if acts_as_admin(user or {}):
        return None
    user = user or {}
    tid = _tenant_defining_role(_cluster_role(user), user.get('tenant_id') or DEFAULT_TENANT_ID)
    eff = user.get('effective_role')
    if not eff or eff == user.get('role'):
        return tid
    owner = acting_tenant({k: v for k, v in user.items()
                           if k not in ('effective_role', '_token_owner_capped')})
    if owner is None or owner == tid or owner == DEFAULT_TENANT_ID:
        return tid
    return owner if tid == DEFAULT_TENANT_ID else _AMBIGUOUS_ROLE_TENANT


def _role_clusters(user: dict, include_pools: bool = True) -> list:
    global tenants_db
    if not tenants_db:
        tenants_db = load_tenants()
    
    # admin sees all — honor the token-scoped effective_role (#491) so an admin-owned API token
    # restricted to viewer/user doesn't inherit the owner's all-cluster access, and the LDAP
    # tenant override for the same reason (see _admin_is_capped_in_own_tenant).
    if acts_as_admin(user):
        return None  # None means all clusters

    # MK Sep 2026 - we could not read the tenant table, so we do not know what this caller
    # is confined to. A default-tenant user would otherwise land on the empty-clusters
    # branch below and be handed every cluster. Nobody gets widened on a failed read; a
    # tenant with no clusters already answers [] and this matches it.
    if store_unavailable(tenants_db):
        tenants_db = {}      # never keep a failed read around
        return []

    tenant_id = user.get('tenant_id', DEFAULT_TENANT_ID)

    # MK: If user has default tenant but a tenant-specific role, use the role's tenant.
    # Shared with get_user_permissions — the two answered this differently for years, and the
    # permission side silently fell back to the viewer defaults because of it.
    tenant_id = _tenant_defining_role(_cluster_role(user), tenant_id)

    tenant = tenants_db.get(tenant_id, {})
    clusters = tenant.get('clusters', [])
    
    # NS Jan 2026: Also include clusters from groups assigned to this tenant
    try:
        db = get_db()
        # Get groups assigned to this tenant
        groups = db.query('SELECT id FROM cluster_groups WHERE tenant_id = ?', (tenant_id,))
        if groups:
            group_ids = [g['id'] for g in groups]
            # Get clusters in those groups
            group_clusters = db.query('SELECT id FROM clusters WHERE group_id IN ({})'.format(
                ','.join(['?'] * len(group_ids))
            ), tuple(group_ids))
            if group_clusters:
                clusters = list(set(clusters + [c['id'] for c in group_clusters]))
    except Exception as e:
        logging.error(f"Error getting group clusters for tenant {tenant_id}: {e}")
    
    # empty list means all clusters (backwards compat) - but only for default tenant
    # LW: Changed this - non-default tenants with empty clusters should see nothing, not everything
    # was confusing before when new tenants could suddenly see everything
    if not clusters:
        if tenant_id == DEFAULT_TENANT_ID:
            return None  # default tenant can see all
        else:
            return []  # other tenants with no clusters assigned see nothing

    # #555: a pool-only user (tenant+group gave them this list) must also reach
    # clusters where they hold pool perms. Only widen the non-None list — the None
    # (admin / default-tenant-all) paths above already see everything.
    # MK Jun 2026 (sec-review): callers that decide BLANKET per-cluster authority
    # (the role fall-through in user_can_access_vm) pass include_pools=False, so a
    # pool grant only reaches its pool's VMs — not every VM on the cluster.
    if include_pools:
        try:
            username = user.get('username', '')
            if username:
                pool_cids = get_db().get_user_pool_clusters(username, user.get('groups', []))
                if pool_cids:
                    clusters = list(set(clusters) | set(pool_cids))
        except Exception as e:
            logging.error(f"Error adding pool clusters for {user.get('username','')}: {e}")

    return clusters

def filter_clusters_for_user(clusters: dict, user: dict) -> dict:
    """Filter clusters dict to only show user's allowed clusters"""
    allowed = get_user_clusters(user)
    if allowed is None:
        return clusters  # user can see all
    
    return {k: v for k, v in clusters.items() if k in allowed}


def check_tenant_quota(tenant_id, add_cores=0, add_mem_gb=0, add_vms=1, add_disk_gb=0, force=False,
                       counted=None, observe=False):
    """#502 — sum a tenant's current resource usage across its clusters and decide
    whether adding (add_cores, add_mem_gb, add_vms, add_disk_gb) would exceed its quota.
    Returns {'ok', 'enforce', 'violations', 'usage', 'quota'}. FAIL-OPEN: any error
    returns ok=True so a quota bug can never block a legitimate VM create.
    force=True computes usage even when no quota is set (for the usage display).

    NS Sep 2026 — disk joins cores/memory/vms as the fourth dimension. It is the one an MSP
    actually runs out of first, and it was the only one of the four a tenant could grow without
    limit. Same shape as the others: 0 = unlimited, same enforce mode, same fail-open.

    MK Oct 2026 - a guest's disk is what its volumes hold on the storages, not maxdisk alone
    (the boot disk of a VM, the rootfs of a container), and what an earlier check let
    through that the cluster does not show yet is counted on top (the holds below, under
    'pending' in the answer). counted: a dict to fill with {cluster: {vmid: footprint}} of
    the clusters that were read.

    MK Dec 2026 - observe=True for a display: the holds are counted as they stand and none
    is retired. Only a check that places holds under quota_tenant_lock may retire them,
    else a display that sampled the cluster before a hold was placed could end it early."""
    try:
        global tenants_db
        # NS #502 — always refresh: the cached global goes stale after a quota edit,
        # and get_user_clusters() below reads the same global for cluster resolution.
        tenants_db = load_tenants()
        t = (tenants_db or {}).get(tenant_id) or {}
        qv = int(t.get('quota_max_vms', 0) or 0)
        qc = int(t.get('quota_max_cores', 0) or 0)
        qm = int(t.get('quota_max_memory_gb', 0) or 0)
        qd = int(t.get('quota_max_disk_gb', 0) or 0)
        enforce = t.get('quota_enforcement') or 'block'
        if not force and qv <= 0 and qc <= 0 and qm <= 0 and qd <= 0:
            return {'ok': True, 'enforce': enforce, 'violations': [], 'usage': {}, 'quota': {}}
        allowed = get_user_clusters({'role': ROLE_VIEWER, 'tenant_id': tenant_id})  # None = all clusters
        from pegaprox.globals import cluster_managers
        used_vms = 0
        used_cores = 0
        used_mem = 0.0
        used_disk = 0.0
        seen = {}
        # iterate a copy — get_vm_resources() below is a live API call, and a
        # concurrent cluster add/remove used to blow up the walk. That lands in the
        # fail-open except at the bottom, so the quota just stopped being enforced.
        for cid, mgr in list(cluster_managers.items()):
            if allowed is not None and cid not in allowed:
                continue
            try:
                vms = mgr.get_vm_resources() if hasattr(mgr, 'get_vm_resources') else []
            except Exception:
                vms = []
            alloc = guest_disk_allocations(cid, mgr) if (qd > 0 or force) and vms else None
            # a cluster that did not answer cannot show that a held guest arrived
            rows = None if getattr(vms, 'unavailable', False) is True else {}
            for vm in (vms or []):
                if not counts_as_guest(vm):
                    continue
                fp = guest_footprint(vm, alloc)
                used_vms += 1
                used_cores += fp['cores']
                used_mem += fp['memory_gb']
                used_disk += fp['disk_gb']
                if rows is not None:
                    try:
                        rows[int(vm.get('vmid'))] = fp
                    except (TypeError, ValueError):
                        pass
            if rows is not None:
                seen[cid] = rows
        # MK Dec 2026 - only a check under the tenant's lock retires holds, whatever the
        # caller passed: a display that read the guests before a hold was placed (no lock,
        # no observe=True) ended that hold early, and the growth behind it went uncounted
        pending = _pending_usage(tenant_id, seen, retire=not observe and _holds_quota_lock(tenant_id))
        used_vms += pending['vms']
        used_cores += pending['cores']
        used_mem += pending['memory_gb']
        used_disk += pending['disk_gb']
        if counted is not None:
            counted.update(seen)
        violations = []
        if qv > 0 and used_vms + add_vms > qv:
            violations.append('vms')
        if qc > 0 and used_cores + add_cores > qc:
            violations.append('cores')
        if qm > 0 and used_mem + add_mem_gb > qm:
            violations.append('memory')
        if qd > 0 and used_disk + add_disk_gb > qd:
            violations.append('disk')
        out = {
            'ok': not violations, 'enforce': enforce, 'violations': violations,
            'usage': {'vms': used_vms, 'cores': int(round(used_cores)), 'memory_gb': round(used_mem, 1),
                      'disk_gb': round(used_disk, 1)},
            'quota': {'vms': qv, 'cores': qc, 'memory_gb': qm, 'disk_gb': qd},
        }
        if any(pending.values()):
            out['pending'] = {'vms': pending['vms'], 'cores': int(round(pending['cores'])),
                              'memory_gb': round(pending['memory_gb'], 1),
                              'disk_gb': round(pending['disk_gb'], 1)}
        return out
    except Exception as e:
        logging.warning(f"[quota] check failed, allowing create (fail-open): {e}")
        return {'ok': True, 'enforce': 'warn', 'violations': [], 'usage': {}, 'quota': {}}


# MK Oct 2026 - the quota stood guard on create only; a clone, a restore into a new VMID, a
# template deploy, a guest landing from ESXi or another hypervisor and a resize grew a
# tenant past it unasked. These are what those paths share.

GIB = 1024.0 ** 3
# a growth whose size cannot be told (an image imported into a new disk, a container whose
# core limit is lifted on a node of unknown size): more than any quota holds
QUOTA_UNKNOWN = 10 ** 9


def account_tenant(user):
    """The tenant an account belongs to, for what is kept per tenant (blueprints): the one
    it acts in (acting_tenant), the stored one for an administrator, None for a role that
    resolves to no single tenant. MK Jan 2027"""
    tid = acting_tenant(user or {})
    if tid is None:
        return (user or {}).get('tenant_id') or DEFAULT_TENANT_ID
    return None if tid == _AMBIGUOUS_ROLE_TENANT else tid


def quota_tenant(user):
    """The tenant an operation counts against, and whose VMID range it keeps to.

    MK Jan 2027 - the tenant the caller acts in (acting_tenant), where its clusters and its
    permissions come from. The stored one put an account of the default tenant holding a
    role another tenant defines, a directory sign-in mapped to one above all, under the
    default tenant's quota and range, mostly none. An administrator and a role that resolves
    to no single tenant keep the stored one."""
    tid = acting_tenant(user or {})
    if tid and tid != _AMBIGUOUS_ROLE_TENANT:
        return tid
    return (user or {}).get('tenant_id') or DEFAULT_TENANT_ID


def tenant_has_quota(tenant_id):
    """Whether any of the four quotas is set, without walking a cluster"""
    t = (load_tenants() or {}).get(tenant_id) or {}
    return any(int(t.get(k, 0) or 0) > 0 for k in
               ('quota_max_vms', 'quota_max_cores', 'quota_max_memory_gb', 'quota_max_disk_gb'))


def tenant_counts_cluster(tenant_id, cluster_id):
    """Whether check_tenant_quota counts the guests of this cluster for the tenant"""
    allowed = get_user_clusters({'role': ROLE_VIEWER, 'tenant_id': tenant_id})
    return allowed is None or cluster_id in allowed


def _num(v):
    try:
        return float(v or 0)
    except (TypeError, ValueError):
        return 0.0


def counts_as_guest(row):
    """True for a row of the guest list that is a tenant's VM or container. Templates the
    hoster keeps for deploys are nobody's guests, and the XCP-ng and ESXi managers put their
    hosts into the same list, which counted each host as a VM with all its cores and memory.
    A row without a type still counts, as before: undercounting is the side a quota must
    not err on. MK Dec 2026"""
    if not isinstance(row, dict):
        return False
    return row.get('type') in (None, 'qemu', 'lxc') and row.get('template') not in (1, '1', True)


def guest_footprint(row, alloc=None):
    """{cores, memory_gb, disk_gb} of a guest as check_tenant_quota counts it, from a
    /cluster/resources row (maxcpu, maxmem, maxdisk). maxdisk is the boot disk of a VM and
    the rootfs of a container only; alloc ({vmid: GB}, guest_disk_allocations) has all of
    its volumes, and the bigger of the two counts."""
    row = row or {}
    disk = _num(row.get('maxdisk')) / GIB
    if alloc:
        try:
            disk = max(disk, float(alloc.get(int(row.get('vmid')), 0) or 0))
        except (TypeError, ValueError):
            pass
    return {'cores': int(_num(row.get('maxcpu') or row.get('cpus') or row.get('cores'))),
            'memory_gb': _num(row.get('maxmem')) / GIB, 'disk_gb': disk}


# ---- the volumes of every guest, from the storages ------------------------------------------

_DISK_ALLOC_TTL = 300
_DISK_ALLOC_RETRY = 60
_disk_alloc_cache = {}      # (cluster id, id(manager)) -> (read at, {vmid: GB} or None)


class _PartialAllocations(dict):
    """{vmid: GB} of the storage lists that answered when another did not: a lower bound
    for each guest, never taken for a whole read."""


def guest_disk_allocations(cluster_id, mgr, max_age=_DISK_ALLOC_TTL):
    """{vmid: GB} of the volumes each guest has on the cluster's storages (every disk of a
    VM, every mount point of a container, detached ones too), from the storage content
    lists: one call per shared storage and one per node for a local one, run 8 at a time,
    kept max_age seconds. None for a cluster that is not Proxmox VE, or whose lists did not
    answer (then maxdisk is all there is, as before).
    MK Dec 2026 - Incus phase 3b: an Incus cluster answers its own (IncusProjectsMixin.
    disk_allocations: one volume list per pool, a guest's custom volumes counted with it)."""
    ctype = getattr(mgr, 'cluster_type', 'proxmox')
    incus = ctype == 'incus' and callable(getattr(mgr, 'disk_allocations', None))
    if ctype != 'proxmox' and not incus:
        return None
    key = (cluster_id, id(mgr))
    hit = _disk_alloc_cache.get(key)
    now = time.time()
    if hit and now - hit[0] < max_age:
        return hit[1]
    lower = {}
    try:
        got = mgr.disk_allocations(lower) if incus else _read_disk_allocations(mgr, lower)
    except Exception as e:
        logging.debug(f"[quota] storage contents of {cluster_id} unreadable: {e}")
        got = None
    if got is None:
        # the last good answer beats none; asked again in a minute, not on every check
        got = hit[1] if hit else None
        # MK Dec 2026 - with no whole read yet, what the lists that answered hold is still
        # on the storages: a lower bound beats maxdisk alone, and it never stands in for a
        # whole read later
        if (got is None or isinstance(got, _PartialAllocations)) and lower:
            got = _PartialAllocations(lower)
        _disk_alloc_cache[key] = (now - max_age + _DISK_ALLOC_RETRY, got)
        return got
    _disk_alloc_cache[key] = (now, got)
    return got


def _read_disk_allocations(mgr, lower=None):
    """{vmid: GB}, None when not every storage list answered; then lower (a dict) gets the
    sums of the lists that did."""
    base = f"https://{mgr.host}:{mgr.api_port}/api2/json"
    r = mgr._api_get(f"{base}/cluster/resources", params={'type': 'storage'}, timeout=15)
    if getattr(r, 'status_code', None) != 200:
        return None
    stores = (r.json() or {}).get('data')
    if not isinstance(stores, list):
        return None
    lists, shared = [], set()
    for s in stores:
        if not isinstance(s, dict) or s.get('status') != 'available':
            continue
        content = str(s.get('content') or '')
        name, node = s.get('storage'), s.get('node')
        if not name or not node or ('images' not in content and 'rootdir' not in content):
            continue
        if s.get('shared'):
            if name in shared:
                continue
            shared.add(name)
        lists.append((node, name))
    if not lists:
        return {}

    def _content(node, name):
        rr = mgr._api_get(f"{base}/nodes/{node}/storage/{name}/content", timeout=20)
        if getattr(rr, 'status_code', None) != 200:
            return None
        data = (rr.json() or {}).get('data')
        return data if isinstance(data, list) else None

    from pegaprox.utils.concurrent import run_per_node
    got = run_per_node({f'{n}/{s}': (lambda _k, n=n, s=s: _content(n, s)) for n, s in lists},
                       max_concurrent=8, timeout=60)
    # MK Dec 2026 - a storage whose list did not answer counted as empty, and the smaller sum
    # was kept for the whole TTL: without every list the read did not answer, and the last
    # whole one stands (guest_disk_allocations)
    whole = len(got) >= len(lists) and all(got.get(f'{n}/{s}') is not None for n, s in lists)
    if not whole and lower is None:
        return None
    vols = {}
    for where, items in got.items():
        for v in (items or []):
            if not isinstance(v, dict) or v.get('content') not in ('images', 'rootdir'):
                continue
            try:
                vmid = int(v.get('vmid'))
            except (TypeError, ValueError):
                continue
            # a shared storage is listed once; a local volume is the node's own
            vols[(where, v.get('volid'))] = (vmid, _num(v.get('size')) / GIB)
    out = {}
    for vmid, gb in vols.values():
        out[vmid] = out.get(vmid, 0.0) + gb
    if not whole:
        lower.update(out)
        return None
    return out


# ---- reading a guest config -----------------------------------------------------------------

QUOTA_DISK_KEY_RE = re.compile(r'(?:ide|sata|scsi|virtio|efidisk|tpmstate|mp)\d+|rootfs')
QUOTA_SIZE_RE = re.compile(r'(?:^|,)size=(\d+(?:\.\d+)?)([KMGT]?)', re.I)
_QUOTA_UNIT_GB = {'': 1.0 / 1024 ** 3, 'K': 1.0 / 1024 ** 2, 'M': 1.0 / 1024, 'G': 1.0, 'T': 1024.0}
# STORAGE:SIZE asks Proxmox VE for a new volume of SIZE GiB
_NEW_VOLUME_RE = re.compile(r'([A-Za-z][\w.-]*):(\d+(?:\.\d+)?)')
# an EFI vars disk or a TPM state is a few MiB whatever number it was given
_SMALL_VOLUME_GB = 4.0 / 1024


def size_to_gb(num, unit):
    return float(num) * _QUOTA_UNIT_GB.get((unit or '').upper(), 1.0)


def raw_guest_config(got):
    """The guest's own config keys out of what get_vm_config answers ({'config': {...,
    'raw': {...}}} on Proxmox VE), out of that 'config' alone, or a config that is flat
    already. A dict without them is taken as it is."""
    if not isinstance(got, dict):
        return {}
    cfg = got['config'] if isinstance(got.get('config'), dict) else got
    raw = cfg.get('raw')
    return raw if isinstance(raw, dict) else cfg


def property_string(value, default_key, aliases=()):
    """(value of the default key, {other key: value}) of a property string: 'x,ssd=1',
    'ssd=1,x' and 'file=x,ssd=1' are the same drive. MK Dec 2026 - as parse_property_string
    reads it: a part without '=' is the default key's wherever it stands, not only first, and
    an alias (a drive's volume= for file=) is that key too. The first one counts here. PVE
    refuses most strings that name two of them, but keeps a volume= written after a bare or
    file= volume: the config route turns every value that names its volume twice down before
    it is read here (MK Jan 2027)."""
    main, opts = None, {}
    for part in str(value if value is not None else '').split(','):
        if '=' in part:
            k, v = part.split('=', 1)
            opts[k.strip()] = v.strip()
        elif part.strip() and main is None:
            main = part.strip()
    for key in (default_key, *aliases):
        if main is None:
            main = opts.pop(key, None)
    return main, opts


def drive_property(key, value):
    """(volume, {option: value}) of a drive or mount point value: the volume bare or as file=
    (volume=) in any part on a VM, as volume= on a container (rootfs, mpN). The quota, the
    create's storage check and the OCFS2 fill check read a drive with this one"""
    if str(key).startswith(('mp', 'rootfs')):
        return property_string(value, 'volume')
    return property_string(value, 'file', aliases=('volume',))


def memory_mb(value, default=512):
    """Memory in MB from a config value: '2048', 2048 or 'current=2048' (PVE 8.1 on)"""
    main, _ = property_string(value, 'current')
    try:
        return int(float(main))
    except (TypeError, ValueError):
        return default


def drive_new_gb(key, value):
    """GB a drive or mount point value allocates: 'STORAGE:SIZE' in any spelling of the
    property string ('file=' / 'volume=' written out or not) is a new volume of SIZE GB;
    with import-from it is filled from an image of a size the value does not say
    (QUOTA_UNKNOWN). A volume that exists, a bind mount, a CD-ROM allocate nothing."""
    key = str(key)
    if not QUOTA_DISK_KEY_RE.fullmatch(key):
        return 0.0
    vol, opts = drive_property(key, value)
    if not vol or opts.get('media') == 'cdrom':
        return 0.0
    m = _NEW_VOLUME_RE.fullmatch(vol)
    if not m:
        return 0.0
    if opts.get('import-from'):
        return float(QUOTA_UNKNOWN)
    if key.startswith(('efidisk', 'tpmstate')):
        return _SMALL_VOLUME_GB
    return float(m.group(2))


def config_footprint(cfg, kind='qemu', node_cores=None):
    """{cores, memory_gb, disk_gb} of a guest config: what get_vm_config answers (its raw
    keys), a flat dict, or the text of one (a backup's, from vzdump/extractconfig, or a
    snapshot's). Snapshot sections are not the guest, a CD-ROM is no disk of its own. A
    container without a core limit runs on every core of its node (node_cores, when
    known)."""
    if isinstance(cfg, str):
        parsed = {}
        for line in cfg.splitlines():
            line = line.strip()
            if line.startswith('['):
                break
            if not line or line.startswith('#') or ':' not in line:
                continue
            k, v = line.split(':', 1)
            parsed[k.strip()] = v.strip()
        cfg = parsed
    else:
        cfg = raw_guest_config(cfg)

    def _i(key, default):
        try:
            return int(float(cfg.get(key) or default))
        except (TypeError, ValueError):
            return default
    if kind == 'qemu':
        cores = _i('cores', 1) * _i('sockets', 1)
    elif cfg.get('cores') in (None, ''):
        cores = int(node_cores) if node_cores else 1
    else:
        cores = _i('cores', 1)
    disk = 0.0
    for k, v in cfg.items():
        if not QUOTA_DISK_KEY_RE.fullmatch(str(k)) or 'media=cdrom' in str(v):
            continue
        m = QUOTA_SIZE_RE.search(str(v))
        if m:
            disk += size_to_gb(m.group(1), m.group(2))
    return {'cores': cores, 'memory_gb': memory_mb(cfg.get('memory'), 512) / 1024.0, 'disk_gb': disk}


def landing_adds(tenant_id, target_cluster, footprint, source_cluster=None, source_removed=False):
    """What a guest arriving on target_cluster (a migration, a replica) adds to the tenant: a
    guest of that footprint where the target is counted for it, nothing where the guest only
    moves between clusters that are both counted (the source goes once the copy lands).
    MK Jan 2027 - not from a standalone ESXi host: no ESXi leg removes the source, and the
    tenant's count has no disk of it, so remove_source let a guest of any size land free."""
    from pegaprox.globals import cluster_managers
    if not tenant_counts_cluster(tenant_id, target_cluster):
        return None
    src = cluster_managers.get(source_cluster) if source_cluster else None
    if (source_removed and src is not None and getattr(src, 'cluster_type', '') != 'esxi'
            and tenant_counts_cluster(tenant_id, source_cluster)):
        return None
    return dict(footprint or {}, vms=1)


def quota_verdict(tenant_id, add_vms=0, add_cores=0, add_mem_gb=0.0, add_disk_gb=0.0, counted=None):
    """check_tenant_quota for an operation, narrowed to what it grows: None when it adds
    nothing or fits, else the answer with only those violations. A dimension the operation
    does not add to is not its violation, even where the tenant is over already (a quota
    lowered later); a shrink in one does not pay for growth in another."""
    adds = {'vms': max(0, int(add_vms or 0)), 'cores': max(0, int(add_cores or 0)),
            'memory': max(0.0, float(add_mem_gb or 0)), 'disk': max(0.0, float(add_disk_gb or 0))}
    if not any(adds.values()):
        return None
    q = check_tenant_quota(tenant_id, add_cores=adds['cores'], add_mem_gb=adds['memory'],
                           add_vms=adds['vms'], add_disk_gb=adds['disk'], counted=counted)
    viol = [d for d in (q.get('violations') or []) if adds.get(d)]
    if not viol:
        return None
    return dict(q, violations=viol)


# ---- what a check let through that the cluster does not show yet -----------------------------
# A clone, a deploy, a migration create their guest seconds to hours after the check, and
# /cluster/resources shows a change some seconds after it is made (a new volume up to
# _DISK_ALLOC_TTL later). Every check that lets an operation through keeps a hold on what
# it adds, taken under one lock per tenant together with the check, and check_tenant_quota
# counts a tenant's holds on top of what it reads. A hold goes once the new guest shows on
# its cluster (a fill hold: once it shows its size), once the growth shows on the guest,
# when the work behind it reports a failure, or when it runs out. Kept in memory: a
# restart forgets them.

_QUOTA_HOLD_TTL = 6 * 3600
_quota_holds = {}           # token -> hold
_quota_tenant_locks = {}    # tenant -> the lock around a check and the hold it leaves
_HOLD_DIMS = ('vms', 'cores', 'memory_gb', 'disk_gb')


def quota_tenant_lock(tenant_id):
    lk = _quota_tenant_locks.get(tenant_id)
    if lk is None:
        lk = _quota_tenant_locks.setdefault(tenant_id, threading.RLock())
    return lk


def _holds_quota_lock(tenant_id):
    """Whether this thread (greenlet) holds the tenant's quota lock. False when unsure."""
    lk = _quota_tenant_locks.get(tenant_id)
    try:
        return bool(lk is not None and lk._is_owned())
    except Exception:
        return False


def quota_hold(tenant_id, cluster_id, adds, vmids=(), grow=False, base=None, ttl=None,
               key=None, alive=None, fill=False):
    """Hold what an operation adds to a tenant until the cluster shows it. vmids: where it
    lands (the new guests, or the one guest that grows); grow: base is that guest's
    footprint as counted before. alive: a callable that answers False once the work behind
    the hold failed. fill: the new guests are listed before they have their size, as a
    restore lists its guest at once, locked and empty; one listed counts with what it
    shows, the hold keeps the rest of its share. Returns the token, None when it adds
    nothing."""
    a = {d: max(0.0, _num((adds or {}).get(d))) for d in _HOLD_DIMS}
    if grow:
        a['vms'] = 0.0
    if not any(a.values()):
        return None
    ids = set()
    for v in (vmids or ()):
        try:
            ids.add(int(v))
        except (TypeError, ValueError):
            pass
    tok = uuid.uuid4().hex
    _quota_holds[tok] = {'tenant': tenant_id, 'cluster': cluster_id, 'adds': a, 'vmids': ids,
                         'total': len(ids), 'grow': bool(grow) and len(ids) == 1, 'fill': bool(fill) and not grow,
                         'base': {d: _num((base or {}).get(d)) for d in _HOLD_DIMS},
                         'until': time.time() + (ttl or _QUOTA_HOLD_TTL), 'key': key, 'alive': alive}
    return tok


def quota_hold_update(token, vmids=None, alive=None, key=None, of=None):
    """of: how many guests the hold stands for, where `vmids` names only those whose create
    was taken so far (a batch restore): the rest count in full until they are named too.
    MK Jan 2027"""
    h = _quota_holds.get(token)
    if h is None:
        return
    if vmids is not None:
        h['vmids'] = {int(v) for v in vmids}
        h['total'] = max(len(h['vmids']), int(of or 0))
    if alive is not None:
        h['alive'] = alive
    if key is not None:
        h['key'] = key


def quota_release(token):
    if token:
        _quota_holds.pop(token, None)


def quota_release_key(key):
    for tok, h in list(_quota_holds.items()):
        if h.get('key') == key:
            _quota_holds.pop(tok, None)


def quota_hold_as_guests(key, vmids, new_key=None):
    """MK Jan 2027 - the holds under `key` become the holds of work that makes the guests
    `vmids`, as if they had been taken for them: they go once those show on their cluster,
    or after the time any hold has. For work its caller stopped waiting for that may still
    make them (a clone task that outlived the wait), under new_key, which a release of key
    leaves alone."""
    ids = {int(v) for v in vmids}
    until = time.time() + _QUOTA_HOLD_TTL
    for h in list(_quota_holds.values()):
        if h.get('key') == key:
            h.update(vmids=set(ids), total=len(ids), grow=False, key=new_key, until=min(h['until'], until))


def _pending_usage(tenant_id, seen, retire=True):
    """What the tenant's holds add to what check_tenant_quota read. seen: {cluster: {vmid:
    footprint}} of the clusters it read; a cluster it could not read keeps its holds.
    retire=False: a hold that is done is left out of the sum but stays."""
    tot = {d: 0.0 for d in _HOLD_DIMS}
    now = time.time()
    drop = _quota_holds.pop if retire else (lambda *a: None)
    for tok, h in list(_quota_holds.items()):
        if h['tenant'] != tenant_id:
            continue
        if h['until'] < now:
            drop(tok, None)
            continue
        try:
            if h['alive'] is not None and not h['alive']():
                drop(tok, None)
                continue
        except Exception:
            pass
        rows = seen.get(h['cluster'])
        add = dict(h['adds'])
        if rows is not None and h['vmids']:
            if h['grow']:
                fp = rows.get(next(iter(h['vmids'])))
                if fp is None:
                    drop(tok, None)          # the guest went
                    continue
                # what of the growth the guest does not show yet
                add = {d: max(0.0, h['base'][d] + h['adds'][d] - _num(fp.get(d)))
                       for d in ('cores', 'memory_gb', 'disk_gb')}
                add['vms'] = 0.0
            elif h.get('fill'):
                # MK Jan 2027 - listed is not there yet: a restore lists its guest at once with
                # Proxmox VE's defaults, and a hold that ended there let a second restore be
                # weighed against an empty guest
                share = {d: h['adds'][d] / float(h['total'] or 1) for d in _HOLD_DIMS}
                # the guests it stands for and names no VMID of yet (a batch restore) in full
                unnamed = max(0, h['total'] - len(h['vmids']))
                add = {d: share[d] * unnamed for d in _HOLD_DIMS}
                for v in h['vmids']:
                    fp = rows.get(v)
                    for d in _HOLD_DIMS:
                        if fp is None:
                            add[d] += share[d]
                        elif d != 'vms':
                            add[d] += max(0.0, share[d] - _num(fp.get(d)))
            else:
                # a guest it stands for and names no VMID of yet has not shown either
                shown = sum(1 for v in h['vmids'] if v in rows)
                share = (h['total'] - shown) / float(h['total'] or 1)
                add = {d: h['adds'][d] * share for d in _HOLD_DIMS}
            if not any(add.values()):
                drop(tok, None)
                continue
        for d in _HOLD_DIMS:
            tot[d] += add[d]
    tot['vms'] = int(round(tot['vms']))
    return tot


class TenantRangeUnknown(Exception):
    """The tenant table did not load, so whether a tenant has a VMID range is unknown."""


def tenant_vmid_range(tenant_id):
    """(start, end) of the VMID slice a tenant may create in, or (0, 0) for no restriction.

    NS Sep 2026 — two tenants creating guests on a shared cluster otherwise compete for the same
    ids: PVE hands out the next free VMID globally, so whoever creates first takes it and the
    other's numbering drifts into their neighbour's block. Giving each tenant its own slice keeps
    a customer's guests recognisable by id alone, which is what makes per-tenant backup selectors
    and log greps usable at all.

    Raises TenantRangeUnknown when the tenant table could not be read: that is not "no range"."""
    tenants = load_tenants()
    if store_unavailable(tenants):
        raise TenantRangeUnknown(tenant_id)
    try:
        t = (tenants or {}).get(tenant_id) or {}
        start = int(t.get('vmid_range_start', 0) or 0)
        end = int(t.get('vmid_range_end', 0) or 0)
        if start <= 0 or end <= 0 or end < start:
            return 0, 0
        return start, end
    except Exception as e:
        logging.debug(f"[vmid-range] lookup failed for {tenant_id}: {e}")
        return 0, 0


def check_tenant_vmid(tenant_id, vmid):
    """Return (ok, message). A tenant with a configured range may only create inside it.

    Unlike the quota this does NOT honour quota_enforcement: a range is not a soft ceiling you
    can be over by one, it is the boundary that stops two tenants colliding on the same id. A
    'warn' here would just let the collision happen quietly. No range configured → always ok,
    which is every install that has not set one."""
    try:
        start, end = tenant_vmid_range(tenant_id)
    except TenantRangeUnknown:
        # NS Oct 2026 - an unreadable tenant table read as "no range" and let every VMID
        # through. Judged below as if a range were set, and a VMID to judge is refused.
        start = end = None
    if start == 0:
        return True, ''
    _unknown = 'Cannot verify the tenant VMID range right now - check the server logs'
    # NS Oct 2026 - a list or an object passed for "nothing to judge" below, and a list still
    # reaches PVE as a VMID once it is form-encoded (#1081, #1056). A string PVE cannot read
    # as a number it refuses itself.
    if vmid is not None and not isinstance(vmid, (int, str)):
        if start is None:
            return False, _unknown
        return False, f'A VMID here is one whole number inside this tenant\'s range ({start}-{end})'
    try:
        v = int(vmid)
    except (TypeError, ValueError):
        return True, ''      # nothing to judge; PVE allocates and the id lands wherever it lands
    if start is None:
        logging.error(f"[vmid-range] tenant table unreadable, refusing VMID {v} for {tenant_id!r}")
        return False, _unknown
    if start <= v <= end:
        return True, ''
    return False, f'VMID {v} is outside this tenant\'s range ({start}-{end})'


# =============================================================================
# VM-LEVEL ACCESS CONTROL
# Fine-grained permissions for individual VMs/CTs
# Users can be granted or denied access to specific VMs
#
# AI-assisted: Initial structure suggested by Claude, then customized
# =============================================================================

VM_ACLS_FILE = os.path.join(CONFIG_DIR, 'vm_acls.json')

# What an ACL row with inherit_role=True actually hands out. It is a fixed set, not the
# beneficiary's own role, and it is the DEFAULT for a new row - so the grant-ceiling check
# on the write path has to weigh THIS, not the (unused) explicit permission list. MK Sep 2026
ACL_INHERITED_VM_PERMISSIONS = ('vm.view', 'vm.start', 'vm.stop', 'vm.restart', 'vm.console',
                                'vm.snapshot', 'vm.migrate', 'vm.clone', 'vm.config', 'vm.backup')


def acl_row_groups(acl) -> list:
    """The directory groups a VM-ACL row grants its VM to, as stored. MK Dec 2026 (#635)"""
    named = acl.get('groups') if isinstance(acl, dict) else None
    if not isinstance(named, (list, tuple)):
        return []
    return [g for g in named if isinstance(g, str) and g.strip()]


def _request_memo(name: str):
    """A dict on Flask's request global, made on first use; None outside a request, where
    nothing is memoised. It lives for one request and is never shared with another."""
    try:
        from flask import g, has_request_context
        if not has_request_context():
            return None
        memo = getattr(g, name, None)
        if memo is None:
            memo = {}
            setattr(g, name, memo)
        return memo
    except Exception:
        return None


def _group_names(groups) -> tuple:
    """The groups an account dict carries, as a key: sorted, text only."""
    return tuple(sorted(g for g in (groups or ()) if isinstance(g, str)))


# the memos one request keeps of what it read for the authorization of its calls
_REQUEST_AUTHZ_MEMOS = ('_acl_group_keys_memo', '_acl_group_scope_memo', '_acl_scoped_memo',
                        '_pool_perms_memo')


def forget_request_authz_memos():
    """Drop what this request has kept of group memberships, ACL scopes and pool grants.

    MK Dec 2026 - for a request that lives on and asks again: an open console is one request
    for hours and checks the account every 30 s. Its first check kept the groups the account
    had then, so a member the directory dropped kept the console of the group's VM, and a
    pool grant revoked kept it as well. Every other request asks once and ends. (#635)"""
    for name in _REQUEST_AUTHZ_MEMOS:
        memo = _request_memo(name)
        if memo:
            memo.clear()


class _GroupsUnread:
    """A memo entry: the groups of the account did not read in this request."""
    __slots__ = ('error',)

    def __init__(self, error):
        self.error = error


def acl_group_keys(username: str, groups=None) -> frozenset:
    """The spellings a group named on a VM-ACL row is matched against for `username`: the
    groups its last sign-in stored (plus `groups`, the ones an in-flight account carries),
    lowercased, each as stored and by its bare name - the matching the pool grants use.

    MK Dec 2026 - one indexed read of the account row, memoised for the request like
    _pool_perms_for, so a loop over the ACL rows of a cluster asks it once. Raises when the
    row cannot be read: whoever asks knows whether that has to mean "no grant" or "confined".
    A failed read is kept for the request as well: a list asked it again per guest, and every
    gate of the request gives the same answer that way. The next request reads again. (#635)"""
    if not username:
        return frozenset()
    key = (username, _group_names(groups))
    memo = _request_memo('_acl_group_keys_memo')
    if memo is not None and key in memo:
        hit = memo[key]
        if isinstance(hit, _GroupsUnread):
            raise LookupError(f"the directory groups of '{username}' did not read in this "
                              f"request: {hit.error}")
        return hit
    try:
        keys = frozenset(get_db().directory_group_keys(username, list(key[1])))
    except Exception as e:
        if memo is not None:
            memo[key] = _GroupsUnread(e)
        raise
    if memo is not None:
        memo[key] = keys
    return keys


def acl_group_keys_for(rows, username: str, groups=None) -> frozenset:
    """acl_group_keys when one of the ACL rows `rows` names a group, else the empty set
    without reading anything. Raises as acl_group_keys does."""
    if not username or not any(acl_row_groups(a) for a in rows):
        return frozenset()
    return acl_group_keys(username, groups)


def _row_names_a_group_of(acl, username, group_keys=None) -> bool:
    named = acl_row_groups(acl)
    if not named or not username:
        return False
    keys = acl_group_keys(username) if group_keys is None else group_keys
    return any(g.strip().lower() in keys for g in named)


def acl_grants_user(acl, username: str, group_keys=None) -> bool:
    """Does this one VM-ACL row grant `username` access?

    Nine places asked this question and one of them asked it differently:
    caller_is_scoped() tested `username in users` and left out the `'*'` wildcard
    that every other gate honours. So a user whose ONLY reach into a cluster was a
    wildcard ACL was classified as "not confined" and handed the whole-cluster
    views, while user_can_access_vm() correctly treated them as ACL-scoped. One
    definition now, so the two cannot drift apart again. MK Sep 2026

    Note this is the *membership* question. The narrower "is this caller confined
    to specific VMs" question in user_can_access_vm deliberately counts explicit
    names only - a wildcard row confines nobody - and is left alone.

    MK Dec 2026 - a row may name directory groups as well, matched against the
    groups the account's last sign-in stored as a pool grant on a group is. group_keys:
    those spellings when the caller has them already (acl_group_keys_for); without them
    they are read when the row names a group, and a failed read raises. (#635)
    """
    if not isinstance(acl, dict):
        return False
    members = acl.get('users') or []
    if username in members or '*' in members:
        return True
    return _row_names_a_group_of(acl, username, group_keys)


def acl_names_user(acl, username: str, group_keys=None) -> bool:
    """Whether the row names the account itself or one of its groups: the confinement
    question. The '*' wildcard names nobody. MK Dec 2026 (#635)"""
    if not isinstance(acl, dict) or not username:
        return False
    if username in (acl.get('users') or []):
        return True
    return _row_names_a_group_of(acl, username, group_keys)


class _AclSnapshot(_Snapshot):
    """The VM-ACL snapshot, with the clusters one of whose rows names a directory group.

    MK Dec 2026 - worked out once per load (the cache keeps it for the TTL), so the per-guest
    gate on a cluster without a group row reads no group and looks at no row for one. (#635)"""
    __slots__ = ('group_clusters',)

    def __init__(self, *args, unavailable=False, **kwargs):
        super().__init__(*args, unavailable=unavailable, **kwargs)
        self.group_clusters = frozenset(
            cid for cid, rows in self.items()
            if isinstance(rows, dict) and any(acl_row_groups(a) for a in rows.values()))


def load_vm_acls() -> dict:
    """Load VM access control lists from SQLite database
    
    SQLite migration
    
    Structure:
    {
        "cluster_id": {
            "100": {  # vmid
                "users": ["user1", "user2"],  # users with access
                "groups": ["Team-Web"],  # directory groups with access (#635)
                "permissions": ["vm.view", "vm.console"],  # specific perms
                "inherit_role": true  # the fixed set ACL_INHERITED_VM_PERMISSIONS, not the role
            }
        }
    }
    """
    try:
        db = get_db()
        return _AclSnapshot(db.get_all_vm_acls())
    except Exception as e:
        logging.error(f"Failed to load VM ACLs from database: {e}")
        # Legacy fallback
        if os.path.exists(VM_ACLS_FILE):
            try:
                with open(VM_ACLS_FILE, 'r') as f:
                    return _AclSnapshot(json.load(f))
            except Exception:
                pass
    # NOT an empty ACL table - we do not know what the ACLs are.
    return _Snapshot(unavailable=True)


def cluster_names_groups(acls, cluster_id: str) -> bool:
    """Whether a VM-ACL row of the cluster names a directory group: the flag the load set, so
    the answer costs no scan; a mapping a caller built itself is looked through instead."""
    flagged = getattr(acls, 'group_clusters', None)
    if flagged is not None:
        return cluster_id in flagged
    rows = acls.get(cluster_id) or {}
    return isinstance(rows, dict) and any(acl_row_groups(a) for a in rows.values())


def save_vm_acls(acls: dict):
    """Save VM ACLs to SQLite database. True when it wrote.
    
    SQLite migration
    """
    if store_unavailable(acls):
        # save_all_vm_acls only upserts, so this cannot clear the table the way the
        # role writer could - but writing back a snapshot that never loaded is still
        # writing a decision we did not make. Refuse, and keep the pair symmetric so
        # a future delete in save_all_vm_acls does not turn this into a wipe.
        logging.error("[RBAC] refusing to write VM ACLs from a snapshot that failed "
                      "to load")
        return False
    try:
        db = get_db()
        db.save_all_vm_acls(acls)
        return True
    except Exception as e:
        logging.error(f"Failed to save VM ACLs: {e}")
        return False
    finally:
        # NS Oct 2026 - the writer drops the cached copy itself, so a caller that forgets
        # to cannot leave a revoked or a new grant unseen for the TTL (#1007)
        invalidate_vm_acls_cache()

_vm_acls_cache = None

# MK: Pool membership cache - Jan 2026
# Structure: {cluster_id: {'data': {vmid: pool_id, ...}, 'timestamp': time, 'refreshing': bool}}
# TTL: 300 seconds (5 min) - pools don't change often
# Stale TTL: 30 seconds - return stale data while refreshing in background
_pool_membership_cache = {}
# Bumped by every invalidate_pool_cache(). A rebuild captures it before it starts reading and
# refuses to publish if it changed meanwhile — otherwise a revocation that lands during the
# seconds a rebuild spends on the network gets overwritten by the pre-revocation snapshot.
_pool_cache_generation = 0
# MK Dec 2026 - Incus phase 3b: and per cluster, bumped by drop_pool_cache. A rebuild of a
# cluster refuses to publish when either moved; nothing but drop_pool_cache moves this one
_pool_cache_cluster_gen = {}
POOL_CACHE_TTL = 300  # 5 minutes - pools rarely change
POOL_CACHE_STALE_TTL = 30  # Return stale data for 30s while refreshing
_pool_cache_lock = threading.Lock()
# MK Jun 2026 (#555) — when a build can't enumerate members (token lacks Pool.Audit,
# member fetch errored, or a remote cluster is mid-connect) it produced an EMPTY map
# that got pinned fresh for the full TTL — so every pool-only portal user resolved to
# nothing for 5 min with no signal and no retry. Cache such a result for only this
# short window so it self-heals, and shout once so the operator can fix the token.
POOL_CACHE_EMPTY_TTL = 25


def _stamp_pool_cache(cluster_id, pools, membership, had_error, mgr=None):
    """Return the timestamp to cache a freshly-built membership map under. A build
    that saw pools but resolved zero members (or hit a fetch error) is suspect —
    don't pin it as fresh; date it so it expires in POOL_CACHE_EMPTY_TTL and warn."""
    import time as _t
    now = _t.time()
    # MK Dec 2026 - Incus phase 3b: the projects of an Incus cluster are its pools. A list of them
    # that was not read (an UnreadList) is no cluster without pools, and a project without guests
    # is empty as read: its guest list answered (incus_projects.get_pool_members raises when not)
    unread = getattr(pools, 'unavailable', False) is True
    empty_read = getattr(mgr, 'cluster_type', None) == 'incus' and not had_error
    suspect = bool(pools) and ((not membership and not empty_read) or had_error)
    if unread:
        logging.warning(f"[POOL-CACHE] cluster {cluster_id}: the pools were not read "
                        f"({str(getattr(pools, 'text', '') or 'no answer')[:200]}), retrying soon")
        return now - (POOL_CACHE_TTL - POOL_CACHE_EMPTY_TTL)
    if suspect and getattr(mgr, 'cluster_type', None) == 'incus':
        logging.warning(f"[POOL-CACHE] cluster {cluster_id}: the guests of a project could not be told "
                        f"(its list keeps failing), retrying soon")
        return now - (POOL_CACHE_TTL - POOL_CACHE_EMPTY_TTL)
    if suspect:
        logging.warning(
            f"[POOL-CACHE] cluster {cluster_id}: {len(pools)} pool(s) but {len(membership)} "
            f"member(s) resolved{' (member fetch errored)' if had_error else ''} — the cluster "
            f"API token likely lacks Pool.Audit; pool-based portal/console access won't work "
            f"until the token can enumerate pool members. Retrying soon."
        )
        # date it so age already exceeds (TTL - EMPTY_TTL) -> expires in ~EMPTY_TTL
        return now - (POOL_CACHE_TTL - POOL_CACHE_EMPTY_TTL)
    return now


def _refresh_pool_cache_async(cluster_id: str):
    """Background refresh of pool cache - doesn't block requests"""
    global _pool_membership_cache

    with _pool_cache_lock:
        _gen = (_pool_cache_generation, _pool_cache_cluster_gen.get(cluster_id, 0))

    try:
        if cluster_id not in cluster_managers:
            return
        
        mgr = cluster_managers[cluster_id]
        pools = mgr.get_pools()
        
        membership = {}
        had_error = False
        for pool in pools:
            pool_id = pool.get('poolid')
            if not pool_id:
                continue

            try:
                pool_data = mgr.get_pool_members(pool_id)
                members = pool_data.get('members', [])

                for member in members:
                    vmid = member.get('vmid')
                    mtype = member.get('type')
                    if vmid and mtype in ('qemu', 'lxc'):
                        membership[f"{vmid}:{mtype}"] = pool_id
            except Exception as e:
                had_error = True
                logging.warning(f"[POOL-CACHE] Error getting members for pool {pool_id}: {e}")
                continue

        with _pool_cache_lock:
            if (_pool_cache_generation, _pool_cache_cluster_gen.get(cluster_id, 0)) != _gen:
                # someone revoked a grant while we were reading — our snapshot predates it
                _pool_membership_cache.pop(cluster_id, None)
                logging.info(f"[POOL-CACHE] Discarded refresh for {cluster_id} — invalidated mid-read")
                return
            _pool_membership_cache[cluster_id] = {
                'data': membership,
                'timestamp': _stamp_pool_cache(cluster_id, pools, membership, had_error, mgr),
                'refreshing': False
            }

        logging.info(f"[POOL-CACHE] Refreshed cache for cluster {cluster_id}: {len(membership)} VMs in pools")
        
    except Exception as e:
        logging.error(f"[POOL-CACHE] Error refreshing cache for {cluster_id}: {e}")
        with _pool_cache_lock:
            if cluster_id in _pool_membership_cache:
                _pool_membership_cache[cluster_id]['refreshing'] = False

def get_pool_membership_cache(cluster_id: str) -> dict:
    """Get cached pool memberships for a cluster
    
    Returns {vmid:type: pool_id, ...} mapping
    Uses stale-while-revalidate pattern for better performance
    """
    global _pool_membership_cache
    
    now = time.time()
    
    with _pool_cache_lock:
        cache_entry = _pool_membership_cache.get(cluster_id)
        
        # No cache at all - need synchronous refresh
        if not cache_entry:
            _pool_membership_cache[cluster_id] = {'data': {}, 'timestamp': 0, 'refreshing': True}
    
    if cache_entry:
        age = now - cache_entry.get('timestamp', 0)
        
        # Cache is fresh - return immediately
        if age < POOL_CACHE_TTL:
            return cache_entry.get('data', {})
        
        # Cache is stale but usable - return it and refresh in background
        if age < POOL_CACHE_TTL + POOL_CACHE_STALE_TTL:
            if not cache_entry.get('refreshing'):
                with _pool_cache_lock:
                    _pool_membership_cache[cluster_id]['refreshing'] = True
                threading.Thread(target=_refresh_pool_cache_async, args=(cluster_id,), daemon=True).start()
            return cache_entry.get('data', {})
    
    # Cache too old or missing - do synchronous refresh (only on first load)
    if cluster_id not in cluster_managers:
        return cache_entry.get('data', {}) if cache_entry else {}
    
    with _pool_cache_lock:
        _gen = (_pool_cache_generation, _pool_cache_cluster_gen.get(cluster_id, 0))

    try:
        mgr = cluster_managers[cluster_id]
        pools = mgr.get_pools()
        
        membership = {}
        had_error = False
        for pool in pools:
            pool_id = pool.get('poolid')
            if not pool_id:
                continue

            try:
                pool_data = mgr.get_pool_members(pool_id)
                members = pool_data.get('members', [])

                for member in members:
                    vmid = member.get('vmid')
                    mtype = member.get('type')
                    if vmid and mtype in ('qemu', 'lxc'):
                        membership[f"{vmid}:{mtype}"] = pool_id
            except Exception:
                had_error = True
                continue

        with _pool_cache_lock:
            if (_pool_cache_generation, _pool_cache_cluster_gen.get(cluster_id, 0)) != _gen:
                _pool_membership_cache.pop(cluster_id, None)
                logging.info(f"[POOL-CACHE] Discarded initial build for {cluster_id} — invalidated mid-read")
                return membership          # answer THIS caller, but publish nothing
            _pool_membership_cache[cluster_id] = {
                'data': membership,
                'timestamp': _stamp_pool_cache(cluster_id, pools, membership, had_error, mgr),
                'refreshing': False
            }

        logging.info(f"[POOL-CACHE] Initial cache for cluster {cluster_id}: {len(membership)} VMs in pools")
        return membership
        
    except Exception as e:
        logging.error(f"[POOL-CACHE] Error getting pool cache for {cluster_id}: {e}")
        return cache_entry.get('data', {}) if cache_entry else {}

def invalidate_pool_cache(cluster_id: str = None):
    """Invalidate pool membership cache"""
    global _pool_membership_cache, _pool_cache_generation
    with _pool_cache_lock:
        # sec (audit): a rebuild reads every pool over the network, which takes seconds. An
        # admin who removed a VM from a pool in that window called this, we popped the entry —
        # and then the in-flight rebuild wrote its PRE-revocation snapshot back with a fresh
        # timestamp, re-pinning the revoked grant for another full TTL and silently undoing
        # the invalidation. Bump a generation so a refresh that started earlier is discarded.
        _pool_cache_generation += 1
        if cluster_id:
            _pool_membership_cache.pop(cluster_id, None)
        else:
            _pool_membership_cache = {}

def drop_pool_cache(cluster_id: str):
    """invalidate_pool_cache of one cluster that leaves the rebuilds of the others be: its
    entry goes, and a rebuild of it that started before refuses to publish. MK Dec 2026 -
    Incus phase 3b: a guest list of an Incus cluster that changed (a guest came, went or is in
    another project) calls this every few seconds where guests churn, and the global
    generation would throw away the rebuilds of every other cluster, each its own reads of PVE"""
    with _pool_cache_lock:
        _pool_cache_cluster_gen[cluster_id] = _pool_cache_cluster_gen.get(cluster_id, 0) + 1
        _pool_membership_cache.pop(cluster_id, None)


def get_vm_pool_cached(cluster_id: str, vmid: int, vm_type: str = None) -> str:
    """Get pool for a VM using cache
    
    Much faster than direct API calls - uses cached membership data
    """
    membership = get_pool_membership_cache(cluster_id)
    
    if vm_type:
        # Exact match
        return membership.get(f"{vmid}:{vm_type}")
    else:
        # Try both types
        return membership.get(f"{vmid}:qemu") or membership.get(f"{vmid}:lxc")

def _pool_perms_for(cluster_id: str, username: str, groups=None) -> dict:
    """get_user_pool_permissions, memoised for the current request.

    MK Sep 2026 (#773 scale follow-up): the per-VM authz loop over a /resources read on a
    large cluster called get_user_pool_permissions once PER VM with identical args — up to
    ~10k indexed SELECTs to answer one list. The grant set is the same for a given
    (cluster, user, groups) throughout a request, so memoise it on Flask's request global.
    Outside a request context (background workers, tests) it reads straight through; the memo
    only ever lives for one request, so there's no stale-grant window across requests, and
    writers (api/users pool grant/revoke) don't need to invalidate anything. Callers only read
    the returned dict, never mutate it, so sharing the memoised object is safe."""
    db = get_db()
    key = (cluster_id, username, tuple(sorted(groups or [])))
    try:
        from flask import g, has_request_context
        if has_request_context():
            memo = getattr(g, '_pool_perms_memo', None)
            if memo is None:
                memo = {}
                g._pool_perms_memo = memo
            if key not in memo:
                memo[key] = db.get_user_pool_permissions(cluster_id, username, groups)
            return memo[key]
    except Exception:
        pass
    return db.get_user_pool_permissions(cluster_id, username, groups)


def user_has_any_pool_access(user: dict, cluster_id: str) -> bool:
    """#555 — does this user hold ANY pool permission in this cluster?
    One cheap DB read, no membership scan. For the cluster gates."""
    if acts_as_admin(user):
        return True
    username = user.get('username', '')
    if not username:
        return False
    try:
        perms = _pool_perms_for(cluster_id, username, user.get('groups', []))
    except Exception as e:
        # NS Sep 2026 (audit) — this used to answer False, and False here does not mean
        # "no pool grant", it means "not confined by a pool". helpers.caller_is_scoped
        # asks this question to decide whether the caller is a plain cluster-wide
        # operator, and it wraps the call in its own try/except precisely so a failure
        # falls closed — but swallowing the error in here meant that except never fired
        # and an unreadable pool-permission table silently promoted every pool-scoped
        # caller to unconfined. Let it out; the caller is the one that knows what a
        # failure should mean.
        logging.error(f"[POOL] any-access check failed for {username}@{cluster_id}: {e}")
        raise
    return any(p for p in perms.values())


def get_user_pool_vmids(user: dict, cluster_id: str, permission: str = None, _perms: dict = None) -> set:
    """#555 — set of int vmids the user can reach via pool perms in this cluster.
    Reuses the pool-membership cache + a single DB read. Empty set if none.
    Only consulted for non-admins (list callers handle admin-all separately).

    permission=None (default) = VISIBILITY: any non-empty pool grant counts. This
    matches the pool model where 'pool.view' (not 'vm.view') is the see-the-members
    permission — so the portal list shows a pool's VMs to anyone with a grant on it.
    Pass a specific action perm (e.g. 'vm.start') to filter to pools where the user
    holds that perm (or pool.admin)."""
    username = user.get('username', '')
    if not username:
        return set()
    if _perms is not None:
        user_pool_perms = _perms
    else:
        try:
            user_pool_perms = _pool_perms_for(cluster_id, username, user.get('groups', []))
        except Exception as e:
            logging.error(f"[POOL] vmid-list failed for {username}@{cluster_id}: {e}")
            return set()
    if not user_pool_perms:
        return set()
    if permission is None:
        # visibility: any pool the user holds at least one (non-empty) permission on
        ok_pools = {pid for pid, perms in user_pool_perms.items() if perms}
    else:
        # action-specific: pool.admin grants everything, else the perm must be present
        ok_pools = {pid for pid, perms in user_pool_perms.items()
                    if 'pool.admin' in perms or permission in perms}
    if not ok_pools:
        return set()
    try:
        membership = get_pool_membership_cache(cluster_id)  # {'vmid:type': pool_id}
    except Exception as e:
        logging.error(f"[POOL] membership lookup failed for {username}@{cluster_id}: {e}")
        return set()
    out = set()
    for key, pid in membership.items():
        if pid in ok_pools:
            try:
                out.add(int(key.split(':', 1)[0]))
            except (ValueError, IndexError):
                continue
    return out

# NS Jul 2026 (scale) — short TTL for the VM-ACL cache. user_can_access_vm() calls
# get_vm_acls() once per VM on the console/action/pbs/user-listing paths, so a non-admin
# op over 1000 VMs did ~1000 full SQLCipher-decrypted reloads of the whole vm_acls table
# (~1.6ms each ≈ 1.6s of pure waste per request). ACLs are security-critical, so this stays
# CORRECT via complete write-invalidation — every writer (api/users set+delete, settings
# import) calls invalidate_vm_acls_cache(). The TTL is only a secondary safety net that
# bounds any hypothetically-missed invalidation to a few seconds; it is short on purpose.
_VM_ACLS_TTL = 30.0

def get_vm_acls():
    """Get VM ACLs with a short TTL cache (security-critical; writes invalidate).

    MK: was "always reload" for safety. NS Jul 2026: re-enabled the pre-existing
    _vm_acls_cache behind a 30s TTL now that every write path invalidates it — this
    kills the per-VM reload storm at 1000+-VM scale without a stale-authz window
    (a write nulls the cache immediately; the TTL only caps a missed invalidation).
    """
    global _vm_acls_cache, _vm_acls_cache_time
    now = time.monotonic()
    if _vm_acls_cache is not None and (now - _vm_acls_cache_time) < _VM_ACLS_TTL:
        return _vm_acls_cache
    fresh = load_vm_acls()
    if acls_unavailable(fresh):
        # never cache a failed load: a momentary DB hiccup would otherwise deny
        # every scoped user for the whole TTL, and a stale success is no better.
        return fresh
    _vm_acls_cache = fresh
    _vm_acls_cache_time = now
    return _vm_acls_cache

def invalidate_vm_acls_cache():
    global _vm_acls_cache, _vm_acls_cache_time
    _vm_acls_cache = None
    _vm_acls_cache_time = 0
    # MK Dec 2026 - and what this request worked out from the old rows: a write in the
    # request is read by the next check of the same request (#635)
    for name in ('_acl_group_scope_memo', '_acl_scoped_memo'):
        memo = _request_memo(name)
        if memo:
            memo.clear()

def _group_keys_or_unread(rows, user: dict, cluster_id: str):
    """(keys, unread): acl_group_keys_for over `rows` for the account, a failed read told apart
    as unread rather than raised. Unread, a row naming a group grants nothing to anyone it does
    not name itself, and every account counts as confined on the cluster. rows None: a row of
    the cluster is known to name a group, the keys are read without a look. MK Dec 2026 (#635)"""
    username = user.get('username', '')
    try:
        if rows is None:
            return acl_group_keys(username, user.get('groups')), False
        return acl_group_keys_for(rows, username, user.get('groups')), False
    except Exception as e:
        logging.error(f"[VM-ACL] directory groups of '{username}' unread - the rows naming "
                      f"groups on {cluster_id} grant nothing and confine: {e}")
        return frozenset(), True


# MK Dec 2026 - the per-guest gate asked the two below once per guest: one look over every
# row of the cluster for a group and one for the guests naming the account. On 10k rows that
# was ~8 ms a call, paid again for each guest of a list. Memoised for the request, keyed by
# cluster and account and held to the snapshot they came from (a reload, or a write in the
# request, is a new one), and a cluster without a group row skips the group part. (#635)

def _scope_key(cluster_id: str, user: dict) -> tuple:
    return (cluster_id, user.get('username', ''), _group_names(user.get('groups')))


def _acl_group_scope(acls, cluster_id: str, user: dict):
    """(keys, unread) of _group_keys_or_unread for the cluster's rows, without a look at them
    when the load found no group on the cluster."""
    key = _scope_key(cluster_id, user)
    memo = _request_memo('_acl_group_scope_memo')
    hit = memo.get(key) if memo is not None else None
    if hit is not None and hit[0] is acls:
        return hit[1]
    if cluster_names_groups(acls, cluster_id):
        out = _group_keys_or_unread(None, user, cluster_id)
    else:
        out = (frozenset(), False)
    if memo is not None:
        memo[key] = (acls, out)
    return out


def _acl_scoped_vmids(acls, cluster_id: str, user: dict) -> frozenset:
    """The guests of the cluster whose row names the account, itself or through one of its
    groups ('*' names nobody): the guests an account a row confines keeps. A row that is no
    mapping raises, as the look it replaces did."""
    key = _scope_key(cluster_id, user)
    memo = _request_memo('_acl_scoped_memo')
    hit = memo.get(key) if memo is not None else None
    if hit is not None and hit[0] is acls:
        return hit[1]
    username = user.get('username', '')
    gkeys, _ = _acl_group_scope(acls, cluster_id, user)
    rows = acls.get(cluster_id) or {}
    if gkeys:
        out = frozenset(int(v) for v, a in rows.items()
                        if (username in (a.get('users') or []) or _row_names_a_group_of(a, username, gkeys))
                        and str(v).lstrip('-').isdigit())
    else:
        out = frozenset(int(v) for v, a in rows.items()
                        if username in (a.get('users') or []) and str(v).lstrip('-').isdigit())
    if memo is not None:
        memo[key] = (acls, out)
    return out


def held_to_some_guests(user: dict, cluster_id: str) -> bool:
    """Whether a VM ACL row or a pool grant holds the account to some guests of the cluster,
    so that the role-wide grant of user_can_access_vm does not reach the others: a row that
    names it or one of its groups ('*' names nobody), a pool grant, or groups that could not
    be read. An ACL store or a grant table that could not be read holds it too.
    MK Jan 2027"""
    if acts_as_admin(user):
        return False
    acls = get_vm_acls()
    if acls_unavailable(acls):
        return True
    try:
        if _acl_group_scope(acls, cluster_id, user)[1] or _acl_scoped_vmids(acls, cluster_id, user):
            return True
        pools = _pool_perms_for(cluster_id, user.get('username', ''), user.get('groups', [])) or {}
    except Exception as e:
        logging.error(f"[VM-ACL] could not tell whether {user.get('username', '')} is held to some "
                      f"guests of {cluster_id}: {e}")
        return True
    return any(p for p in pools.values())


def denied_outright(user: dict, permission: str) -> bool:
    """Whether the account's own denials take `permission` away, whatever grants it.

    MK Dec 2026 - get_user_permissions subtracts the denials from the role, and an ACL row or a
    pool grant never asked: an account with vm.stop denied stopped every guest a row or a pool
    named it on, through the routes that ask the per-VM gate alone (power, console), while the
    snapshot routes kept the denial at their role gate. An addition never un-forbids. The
    denials are the ones get_user_permissions reads for the account's own tenant: its global
    ones, and those of an override for that tenant."""
    denied = set(user.get('denied_permissions') or ())
    tp = (user.get('tenant_permissions') or {}).get(user.get('tenant_id', DEFAULT_TENANT_ID))
    if isinstance(tp, dict):
        denied.update(tp.get('denied') or ())
    return permission in denied


def _user_can_access_vm_uncapped(user: dict, cluster_id: str, vmid: int, permission: str = 'vm.view', vm_type: str = None) -> bool:
    """Check if user can access a specific VM
    
    NS: Dec 2025 - VM ACLs are ADDITIVE, not restrictive
    MK: Jan 2026 - Added Pool Permission support
    
    Logic:
    1. Admin always has access
    2. If user has VM-specific ACL entry:
       - inherit_role=True: User can do ALL VM operations (full access)
       - inherit_role=False: User can ONLY do operations listed in permissions
    3. Check Pool Permissions (if VM is in a pool)
    4. If user not in ACL: fall back to user's general role permissions
    
    LW: Changed inherit_role=True to mean "full VM access" instead of "use role perms"
    This is more intuitive - adding someone to a VM ACL should grant them access to that VM
    """
    # MK: effective_role (token-scoped) wins over the stored role so an admin-owned
    # restricted token doesn't get the admin VM bypass below
    if acts_as_admin(user):
        return True
    # a denial wins over the ACL row and the pool grant below as it does over the role
    if denied_outright(user, permission):
        return False

    username = user.get('username', '')
    acls = get_vm_acls()
    if acls_unavailable(acls):
        # An unread ACL store is not an empty one. Reading it as empty lets this
        # function fall through to the role-wide grant below and hands a confined
        # user the whole cluster.
        logging.error(f"[VM-ACL] ACL store unavailable - denying {permission} for "
                      f"'{username}' on {cluster_id}/{vmid}")
        return False

    # LW: Debug logging to help troubleshoot ACL issues
    logging.debug(f"[VM-ACL] Checking access for user={username}, cluster={cluster_id}, vmid={vmid}, perm={permission}")
    # MK Dec 2026 - the count, not the keys: the f-string built and printed the vmid of every
    # row on each call whatever the log level, ~1 ms a guest on 10k rows (#635)
    logging.debug(f"[VM-ACL] ACL rows on the cluster: {len(acls.get(cluster_id) or {})}")
    
    # check VM-specific acl
    cluster_acls = acls.get(cluster_id, {})
    vm_acl = cluster_acls.get(str(vmid), {})
    
    if vm_acl:
        allowed_users = vm_acl.get('users', [])
        logging.debug(f"[VM-ACL] VM {vmid} ACL found, allowed users: {allowed_users}")
        
        # MK Dec 2026 - or one of the account's directory groups, read only for a row
        # that names a group (#635)
        named = acl_grants_user(vm_acl, username, frozenset())
        if not named and acl_row_groups(vm_acl):
            _gk, _unread = _group_keys_or_unread([vm_acl], user, cluster_id)
            if _unread:
                # the row may name them through a group, and then it alone decides this guest
                return False
            named = _row_names_a_group_of(vm_acl, username, _gk)
        # MK: If user is in the ACL whitelist, check their ACL permissions
        if named:
            if vm_acl.get('inherit_role', True):
                # inherit_role=True: FULL VM access (start, stop, console, etc.)
                # This means "this user has access to this VM"
                result = permission in ACL_INHERITED_VM_PERMISSIONS
                logging.debug(f"[VM-ACL] User {username} in ACL with inherit_role=True, checking {permission}: {result}")
                return result
            else:
                # inherit_role=False: use ONLY the VM-specific permissions
                vm_perms = vm_acl.get('permissions', [])
                result = permission in vm_perms
                logging.debug(f"[VM-ACL] User {username} in ACL with custom perms {vm_perms}, checking {permission}: {result}")
                return result
        else:
            logging.debug(f"[VM-ACL] User {username} NOT in ACL whitelist {allowed_users}")
        
        # User not in ACL whitelist - fall through to check pool permissions
    else:
        logging.debug(f"[VM-ACL] No ACL found for VM {vmid} in cluster {cluster_id}")
    
    # MK: Check Pool Permissions - Jan 2026
    # If VM is in a pool, check if user has permission via pool
    # Uses cached pool membership data to avoid API calls on every permission check
    try:
        pool_id = get_vm_pool_cached(cluster_id, vmid, vm_type)
        
        if pool_id:
            logging.debug(f"[POOL-PERM] VM {vmid} is in pool '{pool_id}' (cached)")
            
            # Get user's groups
            user_groups = user.get('groups', [])
            
            # Get user's pool permissions (request-memoised — same grants for every VM in the loop)
            user_pool_perms = _pool_perms_for(cluster_id, username, user_groups)
            
            # Check if user has required permission for this pool
            pool_perms = user_pool_perms.get(pool_id, [])
            
            if pool_perms:
                # pool.admin grants all permissions
                if 'pool.admin' in pool_perms:
                    logging.debug(f"[POOL-PERM] User {username} has pool.admin for pool '{pool_id}'")
                    return True
                
                if permission in pool_perms:
                    logging.debug(f"[POOL-PERM] User {username} has {permission} for pool '{pool_id}'")
                    return True

                # NS Sep 2026 (#793) — a non-empty grant on the pool confers VISIBILITY of its
                # members. vm.view can't be stored in a grant at all: POOL_PERMISSIONS (users.py) is
                # the allowlist the grant endpoint validates against and has never carried it, so
                # for vm.view the exact match above could only ever be satisfied by pool.admin. Once
                # 6441b70 correctly stopped pool-scoped callers falling through to the blanket
                # role-level vm.view, every preset below Admin started listing an EMPTY pool, and
                # the only way to make a VM appear was to hand out pool.admin — which carries
                # vm.delete. get_user_pool_vmids already draws this line (its `permission is None`
                # arm); the inventory gate never learned it. Actions stay on the exact match above:
                # this only answers "may they SEE it".
                if permission in ('vm.view', 'pool.view'):
                    logging.debug(f"[POOL-PERM] {username} holds {pool_perms} on '{pool_id}' → visibility")
                    return True

                logging.debug(f"[POOL-PERM] User {username} has pool perms {pool_perms} but not {permission}")
            else:
                logging.debug(f"[POOL-PERM] User {username} has no permissions for pool '{pool_id}'")
    except Exception as e:
        logging.error(f"[POOL-PERM] Error checking pool permission: {e}")
    
    # no VM-specific ACL or pool permission matched.
    # MK Jun 2026 (sec-review): the general-role fall-through may ONLY grant blanket
    # access to VMs on clusters the user belongs to via their TENANT. A user who merely
    # *reached* this cluster through a VM-ACL or pool grant (cluster not in their tenant
    # set) must NOT inherit role-wide control of every VM here — only the specific ACL/
    # pool VMs handled above. Without this, #555's pool cluster-reach (and the older
    # #248 VM-ACL reach) let a pool-/ACL-scoped user drive every VM on the cluster.
    # MK Oct 2026 - a portal_only account has the guests an ACL row or a pool grant names,
    # the ones the portal lists, and never the role-wide grant below. On a cluster without
    # an ACL row for it that grant made every guest its own to stop, through the portal's
    # power route and the console as well.
    if portal_only_holds(user):
        logging.debug(f"[VM-ACL] {username} is portal_only, no ACL or pool grant for VM {vmid} → deny {permission}")
        return False
    tenant_clusters = get_user_clusters(user, include_pools=False)
    if tenant_clusters is not None and cluster_id not in tenant_clusters:
        logging.debug(f"[VM-ACL] {username} reached {cluster_id} only via ACL/pool; no grant for VM {vmid} → deny {permission}")
        return False
    # MK Aug 2026 (sec-report, symplasson): a user EXPLICITLY scoped to specific VMs via VM-ACL
    # in this cluster (the Client Portal setup — an admin granted them "their" VMs) must not
    # fall through to the role-wide grant for a VM they were never granted, just because their
    # tenant happens to own the cluster. The ACL scope wins for per-VM ops — this keeps the
    # decision consistent with get_user_vms() (what the portal uses to decide what to SHOW).
    # Without it a portal user could substitute a foreign vmid on the console and reach a VM
    # outside their grant. Explicit membership only ('*' grants are handled at the top gate).
    # a row naming one of their groups confines them as one naming them does, and
    # groups that could not be read confine as well; both once per request (#635)
    groups_unread = _acl_group_scope(acls, cluster_id, user)[1]
    acl_scoped = _acl_scoped_vmids(acls, cluster_id, user)
    scoped_vms = set(acl_scoped)
    # a user with ANY explicit per-resource grant (a VM-ACL row OR a pool permission) is confined
    # to their granted resources — even when live pool membership can't be resolved to concrete
    # vmids, so an unresolvable pool membership fails CLOSED (deny) instead of widening to the
    # whole tenant cluster. Pure operators (no ACL, no pool grant) keep cluster-wide access.
    # Resolve the pool grant ONCE and reuse it via _perms= below, so this per-VM authz path stays
    # a single lookup instead of two (and _pool_perms_for memoises the DB read across the request).
    has_pool_grant = False
    try:
        _pp = _pool_perms_for(cluster_id, username, user.get('groups', []))
        has_pool_grant = any(p for p in (_pp or {}).values())
        if has_pool_grant:
            scoped_vms |= get_user_pool_vmids(user, cluster_id, _perms=_pp)
    except Exception as _pe:
        logging.error(f"[VM-ACL] pool-scope lookup failed for {username}@{cluster_id}: {_pe} → fail closed")
        has_pool_grant = True   # unknown → treat as scoped (deny), never widen to the cluster
    try:
        _req_vmid = int(vmid)
    except (ValueError, TypeError):
        _req_vmid = None   # non-numeric vmid → out-of-scope for a scoped user (fail closed), no raise
    if (acl_scoped or has_pool_grant or groups_unread) and _req_vmid not in scoped_vms:
        logging.debug(f"[VM-ACL] {username} is ACL/pool-scoped on {cluster_id}; VM {vmid} not among its {len(scoped_vms)} → deny {permission}")
        return False
    result = has_permission(user, permission)
    logging.debug(f"[VM-ACL] Fallback to general permission check for {permission}: {result}")
    return result


def _within_token_role(user: dict, permission: str) -> bool:
    """An API token must not exceed its own role through an object grant.

    NS Sep 2026 (audit) — effective_role exists only for API-token auth
    (utils/auth.build_authz_user sets it under `if session.get('api_token')`), and it is
    the role the token was minted with, floored to the owner's. Object grants ignored it:
    a VM ACL row or a pool grant on the OWNER's account returned True for vm.delete even
    on a token the owner had deliberately scoped to viewer. The token's whole point is
    being weaker than the account, and the ACL handed the difference straight back.

    Deliberately a no-op for anything that is not a reduced token. VM ACLs are ADDITIVE by
    design — that is the documented model — so capping an ordinary session by its role
    would delete the feature rather than fix a hole. Only a token whose effective_role
    differs from the stored role is capped, and only to what that role grants.
    """
    eff = user.get('effective_role')
    if not eff or eff == user.get('role'):
        return True
    # MK Sep 2026 — resolve a CUSTOM effective_role the same way everything else does. This
    # asked get_role_permissions_for_user for the caller's own tenant, while
    # get_user_permissions asks _tenant_defining_role first; for a token minted with a
    # tenant custom role whose holder sits in the default tenant the two then disagreed
    # outright. Measured: the permission list resolved 'ops' to vm.view/vm.start/vm.config
    # while this ceiling resolved it to nothing, so the route gate said yes and the object
    # gate said no to every per-VM operation — a custom-role token could touch no guest at
    # all. Fails closed, so it read as "tokens are broken" rather than as a hole, but the
    # two must give one answer. The owner ceiling still applies on top (_token_owner_capped
    # in get_user_permissions), so this cannot lift a token above the account that minted it.
    _tid = user.get('tenant_id')
    allowed = get_role_permissions_for_user({'role': eff, 'tenant_id': _tid},
                                            _tenant_defining_role(eff, _tid))
    return permission in (allowed or [])


def token_role_tenant(owner: dict, role: str):
    """The tenant an API token of `owner` resolves `role` in, or None when the token may
    not carry that role.

    NS Oct 2026 - a custom role is found by name, and _tenant_defining_role moves a
    default-tenant caller into whichever tenant defines it. For an account an admin put
    on a tenant role that is the point. A token's role is picked by its owner, so a
    default-tenant user minted one with another tenant's role and acted in that tenant's
    clusters. The role has to resolve where the owner does: in their own tenant, or in
    the one their own role already places them in. A global admin is not confined to a
    tenant and may name any role that resolves.
    """
    tid = owner.get('tenant_id') or DEFAULT_TENANT_ID
    if not role or role in BUILTIN_ROLES:
        return tid
    custom = get_custom_roles()
    if store_unavailable(custom):
        return None
    used = _tenant_defining_role(role, tid)
    # deleted, misspelt, or defined by more than one tenant
    if (role not in ((custom.get('tenants') or {}).get(used) or {})
            and role not in (custom.get('global') or {})):
        return None
    if owner.get('role') == ROLE_ADMIN and not _admin_is_capped_in_own_tenant(owner):
        return used
    home = _tenant_defining_role(owner.get('role') or ROLE_VIEWER, tid)
    return used if used in (tid, home) else None


def user_can_access_vm(user: dict, cluster_id: str, vmid: int, permission: str = 'vm.view', vm_type: str = None) -> bool:
    """Per-VM authorization, with the API-token ceiling applied to the result.

    The decision itself lives in _user_can_access_vm_uncapped. The cap is applied HERE,
    once, rather than at each of its five grant points — the #941 follow-up was a lesson
    in what happens when a guard is added to the path you happened to read instead of to
    the place every path passes through.

    user_vm_access gives the same answer for many guests at once: a branch added to either
    goes into the other.
    """
    if not _user_can_access_vm_uncapped(user, cluster_id, vmid, permission, vm_type):
        return False
    if not _within_token_role(user, permission):
        logging.debug(f"[TOKEN-CEILING] {user.get('username','')} denied {permission} on "
                      f"{cluster_id}/{vmid}: token role {user.get('effective_role')!r} "
                      f"does not carry it")
        return False
    return True


def pool_move_gains(user: dict, cluster_id: str, vmid: int, pool_id: str, vm_type: str = None) -> list:
    """What `user` would hold on a guest after moving it into `pool_id` and does not hold on
    it now: the permissions of their grant on that pool the guest's current place denies.
    Empty when the move hands them nothing.

    NS Jan 2027 - a guest's rights are read from the pool it is in at that moment, so a
    caller with vm.config where the guest sits and a wider grant on a second pool moved it
    there and had console, power and the rest on it. pool.admin is asked under its own name:
    the pool arm lets it stand for any permission, vm.restart too, which no grant can list.
    pool.view is left out, it says no more than that they see the guest, which the caller
    settled. The uncapped decision is asked: an API token is held to its role on the guest
    before the move and after it, and capped here pool.admin, in no role, would count as
    gained on every move of such a token. A permission the account is denied is not held
    after the move either, so it is no gain; pool.admin is kept in, a denial of that name
    takes none of what it stands for."""
    target = (_pool_perms_for(cluster_id, user.get('username', ''),
                              user.get('groups', [])) or {}).get(pool_id) or []
    return [p for p in target if p != 'pool.view'
            and (p == 'pool.admin' or not denied_outright(user, p))
            and not _user_can_access_vm_uncapped(user, cluster_id, vmid, p, vm_type)]


def vm_grant_carries(user: dict, cluster_id: str, vmid: int, permission: str, vm_type: str = None) -> bool:
    """Whether an ACL row or a pool grant of the account carries `permission` on this guest,
    leaving its role aside. For a route whose role permission is another name than the one a
    grant carries (backup now asks backup.create of the role, a grant carries vm.backup):
    the grant alone is enough there, as user_can_access_vm lets it be on the guest. The row
    naming the account decides before the pool, a denial and the token ceiling hold. MK Dec 2026"""
    if not user or acts_as_admin(user):
        return False
    if denied_outright(user, permission) or not _within_token_role(user, permission):
        return False
    username = user.get('username', '')
    acls = get_vm_acls()
    if acls_unavailable(acls):
        return False
    row = (acls.get(cluster_id) or {}).get(str(vmid))
    # MK Dec 2026 - the row naming the account or '*' first: that answer needs no group, and
    # a failed read of the groups took it away as well (#635)
    named = bool(row) and acl_grants_user(row, username, frozenset())
    if not named and acl_row_groups(row):
        try:
            named = _row_names_a_group_of(row, username, acl_group_keys(username, user.get('groups')))
        except Exception as e:
            # the row may name them through a group and then decides alone: no answer is no
            logging.error(f"[VM-ACL] directory groups of '{username}' unread on {cluster_id}/{vmid}: {e}")
            return False
    if named:
        if row.get('inherit_role', True):
            return permission in ACL_INHERITED_VM_PERMISSIONS
        return permission in (row.get('permissions') or [])
    try:
        pool_id = get_vm_pool_cached(cluster_id, vmid, vm_type)
        if not pool_id:
            return False
        perms = _pool_perms_for(cluster_id, username, user.get('groups', [])).get(pool_id) or []
    except Exception as e:
        logging.error(f"[POOL-PERM] grant of {username} on {cluster_id}/{vmid} unread: {e}")
        return False
    return 'pool.admin' in perms or permission in perms


def user_vm_access(user: dict, cluster_id: str, permission: str = 'vm.view'):
    """user_can_access_vm for many guests of one cluster. Returns allowed(vmid, vm_type=None),
    which gives that function's answer for each guest (allowed.everything, where it is set:
    the answer is yes for every one of them); what does not depend on the guest
    (the ACL rows naming the account, its pool grants, tenant clusters, role and token
    ceiling) is read once here, so a guest costs a few dict lookups.

    MK Nov 2026 - the stream's 'resources' filter asked user_can_access_vm guest by guest, four
    or five SQL statements each, and one non-admin stream on a 10k-guest cluster held the hub
    2.5 to 5 s per frame. Build it once per frame and account; never keep it longer, a revoked
    grant has to take effect on the next frame. The two have to stay alike branch for branch
    (tests/test_user_vm_access.py holds one against the other): a change there goes here."""
    if not user:
        return lambda vmid, vm_type=None: False
    # the ceiling depends on the token's role alone, so it decides for every guest at once
    if not _within_token_role(user, permission):
        return lambda vmid, vm_type=None: False
    if acts_as_admin(user):
        return lambda vmid, vm_type=None: True
    if denied_outright(user, permission):
        return lambda vmid, vm_type=None: False

    username = user.get('username', '')
    acls = get_vm_acls()
    if acls_unavailable(acls):
        logging.error(f"[VM-ACL] ACL store unavailable - denying {permission} for "
                      f"'{username}' on every guest of {cluster_id}")
        return lambda vmid, vm_type=None: False
    cluster_acls = acls.get(cluster_id, {})
    # a row that is no mapping (only the legacy JSON fallback hands one over) made
    # user_can_access_vm raise on its guest for anyone: a store that did not load, not no row
    unreadable = any(not isinstance(a, dict) for a in cluster_acls.values())
    # MK Dec 2026 - the account's directory groups, when a row names a group. Unread,
    # a row naming a group decides its guest as no, and the account counts as confined (#635)
    gkeys, groups_unread = _acl_group_scope(acls, cluster_id, user)
    # a guest whose own row names the account (or '*', or one of its groups) is decided by
    # that row and nothing else
    by_row = {}
    for key, vm_acl in cluster_acls.items():
        if not isinstance(vm_acl, dict) or not vm_acl:
            continue
        if acl_grants_user(vm_acl, username, gkeys):
            if vm_acl.get('inherit_role', True):
                by_row[key] = permission in ACL_INHERITED_VM_PERMISSIONS
            else:
                by_row[key] = permission in vm_acl.get('permissions', [])
        elif groups_unread and acl_row_groups(vm_acl):
            by_row[key] = False
    if unreadable:
        # MK Dec 2026 - a readable row naming the account still decides its own guest, as in
        # user_can_access_vm, which reads that row before anything else; every other answer
        # depends on the unreadable row and is no
        logging.error(f"[VM-ACL] an ACL row of {cluster_id} is unreadable - denying {permission} "
                      f"for '{username}' on every guest of {cluster_id} its own row does not grant")
        return lambda vmid, vm_type=None: by_row.get(str(vmid)) is True

    # a grant table that could not be read skips the pool step and confines below
    pool_unread = False
    try:
        pool_perms = _pool_perms_for(cluster_id, username, user.get('groups', [])) or {}
    except Exception as e:
        logging.error(f"[POOL-PERM] Error checking pool permission: {e}")
        pool_perms, pool_unread = {}, True
    granting_pools = {pid for pid, perms in pool_perms.items()
                      if perms and ('pool.admin' in perms or permission in perms
                                    or permission in ('vm.view', 'pool.view'))}
    membership = {}
    if granting_pools:
        try:
            membership = get_pool_membership_cache(cluster_id)
        except Exception as e:
            logging.error(f"[POOL-PERM] Error checking pool permission: {e}")

    # the role-wide fall-through: False for no guest, True for all, or the vmids it covers
    tenant_clusters = get_user_clusters(user, include_pools=False)
    if portal_only_holds(user) or (tenant_clusters is not None and cluster_id not in tenant_clusters):
        rest = False
    elif not has_permission(user, permission):
        rest = False
    else:
        acl_scoped = _acl_scoped_vmids(acls, cluster_id, user)
        has_pool_grant = pool_unread or any(p for p in pool_perms.values())
        rest = acl_scoped if (acl_scoped or has_pool_grant or groups_unread) else True
        if has_pool_grant and not pool_unread:
            try:
                rest = acl_scoped | get_user_pool_vmids(user, cluster_id, _perms=pool_perms)
            except Exception as e:
                logging.error(f"[VM-ACL] pool-scope lookup failed for {username}@{cluster_id}: {e} → fail closed")

    def allowed(vmid, vm_type=None):
        decided = by_row.get(str(vmid))
        if decided is not None:
            return decided
        if granting_pools:
            if vm_type:
                pool_id = membership.get(f"{vmid}:{vm_type}")
            else:
                pool_id = membership.get(f"{vmid}:qemu") or membership.get(f"{vmid}:lxc")
            if pool_id and pool_id in granting_pools:
                return True
        if isinstance(rest, bool):
            return rest
        try:
            return int(vmid) in rest
        except (ValueError, TypeError):
            return False
    # True for any vmid at all (no row of the account takes one away and the role covers the
    # rest): a caller with many guests can keep them all without asking guest by guest
    allowed.everything = rest is True and all(by_row.values())
    return allowed


def get_user_vms(user: dict, cluster_id: str) -> list:
    """Get list of VMIDs user can access in a cluster
    
    Returns None if user can access all VMs (admin or no restrictions)
    """
    if acts_as_admin(user):
        return None

    username = user.get('username', '')
    acls = get_vm_acls()
    if acls_unavailable(acls):
        # None here means "no restrictions at all" - the last thing to answer when
        # we could not read the restrictions.
        logging.error(f"[VM-ACL] ACL store unavailable - no VMs listed for "
                      f"'{username}' on {cluster_id}")
        return []
    cluster_acls = acls.get(cluster_id, {})
    
    # if no acls for this cluster, user can see all (based on general perms)
    if not cluster_acls:
        return None
    
    # collect VMs user has access to
    try:
        gkeys = acl_group_keys_for(cluster_acls.values(), username, user.get('groups'))
    except Exception as e:
        # MK Dec 2026 - the rows naming the account or '*' need no group and stay; never None
        # ("no restriction") on a read that failed (#635)
        logging.error(f"[VM-ACL] directory groups of '{username}' unread - only the VMs granted "
                      f"by name listed on {cluster_id}: {e}")
        return [int(vmid) for vmid, acl in cluster_acls.items()
                if acl_grants_user(acl, username, frozenset())]
    allowed_vms = []
    for vmid, acl in cluster_acls.items():
        if acl_grants_user(acl, username, gkeys):
            allowed_vms.append(int(vmid))
    
    return allowed_vms if allowed_vms else None


# =============================================================================
# VMWARE VM-LEVEL ACCESS CONTROL
# Similar to Proxmox VM ACLs but for VMware VMs
# Security fix: Prevent unauthorized VM operations
# =============================================================================

# what an ESXi ACL row that inherits hands out, and what set_vm_acl holds its writer to.
# MK Jan 2027 - without the console permission it named: no role can hold that one
# (models/permissions.py) and no gate asks it, so weighed on the write side it would turn
# every delegate away
ACL_INHERITED_VMWARE_PERMISSIONS = ('vmware.vm.view', 'vmware.vm.power', 'vmware.vm.manage',
                                    'vmware.vm.snapshot', 'vmware.vm.migrate')


def user_can_access_vmware_vm(user: dict, vmware_id: str, vm_id: str, permission: str = 'vmware.vm.view') -> bool:
    """Check if user can access a specific VMware VM
    
    Security fix for authorization bypass vulnerability.
    Implements VM-level authorization for VMware VMs similar to Proxmox.
    
    Logic:
    1. Admin always has access
    2. If user has VM-specific ACL entry for this VMware server:
       - inherit_role=True: User can do ALL VM operations (full access)
       - inherit_role=False: User can ONLY do operations listed in permissions
    3. If user not in ACL: fall back to user's general role permissions
    
    Args:
        user: User dict with username and role
        vmware_id: VMware server ID
        vm_id: VM identifier (string)
        permission: Required permission (e.g., 'vmware.vm.power', 'vmware.vm.view')
    
    Returns:
        bool: True if user has access, False otherwise

    MK Dec 2026 - the decision lives in vmware_vm_access, which a list asks once for all of
    its guests; one guest is the same question asked for one. (#635)
    """
    return vmware_vm_access(user, vmware_id, permission)(vm_id)


def vmware_vm_access(user: dict, vmware_id: str, permission: str = 'vmware.vm.view'):
    """user_can_access_vmware_vm for many guests of one ESXi server: returns allowed(vm_id).
    What does not depend on the guest (the tenant gate, the rows naming the account, its
    groups, its role) is worked out once here.

    MK Dec 2026 - the lists asked user_can_access_vmware_vm guest by guest, and each call
    looked through every row of the server for the ones naming the account (twice since a row
    may name a group): quadratic in the guests of a server. A denial on the account and the
    role of an API token hold as they do on a cluster: a row naming the account's group
    handed vmware.vm.manage to a token minted for migrating only, and the migration's
    "remove the source" asks exactly that. (#635)"""
    def no(vm_id):
        return False
    if not user:
        return no
    # the ceiling depends on the token's role alone, as in user_vm_access
    if not _within_token_role(user, permission):
        return no
    # NS Aug 2026 (Aikido pentest) — effective_role (token-scoped) wins over the stored role,
    # exactly like the Proxmox twin user_can_access_vm above; otherwise an admin-owned but
    # viewer-scoped API token gets the full-admin VMware VM bypass here.
    if acts_as_admin(user):
        return lambda vm_id: True
    if denied_outright(user, permission):
        return no

    username = user.get('username', '')
    acls = get_vm_acls()
    if acls_unavailable(acls):
        logging.error(f"[VM-ACL] ACL store unavailable - denying {permission} for "
                      f"'{username}' on the guests of vmware:{vmware_id}")
        return no

    # Gate on the VMware server's tenant reach BEFORE anything else. NS Jul 2026 (CodeAnt BOLA)
    # added this for the no-ACL fallback only: the general role permission previously granted ANY
    # vmware.vm.* holder access to EVERY server's VMs regardless of tenant. MK Sep 2026 - an ACL
    # row returned True above it, so a row naming a tenant-A user (or carrying '*') on a server
    # that belongs to tenant B handed over full VM access across the boundary. An ACL is a grant
    # WITHIN a tenant's estate, never a way into somebody else's. Mirrors check_pbs_access: admin
    # already returned above; an unlinked server stays backward-compat open; otherwise the caller
    # must reach one of the server's linked clusters.
    # MK Sep 2026 (CodeAnt, same day) - this used to log the error and carry on. While the
    # gate only guarded the no-ACL fallback that merely reopened the older hole; now that it
    # guards the ACL path too, an exception here skips exactly the cross-tenant check this
    # function exists for. A gate that cannot run has not said yes. Matches the ACL-store
    # check a few lines above, which already denies when it cannot read.
    try:
        from pegaprox.globals import vmware_managers
        _mgr = vmware_managers.get(vmware_id)
        _linked = (getattr(_mgr, 'linked_clusters', None) or []) if _mgr else []
        # include_pools=False: a Proxmox POOL grant says nothing about the ESXi guests on a
        # server that happens to be linked to that cluster, and the default (True) let a
        # pool-scoped caller through. Tenant ownership is the right question here.
        _uc = get_user_clusters(user, include_pools=False) if _linked else None
    except Exception as _e:
        logging.error(f"[VMWARE-ACL] tenant gate could not run for {vmware_id}, denying "
                      f"{permission} for '{username}': {_e}")
        return no
    if _linked and _uc is not None and not any(c in _uc for c in _linked):
        logging.debug(f"[VMWARE-ACL] {username} cannot reach any linked cluster of "
                      f"{vmware_id} - deny {permission}")
        return no

    # VMware ACLs are stored under vmware_id as the cluster key
    key = f'vmware:{vmware_id}'
    vmware_acls = acls.get(key) or {}
    # a row naming a group of the account grants and confines here as on a cluster. Groups
    # that cannot be read: a row naming a group decides its guest as no, and the account
    # counts as confined to the rows naming it (as user_vm_access has it)
    gkeys, groups_unread = _acl_group_scope(acls, key, user)
    # a guest whose own row names the account (or '*', or one of its groups) is decided by
    # that row and nothing else
    by_row = {}
    # MK Aug 2026 (sec-report, symplasson) — mirror the Proxmox user_can_access_vm scope-wins
    # guard: a user EXPLICITLY scoped to specific VMware VMs via a vmware:<id> ACL must stay
    # confined to those VMs, not inherit every VM on the server once their tenant reaches a
    # linked cluster. Without this the tenant gate above only stops cross-tenant reach, never
    # per-VM scope, so a scoped user could substitute a foreign vm_id (power/config/delete/…).
    scoped_ids = set()
    unreadable = False
    for v, vm_acl in vmware_acls.items():
        if not isinstance(vm_acl, dict):
            # only the legacy JSON fallback hands one over: a store that did not load
            unreadable = True
            continue
        if not vm_acl:
            continue
        if acl_grants_user(vm_acl, username, gkeys):
            if vm_acl.get('inherit_role', True):
                # inherit_role=True: FULL VM access
                by_row[str(v)] = permission in ACL_INHERITED_VMWARE_PERMISSIONS
            else:
                # inherit_role=False: use ONLY the VM-specific permissions
                by_row[str(v)] = permission in (vm_acl.get('permissions') or [])
        elif groups_unread and acl_row_groups(vm_acl):
            by_row[str(v)] = False
        if acl_names_user(vm_acl, username, gkeys):
            scoped_ids.add(str(v))
    if unreadable:
        logging.error(f"[VMWARE-ACL] an ACL row of {vmware_id} is unreadable - denying {permission} "
                      f"for '{username}' on every guest its own row does not grant")
        return lambda vm_id: by_row.get(str(vm_id)) is True
    confined = bool(scoped_ids) or groups_unread
    # No VM-specific ACL - use general permissions (now tenant-gated + scope-confined)
    role_grants = has_permission(user, permission)

    def allowed(vm_id):
        decided = by_row.get(str(vm_id))
        if decided is not None:
            return decided
        if confined and str(vm_id) not in scoped_ids:
            logging.debug(f"[VMWARE-ACL] {username} is VMware-ACL-scoped on {vmware_id}; VM {vm_id} "
                          f"not among its {len(scoped_ids)} → deny {permission}")
            return False
        return role_grants
    return allowed


# =============================================================================
# ROLE TEMPLATES - MK jan 2026
# MK: preset roles for common use cases
# LW: updated jan 2026 - tenant_admin was missing some perms
# MK Dec 2026 - every per-VM backup route asks vm.backup on top of its backup.* permission
# (backup now, restore, delete, the PBS restores). The templates that are there to back up
# carried backup.create without it, and a role made from them backed up nothing.
# =============================================================================

ROLE_TEMPLATES = {
    'tenant_admin': {
        'name': 'Tenant Administrator',
        'description': 'Full tenant access - everything except global settings',
        'permissions': [
            # VMs - full control
            'vm.view', 'vm.start', 'vm.stop', 'vm.restart', 'vm.console', 'vm.migrate',
            'vm.clone', 'vm.delete', 'vm.create', 'vm.config', 'vm.snapshot', 'vm.backup', 'vm.template',
            # cluster - no add/delete/join (thats global admin stuff)
            'cluster.view', 'cluster.config',
            # nodes - LW: added shell/reboot jan 2026
            # NS Jan 2027 - certificates and shutdown ask their own permissions now
            'node.view', 'node.shell', 'node.maintenance', 'node.reboot', 'node.network', 'node.config',
            'node.certificate', 'node.power',
            # storage
            'storage.view', 'storage.upload', 'storage.download', 'storage.delete', 'storage.config',
            # backup - MK: tenant admins need full backup control
            'backup.view', 'backup.create', 'backup.restore', 'backup.delete', 'backup.schedule', 'backup.config',
            # HA
            'ha.view', 'ha.config', 'ha.groups', 'ha.resources',
            # firewall
            'firewall.view', 'firewall.edit', 'firewall.aliases',
            # pools + replication
            'pool.view', 'pool.manage', 'pool.assign',
            'replication.view', 'replication.manage',
            # site recovery - full access for tenant admins
            'site_recovery.view', 'site_recovery.manage', 'site_recovery.failover',
        ]
    },
    'tenant_operator': {
        'name': 'Tenant Operator',
        'description': 'Daily ops - VMs, backups, basic maintenance',
        'permissions': [
            # VMs - no delete/create/template
            'vm.view', 'vm.start', 'vm.stop', 'vm.restart', 'vm.console', 'vm.migrate',
            'vm.clone', 'vm.config', 'vm.snapshot', 'vm.backup',
            'cluster.view',
            'node.view', 'node.maintenance',
            'storage.view', 'storage.upload', 'storage.download',
            'backup.view', 'backup.create', 'backup.restore', 'backup.delete',  # LW: ops need to clean up old backups
            'ha.view',
            'firewall.view',
            'pool.view', 'pool.assign',
            'replication.view',
            'site_recovery.view',
        ]
    },
    'tenant_user': {
        'name': 'Tenant User',
        'description': 'Basic VM stuff - start/stop/console',
        'permissions': [
            'vm.view', 'vm.start', 'vm.stop', 'vm.restart', 'vm.console', 'vm.snapshot', 'vm.backup',
            'cluster.view',
            'node.view',
            'storage.view',
            'backup.view', 'backup.create', 'backup.restore',  # LW: let users backup their own stuff
            'ha.view',
            'firewall.view',
            'pool.view',
        ]
    },
    'tenant_viewer': {
        'name': 'Tenant Viewer',
        'description': 'Read-only + console',
        'permissions': [
            'vm.view', 'vm.console',
            'cluster.view',
            'node.view',
            'storage.view',
            'backup.view',
            'ha.view',
            'firewall.view',
            'pool.view',
            'replication.view',
            'site_recovery.view',
        ]
    },
    'vm_operator': {
        'name': 'VM Operator',
        'description': 'VMs only - no infra access',
        'permissions': [
            'vm.view', 'vm.start', 'vm.stop', 'vm.restart', 'vm.console',
            'vm.snapshot', 'vm.backup',
            'backup.view', 'backup.create', 'backup.restore',
            'storage.view',
        ]
    },
    'backup_operator': {
        'name': 'Backup Operator', 
        'description': 'Backups only - for backup admins',
        'permissions': [
            'vm.view', 'vm.backup',
            'storage.view', 'storage.upload',
            'backup.view', 'backup.create', 'backup.restore', 'backup.delete', 'backup.schedule', 'backup.config',
        ]
    },
    'storage_admin': {
        'name': 'Storage Administrator',
        'description': 'Storage + backup management',
        'permissions': [
            'vm.view', 'vm.backup',
            'cluster.view',
            'node.view',
            'storage.view', 'storage.upload', 'storage.delete', 'storage.config', 'storage.create', 'storage.download',
            'backup.view', 'backup.create', 'backup.restore', 'backup.delete', 'backup.config',
        ]
    },
    'network_admin': {
        'name': 'Network Administrator',
        'description': 'Network + firewall config',
        'permissions': [
            'vm.view', 'vm.config',  # need this for VM NICs
            'cluster.view',
            'node.view', 'node.network', 'node.config',
            'firewall.view', 'firewall.edit', 'firewall.aliases',
            'ha.view',
        ]
    },
    'monitoring': {
        'name': 'Monitoring',
        'description': 'Read-only for dashboards/alerting',
        'permissions': [
            'vm.view',
            'cluster.view',
            'node.view',
            'storage.view',
            'backup.view',
            'ha.view',
            'firewall.view',
            'pool.view',
            'replication.view',
            'site_recovery.view',
            'admin.audit',  # MK: monitoring tools need audit logs
        ]
    },
    'group_manager': {
        'name': 'Group Manager',
        'description': 'Cluster groups + tenant management',
        'permissions': [
            'vm.view',
            'cluster.view',
            'node.view',
            'storage.view',
            'pool.view', 'pool.manage', 'pool.assign',
            'admin.groups', 'admin.tenants',
        ]
    },
    'helpdesk': {
        'name': 'Helpdesk',
        'description': 'Support staff - basic VM help',
        'permissions': [
            'vm.view', 'vm.start', 'vm.stop', 'vm.restart', 'vm.console', 'vm.snapshot',
            'cluster.view',
            'node.view',
            'storage.view',
            'backup.view', 'backup.restore',  # can restore for users
            'ha.view',
        ]
    },
    'developer': {
        'name': 'Developer',
        'description': 'Dev access - own VMs + snapshots',
        'permissions': [
            'vm.view', 'vm.start', 'vm.stop', 'vm.restart', 'vm.console',
            'vm.snapshot', 'vm.clone', 'vm.config', 'vm.backup',
            'cluster.view',
            'node.view',
            'storage.view', 'storage.upload',
            'backup.view', 'backup.create', 'backup.restore',
        ]
    },
    'auditor': {
        'name': 'Auditor',
        'description': 'Compliance - read-only + audit logs',
        'permissions': [
            'vm.view',
            'cluster.view',
            'node.view',
            'storage.view',
            'backup.view',
            'ha.view',
            'firewall.view',
            'pool.view',
            'replication.view',
            'site_recovery.view',
            'admin.audit',
        ]
    },
}
