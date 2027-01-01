"""An override written by a delegate leaves the account acting in the delegate's tenant.

An account's override for the tenant it lives in chooses its clusters, not only its
permissions, and a custom role on a default-tenant account resolves to whichever tenant
defines that role. PUT /api/users/<u>/permissions wanted two things from a delegate: a
role name that resolves, and permissions no wider than the delegate's own. A delegate of
the default tenant holding admin.users could therefore put a custom role of another
tenant into the override of an account it had made itself, and that account acted on the
other tenant's clusters from then on, with the role's permissions and whatever `extra`
the delegate holds at home. create_user and update_user already turn that role down.

Now the account, as the write leaves it, has to act in the tenant the caller acts in.
The same rule reaches an account whose own role belongs to another tenant (what a
directory mapping leaves in the default tenant): a default-tenant delegate gets no
override with a builtin role or without a role onto it, and cannot remove one either. A
delegate stored in the default tenant that acts in another one through its role manages
the accounts acting there, and a global admin still may do either.
"""
import json

import pytest

import pegaprox.utils.rbac as rbac


def _role(db, name, perms, tenant=''):
    db.conn.execute("INSERT INTO custom_roles (name, permissions, description, tenant_id, "
                    "created_at) VALUES (?, ?, 'x', ?, '2026-01-01T00:00:00')",
                    (name, json.dumps(perms), tenant))
    db.conn.commit()
    rbac.invalidate_roles_cache()


@pytest.fixture
def tenants(db, seed):
    """A default tenant with a cluster list: left without one, its accounts see all clusters."""
    seed.tenant('default', ['cluster_staff'])
    seed.tenant('customer', ['cluster_customer'])
    _role(db, 'tenant_viewer', ['vm.view', 'cluster.view'], tenant='customer')
    rbac.invalidate_tenants_cache()


def _delegate(seed):
    """The builtin user role plus admin.users, in the default tenant."""
    return seed.user('teamlead', role='user', permissions=['admin.users'])


def _overrides(db, username):
    return (db.get_user(username) or {}).get('tenant_permissions') or {}


def _clusters(db, username):
    return rbac.get_user_clusters(db.get_user(username), include_pools=False)


# --- the report ---------------------------------------------------------------------------

def test_a_delegate_cannot_name_another_tenants_role_in_an_override(api, db, seed, tenants):
    d = _delegate(seed)
    seed.user('mule', role='viewer')

    r = api.as_user(d).put('/api/users/mule/permissions',
                           json={'tenant_id': 'default', 'role': 'tenant_viewer',
                                 'extra': ['vm.stop']})

    assert r.status_code == 403, r.get_data(as_text=True)
    assert _overrides(db, 'mule') == {}
    assert _clusters(db, 'mule') == ['cluster_staff'], 'moved into the other tenant'


def test_denying_what_the_role_has_beyond_the_delegate_does_not_help(api, db, seed, tenants):
    """What the role holds was no obstacle: `denied` is taken off before the ceiling looks."""
    _role(db, 'tenant_admin', ['vm.view', 'admin.users', 'admin.roles', 'admin.tenants'],
          tenant='customer')
    d = _delegate(seed)
    seed.user('mule', role='viewer')

    r = api.as_user(d).put('/api/users/mule/permissions',
                           json={'tenant_id': 'default', 'role': 'tenant_admin',
                                 'extra': ['vm.stop'],
                                 'denied': ['admin.roles', 'admin.tenants']})

    assert r.status_code == 403, r.get_data(as_text=True)
    assert _overrides(db, 'mule') == {}
    assert _clusters(db, 'mule') == ['cluster_staff']


def test_an_account_on_another_tenants_role_gets_no_override_from_a_delegate(api, db, seed, tenants):
    """With a builtin role or none it goes on acting in that tenant, where `extra` would apply."""
    d = _delegate(seed)
    seed.user('mapped', role='tenant_viewer')
    assert _clusters(db, 'mapped') == ['cluster_customer']

    for body in ({'tenant_id': 'default', 'extra': ['vm.stop']},
                 {'tenant_id': 'default', 'role': 'viewer', 'extra': ['vm.stop']}):
        r = api.as_user(d).put('/api/users/mapped/permissions', json=body)

        assert r.status_code == 403, r.get_data(as_text=True)
        assert _overrides(db, 'mapped') == {}


def test_nor_does_a_delegate_lift_the_override_of_such_an_account(api, db, seed, tenants):
    d = _delegate(seed)
    held = {'default': {'role': 'viewer', 'extra': [], 'denied': ['vm.console']}}
    seed.user('mapped', role='tenant_viewer', tenant_permissions=held)

    r = api.as_user(d).delete('/api/users/mapped/tenant-permissions/default')

    assert r.status_code == 403, r.get_data(as_text=True)
    assert _overrides(db, 'mapped') == held


# --- what keeps working -------------------------------------------------------------------

def test_a_delegate_may_take_such_an_override_off_again(api, db, seed, tenants):
    """Taking it off returns the account to the tenant the delegate manages it in."""
    d = _delegate(seed)
    seed.user('mule', role='viewer', tenant_permissions={
        'default': {'role': 'tenant_viewer', 'extra': [], 'denied': []}})
    assert _clusters(db, 'mule') == ['cluster_customer']

    r = api.as_user(d).delete('/api/users/mule/tenant-permissions/default')

    assert r.status_code == 200, r.get_data(as_text=True)
    assert _overrides(db, 'mule') == {}
    assert _clusters(db, 'mule') == ['cluster_staff']


def test_a_delegate_still_writes_builtin_own_and_global_roles(api, db, seed, tenants):
    _role(db, 'staffops', ['vm.view', 'vm.start'], tenant='default')
    _role(db, 'helpdesk', ['vm.view', 'vm.console'])
    d = _delegate(seed)
    seed.user('bob', role='viewer')

    for role in ('viewer', 'staffops', 'helpdesk'):
        r = api.as_user(d).put('/api/users/bob/permissions',
                               json={'tenant_id': 'default', 'role': role, 'extra': ['vm.stop']})

        assert r.status_code == 200, (role, r.get_data(as_text=True))
        assert _overrides(db, 'bob')['default']['role'] == role
        assert _clusters(db, 'bob') == ['cluster_staff']


def test_a_delegate_of_another_tenant_still_writes_that_tenants_role(api, db, seed, tenants):
    d = seed.user('custlead', role='viewer', tenant_id='customer', permissions=['admin.users'])
    seed.user('carol', role='viewer', tenant_id='customer')

    r = api.as_user(d).put('/api/users/carol/permissions',
                           json={'tenant_id': 'customer', 'role': 'tenant_viewer'})

    assert r.status_code == 200, r.get_data(as_text=True)
    assert _overrides(db, 'carol')['customer']['role'] == 'tenant_viewer'
    assert _clusters(db, 'carol') == ['cluster_customer']


def test_a_delegate_acting_in_a_tenant_through_its_role_writes_overrides_there(api, db, seed, tenants):
    """Stored in the default tenant, as a directory mapping leaves it, acting in customer."""
    _role(db, 'custadmin', ['vm.view', 'cluster.view', 'vm.start', 'admin.users'], tenant='customer')
    d = seed.user('custlead', role='custadmin')
    seed.user('mapped', role='tenant_viewer')
    assert _clusters(db, 'mapped') == ['cluster_customer']

    r = api.as_user(d).put('/api/users/mapped/permissions',
                           json={'tenant_id': 'customer', 'role': 'tenant_viewer', 'extra': ['vm.start']})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _overrides(db, 'mapped')['customer']['extra'] == ['vm.start']

    # and no longer the default tenant, where it is stored but does not act
    seed.user('bob', role='viewer')
    r = api.as_user(d).put('/api/users/bob/permissions', json={'tenant_id': 'default', 'role': 'viewer'})
    assert r.status_code == 403, r.get_data(as_text=True)
    assert _overrides(db, 'bob') == {}


def test_an_account_of_another_tenant_gets_no_override_from_a_delegate(api, db, seed, tenants):
    """The tenant in the body is the delegate's, the account acts in another one."""
    d = _delegate(seed)
    seed.user('carol', role='viewer', tenant_id='customer')

    r = api.as_user(d).put('/api/users/carol/permissions',
                           json={'tenant_id': 'default', 'role': 'viewer', 'extra': ['vm.stop']})
    assert r.status_code == 403, r.get_data(as_text=True)
    assert _overrides(db, 'carol') == {}


def test_a_global_admin_may_still_put_an_account_on_another_tenants_role(api, db, seed, tenants):
    """Which tenant an account acts in is for a global admin to choose (#992)."""
    admin = seed.user('root', role='admin')
    seed.user('mule', role='viewer')

    r = api.as_user(admin).put('/api/users/mule/permissions',
                               json={'tenant_id': 'default', 'role': 'tenant_viewer'})

    assert r.status_code == 200, r.get_data(as_text=True)
    assert _clusters(db, 'mule') == ['cluster_customer']
