"""A delegate holding admin.users manages the accounts of the tenant it acts in, and never a
global administrator.

Two ways past the tenant check of the user management routes:

  * the tenant they compared with was the one stored on the caller's account. An account in
    the default tenant that holds a role another tenant defines acts in that tenant: its
    permissions come from that tenant's role and its clusters from that tenant's list
    (rbac.acting_tenant, which the cluster groups ask since #1008). The user routes took it
    for a delegate of the default tenant, so it listed the default tenant's accounts, global
    administrators among them, and reset their passwords;
  * the tier check compared permission names only. An administrator limited to its tenant
    (role user, tenant override admin) holds every name there, as does a global admin, so
    a global administrator whose account is stored in that tenant passed the check: its
    password, its second factor and its sign-in binding were the tenant admin's to reset,
    which is the account.

The tenant now is the one the caller acts in, and an account whose own role is admin is
managed by a global administrator only, also when a tenant override lowers it where it
lives (one DELETE away from the role, #998). Same-tenant accounts a delegate holds every
permission of stay its own to manage.

MK Dec 2026
"""
import pytest

import pegaprox.utils.rbac as rbac
from tests.test_a_tenant_limited_admin_changes_no_server_settings import tadmin  # noqa: F401

NEW_PASSWORD = 'An0ther!horse77'


def _all_permissions():
    return sorted(rbac.get_user_permissions({'username': 'x', 'role': 'admin'}))


@pytest.fixture
def tenant_role(api, seed):
    """A role only tenant t_ta defines, with every permission, held from the default tenant."""
    seed.tenant('t_ta', ['cluster_2'])
    assert rbac.save_custom_roles({'global': {}, 'tenants': {
        't_ta': {'ta_ops': {'name': 'TA operations', 'permissions': _all_permissions()}}}})
    rbac.invalidate_roles_cache()
    user = seed.user('ta_ops_user', role='ta_ops')
    assert user['tenant_id'] == 'default'
    return user


@pytest.fixture
def people(api, seed):
    return {
        'root': seed.user('root', role='admin'),
        'dviewer': seed.user('dviewer', role='viewer'),
        # a global administrator whose account is stored in the tenant
        'boss': seed.user('boss', role='admin', tenant_id='t_ta'),
        # and one a tenant override lowers there: one DELETE away from admin
        'lowered': seed.user('lowered', role='admin', tenant_id='t_ta',
                             tenant_permissions={'t_ta': {'role': 'viewer'}}),
        'peer': seed.user('peer', role='user', tenant_id='t_ta'),
    }


def _hash(db, name):
    return (db.get_user(name) or {}).get('password_hash')


def test_the_callers_are_what_the_tests_take_them_for(api, tenant_role, tadmin, people):
    assert rbac.get_user_clusters(tenant_role, include_pools=False) == ['cluster_2']
    assert rbac.acting_tenant(tenant_role) == 't_ta'
    assert rbac.has_permission(tenant_role, 'admin.users')
    assert rbac.acts_as_admin(people['boss']) and not rbac.acts_as_admin(tadmin)
    assert rbac.get_user_clusters(people['boss']) is None, 'boss is a global admin'


# --- the tenant the caller acts in ---------------------------------------------------------

def test_a_default_tenant_account_with_a_tenant_role_lists_that_tenant_only(api, tenant_role, people):
    listed = {u['username'] for u in api.as_user(tenant_role).get('/api/users').get_json()}
    assert not listed & {'root', 'dviewer'}, f'the default tenant was listed to a delegate of t_ta: {listed}'
    assert {'boss', 'peer'} <= listed


@pytest.mark.parametrize('target', ['root', 'dviewer'])
def test_a_default_tenant_account_with_a_tenant_role_resets_no_default_tenant_password(api, db, tenant_role,
                                                                                       people, target):
    before = _hash(db, target)
    r = api.as_user(tenant_role).put(f'/api/users/{target}/password', json={'password': NEW_PASSWORD})
    assert r.status_code == 403, (f'a delegate of t_ta reset the password of {target}: '
                                  f'{r.status_code} {r.get_data(as_text=True)[:160]}')
    assert _hash(db, target) == before


# --- a global admin stored in the tenant --------------------------------------------------------

def _oidc(db, name):
    u = db.get_user(name)
    u.update(auth_source='oidc', oidc_sub='sub-of-' + name, totp_enabled=True, totp_secret='JBSWY3DPEHPK3PXP')
    db.save_user(name, u)


@pytest.mark.parametrize('who', ['tadmin', 'tenant_role'])
@pytest.mark.parametrize('target', ['boss', 'lowered'])
def test_a_tenant_delegate_takes_over_no_global_admin(api, db, tadmin, tenant_role, people, who, target):
    client = api.as_user({'tadmin': tadmin, 'tenant_role': tenant_role}[who])
    before = _hash(db, target)
    r = client.put(f'/api/users/{target}/password', json={'password': NEW_PASSWORD})
    assert r.status_code == 403, (f'{who} reset the password of the global admin {target}: '
                                  f'{r.status_code} {r.get_data(as_text=True)[:160]}')
    assert _hash(db, target) == before

    _oidc(db, target)
    r = client.delete(f'/api/users/{target}/2fa')
    assert r.status_code == 403, (who, target, '2fa', r.status_code, r.get_data(as_text=True)[:160])
    assert db.get_user(target).get('totp_enabled') is True
    r = client.delete(f'/api/users/{target}/oidc-binding')
    assert r.status_code == 403, (who, target, 'oidc', r.status_code, r.get_data(as_text=True)[:160])
    assert db.get_user(target).get('oidc_sub') == 'sub-of-' + target


# --- what still holds ----------------------------------------------------------------------------

@pytest.mark.parametrize('who', ['tadmin', 'tenant_role'])
def test_a_tenant_delegate_still_manages_a_peer_of_its_tenant(api, db, tadmin, tenant_role, people, who):
    client = api.as_user({'tadmin': tadmin, 'tenant_role': tenant_role}[who])
    before = _hash(db, 'peer')
    r = client.put('/api/users/peer/password', json={'password': NEW_PASSWORD})
    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    assert _hash(db, 'peer') != before


def test_a_global_admin_still_manages_the_global_admin_of_a_tenant(api, db, people):
    before = _hash(db, 'boss')
    r = api.as_user(people['root']).put('/api/users/boss/password', json={'password': NEW_PASSWORD})
    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    assert _hash(db, 'boss') != before


def test_a_tenant_admin_still_lists_its_own_tenant(api, tadmin, people):
    listed = {u['username'] for u in api.as_user(tadmin).get('/api/users').get_json()}
    assert {'boss', 'peer', 'tadmin'} <= listed and not listed & {'root', 'dviewer'}, listed


def test_a_role_no_tenant_resolves_lists_nobody(api, seed, people):
    """Fails closed: a role nobody defines acts in no tenant, so it manages no account."""
    ghost = seed.user('ghost', role='no_such_role', permissions=['admin.users'])
    r = api.as_user(ghost).get('/api/users')
    assert r.status_code == 200 and r.get_json() == [], r.get_data(as_text=True)[:200]


def test_a_default_tenant_account_with_a_tenant_role_grants_nothing_to_the_default_tenant(api, db, tenant_role,
                                                                                         people):
    """The grant check of the VM ACLs reads the caller's tenant the same way (grant_refusal)."""
    api.set_manager('cluster_2', api.make_fake_manager(cluster_id='cluster_2'))
    r = api.as_user(tenant_role).put('/api/clusters/cluster_2/vm-acls/100', json={'users': ['dviewer']})
    assert r.status_code == 403 and 'not in your tenant' in r.get_json().get('error', ''), (
        r.status_code, r.get_data(as_text=True)[:200])
    assert db.get_vm_acl('cluster_2', '100') is None
