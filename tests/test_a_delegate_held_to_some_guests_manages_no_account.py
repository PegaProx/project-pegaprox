"""A delegate held to some guests neither creates nor takes over an account held to none.

A role gives an account its permission names; its grants decide the guests. In a tenant
that owns a cluster an account acts on all guests of it, until a VM ACL row or a pool
grant names the account and holds it to those guests (rbac.held_to_some_guests). The
user routes compared names alone (has_permission) when they asked whether a caller hands
out more than it has. A holder of admin.users held to guest 100 counted as holding
vm.stop, full stop, and so

  * POST /api/users gave it a fresh account with no row at all - one that stops every
    guest on the tenant's clusters;
  * resetting the password of a colleague without rows (through either route), clearing
    that colleague's second factor or raising its role got it there over an account that
    existed already;
  * a tenant role it defines goes to accounts that are no more confined than that.

_authz_object_write turns such a caller away from the VM ACL and pool routes, and these
routes now do the same. The controls matter as much as the refusals: a delegate with no
row and no pool grant loses nothing, and a '*' row, which holds nobody to anything in
the per-guest gate, does not count either.
"""
import pytest

import pegaprox.utils.rbac as rbac
from pegaprox.models.permissions import ROLE_PERMISSIONS, ROLE_USER

TENANT = 'acme'
CLUSTER = 'cluster_1'
PASSWORD = 'Corr3ct-Horse-Battery-Staple!'


def _delegate(seed, name='lead'):
    seed.tenant(TENANT, [CLUSTER])
    return seed.user(name, role='user', tenant_id=TENANT,
                     permissions=['admin.users', 'admin.roles'] + list(ROLE_PERMISSIONS[ROLE_USER]))


def _confine_by_acl(seed, user):
    seed.vm_acl(CLUSTER, 100, [user['username']])
    rbac.invalidate_vm_acls_cache()


def _confine_by_pool(seed, user):
    seed.pool(CLUSTER, 'project', user['username'], ['pool.view'])


@pytest.fixture(params=[_confine_by_acl, _confine_by_pool], ids=['vm_acl', 'pool_grant'])
def confined(request, api, seed):
    lead = _delegate(seed)
    request.param(seed, lead)
    return api.as_user(lead)


@pytest.fixture
def unconfined(api, seed):
    rbac.invalidate_vm_acls_cache()
    return api.as_user(_delegate(seed))


@pytest.fixture
def colleague(seed):
    """A plain account in the delegate's tenant: no VM-ACL row, no pool grant."""
    return seed.user('colleague', role='viewer', tenant_id=TENANT)


def _new_account(role='user'):
    return {'username': 'helper', 'password': PASSWORD, 'role': role, 'tenant_id': TENANT}


@pytest.mark.parametrize('role', ['user', 'viewer'])
def test_a_confined_delegate_creates_no_account(confined, seed, role):
    r = confined.post('/api/users', json=_new_account(role))

    assert r.status_code == 403, r.get_data(as_text=True)
    assert seed.db.get_user('helper') is None


def test_a_confined_delegate_resets_no_password_of_an_unconfined_account(confined, colleague, seed):
    before = seed.db.get_user('colleague')['password_hash']

    by_route = confined.put('/api/users/colleague/password', json={'password': PASSWORD})
    by_edit = confined.put('/api/users/colleague', json={'password': PASSWORD})

    assert by_route.status_code == 403, by_route.get_data(as_text=True)
    assert by_edit.status_code == 403, by_edit.get_data(as_text=True)
    assert seed.db.get_user('colleague')['password_hash'] == before


def test_a_confined_delegate_neither_clears_a_second_factor_nor_raises_a_role(confined, colleague, seed):
    assert confined.delete('/api/users/colleague/2fa').status_code == 403

    r = confined.put('/api/users/colleague', json={'role': 'user'})

    assert r.status_code == 403, r.get_data(as_text=True)
    assert seed.db.get_user('colleague')['role'] == 'viewer'


def test_a_confined_delegate_defines_no_role(confined):
    r = confined.post('/api/roles', json={'id': 'operators', 'name': 'Operators',
                                          'permissions': ['vm.view', 'vm.stop']})

    assert r.status_code == 403, r.get_data(as_text=True)


def test_an_unconfined_delegate_still_creates_and_manages_accounts(unconfined, colleague, seed):
    made = unconfined.post('/api/users', json=_new_account())
    reset = unconfined.put('/api/users/colleague/password', json={'password': PASSWORD})
    raised = unconfined.put('/api/users/colleague', json={'role': 'user'})

    assert made.status_code == 200, made.get_data(as_text=True)
    assert reset.status_code == 200, reset.get_data(as_text=True)
    assert raised.status_code == 200, raised.get_data(as_text=True)
    assert seed.db.get_user('helper')['role'] == 'user'
    assert seed.db.get_user('colleague')['role'] == 'user'


def test_an_unconfined_delegate_still_defines_a_role(unconfined):
    r = unconfined.post('/api/roles', json={'id': 'operators', 'name': 'Operators',
                                            'permissions': ['vm.view', 'vm.stop']})

    assert r.status_code in (200, 201), r.get_data(as_text=True)


def test_a_wildcard_row_holds_nobody(api, seed, colleague):
    lead = _delegate(seed)
    seed.vm_acl(CLUSTER, 101, ['*'])
    rbac.invalidate_vm_acls_cache()
    client = api.as_user(lead)

    assert client.post('/api/users', json=_new_account()).status_code == 200
    assert client.put('/api/users/colleague/password', json={'password': PASSWORD}).status_code == 200


def test_a_grant_on_a_cluster_of_another_tenant_confines_nobody_at_home(api, seed):
    """On a cluster that belongs to another tenant a pool grant opens that one pool and no
    more, and an account made in the delegate's own tenant has no reach there at all."""
    lead = _delegate(seed)
    seed.tenant('other', ['cluster_2'])
    seed.pool('cluster_2', 'shared', lead['username'], ['pool.view'])

    r = api.as_user(lead).post('/api/users', json=_new_account())

    assert r.status_code == 200, r.get_data(as_text=True)
