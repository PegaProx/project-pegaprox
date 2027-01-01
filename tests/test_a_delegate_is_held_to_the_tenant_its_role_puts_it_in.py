"""Where a delegate may act follows its role, not the tenant its account is stored in.

The two can differ. A group mapping for a directory names a role and no tenant, so an
account that signs in through it on a tenant's custom role is stored in the default
tenant; an admin can also put such an account back there. get_user_clusters gives it the
clusters and permissions of the role's tenant, and the account routes of api/users.py
hold it there since December. The other gates went on reading the stored tenant: the
tenant edit, quota and chargeback, the recovery report, role create, edit and delete,
the per-user permission reads and overrides, the blueprint list, and the quota and VMID
range of a create. Such a delegate ran the default tenant, where an account reaches every
cluster, and its creates counted against the default tenant's quota and range.

Two accounts hold acme's role here: `dave` is stored in acme, `carol` in default. No gate
may answer one of them differently from the other.
"""
import json

import pytest

import pegaprox.utils.rbac as rbac
from pegaprox.api import helpers
from pegaprox.models.permissions import ROLE_PERMISSIONS
from pegaprox.utils.auth import create_api_token

DELEGATE = sorted(set(ROLE_PERMISSIONS['user']) | {'admin.users', 'admin.tenants', 'admin.roles',
                                                   'admin.api', 'security.lockout.manage', 'vm.create'})
PASSWORD = 'N3w!Passw0rd#xx'


def _role(db, name, perms, tenant_id=''):
    db.conn.execute("INSERT INTO custom_roles (name, permissions, description, tenant_id, "
                    "created_at) VALUES (?, ?, ?, ?, '2026-01-01T00:00:00')",
                    (name, json.dumps(perms), name, tenant_id))
    db.conn.commit()
    rbac.invalidate_roles_cache()


@pytest.fixture
def estate(api, db, seed):
    """Three tenants: default with an empty cluster list, which means all of them, acme
    with c_acme and the role acme-admin, globex with c_globex."""
    seed.tenant(rbac.DEFAULT_TENANT_ID, [])
    seed.tenant('acme', ['c_acme'])
    seed.tenant('globex', ['c_globex'])
    _role(db, 'acme-admin', DELEGATE, 'acme')
    _role(db, 'd-ops', ['vm.view'], rbac.DEFAULT_TENANT_ID)
    rbac.invalidate_tenants_cache()
    seed.user('root1', role='admin')
    seed.user('dan', role='user')                          # belongs to the default tenant
    seed.user('amy', role='user', tenant_id='acme')        # belongs to acme
    seed.dave = seed.user('dave', role='acme-admin', tenant_id='acme')
    seed.carol = seed.user('carol', role='acme-admin')     # no tenant: what a directory sign-in leaves
    return seed


@pytest.fixture(params=['dave', 'carol'])
def delegate(request, api, estate):
    """The client of dave, then of carol."""
    return api.as_user(getattr(estate, request.param))


def _new_user(client, name, tenant_id):
    return client.post('/api/users', json={'username': name, 'password': PASSWORD, 'role': 'user',
                                           'tenant_id': tenant_id})


# --- accounts: what was reported ----------------------------------------------------------

def test_the_premise_carol_acts_in_acme(estate):
    assert estate.carol['tenant_id'] == rbac.DEFAULT_TENANT_ID
    assert rbac.get_user_clusters(estate.carol, include_pools=False) == ['c_acme']
    assert rbac.acting_tenant(estate.carol) == rbac.acting_tenant(estate.dave) == 'acme'


def test_a_delegate_creates_no_account_in_the_default_tenant(delegate, estate, db):
    r = _new_user(delegate, 'made-here', rbac.DEFAULT_TENANT_ID)

    assert r.status_code == 403, 'an account of the default tenant has every cluster'
    assert db.get_user('made-here') is None


def test_a_delegate_creates_accounts_in_its_own_tenant(delegate, estate, db):
    assert _new_user(delegate, 'made-here', 'acme').status_code == 200
    made = db.get_user('made-here')
    assert made['tenant_id'] == 'acme'
    assert rbac.get_user_clusters(made, include_pools=False) == ['c_acme']


def test_an_account_a_directory_mapping_puts_on_the_role_is_held_to_acme(api, estate, db):
    """The account is provisioned the way the LDAP sign-in does it: role from the group
    mapping, no tenant, so the row lands in default."""
    import pegaprox.utils.ldap as ldapmod
    ldapmod.ldap_provision_user({'username': 'lena', 'role': 'acme-admin',
                                 'user_dn': 'cn=Lena,ou=people,dc=acme,dc=example'})
    lena = dict(db.get_user('lena'), username='lena')
    assert lena['auth_source'] == 'ldap' and lena['tenant_id'] == rbac.DEFAULT_TENANT_ID
    client = api.as_user(lena)

    assert _new_user(client, 'made-here', rbac.DEFAULT_TENANT_ID).status_code == 403
    assert db.get_user('made-here') is None
    assert _new_user(client, 'made-here', 'acme').status_code == 200


def test_a_delegate_lists_the_accounts_of_its_own_tenant(delegate, estate):
    names = {u['username'] for u in delegate.get('/api/users').get_json()}

    assert {'amy', 'dave'} <= names
    assert not names & {'root1', 'dan'}, 'the list holds accounts of the default tenant'


def test_a_delegate_manages_no_account_of_the_default_tenant(delegate, estate, db):
    assert delegate.put('/api/users/dan', json={'password': PASSWORD}).status_code == 403
    assert delegate.put('/api/users/dan/password', json={'password': PASSWORD}).status_code == 403
    assert delegate.delete('/api/users/dan/2fa').status_code == 403
    assert delegate.delete('/api/users/dan').status_code == 403
    assert db.get_user('dan')['password_hash'] == 'x'

    assert delegate.put('/api/users/amy', json={'display_name': 'Amy'}).status_code == 200


def test_a_delegate_reads_and_overrides_permissions_in_its_own_tenant_only(delegate, estate):
    assert delegate.get('/api/users/dan/permissions').status_code == 404
    assert delegate.get('/api/users/dan/vm-access').status_code == 403
    assert delegate.put('/api/users/amy/permissions', json={
        'tenant_id': rbac.DEFAULT_TENANT_ID, 'role': 'viewer'}).status_code == 403
    assert delegate.delete('/api/users/amy/tenant-permissions/default').status_code == 403

    assert delegate.get('/api/users/amy/permissions').status_code == 200
    assert delegate.get('/api/users/amy/vm-access').status_code == 200
    assert delegate.put('/api/users/amy/permissions', json={
        'tenant_id': 'acme', 'role': 'viewer'}).status_code == 200


# --- the other gates that compared the stored tenant --------------------------------------

def test_a_delegate_edits_and_reads_its_own_tenant_only(delegate, estate, db):
    assert delegate.put('/api/tenants/default', json={'quota_max_vms': 1}).status_code == 403
    assert delegate.get('/api/tenants/default/quota').status_code == 403
    assert delegate.get('/api/tenants/default/chargeback').status_code == 403
    assert delegate.get('/api/tenants/default/recovery-report').status_code == 403
    assert not rbac.load_tenants()[rbac.DEFAULT_TENANT_ID].get('quota_max_vms')

    assert delegate.put('/api/tenants/acme', json={'quota_max_vms': 7}).status_code == 200
    assert delegate.get('/api/tenants/acme/quota').status_code == 200
    assert delegate.get('/api/tenants/acme/chargeback').status_code == 200
    assert delegate.get('/api/tenants/acme/recovery-report').status_code == 200
    assert {t['id'] for t in delegate.get('/api/tenants').get_json()} == {'acme', 'default'}


def test_a_delegate_writes_roles_into_its_own_tenant_only(delegate, estate):
    new = {'id': 'helpdesk', 'name': 'helpdesk', 'permissions': ['vm.view']}
    assert delegate.post('/api/roles', json=dict(new, tenant_id='default')).status_code == 403
    assert delegate.put('/api/roles/d-ops', json={'tenant_id': 'default',
                                                  'permissions': []}).status_code == 403
    assert delegate.delete('/api/roles/d-ops?tenant_id=default').status_code == 403
    assert delegate.post('/api/roles/templates/vm_operator/apply', json={
        'role_id': 'tpl', 'tenant_id': 'default'}).status_code == 403

    assert delegate.post('/api/roles', json=new).status_code == 200
    assert delegate.put('/api/roles/helpdesk', json={'permissions': ['vm.view', 'vm.start']}).status_code == 200
    tenants = rbac.get_custom_roles()['tenants']
    assert tenants['acme']['helpdesk']['permissions'] == ['vm.view', 'vm.start']
    assert list(tenants[rbac.DEFAULT_TENANT_ID]) == ['d-ops']
    assert delegate.delete('/api/roles/helpdesk').status_code == 200


def test_a_delegate_is_shown_the_roles_of_its_own_tenant(delegate, estate):
    listed = {r['id'] for r in delegate.get('/api/roles').get_json() if r.get('scope') == 'tenant'}
    assert listed == {'acme-admin'}
    assert list(delegate.get('/api/permissions/roles').get_json()['custom']['tenants']) == ['acme']


def test_a_delegate_lists_and_revokes_the_tokens_of_its_own_tenant_only(delegate, estate, db):
    for owner in ('dan', 'amy'):
        assert create_api_token(owner, 'ci').get('token')
    ids = {r['username']: r['id'] for r in db.query('SELECT id, username FROM api_tokens')}

    listed = delegate.get('/api/auth/tokens?all=true').get_json()['tokens']
    assert {t['username'] for t in listed} == {'amy'}
    assert delegate.delete(f"/api/auth/tokens/{ids['dan']}").status_code == 404
    assert delegate.delete(f"/api/auth/tokens/{ids['amy']}").status_code == 200


# --- a token scoped to a tenant's role, a role without one tenant, a global admin ---------

def _as_token(api, token):
    client = api.anon()
    bearer = {'Authorization': f'Bearer {token}'}
    return lambda method, path, **kw: getattr(client, method)(path, headers=bearer, **kw)


def test_a_token_on_a_tenants_role_is_held_to_that_tenant(api, estate, db):
    """The token belongs to root1, a global admin stored in default, and is scoped to
    acme-admin. It works in acme; its owner's row had it confined to default."""
    call = _as_token(api, create_api_token('root1', 'ci', role='acme-admin')['token'])

    r = call('post', '/api/users', json={'username': 'made-here', 'password': PASSWORD,
                                         'role': 'user', 'tenant_id': 'default'})
    assert r.status_code == 403
    assert db.get_user('made-here') is None
    assert call('put', '/api/tenants/default', json={'quota_max_vms': 1}).status_code == 403
    assert {u['username'] for u in call('get', '/api/users').get_json()} == {'amy', 'dave'}


def test_a_role_two_tenants_define_is_held_to_no_tenant(api, estate, db):
    _role(db, 'twin', DELEGATE, 'acme')
    _role(db, 'twin', DELEGATE, 'globex')
    tina = estate.user('tina', role='twin')

    with api.app.test_request_context('/'):
        from flask import g, request
        request.session = {'user': 'tina', 'role': 'twin'}
        g.current_user = tina
        assert helpers.caller_tenant() == rbac.UNRESOLVED_TENANT
        assert helpers.caller_tenant() not in rbac.load_tenants()


def test_a_global_admin_is_held_to_no_tenant(api, estate, db):
    admin = api.as_user(dict(db.get_user('root1'), username='root1'))

    assert _new_user(admin, 'made-here', 'default').status_code == 200
    assert admin.put('/api/tenants/globex', json={'quota_max_vms': 3}).status_code == 200
    assert {'root1', 'dan', 'amy', 'dave', 'carol'} <= {
        u['username'] for u in admin.get('/api/users').get_json()}


# --- what is kept per tenant, and what a create counts against ---------------------------

def test_a_blueprint_stays_with_the_tenant_its_owner_acts_in(api, estate, db):
    """Two default-tenant accounts on the roles of two tenants do not see each other's."""
    from test_vm_blueprints_1220 import _create
    _role(db, 'globex-ops', sorted(set(ROLE_PERMISSIONS['user']) | {'vm.create'}), 'globex')
    gina = api.as_user(estate.user('gina', role='globex-ops'))
    carol = api.as_user(estate.carol)
    dave = api.as_user(estate.dave)
    r = _create(gina)
    assert r.status_code == 201, r.get_json()
    bid = r.get_json()['blueprint']['id']

    def ids(client):
        return [b['id'] for b in client.get('/api/blueprints').get_json()['blueprints']]

    assert ids(gina) == [bid]
    assert ids(carol) == [] and ids(dave) == []


def test_a_create_keeps_to_the_range_of_the_tenant_the_caller_acts_in(api, delegate, estate, db):
    db.save_tenant('acme', {'id': 'acme', 'name': 'acme', 'clusters': ['c_acme'],
                            'vmid_range_start': 5000, 'vmid_range_end': 5099})
    rbac.invalidate_tenants_cache()
    api.set_manager('c_acme', api.make_fake_manager('c_acme', get_next_vmid={'success': True, 'vmid': 100},
                                                    get_vm_resources=[]))
    r = delegate.get('/api/clusters/c_acme/nextid')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()['range'] == [5000, 5099] and 5000 <= r.get_json()['vmid'] <= 5099
    assert rbac.quota_tenant(estate.carol) == rbac.quota_tenant(estate.dave) == 'acme'
    assert rbac.check_tenant_vmid(rbac.quota_tenant(estate.carol), 100)[0] is False


def test_no_override_is_written_for_a_tenant_nobody_acts_in(delegate, estate, db):
    r = delegate.put('/api/users/amy/permissions', json={'tenant_id': rbac.UNRESOLVED_TENANT,
                                                         'role': 'viewer'})
    assert r.status_code in (400, 403), r.get_data(as_text=True)
    assert not (db.get_user('amy').get('tenant_permissions') or {})
