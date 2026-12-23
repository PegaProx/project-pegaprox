"""Only an administrator makes LDAP or OIDC sign-ins grant the admin role.

POST /api/settings/server asks admin.settings, and that permission can sit on an account
that is no administrator: a custom role that carries it, or a user with it as an extra
permission. Such an account, unconfined, could set the LDAP or OIDC default role to admin,
name an admin group, or map a group onto admin, and every directory user that signs in
was a global administrator. Now:

  * the default role admin, a non-empty admin group and a group mapping onto admin, for
    LDAP and for OIDC, are refused with 403 DIRECTORY_ADMIN_GRANT unless the caller is an
    administrator by the role stored on its account
  * the save is refused as a whole, nothing of it lands

What still holds:
  * an administrator sets each of them
  * the settings page sends the whole form back: a save that leaves what is stored as it
    is goes through for the same caller, and so does one that moves a group that makes an
    admin already from the admin group into a mapping onto admin
  * taking a grant away, and every role that is not admin, stays with admin.settings
  * an admin group the same save clears with its mappings, as the save stores it, is none
  * a tenant-limited admin keeps the refusal it had

MK Dec 2026
"""
import pytest

GROUP_DN = 'CN=Anyone,OU=Groups,DC=corp,DC=example'
GROUP_ID = '5d0f1c9e-6a1b-4e7c-9b2a-0c3d4e5f6a7b'
GRANTS = {
    'ldap-default-role': {'ldap_default_role': 'admin'},
    'oidc-default-role': {'oidc_default_role': 'admin'},
    'ldap-admin-group': {'ldap_admin_group': GROUP_DN},
    'oidc-admin-group': {'oidc_admin_group_id': GROUP_ID},
    'ldap-mapping': {'ldap_group_mappings': [{'group_dn': 'CN=Ops,DC=corp,DC=example', 'role': 'user'},
                                             {'group_dn': GROUP_DN, 'role': 'admin'}]},
    'oidc-mapping': {'oidc_group_mappings': [{'group_id': GROUP_ID, 'role': 'admin'}]},
}
DIRECTORY_KEYS = ('ldap_default_role', 'ldap_admin_group', 'ldap_user_group', 'ldap_viewer_group',
                  'ldap_group_mappings', 'oidc_default_role', 'oidc_admin_group_id',
                  'oidc_user_group_id', 'oidc_viewer_group_id', 'oidc_group_mappings')
CUSTOM_ROLE = 'settings-keeper'


def _stored(keys):
    from pegaprox.api.helpers import load_server_settings
    current = load_server_settings()
    return {k: current.get(k) for k in keys}


@pytest.fixture
def keeper_role(db):
    """A global custom role that carries admin.settings and nothing of an admin."""
    from pegaprox.utils import rbac
    rbac.invalidate_roles_cache()
    assert rbac.save_custom_roles({'global': {CUSTOM_ROLE: {'name': 'Settings keeper',
                                                            'permissions': ['admin.settings']}},
                                   'tenants': {}})
    rbac.invalidate_roles_cache()
    yield CUSTOM_ROLE
    rbac.invalidate_roles_cache()


@pytest.fixture(params=['extra-permission', 'custom-role'])
def keeper(request, api, seed):
    """An unconfined account that holds admin.settings without being an administrator."""
    if request.param == 'custom-role':
        role = request.getfixturevalue('keeper_role')
        user = seed.user('carla', role=role)
    else:
        user = seed.user('ops', role='user', permissions=['admin.settings'])
    return api.as_user(user)


@pytest.fixture
def root(api, seed):
    return api.as_user(seed.user('root', role='admin'))


def _refused(r):
    body = r.get_json() or {}
    return r.status_code == 403 and body.get('code') == 'DIRECTORY_ADMIN_GRANT' \
        and 'Only an administrator' in body.get('error', '')


# --- the refusals ---------------------------------------------------------------------------

def test_the_caller_holds_admin_settings_and_sees_every_cluster(api, keeper):
    """Without this the refusals below could come from the tenant bar instead."""
    r = keeper.post('/api/settings/server', json={'session_timeout': 7200})
    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    assert _stored(['session_timeout']) == {'session_timeout': 7200}


@pytest.mark.parametrize('grant', sorted(GRANTS))
def test_a_non_admin_may_not_make_sign_ins_grant_admin(keeper, grant):
    body = dict(GRANTS[grant], session_timeout=7200)
    before = _stored(list(body))
    r = keeper.post('/api/settings/server', json=body)
    assert _refused(r), (grant, r.status_code, r.get_data(as_text=True)[:300])
    assert _stored(list(body)) == before, 'the refused save still stored something'


def test_the_answer_names_what_needs_an_administrator(keeper):
    body = {}
    for grant in GRANTS.values():
        body.update(grant)
    r = keeper.post('/api/settings/server', json=body)
    assert _refused(r), r.get_data(as_text=True)[:300]
    # the mappings clear the admin groups when they are saved, so those two are no grant
    assert r.get_json()['grants'] == ['the LDAP default role admin', 'an LDAP group mapping onto admin',
                                      'the OIDC default role admin', 'an OIDC group mapping onto admin']


def test_a_new_admin_mapping_next_to_a_stored_one_is_refused(root, keeper):
    stored = [{'group_id': GROUP_ID, 'role': 'admin'}]
    assert root.post('/api/settings/server', json={'oidc_group_mappings': stored}).status_code == 200
    r = keeper.post('/api/settings/server', json={'oidc_group_mappings': stored + [
        {'group_id': 'b9c8d7e6-0000-4000-8000-000000000001', 'role': 'admin'}]})
    assert _refused(r), r.get_data(as_text=True)[:300]
    assert _stored(['oidc_group_mappings']) == {'oidc_group_mappings': stored}


def test_another_admin_group_in_place_of_the_stored_one_is_refused(root, keeper):
    assert root.post('/api/settings/server', json={'ldap_admin_group': GROUP_DN}).status_code == 200
    r = keeper.post('/api/settings/server', json={'ldap_admin_group': 'CN=Other,DC=corp,DC=example'})
    assert _refused(r), r.get_data(as_text=True)[:300]
    assert _stored(['ldap_admin_group']) == {'ldap_admin_group': GROUP_DN}


# --- what still holds -----------------------------------------------------------------------

@pytest.mark.parametrize('grant', sorted(GRANTS))
def test_an_administrator_still_makes_sign_ins_grant_admin(root, grant):
    r = root.post('/api/settings/server', json=GRANTS[grant])
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    assert _stored(list(GRANTS[grant])) == GRANTS[grant]


@pytest.mark.parametrize('stored', [
    {'ldap_default_role': 'admin', 'oidc_default_role': 'admin',
     'ldap_group_mappings': GRANTS['ldap-mapping']['ldap_group_mappings'],
     'oidc_group_mappings': GRANTS['oidc-mapping']['oidc_group_mappings']},
    {'ldap_admin_group': GROUP_DN, 'oidc_admin_group_id': GROUP_ID},
], ids=['default-roles-and-mappings', 'admin-groups'])
def test_the_form_sent_back_unchanged_is_saved(root, keeper, stored):
    """What the settings page does: load the form, change something else, send it all."""
    assert root.post('/api/settings/server', json=stored).status_code == 200
    before = _stored(DIRECTORY_KEYS)
    form = keeper.get('/api/settings/server').get_json()
    body = {k: form[k] for k in DIRECTORY_KEYS if k in form}
    body['session_timeout'] = 7200
    r = keeper.post('/api/settings/server', json=body)
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    assert _stored(DIRECTORY_KEYS) == before
    assert _stored(['session_timeout']) == {'session_timeout': 7200}


def test_the_stored_admin_group_may_move_into_a_mapping_onto_admin(root, keeper):
    assert root.post('/api/settings/server', json={'oidc_admin_group_id': GROUP_ID}).status_code == 200
    moved = [{'group_id': GROUP_ID.upper(), 'role': 'admin'}]
    r = keeper.post('/api/settings/server', json={'oidc_admin_group_id': GROUP_ID,
                                                  'oidc_group_mappings': moved})
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    assert _stored(['oidc_admin_group_id', 'oidc_group_mappings']) == \
        {'oidc_admin_group_id': '', 'oidc_group_mappings': moved}


def test_a_non_admin_may_take_the_grants_away(root, keeper):
    granted = {'ldap_default_role': 'admin', 'oidc_default_role': 'admin',
               'ldap_group_mappings': GRANTS['ldap-mapping']['ldap_group_mappings'],
               'oidc_admin_group_id': GROUP_ID}
    assert root.post('/api/settings/server', json=granted).status_code == 200
    gone = {'ldap_default_role': 'viewer', 'oidc_default_role': 'viewer',
            'ldap_group_mappings': [], 'oidc_admin_group_id': ''}
    r = keeper.post('/api/settings/server', json=gone)
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    assert _stored(list(gone)) == gone


def test_every_role_but_admin_stays_with_admin_settings(keeper):
    body = {'ldap_default_role': 'user', 'oidc_default_role': 'lab-operator',
            'ldap_user_group': 'CN=Users,DC=corp,DC=example', 'oidc_viewer_group_id': GROUP_ID,
            'oidc_group_mappings': [{'group_id': GROUP_ID, 'role': 'user'},
                                    {'group_id': 'b9c8d7e6-0000-4000-8000-000000000001',
                                     'role': 'lab-operator'}]}
    r = keeper.post('/api/settings/server', json=body)
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    assert _stored(['ldap_default_role', 'oidc_default_role', 'oidc_group_mappings']) == \
        {k: body[k] for k in ('ldap_default_role', 'oidc_default_role', 'oidc_group_mappings')}


def test_an_admin_group_the_same_save_clears_is_none(keeper):
    """Mappings that are saved clear the built-in groups; the comparison takes what the save
    stores, so an admin group sent along with them makes nobody an admin."""
    body = {'ldap_admin_group': GROUP_DN,
            'ldap_group_mappings': [{'group_dn': 'CN=Ops,DC=corp,DC=example', 'role': 'user'}]}
    r = keeper.post('/api/settings/server', json=body)
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    assert _stored(['ldap_admin_group']) == {'ldap_admin_group': ''}


def test_a_tenant_limited_admin_keeps_its_own_refusal(api, seed):
    seed.tenant('t_ta', ['cluster_2'])
    tadmin = seed.user('tadmin', role='user', tenant_id='t_ta',
                       tenant_permissions={'t_ta': {'role': 'admin'}})
    r = api.as_user(tadmin).post('/api/settings/server', json={'oidc_default_role': 'admin'})
    assert r.status_code == 403 and 'not limited to a tenant' in r.get_json()['error'], r.data


# --- the OIDC groups claim (#1199) ------------------------------------------------------------

def test_another_groups_claim_while_a_group_makes_an_admin_is_refused(root, keeper):
    """Who is in the admin group is read from that claim: another one, picked by a holder of
    admin.settings, decides who is an administrator."""
    stored = [{'group_id': GROUP_ID, 'role': 'admin'}]
    assert root.post('/api/settings/server', json={'oidc_group_mappings': stored}).status_code == 200
    r = keeper.post('/api/settings/server', json={'oidc_groups_claim': 'groups_ops'})
    assert _refused(r), r.get_data(as_text=True)[:300]
    assert r.get_json()['grants'] == ['the OIDC groups claim while a group makes an admin']
    assert _stored(['oidc_groups_claim']) == {'oidc_groups_claim': ''}
    # the same claim sent back with the form is no change, and an administrator picks another
    assert keeper.post('/api/settings/server', json={'oidc_groups_claim': ''}).status_code == 200
    assert root.post('/api/settings/server', json={'oidc_groups_claim': 'groups_ops'}).status_code == 200
    assert _stored(['oidc_groups_claim']) == {'oidc_groups_claim': 'groups_ops'}


def test_the_groups_claim_without_an_admin_group_stays_with_admin_settings(keeper):
    r = keeper.post('/api/settings/server', json={'oidc_groups_claim': 'groups_ops'})
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    assert _stored(['oidc_groups_claim']) == {'oidc_groups_claim': 'groups_ops'}
