"""An LDAP group lookup that did not go through says nothing about the user's groups.

ldap_authenticate() collects the groups from memberOf on the user's entry, from the Active
Directory nested group search, and, for entries without memberOf, from a search of its
own below ldap_group_base_dn. Both searches caught whatever went wrong and went on, and a
time or size limit does not even raise in ldap3: what had arrived was mapped as the whole
list. No group maps to the default role without a tenant, and ldap_build_user_row wrote
that over the account. A tenant's custom role is what holds a default-tenant directory
account inside that tenant, and a pool grant on a group is what holds it to a pool, so
the account came out reaching more than before.

The result now says `groups_complete`, as the OIDC side does. When it is False an account
that exists keeps what is stored (role, tenant, permissions, groups) and a first sign-in
makes no account (503). On Active Directory any failure of the nested search counts,
but a referral while none is followed, elsewhere only an answer the directory could not
finish: a base another domain holds, and a directory without the chain rule, answer so
at every sign-in. The separate search counts any failure but that same referral. The
nested search also waits longer than the 10 s the connection waits otherwise.
"""
import pytest

from test_directory_groups_940 import (CID, DN, OTHER_DN, _Directory, _initialised,  # noqa: F401
                                       _ldap_result, _ldap_row)
from test_ha_api import ha_env  # noqa: F401  (a fixture)
from test_ldap_ca_certificate import (ADMINS, BASE_DN, directory, ldap_settings,  # noqa: F401
                                      pki)

USER_DN = f'CN=jdoe,OU=Users,{BASE_DN}'


def _authenticate(db, d, pki):
    from pegaprox.utils.ldap import ldap_authenticate
    ldap_settings(db, d, ca=pki['ca'])
    db.save_server_setting('ldap_group_base_dn', BASE_DN)
    db.save_server_setting('ldap_admin_group', USER_DN)   # the one DN a group search finds here
    return ldap_authenticate('jdoe', 'user-pw')


# --- what ldap_authenticate reports ------------------------------------------------------

def test_a_lookup_that_went_through_is_complete(db, directory, pki):
    res = _authenticate(db, directory(False, groups=(), nested=False), pki)
    assert res.get('success') and res['role'] == 'admin' and res['groups_complete'] is True, res
    res = _authenticate(db, directory(False, ad=True), pki)
    assert res.get('success') and res['groups'] == [ADMINS, USER_DN] and res['groups_complete'] is True, res


@pytest.mark.parametrize('code', [51, 52, 11, 1, 32, 80])
def test_a_group_search_that_raises_leaves_the_groups_unknown(db, directory, pki, code):
    d = directory(False, groups=(), nested=False, search_answers={'group': code})
    res = _authenticate(db, d, pki)
    assert res.get('success'), res          # the password held: a re-check of it still passes
    assert res['groups'] == [] and res['groups_complete'] is False, res


@pytest.mark.parametrize('code', [3, 4], ids=['time limit', 'size limit'])
def test_a_limit_comes_back_as_a_result_and_is_no_group_list(db, directory, pki, code):
    res = _authenticate(db, directory(False, groups=(), nested=False, search_answers={'group': code}), pki)
    assert res.get('success') and res['groups_complete'] is False, res


def test_a_group_search_on_a_bind_that_did_not_take_is_unknown(db, directory, pki):
    res = _authenticate(db, directory(False, groups=(), nested=False, bind_answers={2: 14}), pki)
    assert res.get('success') and res['groups'] == [] and res['groups_complete'] is False, res


@pytest.mark.parametrize('code', [1, 3, 4, 11, 51, 52, 53, 80])
def test_any_failure_of_the_nested_search_on_active_directory_is_incomplete(db, directory, pki, code):
    """memberOf lists only the direct groups; the chain search brings the rest, and Active
    Directory knows the rule, so it not answering is no "not supported"."""
    res = _authenticate(db, directory(False, ad=True, search_answers={'nested': code}), pki)
    assert res.get('success') and res['groups'] == [ADMINS], res
    assert res['groups_complete'] is False, res


@pytest.mark.parametrize('verify,complete', [(True, True), (False, False)],
                         ids=['referrals not followed', 'referrals followed'])
def test_a_referral_of_the_nested_search_counts_while_referrals_are_followed(db, directory, pki,
                                                                              verify, complete):
    """A group base another domain of the forest holds is referred at every sign-in while the
    certificate is checked, and no referral is followed then: the direct groups are what
    there is, as before. With referrals followed, one that comes back was not followed."""
    from pegaprox.utils.ldap import ldap_authenticate
    ldap_settings(db, directory(False, ad=True, search_answers={'nested': 10}), ca=pki['ca'], verify=verify)
    db.save_server_setting('ldap_group_base_dn', BASE_DN)
    db.save_server_setting('ldap_admin_group', USER_DN)
    res = ldap_authenticate('jdoe', 'user-pw')
    assert res.get('success') and res['groups'] == [ADMINS], res
    assert res['groups_complete'] is complete, res


@pytest.mark.parametrize('ad', [False, True], ids=['elsewhere', 'active directory'])
@pytest.mark.parametrize('verify,complete', [(True, True), (False, False)],
                         ids=['referrals not followed', 'referrals followed'])
def test_a_referral_of_the_group_search_counts_while_referrals_are_followed(db, directory, pki, caplog,
                                                                             ad, verify, complete):
    """An entry without memberOf has its groups from the search below ldap_group_base_dn, the
    base the nested search is referred from too. While the certificate is checked that
    referral comes at every sign-in: it finds no group, as before, and a first sign-in makes
    the account. With referrals followed, one that comes back was not followed."""
    import logging
    from pegaprox.utils.ldap import ldap_authenticate, ldap_build_user_row
    d = directory(False, groups=(), ad=ad, search_answers={'nested': 10, 'group': 10})
    ldap_settings(db, d, ca=pki['ca'], verify=verify)
    db.save_server_setting('ldap_group_base_dn', BASE_DN)
    db.save_server_setting('ldap_admin_group', USER_DN)
    with caplog.at_level(logging.WARNING):
        res = ldap_authenticate('jdoe', 'user-pw')
    assert res.get('success') and res['groups'] == [] and res['role'] == 'viewer', res
    assert res['groups_complete'] is complete, res
    assert (ldap_build_user_row(res, None) is not None) is complete
    said = [r.getMessage() for r in caplog.records if 'group search' in r.getMessage()]
    if complete:
        assert said and 'not followed' in said[0] and 'Global Catalog' in said[0], said


@pytest.mark.parametrize('code', [3, 4, 11, 51, 52, 80])
def test_a_nested_search_cut_short_elsewhere_is_incomplete(db, directory, pki, code):
    res = _authenticate(db, directory(False, search_answers={'nested': code}), pki)
    assert res.get('success') and res['groups_complete'] is False, res


@pytest.mark.parametrize('code', [1, 2, 18, 53])
def test_a_directory_without_the_chain_rule_is_still_complete(db, directory, pki, code):
    """Not Active Directory: the filter is refused at every sign-in, and taking that for a
    failed lookup would pin every account of the directory where it is."""
    res = _authenticate(db, directory(False, search_answers={'nested': code}), pki)
    assert res.get('success') and res['groups'] == [ADMINS] and res['groups_complete'] is True, res


def test_a_nested_search_past_its_own_wait_is_incomplete(db, directory, pki, monkeypatch):
    import pegaprox.utils.ldap as ldapmod
    monkeypatch.setattr(ldapmod, 'LDAP_NESTED_SEARCH_TIMEOUT', 1)
    res = _authenticate(db, directory(False, nested_delay=2.5), pki)
    assert res.get('success') and res['groups_complete'] is False, res


def test_a_nested_search_slower_than_the_connection_wait_is_still_read(db, directory, pki):
    """The connection waits 10 s for an answer; the chain search walks the membership
    graph and may take longer on a large directory."""
    res = _authenticate(db, directory(False, ad=True, nested_delay=11), pki)
    assert res.get('success') and res['groups'] == [ADMINS, USER_DN] and res['groups_complete'] is True, res


# --- the row that is kept, or not built ----------------------------------------------------

def _unknown(username, role='viewer'):
    """A result after a group lookup that failed: no groups, the default role, and the flag."""
    return dict(_ldap_result(username, [], role=role), groups_complete=False)


def test_an_account_keeps_what_the_last_complete_lookup_gave(db):
    from pegaprox.utils.ldap import ldap_build_user_row
    db.save_user('carol', {'password_salt': '', 'password_hash': '', 'enabled': True,
                           'auth_source': 'ldap', 'role': 'acme-operator', 'tenant_id': 'acme',
                           'ldap_tenant': 'acme', 'permissions': ['vm.start'],
                           'ldap_permissions': ['vm.start'], 'groups': [DN],
                           'tenant_permissions': {'acme': {'role': 'user', 'extra': []}},
                           'ldap_tenant_permissions': {'acme': {'role': 'user', 'extra': []}}})
    row = db.get_all_users()['carol']
    kept = ldap_build_user_row(_unknown('carol'), row)
    for field in ('role', 'tenant_id', 'ldap_tenant', 'permissions', 'ldap_permissions',
                  'tenant_permissions', 'ldap_tenant_permissions', 'enabled'):
        assert kept[field] == row[field], field
    assert kept['groups'] == [DN]
    assert kept['display_name'] == 'Carol' and not kept.get('last_ldap_sync')

    # had the lookup gone through and found no group, all of it is taken back, as before
    taken = ldap_build_user_row(dict(_unknown('carol'), groups_complete=True), row)
    assert taken['role'] == 'viewer' and taken['tenant_id'] == 'default' and taken['groups'] == []
    assert taken['permissions'] == [] and taken['tenant_permissions'] == {}


def test_no_account_is_built_on_groups_that_could_not_be_read(db):
    from pegaprox.utils.ldap import ldap_build_user_row, ldap_provision_user
    assert ldap_build_user_row(_unknown('carol'), None) is None
    assert ldap_provision_user(_unknown('carol')) is None
    assert 'carol' not in db.get_all_users()
    assert ldap_build_user_row(_ldap_result('carol', [DN]), None)['role'] == 'pool_base'


# --- through /api/auth/login -------------------------------------------------------------

@pytest.fixture
def people(api, seed, tmp_path, monkeypatch):
    _initialised(tmp_path, monkeypatch)
    return _Directory(monkeypatch).people


def _login(api, username):
    return api.anon().post('/api/auth/login', json={'username': username, 'password': 'pw'})


def test_a_sign_in_during_a_failed_lookup_changes_nothing(api, seed, db, people):
    people['carol'] = _ldap_result('carol', [DN], role='acme-operator', tenant='acme')
    assert _login(api, 'carol').status_code == 200
    people['carol'] = _unknown('carol')
    r = _login(api, 'carol')
    assert r.status_code == 200, r.data
    row = db.get_all_users()['carol']
    assert (row['role'], row['tenant_id']) == ('acme-operator', 'acme'), row
    assert db.get_user_directory_groups('carol') == [DN]

    # once the lookup goes through again, what the directory says replaces the row
    people['carol'] = _ldap_result('carol', [OTHER_DN], role='viewer')
    assert _login(api, 'carol').status_code == 200
    row = db.get_all_users()['carol']
    assert (row['role'], row['tenant_id']) == ('viewer', 'default'), row
    assert db.get_user_directory_groups('carol') == [OTHER_DN]


def test_a_first_sign_in_during_a_failed_lookup_is_told_to_try_again(api, seed, db, people):
    import pegaprox.api.auth as auth_api
    people['carol'] = _unknown('carol')
    r = _login(api, 'carol')
    assert r.status_code == 503 and 'groups' in r.get_json()['error'], r.data
    assert 'carol' not in db.get_all_users()
    assert 'carol' not in auth_api.login_attempts_by_user
    people['carol'] = _ldap_result('carol', [DN], role='viewer')
    assert _login(api, 'carol').status_code == 200


def test_a_standby_lets_the_synced_row_in_when_the_groups_are_unknown(ha_env, db, seed, tmp_path,
                                                                      monkeypatch):
    """A standby holds the row this sign-in would store against the synced one. Groups that
    could not be read look neither like a granted group that went missing nor like an
    account to be created."""
    from test_ha_api import _standby_of_active
    _initialised(tmp_path, monkeypatch)
    seed.pool(CID, 'pool_a', 'PVE-Admins', ['pool.view'], subject_type='group')
    _ldap_row(db, 'jdoe', [DN, OTHER_DN])
    _standby_of_active(ha_env)
    people = _Directory(monkeypatch).people

    people['jdoe'] = _unknown('jdoe', role='user')
    assert _login(ha_env.api, 'jdoe').status_code == 200
    assert db.get_all_users()['jdoe']['role'] == 'viewer'
    assert db.get_user_directory_groups('jdoe') == [DN, OTHER_DN]

    people['new'] = _unknown('new')
    assert _login(ha_env.api, 'new').status_code == 503
