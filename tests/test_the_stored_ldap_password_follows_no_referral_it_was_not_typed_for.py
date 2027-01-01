"""The stored LDAP bind password follows no referral it was not typed for.

ldap3 follows referrals while the certificate is not checked, and at the server a referral
names it binds with the DN and the password of the connection it came on. Which server
that is depends on the base searched: a directory refers a base it does not hold to a
server of its naming, and Active Directory spells that host from the DC parts of the base.
The stored password was tied to the saved server and port alone, while the base DN and the
check came from the request. So a holder of admin.settings, who only ever sees the password
as ********, had it bound at a host of their choosing with one LDAP test (the check off and
another base DN), or with a save of those two and anybody's next login.

Now the test follows a referral with the stored password only where a login with the saved
settings follows it as well. The save wants the password typed again (CREDENTIAL_REQUIRED)
before it turns referrals on or moves a base DN while they are followed, and a restore
without secrets gives the stored password up in that case.
"""
import pytest

from pegaprox.utils import rbac
from test_ldap_ca_certificate import BASE_DN, SVC_DN, directory, ldap_settings, pki  # noqa: F401 (fixtures)

ELSEWHERE = 'DC=elsewhere,DC=example'


@pytest.fixture(params=['admin', 'settings delegate'])
def caller(request, api, seed):
    if request.param == 'admin':
        return api.as_user(seed.user('root', role='admin'))
    # not a global admin: a custom role with admin.settings and nothing else
    assert rbac.save_custom_roles({'global': {'settings-only': {'name': 'Settings only',
                                                                  'permissions': ['admin.settings']}},
                                   'tenants': {}})
    return api.as_user(seed.user('mallory', role='settings-only'))


@pytest.fixture
def referred(directory):
    """(the directory that is saved, the server every search of it is referred to)"""
    elsewhere = directory(False)
    return directory(True, groups=(), refer=f'ldap://localhost:{elsewhere.port}/{ELSEWHERE}'), elsewhere


def _test(caller, **form):
    r = caller.post('/api/settings/ldap/test', json=dict(form, test_username='jdoe'))
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()


@pytest.mark.parametrize('form', [
    {'ldap_verify_tls': False, 'ldap_base_dn': ELSEWHERE},
    {'ldap_verify_tls': False},
], ids=['check off and another base', 'check off'])
def test_the_test_refers_the_stored_password_nowhere_the_saved_settings_do_not(caller, seed, referred, pki, form):
    d, elsewhere = referred
    ldap_settings(seed.db, d, ca=pki['ca'])
    res = _test(caller, ldap_bind_password='********', **form)
    assert elsewhere.binds == []
    assert 'referred to' in str(res['steps']) and 'enter the bind' in res['hint']


def test_another_base_is_not_followed_where_the_saved_one_is(caller, seed, referred):
    d, elsewhere = referred
    ldap_settings(seed.db, d, verify=False)
    _test(caller, ldap_base_dn=ELSEWHERE)
    assert elsewhere.binds == []
    # what is saved is tested the way the login runs it
    _test(caller, ldap_bind_password='********', ldap_base_dn=BASE_DN.lower())
    assert elsewhere.binds


def test_a_password_typed_for_the_test_is_followed_as_before(caller, seed, referred, pki):
    d, elsewhere = referred
    ldap_settings(seed.db, d, ca=pki['ca'])
    _test(caller, ldap_bind_password='svc-pw', ldap_verify_tls=False, ldap_base_dn=ELSEWHERE)
    assert elsewhere.binds


@pytest.mark.parametrize('verify, body', [
    (True, {'ldap_verify_tls': False, 'ldap_base_dn': ELSEWHERE, 'ldap_bind_password': '********'}),
    (True, {'ldap_verify_tls': False}),
    (True, {'ldap_use_ssl': False, 'ldap_bind_password': ''}),
    (False, {'ldap_base_dn': ELSEWHERE}),
    (False, {'ldap_group_base_dn': ELSEWHERE, 'ldap_bind_password': '********'}),
])
def test_the_save_asks_for_the_password_before_a_referral_can_take_it_along(caller, seed, referred, pki,
                                                                            verify, body):
    from pegaprox.api.helpers import load_server_settings
    from pegaprox.utils.ldap import ldap_authenticate
    d, elsewhere = referred
    ldap_settings(seed.db, d, ca=pki['ca'], verify=verify)
    before = load_server_settings()
    r = caller.post('/api/settings/server', json=body)
    assert r.status_code == 400, r.get_data(as_text=True)
    assert r.get_json()['code'] == 'CREDENTIAL_REQUIRED' and r.get_json()['fields'] == ['ldap_bind_password']
    assert load_server_settings() == before
    if verify:
        ldap_authenticate('jdoe', 'user-pw')
        assert elsewhere.binds == []
    # with the password typed again the choice is the caller's
    r = caller.post('/api/settings/server', json=dict(body, ldap_bind_password='svc-pw'))
    assert r.status_code == 200, r.get_data(as_text=True)


def test_saves_that_refer_it_nowhere_new_keep_it(caller, seed, referred, pki):
    d, _ = referred
    ldap_settings(seed.db, d, ca=pki['ca'])
    for body in ({'ldap_base_dn': ELSEWHERE, 'ldap_bind_password': '********'},     # check on: nothing followed
                 {'ldap_verify_tls': False, 'ldap_bind_password': 'svc-pw-2'},
                 {'ldap_verify_tls': False, 'ldap_base_dn': f' {ELSEWHERE.lower()}', 'ldap_bind_password': '********'},
                 {'ldap_use_ssl': True, 'ldap_user_filter': '(uid={username})'},
                 {'ldap_verify_tls': True, 'ldap_base_dn': BASE_DN}):
        r = caller.post('/api/settings/server', json=body)
        assert r.status_code == 200, (body, r.get_data(as_text=True))
    assert seed.db._decrypt(seed.db.get_server_setting('ldap_bind_password')) == 'svc-pw-2'


@pytest.mark.parametrize('mode', ['merge', 'overwrite'])
def test_a_restore_without_secrets_lets_go_of_it_then(mode):
    from pegaprox.api.settings import _restored_secrets
    held = {'ldap_server': 'dc1.corp.example', 'ldap_port': 636, 'ldap_use_ssl': True, 'ldap_verify_tls': True,
            'ldap_bind_dn': SVC_DN, 'ldap_bind_password': 'aes256:sealed', 'ldap_base_dn': BASE_DN}
    backup = dict(held, ldap_bind_password='')
    assert _restored_secrets(dict(backup), held, mode)[0]['ldap_bind_password'] == 'aes256:sealed'
    secrets, to_enter = _restored_secrets(dict(backup, ldap_verify_tls=False, ldap_base_dn=ELSEWHERE), held, mode)
    assert secrets['ldap_bind_password'] == '' and {'setting': 'ldap_bind_password'} in to_enter
