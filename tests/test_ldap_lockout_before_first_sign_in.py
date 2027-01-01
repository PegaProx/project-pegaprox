"""A wrong directory password locks the name, whether PegaProx has the account or not.

Failed logins are counted twice, per address and per name; the count per name is what
stops somebody who spreads the guesses over many addresses. When the directory refused a
password, the name was counted only if PegaProx had an LDAP account for it already.
Somebody in the directory who had never signed in went on to the unknown-user branch,
where the address alone is counted. The password of such a person could be tried from
address after address without end, and the right one made the account on the spot, with
the role the groups map to, admin included.

ldap_authenticate returns the entry a refused password was for, and the login now counts
that failure against the typed name with or without an account, still after the dummy hash
of the unknown-user branch, so that both take as long. Nothing is counted by name for a name
the directory does not know, nor for a blank password, which is refused before the directory
is asked. The tests go through the real login route and the real ldap_authenticate, against
the small directory of test_ldap_ca_certificate.
"""
import pytest

import pegaprox.globals as ppglobals
from test_ldap_ca_certificate import BASE_DN, directory, ldap_settings, pki  # noqa: F401

LOGIN = '/api/auth/login'
USER_DN = f'CN=jdoe,OU=Users,{BASE_DN}'
INVALID_CREDENTIALS = 49


@pytest.fixture(autouse=True)
def no_lockouts():
    for store in (ppglobals.login_attempts_by_ip, ppglobals.login_attempts_by_user):
        store.clear()
    yield
    for store in (ppglobals.login_attempts_by_ip, ppglobals.login_attempts_by_user):
        store.clear()


@pytest.fixture
def corp(api, seed, directory, pki):
    """The app with a local administrator, and LDAP sign-in set up against a directory
    whose one person, jdoe, is in the group that maps to admin."""
    seed.user('root', role='admin')
    d = directory(False)
    ldap_settings(seed.db, d, ca=pki['ca'])
    return d


def _sign_in(api, d, username, password, address, right=False):
    """A single login from `address`. Without `right` the directory refuses jdoe's bind."""
    # each login binds twice: first the service account, then the user
    d.bind_answers = {} if right else {len(d.binds) + 1: INVALID_CREDENTIALS}
    return api.anon().post(LOGIN, json={'username': username, 'password': password},
                           environ_base={'REMOTE_ADDR': address})


def _guess(api, d, username, count, password='wrong-{}'):
    """The answers to `count` wrong passwords, every one sent from a different address."""
    return [_sign_in(api, d, username, password.format(n), f'198.51.100.{n + 1}') for n in range(count)]


def _failures(username):
    return len(ppglobals.login_attempts_by_user.get(username, {}).get('attempts', []))


def test_the_refusal_names_the_entry(db, directory, pki):
    from pegaprox.utils.ldap import ldap_authenticate
    d = directory(False, bind_answers={1: INVALID_CREDENTIALS})
    ldap_settings(db, d, ca=pki['ca'])
    refused = ldap_authenticate('jdoe', 'wrong-pw')
    assert (refused['error'], refused['user_dn']) == ('Invalid LDAP credentials', USER_DN)
    # the directory never hears of a blank password, so there is no entry to return
    assert ldap_authenticate('jdoe', ' ') == {'error': 'Invalid LDAP credentials'}
    assert len(d.binds) == 2


def test_a_directory_person_who_never_signed_in_is_locked_like_an_account(api, seed, corp):
    answers = _guess(api, corp, 'jdoe', 10)
    assert [r.status_code for r in answers] == [401] * 10
    assert not any(r.get_json().get('locked') for r in answers[:9]), 'one guess per address'
    assert answers[9].get_json().get('locked'), answers[9].data
    assert _failures('jdoe') == 10
    # now the right password, from an address with no failure of its own
    asked = len(corp.binds)
    r = _sign_in(api, corp, 'jdoe', 'user-pw', '203.0.113.9', right=True)
    assert r.status_code == 401 and r.get_json().get('locked') and 'session_id' not in r.get_json(), r.data
    assert len(corp.binds) == asked, 'the directory is not asked about a locked name'
    assert seed.db.get_user('jdoe') is None


def test_it_is_counted_the_same_with_and_without_an_account(api, seed, corp):
    """For comparison: somebody who signed in before has an account, and was counted
    by name all along."""
    seed.db.save_user('jdoe', {'password_salt': '', 'password_hash': '', 'role': 'admin',
                               'auth_source': 'ldap', 'enabled': True})
    answers = _guess(api, corp, 'jdoe', 10)
    assert [r.status_code for r in answers] == [401] * 10
    assert [bool(r.get_json().get('locked')) for r in answers] == [False] * 9 + [True]
    assert _failures('jdoe') == 10


def test_the_right_password_before_the_lock_signs_in_and_forgets_the_failures(api, seed, corp):
    _guess(api, corp, 'jdoe', 3)
    assert _failures('jdoe') == 3
    r = _sign_in(api, corp, 'jdoe', 'user-pw', '203.0.113.9', right=True)
    assert r.status_code == 200 and r.get_json()['user']['role'] == 'admin', r.data
    assert 'jdoe' not in ppglobals.login_attempts_by_user
    assert seed.db.get_user('jdoe')['auth_source'] == 'ldap'


@pytest.mark.parametrize('username,password', [('nobody', 'wrong-{}'), ('jdoe', ' ')],
                         ids=['a name the directory does not have', 'a blank password'])
def test_what_the_directory_refused_no_entry_for_is_not_counted_by_name(api, corp, username, password):
    """Unchanged, the unknown-user branch: a name costs nothing to make up, and counting
    each would let anybody fill the store. Nor does a blank password tell anything about
    the name, as it is refused without the directory being asked."""
    answers = _guess(api, corp, username, 12, password=password)
    assert [r.status_code for r in answers] == [401] * 12
    assert not any(r.get_json().get('locked') for r in answers)
    assert not ppglobals.login_attempts_by_user
    assert len(ppglobals.login_attempts_by_ip) == 12


def test_a_local_account_of_the_same_name_still_signs_in_with_its_own_password(api, seed, corp):
    """The local password is not the directory's, which refuses it. The local check
    then has the say, and no failure is counted on the way to it."""
    from pegaprox.utils.auth import hash_password
    salt, pw_hash = hash_password('The-local-passw0rd')
    seed.db.save_user('jdoe', {'password_salt': salt, 'password_hash': pw_hash, 'role': 'viewer',
                               'enabled': True, 'auth_source': 'local'})
    r = _sign_in(api, corp, 'jdoe', 'The-local-passw0rd', '203.0.113.9')
    assert r.status_code == 200 and r.get_json()['user']['username'] == 'jdoe', r.data
    assert not ppglobals.login_attempts_by_user and not ppglobals.login_attempts_by_ip
    assert _sign_in(api, corp, 'jdoe', 'wrong', '203.0.113.9').status_code == 401
    assert _failures('jdoe') == 1


def test_a_refused_directory_person_takes_the_time_of_a_name_nobody_has(api, corp, monkeypatch):
    """The dummy hash of the unknown-user branch runs for both: without it one request told
    whether a name is somebody in the directory."""
    import pegaprox.api.auth as auth_api
    hashed = []
    real = auth_api.dummy_verify_password
    monkeypatch.setattr(auth_api, 'dummy_verify_password', lambda pw: hashed.append(pw) or real(pw))
    _sign_in(api, corp, 'jdoe', 'wrong-1', '198.51.100.1')
    _sign_in(api, corp, 'nobody', 'wrong-2', '198.51.100.2')
    assert hashed == ['wrong-1', 'wrong-2']
