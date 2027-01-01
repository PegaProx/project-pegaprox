"""A successful login clears, for its address, only the failures on the account it proved.

The failure record auth_login keeps per client address adds up the wrong passwords on
every account tried from there. It used to be deleted whole after any successful login,
so a person holding one account - a viewer in some tenant is enough - could guess four
passwords on accounts of others, log in to their own, and find the count back at zero.
The address never reached its limit, and the per-account lock (ten failures on one name)
is blind to a handful of common passwords spread over many names. Each failure in the
address record now carries the account it was on, and a login removes just its own.
"""
import time

import pytest

import pegaprox.globals as ppglobals
from pegaprox.constants import LOGIN_ATTEMPT_WINDOW, LOGIN_MAX_ATTEMPTS
from pegaprox.utils.auth import hash_password

PASSWORD = 'C0rrect!horse9'
ADDRESS = '127.0.0.1'       # the address the test client is seen under


@pytest.fixture(autouse=True)
def _no_failures_left_over():
    # the stores live for the whole process and every test comes from one address: an
    # address left locked here would fail the login tests that run afterwards
    ppglobals.login_attempts_by_ip.clear()
    ppglobals.login_attempts_by_user.clear()
    yield
    ppglobals.login_attempts_by_ip.clear()
    ppglobals.login_attempts_by_user.clear()


@pytest.fixture
def accounts(api, db, seed):
    """eve is a viewer in the tenant acme; six more accounts outside it share her hash."""
    seed.tenant('acme', [])
    salt, pw_hash = hash_password(PASSWORD)
    row = {'password_salt': salt, 'password_hash': pw_hash, 'enabled': True, 'auth_source': 'local'}
    db.save_user('eve', dict(row, role='viewer', tenant_id='acme'))
    for n in range(6):
        db.save_user(f'staff{n}', dict(row, role='admin' if n == 5 else 'user'))
    return api


def _login(api, username, password=PASSWORD):
    return api.anon().post('/api/auth/login', json={'username': username, 'password': password})


def _signed_in(r):
    return r.status_code == 200 and bool((r.get_json() or {}).get('session_id'))


# --- the finding -------------------------------------------------------------------------

def test_own_sign_ins_between_guesses_do_not_keep_the_address_unlocked(accounts):
    for n in range(LOGIN_MAX_ATTEMPTS - 1):
        assert _login(accounts, f'staff{n}', 'Welcome1').status_code == 401
    assert _signed_in(_login(accounts, 'eve'))

    # eve's login took nothing back, so one more guess on a foreign account reaches the limit
    r = _login(accounts, f'staff{LOGIN_MAX_ATTEMPTS - 1}', 'Welcome1')

    assert r.status_code == 401 and r.get_json().get('locked') is True, r.data
    assert ppglobals.login_attempts_by_ip[ADDRESS]['locked_until'] > time.time()
    # from the locked address even an administrator's correct password opens no session
    assert not _signed_in(_login(accounts, 'staff5'))


def test_the_failures_on_other_accounts_stay_in_the_address_record(accounts):
    _login(accounts, 'staff0', 'Welcome1')
    _login(accounts, 'eve', 'a typo')
    _login(accounts, 'staff1', 'Welcome1')
    _login(accounts, 'nobody-here', 'Welcome1')     # unknown name: belongs to no account

    assert _signed_in(_login(accounts, 'eve'))

    record = ppglobals.login_attempts_by_ip[ADDRESS]
    assert len(record['attempts']) == 3
    assert set(record['by_user']) == {'staff0', 'staff1'}
    assert 'eve' not in ppglobals.login_attempts_by_user


# --- counterproof: a login still wipes what it always rightly wiped ------------------------

def test_typos_on_the_own_account_are_forgiven_with_the_sign_in(accounts):
    for _ in range(2):
        for _ in range(LOGIN_MAX_ATTEMPTS - 1):
            assert _login(accounts, 'staff0', 'a typo').status_code == 401
        assert _signed_in(_login(accounts, 'staff0'))

    assert ADDRESS not in ppglobals.login_attempts_by_ip
    assert 'staff0' not in ppglobals.login_attempts_by_user


def test_a_failure_outside_the_window_leaves_the_record_of_whose_it_was_too(accounts):
    long_ago = time.time() - LOGIN_ATTEMPT_WINDOW - 5
    ppglobals.login_attempts_by_ip[ADDRESS] = {
        'attempts': [long_ago], 'locked_until': 0, 'by_user': {'staff0': [long_ago]}}

    assert _login(accounts, 'staff1', 'Welcome1').status_code == 401

    record = ppglobals.login_attempts_by_ip[ADDRESS]
    assert len(record['attempts']) == 1 and set(record['by_user']) == {'staff1'}
