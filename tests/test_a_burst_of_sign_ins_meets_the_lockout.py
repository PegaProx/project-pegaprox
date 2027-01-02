"""Sign-ins sent all at once get no more guesses judged than sign-ins sent one by one.

auth_login read the lock of the address and of the account when a request came in, then
waited for the password hash in the threadpool, and counted a failure only afterwards.
Whatever arrived during that wait was already past the check. A client that sent all its
guesses together had as many of them judged as the server handles requests at a time (32
or more) although five are allowed, and could do so again each time the lock ran out. With
the password known that is enough to guess a TOTP code, and without it, the password.

Now the locks are read again after every wait (the hash, the directory, the home of a
mirror) and before the outcome of the wait is used, and a failure is on the counters before
its audit entry is written. The wait is played here without threads or clocks: while one
sign-in is at its hash, the rest of the burst comes in.
"""
import time

import pyotp
import pytest

import pegaprox.api.auth as auth_api
from pegaprox.constants import LOGIN_MAX_ATTEMPTS as LIMIT
from pegaprox.utils.auth import hash_password

PASSWORD = 'C0rrect!horse9'
LOCAL = '127.0.0.1'


@pytest.fixture(autouse=True)
def _nothing_on_record():
    stores = (auth_api.login_attempts_by_ip, auth_api.login_attempts_by_user,
              auth_api._totp_used)
    for store in stores:
        store.clear()
    yield
    for store in stores:
        store.clear()


def _account(db, username='ops', **extra):
    salt, pw_hash = hash_password(PASSWORD)
    db.save_user(username, dict({'password_salt': salt, 'password_hash': pw_hash, 'role': 'admin',
                                 'enabled': True, 'auth_source': 'local'}, **extra))


def _judged(db, action='auth.login_failed'):
    return db.conn.execute('SELECT COUNT(*) FROM audit_log WHERE action = ?', (action,)).fetchone()[0]


@pytest.fixture
def burst(api, monkeypatch):
    """Sends a list of sign-ins in such a way that each one comes in while the ones sent
    before it are still at their password hash. The answers come back in the order the
    sign-ins were sent. A sign-in is its JSON body as a dict; a 'from' key in it gives a
    source address other than 127.0.0.1."""
    waiting, answers = [], []

    def post(body):
        body = dict(body)
        source = body.pop('from', LOCAL)
        return api.app.test_client().post(
            '/api/auth/login', json=body, base_url='http://localhost',
            headers={'X-Requested-With': 'XMLHttpRequest'},
            environ_base={'REMOTE_ADDR': source})

    def arrive():
        place = len(answers)
        answers.append(None)
        answers[place] = post(waiting.pop(0))

    def the_rest_arrives():
        while waiting:
            arrive()

    def hash_while_the_rest_arrives(password, salt, pw_hash):
        send.hashed.append(password)
        the_rest_arrives()
        return password == PASSWORD

    def send(sign_ins):
        del answers[:]
        waiting.extend(sign_ins)
        the_rest_arrives()
        return list(answers)

    monkeypatch.setattr(auth_api, 'verify_password', hash_while_the_rest_arrives)
    send.hashed = []
    send.post = post
    send.the_rest_arrives = the_rest_arrives
    return send


def _wrong(n, **more):
    return [dict({'username': 'ops', 'password': f'Wr0ng-guess-{i}'}, **more) for i in range(n)]


@pytest.fixture
def directory(burst, db, monkeypatch):
    """LDAP is on, and a bind lasts until the rest of the burst has come in. `dir` is an
    account that belongs to the directory. Returns the passwords the bind was asked for."""
    db.save_user('dir', {'password_salt': '', 'password_hash': '', 'role': 'viewer',
                         'enabled': True, 'auth_source': 'ldap'})
    binds = []

    def bind(username, password):
        binds.append(password)
        burst.the_rest_arrives()
        if password != PASSWORD:
            return {'success': False, 'error': 'Invalid LDAP credentials'}
        return {'success': True, 'username': username, 'email': '', 'display_name': username,
                'role': 'viewer', 'tenant': '', 'permissions': [], 'tenant_permissions': {},
                'groups': [], 'user_dn': f'CN={username},DC=corp', 'auth_source': 'ldap'}
    monkeypatch.setattr(auth_api, 'get_ldap_settings',
                        lambda: {'enabled': True, 'auto_create_users': True})
    monkeypatch.setattr(auth_api, 'ldap_authenticate', bind)
    return binds


# --- the finding -------------------------------------------------------------------------

def test_a_burst_of_wrong_passwords_has_no_more_judged_than_the_limit(burst, db):
    _account(db)

    answers = burst(_wrong(30))

    assert [r.status_code for r in answers] == [401] * 30
    assert [r.get_json().get('locked') for r in answers].count(True) == 30 - LIMIT + 1
    assert _judged(db) == LIMIT, 'more guesses were judged than the limit, they came in during the wait'
    assert auth_api.login_attempts_by_ip[LOCAL]['locked_until'] > time.time()


def test_the_right_password_in_the_burst_past_the_limit_opens_no_session(burst, db):
    _account(db)
    guesses = _wrong(30)
    guesses[15]['password'] = PASSWORD

    answers = burst(guesses)

    assert answers[15].status_code == 401, 'the right guess lay past the limit and was judged all the same'
    assert answers[15].get_json()['locked'] is True
    assert 'session_id' not in answers[15].get_json()
    assert _judged(db, 'user.login') == 0


def test_the_lock_answers_a_right_password_like_a_wrong_one(burst, db):
    """Otherwise a refusal after the wait would give away which of the guesses was right."""
    _account(db)
    guesses = _wrong(30)
    guesses[15]['password'] = PASSWORD

    answers = burst(guesses)

    refused = [(r.status_code, r.get_json()['error'], r.get_json()['locked'])
               for r in answers[:30 - LIMIT]]
    assert set(refused) == {(401, 'Invalid credentials', True)}
    assert len({r.headers['Retry-After'] for r in answers[:30 - LIMIT]}) <= 2   # the second may turn over


def test_a_burst_of_wrong_codes_has_no_more_judged_than_the_limit(burst, db):
    """The case the lockout matters most for, the password being known: a code has six
    digits and three codes are accepted at any moment."""
    secret = pyotp.random_base32()
    _account(db, totp_enabled=True, totp_secret=secret)
    right = pyotp.TOTP(secret)
    wrong = [c for c in (f'{n:06d}' for n in range(100000, 100100))
             if not right.verify(c, valid_window=3)]
    guesses = [{'username': 'ops', 'password': PASSWORD, 'totp_code': c} for c in wrong[:30]]
    guesses[15]['totp_code'] = right.now()

    answers = burst(guesses)

    assert _judged(db) == LIMIT
    assert answers[15].status_code == 401 and 'session_id' not in answers[15].get_json()
    assert _judged(db, 'user.login') == 0


def test_a_burst_of_codes_at_a_standby_is_held_to_the_limit_while_the_leader_answers(burst, db, monkeypatch):
    """A standby hands a code to the leader before it relies on it (ha.totp_used_at_leader),
    and that answer takes a round trip. Here the rest of the burst comes in during that wait,
    not during the hash."""
    from pegaprox.core import ha
    secret = pyotp.random_base32()
    _account(db, totp_enabled=True, totp_secret=secret)
    right = pyotp.TOTP(secret)
    wrong = [c for c in (f'{n:06d}' for n in range(100000, 100100))
             if not right.verify(c, valid_window=3)]
    guesses = [{'username': 'ops', 'password': PASSWORD, 'totp_code': c} for c in wrong[:30]]
    guesses[15]['totp_code'] = right.now()
    monkeypatch.setattr(auth_api, 'verify_password', lambda password, salt, pw_hash: password == PASSWORD)
    asked = []

    def the_leader_answers_late(username, code):
        asked.append(code)
        burst.the_rest_arrives()
        return False
    monkeypatch.setattr(ha, 'is_standby', lambda: True)
    monkeypatch.setattr(ha, 'totp_used_at_leader', the_leader_answers_late)

    answers = burst(guesses)

    assert len(asked) == 30, 'the burst did not wait at the leader'
    assert _judged(db) == LIMIT, 'the codes that came in while the leader was asked were all judged'
    assert answers[15].status_code == 401 and answers[15].get_json()['locked'] is True
    assert _judged(db, 'user.login') == 0


def test_a_burst_from_many_addresses_has_the_accounts_limit_judged(burst, db):
    """Each address stays under its own limit here. Together they stop at the limit of the
    account, which is double that of an address."""
    _account(db)

    burst([dict(g, **{'from': f'203.0.113.{i}'}) for i, g in enumerate(_wrong(30))])

    assert _judged(db) == LIMIT * 2
    assert auth_api.login_attempts_by_user['ops']['locked_until'] > time.time()


def test_failures_on_record_leave_a_burst_what_is_left_of_the_limit(burst, db):
    _account(db)
    for guess in _wrong(LIMIT - 2):
        burst([guess])
    assert _judged(db) == LIMIT - 2

    burst(_wrong(30))

    assert _judged(db) == LIMIT


def test_a_burst_after_the_lock_ran_out_has_one_judged_and_is_locked_again(burst, db):
    """Failures count for twice as long as a lock lasts. When the lock of an address ends,
    its limit is still used up, so the next failure locks it again: a burst gets one."""
    _account(db)
    burst(_wrong(LIMIT))
    auth_api.login_attempts_by_ip[LOCAL]['locked_until'] = time.time() - 1

    burst(_wrong(30))

    assert _judged(db) == LIMIT + 1
    assert auth_api.login_attempts_by_ip[LOCAL]['locked_until'] > time.time()


def test_a_burst_at_names_nobody_has_is_held_to_the_limit_too(burst, db, monkeypatch):
    """A name that does not exist is given the time of a hash too, and that is just as
    much a wait as the real one."""
    _account(db)
    monkeypatch.setattr(auth_api, 'dummy_verify_password', lambda password: burst.the_rest_arrives())

    burst([{'username': f'nobody{i}', 'password': PASSWORD} for i in range(30)])

    assert _judged(db) == LIMIT


def test_a_burst_of_directory_sign_ins_is_held_to_the_limit(burst, db, directory):
    """A bind waits for the network. The bind of a sign-in already sent still goes to the
    directory, but with the address locked its answer is left unused: no session is opened
    and no users row is written."""
    guesses = [{'username': 'dir', 'password': f'Wr0ng-guess-{i}'} for i in range(30)]
    guesses[15]['password'] = PASSWORD

    answers = burst(guesses)

    assert _judged(db) == LIMIT
    assert answers[15].status_code == 401 and answers[15].get_json()['locked'] is True
    assert _judged(db, 'user.login') == 0
    assert db.get_user('dir').get('ldap_dn') in (None, ''), 'a sign-in that was refused provisioned the account'


def test_the_failure_is_counted_before_its_audit_entry_is_written(burst, db, monkeypatch):
    """The audit write may have to wait for the audit chain. A sign-in that returns from
    its hash in that time must find the failure on the counters, and the lock in place."""
    _account(db)
    seen = []
    real = auth_api.log_audit

    def write(user, action, *a, **kw):
        if action == 'auth.login_failed':
            seen.append(len(auth_api.login_attempts_by_ip[LOCAL]['attempts']))
        return real(user, action, *a, **kw)
    monkeypatch.setattr(auth_api, 'log_audit', write)

    burst(_wrong(LIMIT))

    assert seen == list(range(1, LIMIT + 1))
    actions = [row[0] for row in db.conn.execute('SELECT action FROM audit_log ORDER BY id')]
    assert actions[-2:] == ['auth.login_failed', 'auth.ip_locked']


# --- what stays as it was ----------------------------------------------------------------

def test_sign_ins_one_after_the_other_are_counted_as_before(burst, db):
    _account(db)

    answers = [burst([guess])[0] for guess in _wrong(LIMIT + 2)]

    assert [r.get_json().get('locked', False) for r in answers] == [False] * (LIMIT - 1) + [True] * 3
    assert _judged(db) == LIMIT
    assert answers[-1].get_json()['retry_after'] > 200


def test_right_sign_ins_at_the_same_moment_all_get_in(burst, db):
    """Colleagues who share one address, a script that opens a session per job: as long as
    nothing is locked nobody is refused, no matter how many sign in together."""
    _account(db)

    answers = burst([{'username': 'ops', 'password': PASSWORD}] * (LIMIT * 3))

    assert [r.status_code for r in answers] == [200] * (LIMIT * 3)
    assert _judged(db) == 0


def test_a_directory_sign_in_on_its_own_gets_in_as_before(burst, db, directory):
    r = burst([{'username': 'dir', 'password': PASSWORD}])[0]

    assert r.status_code == 200 and r.get_json()['user']['auth_source'] == 'ldap'
    assert db.get_user('dir')['ldap_dn'] == 'CN=dir,DC=corp'
