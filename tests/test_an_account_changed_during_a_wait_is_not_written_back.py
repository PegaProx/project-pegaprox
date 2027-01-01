"""An account that changes while a handler waits is not saved back in its old state.

An account row is written whole (INSERT OR REPLACE). The handlers for a sign-in, a
password change and the second factor read the row, then waited, for the request body
(which arrives when the client sends it), for a password check or for the directory, and
afterwards saved the copy they had read. What other requests did meanwhile was undone by
that save: a user who sent only the headers of POST /api/auth/2fa/setup and the body after
an administrator had demoted or deleted the account got the old role back, or the deleted
account inserted again. The routes under /api/users did the same with the whole table, so
one request of a tenant delegate about its own viewer brought back deleted administrators.

A handler now reads the row again after its last wait (load_single_user) and saves that,
a password is stored only while the row still holds the hash that was checked, and the
routes under /api/users wait before they read and write back the one account they checked.

In these tests the wait is a stand-in for the password check, the hash or the body read
that changes the accounts before it returns, the way another request would.
"""
import pytest
from flask import Request

import pegaprox.api.auth as auth_api
import pegaprox.api.users as users_api
import pegaprox.utils.ssh as ssh_utils

pyotp = pytest.importorskip('pyotp')

TOTP_SECRET = pyotp.random_base32()


@pytest.fixture(autouse=True)
def _fresh_attempt_windows():
    """The routes that ask for the password allow five tries per account name in five
    minutes, counted for the whole process; other test files use the same names."""
    ssh_utils._auth_action_windows.clear()
    yield
    ssh_utils._auth_action_windows.clear()


def _enrolled(db, seed, name, role='admin'):
    user = seed.user(name, role=role)
    db.save_user(name, dict(user, totp_secret=TOTP_SECRET, totp_enabled=True))
    return user


def _demote(db, name):
    db.save_user(name, dict(db.get_user(name), role='viewer'))


def _during_the_check(monkeypatch, module, attr, change, answer):
    """Replace `attr` of `module` by a call that runs `change` (what another request does
    during the wait) and then returns `answer`."""
    def waited(*args, **kwargs):
        change()
        return answer
    monkeypatch.setattr(module, attr, waited)


def _while_the_body_is_awaited(monkeypatch, change):
    """Run `change` before the request body is handed out, as if the client had held the
    body back until then."""
    read = Request.get_json

    def awaited(self, *args, **kwargs):
        change()
        return read(self, *args, **kwargs)
    monkeypatch.setattr(Request, 'get_json', awaited)


def test_a_demotion_while_the_body_of_a_2fa_setup_is_held_back_stays(api, db, seed, monkeypatch):
    carol = _enrolled(db, seed, 'carol')
    monkeypatch.setattr(auth_api, 'verify_password', lambda *args: True)
    _while_the_body_is_awaited(monkeypatch, lambda: _demote(db, 'carol'))

    r = api.as_user(carol).post('/api/auth/2fa/setup', json={'password': 'pw'})

    assert r.status_code == 200, r.get_json()
    row = db.get_user('carol')
    assert row['role'] == 'viewer'
    assert row['totp_pending_secret'] == r.get_json()['secret']


def test_an_account_deleted_while_the_body_of_a_2fa_setup_is_held_back_stays_deleted(api, db, seed,
                                                                                    monkeypatch):
    dave = _enrolled(db, seed, 'dave', role='user')
    monkeypatch.setattr(auth_api, 'verify_password', lambda *args: True)
    _while_the_body_is_awaited(monkeypatch, lambda: db.delete_user('dave'))

    r = api.as_user(dave).post('/api/auth/2fa/setup', json={'password': 'pw'})

    assert r.status_code == 404, r.get_json()
    assert db.get_user('dave') is None


@pytest.mark.parametrize('path,body', [
    ('/api/auth/2fa/setup', {'password': 'pw'}),
    ('/api/auth/2fa/disable', {'password': 'pw'}),
])
def test_a_demotion_during_the_password_check_stays(api, db, seed, monkeypatch, path, body):
    carol = _enrolled(db, seed, 'carol')
    _during_the_check(monkeypatch, auth_api, 'verify_password', lambda: _demote(db, 'carol'), True)

    r = api.as_user(carol).post(path, json=body)

    assert r.status_code == 200, r.get_json()
    row = db.get_user('carol')
    assert row['role'] == 'viewer'
    if path.endswith('setup'):
        assert row['totp_pending_secret'] == r.get_json()['secret']
        assert row['totp_secret'] == TOTP_SECRET
    else:
        assert not row['totp_enabled'] and not row['totp_secret']


@pytest.mark.parametrize('path,body', [
    ('/api/auth/2fa/setup', {'password': 'pw'}),
    ('/api/auth/2fa/disable', {'password': 'pw'}),
    ('/api/auth/change-password', {'current_password': 'pw', 'new_password': 'Another-Str0ng-Passw0rd!'}),
])
def test_an_account_deleted_during_the_password_check_stays_deleted(api, db, seed, monkeypatch,
                                                                  path, body):
    dave = _enrolled(db, seed, 'dave', role='user')
    _during_the_check(monkeypatch, auth_api, 'verify_password', lambda: db.delete_user('dave'), True)

    r = api.as_user(dave).post(path, json=body)

    assert r.status_code == 404, r.get_json()
    assert db.get_user('dave') is None


def test_a_password_reset_during_the_check_of_the_old_one_stays(api, db, seed, monkeypatch):
    carol = seed.user('carol')

    def reset():
        db.save_user('carol', dict(db.get_user('carol'), password_salt='argon2',
                                   password_hash='the-administrators'))
    _during_the_check(monkeypatch, auth_api, 'verify_password', reset, True)

    r = api.as_user(carol).post('/api/auth/change-password', json={
        'current_password': 'pw', 'new_password': 'Another-Str0ng-Passw0rd!'})

    assert r.status_code == 401, r.get_json()
    assert db.get_user('carol')['password_hash'] == 'the-administrators'


def test_a_sign_in_does_not_bring_back_what_changed_during_it(api, db, seed, monkeypatch):
    seed.user('carol', role='admin')
    seed.user('dave')
    sign_in = lambda name: api.anon().post('/api/auth/login', json={'username': name, 'password': 'pw'})

    _during_the_check(monkeypatch, auth_api, 'verify_password', lambda: _demote(db, 'carol'), True)
    r = sign_in('carol')
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['user']['role'] == 'viewer'
    assert db.get_user('carol')['role'] == 'viewer'

    _during_the_check(monkeypatch, auth_api, 'verify_password', lambda: db.delete_user('dave'), True)
    r = sign_in('dave')
    assert r.status_code == 401, r.get_json()
    assert db.get_user('dave') is None


def test_a_sign_in_whose_password_is_reset_during_the_check_gets_no_session(api, db, seed, monkeypatch):
    """The old password was right when it was checked and is not any more."""
    seed.user('carol', role='admin')

    def reset():
        db.save_user('carol', dict(db.get_user('carol'), password_hash='the-administrators'))
    _during_the_check(monkeypatch, auth_api, 'verify_password', reset, True)

    r = api.anon().post('/api/auth/login', json={'username': 'carol', 'password': 'pw'})
    assert r.status_code == 401, r.get_json()
    assert 'session_id' not in (r.get_json() or {})
    assert db.get_user('carol')['password_hash'] == 'the-administrators'


def test_a_sign_in_of_an_account_disabled_during_the_check_gets_no_session(api, db, seed, monkeypatch):
    seed.user('carol', role='admin')
    _during_the_check(monkeypatch, auth_api, 'verify_password',
                      lambda: db.save_user('carol', dict(db.get_user('carol'), enabled=False)), True)

    r = api.anon().post('/api/auth/login', json={'username': 'carol', 'password': 'pw'})
    assert r.status_code == 401, r.get_json()
    assert db.get_user('carol')['enabled'] is False


@pytest.mark.parametrize('method,path,body', [
    ('put', '/api/users/puppet/password', {'password': 'Another-Str0ng-Passw0rd!'}),
    ('put', '/api/users/puppet', {'password': 'Another-Str0ng-Passw0rd!'}),
    ('post', '/api/users', {'username': 'newcomer', 'password': 'Another-Str0ng-Passw0rd!'}),
])
def test_the_user_table_is_not_written_back_as_it_was_before_a_hash(api, db, seed, monkeypatch,
                                                                   method, path, body):
    root = seed.user('root1', role='admin')
    seed.user('puppet', role='viewer')
    seed.user('carol', role='admin')
    seed.user('dave')

    def others_change():
        _demote(db, 'carol')
        db.delete_user('dave')
    _during_the_check(monkeypatch, users_api, 'hash_password', others_change, ('argon2', 'hashed'))

    r = getattr(api.as_user(root), method)(path, json=body)

    assert r.status_code == 200, r.get_json()
    assert db.get_user('carol')['role'] == 'viewer'
    assert db.get_user('dave') is None
    assert db.get_user(body.get('username', 'puppet'))['password_hash'] == 'hashed'


@pytest.mark.parametrize('path,body', [
    ('/api/users/puppet/password', {'password': 'Another-Str0ng-Passw0rd!'}),
    ('/api/users/puppet', {'display_name': 'Puppet'}),
    ('/api/users/puppet/permissions', {'permissions': []}),
])
def test_the_user_table_is_not_written_back_as_it_was_before_the_body_came(api, db, seed, monkeypatch,
                                                                          path, body):
    root = seed.user('root1', role='admin')
    seed.user('puppet', role='viewer')
    seed.user('carol', role='admin')
    seed.user('dave')

    def others_change():
        _demote(db, 'carol')
        db.delete_user('dave')
    _while_the_body_is_awaited(monkeypatch, others_change)

    r = api.as_user(root).put(path, json=body)

    assert r.status_code == 200, r.get_json()
    assert db.get_user('carol')['role'] == 'viewer'
    assert db.get_user('dave') is None


def test_a_tenant_delegate_brings_back_nobody_through_an_override(api, db, seed, monkeypatch):
    """One permitted request about a viewer of its own tenant wrote every account back."""
    seed.tenant('acme', [])
    lead = seed.user('lead', role='user', tenant_id='acme', permissions=['admin.users'])
    seed.user('mate', role='viewer', tenant_id='acme')
    seed.user('root2', role='admin')
    _while_the_body_is_awaited(monkeypatch, lambda: db.delete_user('root2'))

    r = api.as_user(lead).put('/api/users/mate/permissions',
                              json={'tenant_id': 'acme', 'role': 'viewer', 'extra': []})

    assert r.status_code == 200, r.get_json()
    assert db.get_user('root2') is None
    assert db.get_user('mate')['tenant_permissions']['acme']['role'] == 'viewer'


def test_a_portal_password_change_keeps_a_reset_done_during_the_check(api, seed, monkeypatch):
    import json
    import pegaprox.api.plugins as plugins
    import pegaprox.utils.auth as authmod
    monkeypatch.setattr(plugins, '_loaded_plugins', dict(plugins._loaded_plugins))
    monkeypatch.setattr(plugins, '_plugin_routes', dict(plugins._plugin_routes))
    ok, err = plugins.load_plugin(api.app, 'client_portal')
    assert ok, err
    mod = plugins._loaded_plugins['client_portal']
    monkeypatch.setattr(mod, '_load_config', lambda: json.loads(json.dumps({'allow_password_change': True})))
    seed.db.save_user('cust', {'password_salt': 'x', 'password_hash': 'x', 'role': 'user',
                               'enabled': True, 'auth_source': 'local', 'tenant_id': 'default'})

    def reset():
        seed.db.save_user('cust', dict(seed.db.get_user('cust'), password_hash='the-administrators'))
    _during_the_check(monkeypatch, authmod, 'verify_password', reset, True)

    r = api.as_user(dict(seed.db.get_user('cust'), username='cust')).post(
        '/api/plugins/client_portal/api/account/change-password',
        json={'current_password': 'old', 'new_password': 'Another-Str0ng-Passw0rd!'})
    assert (r.get_json() or {}).get('error') == 'Current password incorrect', (r.status_code, r.get_data(as_text=True))
    assert seed.db.get_user('cust')['password_hash'] == 'the-administrators'
