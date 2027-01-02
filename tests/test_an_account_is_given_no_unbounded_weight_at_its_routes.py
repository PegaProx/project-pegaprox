"""The routes that write an account's rows keep them to a size a federation can carry.

Display name and mail address were stored as sent, of any type and length, and a
permission list could repeat one name for megabytes. An account registered any number of
security keys, with whatever transports the browser claimed and a credential of any size,
and its keys stayed behind once the account was deleted: its sign-in asked for them after
it was created anew, and the identity snapshot of the site carried them on. Each of these
made one account heavy enough to stop its site's federation sync (federation.identity_rows
bounds what is stored already).

MK Jan 2027
"""
import types

import pytest

# api/users.py MAX_PROFILE_TEXT, api/webauthn.py MAX_KEYS
MAX_PROFILE_TEXT = 256
MAX_KEYS = 20
NEW = {'username': 'carol', 'password': 'Planted-2026!x', 'role': 'viewer', 'tenant_id': 'tenant_a'}
LONG = 'A' * (MAX_PROFILE_TEXT + 1)


@pytest.fixture
def manager(api, seed):
    seed.tenant('tenant_a', clusters=['cluster_a'])
    return api.as_user(seed.user('ta', role='user', tenant_id='tenant_a',
                                 permissions=['admin.users', 'vm.view']))


@pytest.mark.parametrize('field', ['display_name', 'email'])
@pytest.mark.parametrize('value', [LONG, 'A' * 2_000_000, ['a'], {'a': 1}, 7],
                         ids=['257', '2MB', 'list', 'dict', 'number'])
def test_a_new_account_with_a_profile_text_that_is_none_is_refused(manager, db, field, value):
    r = manager.post('/api/users', json=dict(NEW, **{field: value}))
    assert r.status_code == 400, r.get_data(as_text=True)[:300]
    assert field in r.get_json()['error']
    assert db.get_user('carol') is None


@pytest.mark.parametrize('field', ['display_name', 'email'])
@pytest.mark.parametrize('value', [LONG, ['a'], 7], ids=['257', 'list', 'number'])
def test_an_account_is_not_changed_to_one(manager, db, field, value):
    r = manager.post('/api/users', json=dict(NEW, display_name='Carol', email='c@a.example'))
    assert r.status_code == 200, r.data
    r = manager.put('/api/users/carol', json={field: value, 'enabled': False})
    assert r.status_code == 400, r.get_data(as_text=True)[:300]
    held = db.get_user('carol')
    assert (held['display_name'], held['email'], held['enabled']) == ('Carol', 'c@a.example', True)


def test_a_short_profile_text_is_stored_as_before(manager, db):
    text = 'Ä' * MAX_PROFILE_TEXT
    assert manager.post('/api/users', json=dict(NEW, display_name=text, email=None)).status_code == 200
    assert db.get_user('carol')['display_name'] == text
    r = manager.put('/api/users/carol', json={'display_name': 'Carol', 'email': 'c@a.example'})
    assert r.status_code == 200
    held = db.get_user('carol')
    assert (held['display_name'], held['email']) == ('Carol', 'c@a.example')
    assert manager.post('/api/users', json=dict(NEW, username='dave')).status_code == 200
    assert db.get_user('dave')['display_name'] == 'dave'


def test_a_permission_named_twice_is_stored_once(manager, db, api, seed):
    r = manager.post('/api/users', json=dict(NEW, denied_permissions=['vm.view'] * 5000,
                                             permissions=['vm.view', 'vm.view']))
    assert r.status_code == 200, r.data
    held = db.get_user('carol')
    assert held['denied_permissions'] == ['vm.view'] and held['permissions'] == ['vm.view']
    root = api.as_user(seed.user('root', role='admin'))
    r = root.put('/api/users/carol/permissions',
                 json={'permissions': ['vm.view'] * 3, 'denied_permissions': ['vm.start'] * 3})
    assert r.status_code == 200, r.data
    held = db.get_user('carol')
    assert held['permissions'] == ['vm.view'] and held['denied_permissions'] == ['vm.start']
    r = root.put('/api/users/carol/permissions',
                 json={'tenant_id': 'tenant_a', 'role': 'viewer', 'extra': ['vm.view'] * 3,
                       'denied': ['vm.start'] * 3})
    assert r.status_code == 200, r.data
    assert db.get_user('carol')['tenant_permissions']['tenant_a'] == {
        'role': 'viewer', 'extra': ['vm.view'], 'denied': ['vm.start']}


# --- security keys ---------------------------------------------------------------------------

def _keys(db, username):
    return db.conn.execute('SELECT credential_id, transports FROM webauthn_credentials '
                           'WHERE username = ? ORDER BY id', (username,)).fetchall()


def _plant_keys(db, username, n):
    for i in range(n):
        db.conn.execute("INSERT INTO webauthn_credentials (username, credential_id, public_key, "
                        "name, user_handle, created_at) VALUES (?, ?, ?, 'k', ?, '2026')",
                        (username, b'%s-%03d' % (username.encode(), i), b'pk', b'handle'))
    db.conn.commit()


@pytest.fixture
def keys(api, seed, monkeypatch):
    """A viewer signed in, and an authenticator that answers with the credential the test
    puts in `made` (fido2 checks the attestation itself: not what this is about)."""
    fido2 = pytest.importorskip('fido2.webauthn')
    from cryptography.hazmat.primitives.asymmetric import ec
    from fido2.cose import ES256
    from pegaprox.api import webauthn as wa
    if not wa.FIDO2_AVAILABLE:
        pytest.skip('fido2 is not available')
    key = ES256.from_cryptography_key(ec.generate_private_key(ec.SECP256R1()).public_key())
    made = {'id': b'cred-1'}

    class Server:
        def register_begin(self, *a, **kw):
            return {'publicKey': {}}, 'state'

        def register_complete(self, state, response=None):
            cred = fido2.AttestedCredentialData.create(fido2.Aaguid(b'\0' * 16), made['id'], key)
            return types.SimpleNamespace(credential_data=cred, counter=0)
    monkeypatch.setattr(wa, '_get_server_or_error', lambda: (Server(), None))
    client = api.as_user(seed.user('vic', role='viewer'))

    def register(**body):
        r = client.post('/api/webauthn/register/begin', json={})
        if r.status_code != 200:
            return r
        return client.post('/api/webauthn/register/finish', json=dict({'name': 'key'}, **body))
    return types.SimpleNamespace(register=register, made=made)


def test_a_key_keeps_only_the_transports_webauthn_names(keys, db):
    r = keys.register(transports=['usb', 'A' * 100_000, 'nfc', 'usb', 7])
    assert r.status_code == 200, r.data
    assert [row['transports'] for row in _keys(db, 'vic')] == ['usb,nfc']


def test_a_credential_larger_than_an_authenticator_makes_is_refused(keys, db):
    keys.made['id'] = b'x' * 9000
    r = keys.register(transports=['usb'])
    assert r.status_code == 400, r.data
    assert _keys(db, 'vic') == []


def test_an_account_holds_twenty_keys_at_most(keys, db):
    _plant_keys(db, 'vic', MAX_KEYS - 1)
    assert keys.register().status_code == 200
    assert len(_keys(db, 'vic')) == MAX_KEYS
    keys.made['id'] = b'cred-2'
    r = keys.register()
    assert r.status_code == 400 and str(MAX_KEYS) in r.get_json()['error']
    assert len(_keys(db, 'vic')) == MAX_KEYS


def test_the_keys_of_an_account_go_with_it(api, seed, db):
    seed.user('carol', role='viewer')
    _plant_keys(db, 'carol', 2)
    _plant_keys(db, 'vic', 1)
    root = api.as_user(seed.user('root', role='admin'))
    r = root.delete('/api/users/carol')
    assert r.status_code == 200, r.data
    assert _keys(db, 'carol') == [] and len(_keys(db, 'vic')) == 1
