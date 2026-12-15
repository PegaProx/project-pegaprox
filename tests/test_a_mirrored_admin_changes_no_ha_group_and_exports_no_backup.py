"""A mirrored admin hands neither this instance's HA group nor its configuration backup out.

A mirrored admin (an admin account homed at another member of the federation, its tenant
mapped here) changes neither the federation of this instance nor its accounts
(docs/federation.md): the federation, accounts and restore routes refuse it with
403 FED_MIRROR_ADMIN. Two other doors led to the same place:

  * the HA group. A standby that joins with a pairing code receives the field key and,
    with the sync, every table of SYNC_TABLES: the accounts with their hashes, the API
    tokens and the federation identity with this instance's signing key. Promoted, it acts
    as this member. So the HA routes that hand out codes or add, promote, force or remove
    members and the witness refuse a mirrored admin as well, before they read the body or
    ask for the password. So do the two that decide how the group fails over, the virtual
    IP and the switch between manual and automatic failover. A local admin gets past that
    check to the route's own answer, and the mirror still reads the status of the group.
  * the configuration backup. It carries every local account with its password hash and
    its second factor, and the secrets of the directory and the identity provider, under a
    backup password the caller picks. A restore is refused to a mirror; the export is now
    too. A local admin exports as before.

The real app (conftest api/seed), as tests/test_federation_auth_guards.py drives it.

MK Dec 2026
"""
import json

import pytest

from pegaprox.core import federation, ha
from tests.test_federation_auth_guards import (  # noqa: F401 - fixtures by name
    PASSWORD, PEER, _add_member, _admin_with_password, _mirror, fed)

ACTIVE_URL = 'https://this-site.example:5000'
TOTP_OF_ROOT = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'


@pytest.fixture
def ha_routes(fed, monkeypatch):
    """The HA routes as tests/test_ha_api.py's ha_env prepares them: nothing restarts and no
    key file is installed; the state file is the per-test one conftest gives."""
    from pegaprox.core import ha
    import pegaprox.api.ha as ha_api
    monkeypatch.setattr(ha, 'restart_process', lambda *a, **k: None)
    monkeypatch.setattr(ha, '_install_field_key', lambda *a, **k: None)
    ha.reset_for_tests()
    ha.forget_seen_nonces()
    for window in (ha_api._pair_attempts, ha_api._peer_failures, ha_api._reauth_attempts):
        window.reset()
    yield fed
    ha.reset_for_tests()
    for window in (ha_api._pair_attempts, ha_api._peer_failures, ha_api._reauth_attempts):
        window.reset()


def _mirrored_admin(seed, name='miriam'):
    """An admin homed at member PEER, mirrored here with its home's password hash, so the
    password re-check of a route would pass for it."""
    from pegaprox.utils.auth import hash_password
    user = _mirror(seed, name, role='admin')
    salt, pw_hash = hash_password(PASSWORD)
    seed.db.conn.execute('UPDATE users SET fed_home = ?, password_salt = ?, password_hash = ? '
                         'WHERE username = ?', (PEER, salt, pw_hash, name))
    seed.db.conn.commit()
    return user


def _code(resp):
    return (resp.get_json(silent=True) or {}).get('code')


# --- the HA group ---------------------------------------------------------------------------

def test_a_standby_takes_the_federation_identity_with_the_sync(ha_routes, seed):
    """Why the pairing code matters here: the table that holds the identity syncs."""
    _add_member(federation)
    assert 'pegaprox_kv' in ha.SYNC_TABLES
    row = seed.db.conn.execute('SELECT v FROM pegaprox_kv WHERE k = ?',
                               (federation.IDENTITY_KEY,)).fetchone()
    assert row is not None and federation.instance_id() in row[0]


def test_a_mirrored_admin_gets_no_ha_pairing_code(ha_routes, seed):
    _add_member(federation)
    miriam = ha_routes.as_user(_mirrored_admin(seed))
    # the federation's own pairing refuses the same session
    r = miriam.post('/api/federation/pairing-code', json={'url': ACTIVE_URL, 'user_password': PASSWORD})
    assert r.status_code == 403 and _code(r) == 'FED_MIRROR_ADMIN', r.data

    r = miriam.post('/api/ha/pairing-code', json={'url': ACTIVE_URL, 'user_password': PASSWORD})
    body = r.get_json(silent=True) or {}
    assert r.status_code == 403 and body.get('code') == 'FED_MIRROR_ADMIN', (
        f'a mirrored admin got an HA standby code for this federation member: '
        f'{r.status_code} code={str(body.get("code"))[:24]}...')
    assert body['home'] == PEER

    # a local admin with the password gets the code, as before
    root = ha_routes.as_user(_admin_with_password(seed))
    r = root.post('/api/ha/pairing-code', json={'url': ACTIVE_URL, 'user_password': PASSWORD})
    assert r.status_code == 200 and r.get_json()['code'].startswith('pgxha1_'), r.data


OTHER = 'b' * 32
# each with a body that would get past its own checks as far as this instance allows
MEMBERSHIP_ROUTES = (
    ('/api/ha/pairing-code', {'url': ACTIVE_URL}),
    ('/api/ha/join', {'confirm': True, 'code': 'pgxha1_x', 'own_url': ACTIVE_URL}),
    ('/api/ha/promote', {'confirm': 'PROMOTE'}),
    ('/api/ha/unpair', {'confirm': 'UNPAIR'}),
    (f'/api/ha/members/{OTHER}/remove', {'confirm': 'REMOVE', 'shut_down': True}),
    (f'/api/ha/members/{OTHER}/readmit', {}),
    ('/api/ha/make-leader', {'confirm': ha.LEADER_PHRASE, 'target': OTHER}),
    ('/api/ha/force-leader', {'confirm': ha.FORCE_PHRASE, 'cut_out': [OTHER], 'reason': 'gone'}),
    ('/api/ha/witness/pairing-code', {'url': ACTIVE_URL, 'site': 'b'}),
    ('/api/ha/witness/remove', {'confirm': 'REMOVE'}),
)


@pytest.mark.parametrize('path,body', MEMBERSHIP_ROUTES, ids=[p for p, _ in MEMBERSHIP_ROUTES])
def test_a_mirrored_admin_adds_promotes_forces_or_removes_no_member(ha_routes, seed, path, body):
    _add_member(federation)
    miriam = ha_routes.as_user(_mirrored_admin(seed))
    r = miriam.post(path, json=dict(body, user_password=PASSWORD))
    assert r.status_code == 403 and _code(r) == 'FED_MIRROR_ADMIN', (
        f'{path} let a mirrored admin through to its own answer: {r.status_code} '
        f'{r.get_data(as_text=True)[:160]}')
    # a local admin gets past the check to the route's own answer
    root = ha_routes.as_user(_admin_with_password(seed))
    r = root.post(path, json=dict(body, user_password=PASSWORD))
    assert _code(r) != 'FED_MIRROR_ADMIN', (path, r.data)


# how the group fails over
FAILOVER_ROUTES = (
    ('/api/ha/vip', {'enabled': False}),
    ('/api/ha/mode', {'mode': 'manual'}),
    # who votes and who may lead on its own
    (f'/api/ha/members/{OTHER}/vote', {'voter': True, 'may_lead': True}),
)


@pytest.mark.parametrize('path,body', FAILOVER_ROUTES, ids=[p for p, _ in FAILOVER_ROUTES])
def test_a_mirrored_admin_changes_not_how_the_group_fails_over(ha_routes, seed, path, body):
    _add_member(federation)
    miriam = ha_routes.as_user(_mirrored_admin(seed))
    r = miriam.put(path, json=dict(body, user_password=PASSWORD))
    assert r.status_code == 403 and _code(r) == 'FED_MIRROR_ADMIN', (
        f'{path} let a mirrored admin through to its own answer: {r.status_code} '
        f'{r.get_data(as_text=True)[:160]}')
    root = ha_routes.as_user(_admin_with_password(seed))
    r = root.put(path, json=dict(body, user_password=PASSWORD))
    assert _code(r) != 'FED_MIRROR_ADMIN', (path, r.data)


def test_a_mirrored_admin_still_reads_the_status_of_the_group(ha_routes, seed):
    _add_member(federation)
    miriam = ha_routes.as_user(_mirrored_admin(seed))
    r = miriam.get('/api/ha/status')
    assert r.status_code == 200 and 'role' in r.get_json(), r.data


# --- the configuration backup ---------------------------------------------------------------

def _root_with_a_second_factor(seed):
    from pegaprox.utils.auth import hash_password
    root_salt, root_hash = hash_password('Root-only-Passw0rd!')
    seed.user('root', role='admin')
    seed.db.conn.execute('UPDATE users SET password_salt = ?, password_hash = ?, totp_enabled = 1, '
                         'totp_secret_encrypted = ? WHERE username = ?',
                         (root_salt, root_hash, seed.db._encrypt(TOTP_OF_ROOT), 'root'))
    seed.db.conn.commit()


@pytest.mark.parametrize('flags', [{'include_secrets': True, 'include_users': True}, {}],
                         ids=['with-secrets', 'as-the-dialog-defaults'])
def test_a_mirrored_admin_exports_no_configuration_backup(fed, seed, flags):
    import pegaprox.api.settings as settings_api
    _add_member(federation)
    _root_with_a_second_factor(seed)
    miriam = fed.as_user(_mirrored_admin(seed))

    r = miriam.post('/api/config/restore')
    assert r.status_code == 403 and _code(r) == 'FED_MIRROR_ADMIN', r.data

    r = miriam.post('/api/config/backup', json=dict(flags, user_password=PASSWORD,
                                                     backup_password='mirror-chosen-1'))
    if r.status_code == 200:
        plain = json.loads(settings_api._decrypt_backup(r.get_data(), 'mirror-chosen-1'))
        root = (plain.get('users') or {}).get('root') or {}
        leaked = {k: bool(root.get(k)) for k in ('password_hash', 'totp_secret')}
        assert not any(leaked.values()), (
            f'a mirrored admin exported the local admin root: {leaked}, totp secret '
            f'readable={root.get("totp_secret") == TOTP_OF_ROOT}')
    assert r.status_code == 403 and _code(r) == 'FED_MIRROR_ADMIN', (r.status_code, r.data[:200])
    assert r.get_json()['home'] == PEER


def test_a_local_admin_still_exports_the_configuration(fed, seed):
    import pegaprox.api.settings as settings_api
    _add_member(federation)
    _root_with_a_second_factor(seed)
    lena = fed.as_user(_admin_with_password(seed, 'lena'))
    r = lena.post('/api/config/backup', json={'user_password': PASSWORD,
                                              'backup_password': 'local-chosen-1',
                                              'include_secrets': True, 'include_users': True})
    assert r.status_code == 200, r.data[:200]
    plain = json.loads(settings_api._decrypt_backup(r.get_data(), 'local-chosen-1'))
    assert plain['users']['root']['totp_secret'] == TOTP_OF_ROOT
