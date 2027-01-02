"""Asking a signed-in caller for the account password again is no place to guess it.

Cluster re-configure, the script run, the config export and the config restore compared
whatever password they were sent, as often as it was sent, while verify-password and
change-password answer 429 from the sixth try. With a token the password under test is
the owner's, so a token held to a role with cluster.config could try a word list on an
administrator's password and sign in with the one that fitted. The Client Portal's own
password change did the same for any token with plugins.view, and set the new password
in the same call.

The four routes share one budget per account now (utils.auth.reauth_attempts), counted
before the comparison and forgotten after a right password. The portal route refuses a
token and spends the budget of the dashboard's change-password.
"""
import io
import json

import pytest

import pegaprox.utils.rbac as rbac
import pegaprox.utils.ssh as ssh_utils
from pegaprox.utils.auth import create_api_token

from test_ha_api import ADMIN_PW, _admin

CID = 'cluster_1'
RECONFIGURE = f'/api/clusters/{CID}/reconfigure'
SCRIPT_RUN = f'/api/clusters/{CID}/scripts/no-such-script/run'
PORTAL = '/api/plugins/client_portal/api/account/change-password'
TOO_MANY = 'Too many attempts. Try again in 5 minutes.'


@pytest.fixture(autouse=True)
def _fresh_change_password_window():
    # pwd_change:<name> is counted for the whole process, other files use root as well
    ssh_utils._auth_action_windows.clear()
    yield
    ssh_utils._auth_action_windows.clear()


@pytest.fixture
def admin(api, seed):
    m = api.make_fake_manager(CID)
    m.config.name = 'lab'
    m.paused = False
    api.set_manager(CID, m)
    client = _admin(api, seed)
    # the run selects on a column that only the list adds to the scripts table
    assert client.get(f'/api/clusters/{CID}/scripts').status_code == 200
    return client


def _reconfigure(client, password, **kw):
    return client.post(RECONFIGURE, json={'current_password': password}, **kw)


def _script_run(client, password):
    return client.post(SCRIPT_RUN, json={'password': password})


def _export(client, password):
    return client.post('/api/config/backup', json={'user_password': password, 'backup_password': 'short'})


def _restore(client, password):
    return client.post('/api/config/restore', content_type='multipart/form-data',
                       data={'user_password': password, 'backup_password': 'long-enough',
                             'backup_file': (io.BytesIO(b'not a backup'), 'x.pegabackup')})


ROUTES = [_reconfigure, _script_run, _export, _restore]


@pytest.mark.parametrize('ask', ROUTES)
def test_the_sixth_wrong_password_is_answered_429(admin, ask):
    assert [ask(admin, f'wrong-{n}').status_code for n in range(5)] == [401] * 5
    r = ask(admin, 'wrong-5')
    assert r.status_code == 429 and r.get_json()['error'] == TOO_MANY, r.get_data(as_text=True)


@pytest.mark.parametrize('ask', ROUTES)
def test_the_right_password_is_refused_too_once_the_tries_are_spent(admin, ask):
    """Were it let through, a 429 would mean wrong and anything else right."""
    for n in range(5):
        ask(admin, f'wrong-{n}')
    assert ask(admin, ADMIN_PW).status_code == 429


def test_the_four_routes_share_one_budget(admin):
    asked = [ask(admin, 'wrong').status_code for ask in ROUTES + [_reconfigure]]
    assert asked == [401] * 5
    assert [ask(admin, 'wrong').status_code for ask in ROUTES] == [429] * 4


@pytest.mark.parametrize('ask', ROUTES)
def test_the_right_password_gives_the_tries_back(admin, ask):
    assert [ask(admin, 'wrong').status_code for _ in range(4)] == [401] * 4
    # each route stops at a later check of its own then
    assert ask(admin, ADMIN_PW).status_code not in (401, 429)
    assert [ask(admin, 'wrong').status_code for _ in range(5)] == [401] * 5
    assert ask(admin, 'wrong').status_code == 429


def test_six_script_runs_in_a_row_with_the_right_password_go_through(admin):
    answers = [_script_run(admin, ADMIN_PW) for _ in range(6)]
    assert [(r.status_code, r.get_json()['error']) for r in answers] == [(404, 'Script not found')] * 6


def test_one_account_does_not_spend_the_tries_of_another(api, seed, admin):
    other = _admin(api, seed, name='second-admin')
    for n in range(6):
        _reconfigure(other, f'wrong-{n}')
    r = _reconfigure(admin, ADMIN_PW)
    assert r.status_code == 400 and r.get_json()['error'] == 'Missing required field: name'


def test_a_wrong_password_on_reconfigure_is_in_the_audit_trail(admin, seed):
    assert _reconfigure(admin, 'wrong').status_code == 401
    rows = seed.db.conn.execute(
        "SELECT user, cluster FROM audit_log WHERE action = 'cluster.reconfigure_denied'").fetchall()
    assert [(row[0], row[1]) for row in rows] == [('root', 'lab')]


def test_a_token_held_to_cluster_config_gets_five_guesses_at_its_owners_password(api, seed, db, admin):
    db.conn.execute("INSERT OR REPLACE INTO custom_roles "
                    "(name, permissions, description, tenant_id, created_at) VALUES (?,?,?,?,?)",
                    ('cluster-config', json.dumps(['cluster.view', 'cluster.config']), 'cc', '', '2026-01-01'))
    db.conn.commit()
    rbac.invalidate_roles_cache()
    tok = create_api_token('root', 'automation', role='cluster-config')
    assert tok.get('token'), tok
    bearer = {'Authorization': f"Bearer {tok['token']}"}
    client = api.anon()
    assert client.get('/api/users', headers=bearer).status_code == 403, 'the token is not held below its owner'

    answers = [_reconfigure(client, f'guess-{n}', headers=bearer).status_code for n in range(5)]
    assert answers == [401] * 5
    assert _reconfigure(client, ADMIN_PW, headers=bearer).status_code == 429


# --- the Client Portal's own password change -------------------------------------------

@pytest.fixture
def portal(api, seed, monkeypatch):
    import pegaprox.api.plugins as plugins
    monkeypatch.setattr(plugins, '_loaded_plugins', dict(plugins._loaded_plugins))
    monkeypatch.setattr(plugins, '_plugin_routes', dict(plugins._plugin_routes))
    ok, err = plugins.load_plugin(api.app, 'client_portal')
    assert ok, err
    mod = plugins._loaded_plugins['client_portal']
    monkeypatch.setattr(mod, '_load_config', lambda: {'allow_password_change': True})
    return mod


def _portal_change(client, current, new='Another-Str0ng-Passw0rd!', **kw):
    return client.post(PORTAL, json={'current_password': current, 'new_password': new}, **kw)


def test_the_portal_answers_the_sixth_wrong_password_with_429(api, seed, portal):
    client = _admin(api, seed)
    answers = [_portal_change(client, f'wrong-{n}') for n in range(5)]
    assert [(r.status_code, r.get_json().get('error')) for r in answers] == \
        [(200, 'Current password incorrect')] * 5
    assert _portal_change(client, ADMIN_PW).status_code == 429
    stored = seed.db.get_user('root')
    from pegaprox.utils.auth import verify_password
    assert verify_password(ADMIN_PW, stored['password_salt'], stored['password_hash'])


def test_the_portal_and_the_dashboard_share_the_change_password_budget(api, seed, portal):
    client = _admin(api, seed)
    for n in range(3):
        assert client.post('/api/auth/change-password', json={
            'current_password': f'wrong-{n}', 'new_password': 'Another-Str0ng-Passw0rd!'}).status_code == 401
    assert [_portal_change(client, 'wrong').status_code for _ in range(2)] == [200, 200]
    assert _portal_change(client, 'wrong').status_code == 429


def test_a_wrong_portal_password_is_in_the_audit_trail(api, seed, portal):
    client = _admin(api, seed)
    _portal_change(client, 'wrong')
    rows = seed.db.conn.execute(
        "SELECT user FROM audit_log WHERE action = 'user.password_change_failed'").fetchall()
    assert [row[0] for row in rows] == ['root']


def test_a_token_does_not_change_its_owners_password_in_the_portal(api, seed, portal):
    _admin(api, seed)
    tok = create_api_token('root', 'monitoring', role='viewer')
    r = _portal_change(api.anon(), ADMIN_PW, new='Token-Holder-Chose-This1',
                       headers={'Authorization': f"Bearer {tok['token']}"})
    assert r.status_code == 403 and r.get_json()['code'] == 'INTERACTIVE_SESSION_REQUIRED', r.get_data(as_text=True)
    stored = seed.db.get_user('root')
    from pegaprox.utils.auth import verify_password
    assert verify_password(ADMIN_PW, stored['password_salt'], stored['password_hash'])


def test_a_portal_session_still_changes_its_password(api, seed, portal):
    client = _admin(api, seed)
    r = _portal_change(client, ADMIN_PW, new='Another-Str0ng-Passw0rd!')
    assert r.status_code == 200 and r.get_json() == {'success': True}, r.get_data(as_text=True)
    stored = seed.db.get_user('root')
    from pegaprox.utils.auth import verify_password
    assert verify_password('Another-Str0ng-Passw0rd!', stored['password_salt'], stored['password_hash'])
