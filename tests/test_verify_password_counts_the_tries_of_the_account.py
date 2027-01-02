"""verify-password counts the wrong tries of the account, not only those of an address.

Its window was kept per client address. With an API token the password it compares is the
token owner's, so a token held to a small role, sent from eight addresses, had forty guesses
at an administrator's password answered 401 and none 429, while the other password prompts
stop the account at the sixth. The tries of a password account count in their budget now
(utils.auth.reauth_attempts), next to the window per address, and a right password gives
them back.
"""
import json

import pytest

import pegaprox.utils.rbac as rbac
from pegaprox.utils.auth import create_api_token

from test_ha_api import ADMIN_PW, _admin

VERIFY = '/api/auth/verify-password'
RECONFIGURE = '/api/clusters/cluster_1/reconfigure'
TOO_MANY = 'Too many attempts. Try again in 5 minutes.'


def _source(n):
    return {'REMOTE_ADDR': f'198.51.100.{10 + n}'}


@pytest.fixture
def admin(api, seed):
    m = api.make_fake_manager('cluster_1')
    m.config.name = 'lab'
    m.paused = False
    api.set_manager('cluster_1', m)
    return _admin(api, seed)


@pytest.fixture
def token(api, db, admin):
    """A client that sends a token of root's held to cluster.config."""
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

    def send(path, body, n):
        return client.post(path, json=body, headers=bearer, environ_base=_source(n))
    return send


def _verify(send, password, n):
    return send(VERIFY, {'password': password}, n)


def test_a_token_sent_from_many_addresses_gets_five_guesses(token):
    answers = [_verify(token, f'guess-{n}', n).status_code for n in range(5)]
    assert answers == [401] * 5
    r = _verify(token, 'guess-5', 5)
    assert r.status_code == 429 and r.get_json()['error'] == TOO_MANY, r.get_data(as_text=True)


def test_the_right_password_from_a_fresh_address_is_refused_too(token):
    """Were it let through, a 429 would mean wrong and a 200 right."""
    for n in range(5):
        _verify(token, f'guess-{n}', n)
    assert _verify(token, ADMIN_PW, 7).status_code == 429


def test_it_shares_the_budget_of_the_other_password_prompts(token):
    asked = [_verify(token, 'wrong', n).status_code for n in range(3)]
    asked += [token(RECONFIGURE, {'current_password': 'wrong'}, n).status_code for n in range(3, 5)]
    assert asked == [401] * 5
    assert _verify(token, 'wrong', 5).status_code == 429
    assert token(RECONFIGURE, {'current_password': 'wrong'}, 6).status_code == 429


def test_the_right_password_gives_the_tries_back(token):
    assert [_verify(token, 'wrong', n).status_code for n in range(4)] == [401] * 4
    r = _verify(token, ADMIN_PW, 4)
    assert r.status_code == 200 and r.get_json() == {'success': True}, r.get_data(as_text=True)
    assert [_verify(token, 'wrong', n).status_code for n in range(5, 10)] == [401] * 5
    assert _verify(token, 'wrong', 10).status_code == 429


def test_six_right_passwords_in_a_row_go_through(token):
    assert [_verify(token, ADMIN_PW, n).status_code for n in range(6)] == [200] * 6


def test_one_account_does_not_spend_the_tries_of_another(api, seed, admin):
    other = _admin(api, seed, name='second-admin')
    for n in range(6):
        other.post(VERIFY, json={'password': f'wrong-{n}'}, environ_base=_source(n))
    r = admin.post(VERIFY, json={'password': ADMIN_PW}, environ_base=_source(9))
    assert r.status_code == 200, r.get_data(as_text=True)


def test_one_address_still_stops_at_the_sixth_call(admin):
    """The window per address stays as it was, and counts every call."""
    assert [admin.post(VERIFY, json={'password': ADMIN_PW}).status_code for _ in range(5)] == [200] * 5
    assert admin.post(VERIFY, json={'password': ADMIN_PW}).status_code == 429
