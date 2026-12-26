"""A delegate holding admin.api lists and revokes the tokens of the accounts it may manage.

GET /api/auth/tokens?all=true and DELETE /api/auth/tokens/<id> kept a delegate to the tenant
stored on its account (tests/test_api_token_admin_tenant_scope.py). Inside that tenant every
token was its own to read and to revoke: a custom role with admin.api on an account of the
default tenant, confined to some of its clusters, read the inventory of the global admins'
tokens (prefix, role, permissions, last address) and revoked the token of the root account,
which stops its automation; a tenant admin did the same to a global admin stored in its
tenant.

The tokens of another account now are those of an account the caller may manage, by the
rule of the user management (api/users.py _caller_can_manage_user): its own tenant, nothing
it does not hold itself, never a global administrator. Its own tokens stay its own, and a
global administrator sees and revokes every token as before.

MK Dec 2026
"""
import pytest

import pegaprox.api.auth as authapi
import pegaprox.utils.rbac as rbac
from tests.test_a_tenant_limited_admin_changes_no_server_settings import tadmin  # noqa: F401


@pytest.fixture
def estate(api, seed, tadmin):
    # the default tenant limited to one cluster: its custom-role delegate is confined there
    seed.tenant('default', ['cluster_1'])
    viewer_set = sorted(rbac.get_user_permissions({'username': 'x', 'role': 'viewer'}))
    assert rbac.save_custom_roles({'global': {'tok_ops': {'name': 'Token ops',
                                                           'permissions': viewer_set + ['admin.api']}},
                                   'tenants': {}})
    rbac.invalidate_roles_cache()
    people = {
        'tokdel': seed.user('tokdel', role='tok_ops'),
        'root': seed.user('root', role='admin'),
        'dv': seed.user('dv', role='viewer'),
        'boss': seed.user('boss', role='admin', tenant_id='t_ta'),
        'peer': seed.user('peer', role='user', tenant_id='t_ta'),
        'tadmin': tadmin,
    }
    authapi.ensure_api_tokens_table()
    for tid, owner in enumerate(('tokdel', 'root', 'dv', 'boss', 'peer', 'tadmin'), start=1):
        seed.db.execute('''INSERT INTO api_tokens (id, token_prefix, token_hash, username, name,
                           role, permissions, created_at, revoked)
                           VALUES (?, ?, ?, ?, ?, 'viewer', '[]', '2026-12-01', 0)''',
                        (tid, f'pgx_{owner}', f'hash-{owner}', owner, f'{owner}-ci'))
    return people


TOKEN = {'tokdel': 1, 'root': 2, 'dv': 3, 'boss': 4, 'peer': 5, 'tadmin': 6}


def _owners(client):
    r = client.get('/api/auth/tokens?all=true')
    assert r.status_code == 200, r.get_data(as_text=True)
    return sorted(t['username'] for t in r.get_json()['tokens'])


def _revoked(db, owner):
    return bool(db.query_one('SELECT revoked FROM api_tokens WHERE id = ?', (TOKEN[owner],))['revoked'])


def test_the_delegate_is_confined_and_holds_admin_api(api, estate):
    assert rbac.get_user_clusters(estate['tokdel'], include_pools=False) == ['cluster_1']
    assert rbac.has_permission(estate['tokdel'], 'admin.api')


@pytest.mark.parametrize('who,listed', [('tokdel', ['dv', 'tokdel']), ('tadmin', ['peer', 'tadmin'])])
def test_a_delegate_lists_no_token_of_an_account_it_may_not_manage(api, estate, who, listed):
    assert _owners(api.as_user(estate[who])) == listed


@pytest.mark.parametrize('who,target', [('tokdel', 'root'), ('tadmin', 'boss')])
def test_a_delegate_revokes_no_global_admins_token(api, db, estate, who, target):
    r = api.as_user(estate[who]).delete(f'/api/auth/tokens/{TOKEN[target]}')
    assert r.status_code == 404, (f'{who} revoked the token of {target}: '
                                  f'{r.status_code} {r.get_data(as_text=True)[:160]}')
    assert not _revoked(db, target)


@pytest.mark.parametrize('who,target', [('tokdel', 'dv'), ('tadmin', 'peer'), ('tokdel', 'tokdel')])
def test_a_delegate_still_revokes_inside_what_it_manages(api, db, estate, who, target):
    r = api.as_user(estate[who]).delete(f'/api/auth/tokens/{TOKEN[target]}')
    assert r.status_code == 200 and r.get_json() == {'success': True}, r.get_data(as_text=True)
    assert _revoked(db, target)


def test_a_global_admin_still_sees_and_revokes_every_token(api, db, estate):
    c = api.as_user(estate['root'])
    assert _owners(c) == sorted(TOKEN)
    assert c.delete(f"/api/auth/tokens/{TOKEN['boss']}").status_code == 200
    assert _revoked(db, 'boss')
