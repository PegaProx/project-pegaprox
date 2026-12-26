"""The user folders are one list for the whole installation, changed by an account that sees all of it.

user_folders has no tenant column: every administrator's user list groups its accounts by the
same folders, and DELETE clears user_folder on every account that carries the id, whatever
tenant it is in. The three writes asked admin.users only, which an administrator limited to its
tenant holds there. It renamed and deleted the folders the other tenants sort their accounts
by, and took their accounts out of them.

The writes take the bar of the server settings now: not limited to a tenant or to specific
clusters. Folders of their own for each tenant would need a tenant column in user_folders, a
change of the data model that is not made here. The list itself stays readable (names and
colours), so that a tenant administrator sees the folders its accounts were put in.

MK Dec 2026
"""
import pytest

from tests.test_a_tenant_limited_admin_changes_no_server_settings import (  # noqa: F401
    REFUSED, tadmin)


@pytest.fixture
def folder(api, seed, db):
    db.conn.execute("INSERT INTO user_folders (id, name, color, sort_order, created_at) "
                    "VALUES ('f-ops', 'Operations', '#ff0000', 0, '2026-12-01T10:00:00')")
    db.conn.commit()
    seed.user('root', role='admin')
    seed.user('carol', role='user')
    u = db.get_user('carol')
    u['user_folder'] = 'f-ops'
    db.save_user('carol', u)
    return 'f-ops'


@pytest.fixture
def delegate(seed):
    seed.tenant('acme', ['cluster_1'])
    return seed.user('delegate', role='user', tenant_id='acme', permissions=['admin.users'])


def _folders(db):
    return [dict(r) for r in db.conn.execute('SELECT id, name, color FROM user_folders ORDER BY id').fetchall()]


WRITES = [('post', '/api/user-folders', {'name': 'Mine'}),
          ('put', '/api/user-folders/f-ops', {'name': 'Renamed', 'color': '#000000'}),
          ('delete', '/api/user-folders/f-ops', None)]


@pytest.mark.parametrize('who', ['tadmin', 'delegate'])
@pytest.mark.parametrize('method,path,body', WRITES, ids=[m for m, _, _ in WRITES])
def test_a_limited_admin_changes_no_folder_of_the_installation(api, db, folder, tadmin, delegate, who,
                                                               method, path, body):
    before = _folders(db)
    client = api.as_user({'tadmin': tadmin, 'delegate': delegate}[who])

    r = getattr(client, method)(path, **({'json': body} if body is not None else {}))

    assert r.status_code == 403 and REFUSED in (r.get_json() or {}).get('error', ''), (
        f'{path} let a limited admin through: {r.status_code} {r.get_data(as_text=True)[:160]}')
    assert _folders(db) == before, 'the folders every tenant sees changed'
    assert db.get_user('carol').get('user_folder') == 'f-ops', 'an account of another tenant left its folder'


@pytest.mark.parametrize('who', ['tadmin', 'delegate'])
def test_the_list_stays_readable(api, folder, tadmin, delegate, who):
    r = api.as_user({'tadmin': tadmin, 'delegate': delegate}[who]).get('/api/user-folders')
    assert r.status_code == 200 and [f['id'] for f in r.get_json()] == ['f-ops'], r.get_data(as_text=True)


@pytest.mark.parametrize('who', ['admin', 'unconfined'])
def test_an_admin_and_an_unlimited_holder_still_change_them(api, seed, db, folder, who):
    user = (db.get_user('root') | {'username': 'root'} if who == 'admin'
            else seed.user('ops', role='user', permissions=['admin.users']))
    c = api.as_user(user)
    assert c.post('/api/user-folders', json={'name': 'New'}).status_code == 200
    assert c.put('/api/user-folders/f-ops', json={'name': 'Ops'}).status_code == 200
    assert 'Ops' in [f['name'] for f in _folders(db)]
    assert c.delete('/api/user-folders/f-ops').status_code == 200
    assert 'f-ops' not in [f['id'] for f in _folders(db)]
    assert db.get_user('carol').get('user_folder') == ''
