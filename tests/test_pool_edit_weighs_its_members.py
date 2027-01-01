"""The pool edit took member lists on admin.users and asked nothing about the guests.

PUT /api/clusters/<id>/pools/<pool> accepts add_members / remove_members and passes them
on to the manager. Whoever holds a grant on a pool holds it on every guest in the pool,
so that write settles who reaches a guest. That is why the members routes want
pool.assign and put each guest through _authorize_pool_assignment (#766). The edit did
neither: a delegate with admin.users and no other permission, with no view of a guest and
no right to grant it, moved it into a pool another account holds pool.admin on, or out
of one.

The app and require_auth are the real ones; the manager is a stand-in whose update_pool
keeps a record of how it was called. MK Jan 2027
"""
import types

import pytest

from pegaprox.utils.rbac import save_custom_roles, invalidate_roles_cache

CL = 'c-pooledit'
POOL = f'/api/clusters/{CL}/pools/team-a'


@pytest.fixture
def mgr(api, seed):
    seed.db.execute('''INSERT INTO clusters (id, name, host, user, pass_encrypted)
                       VALUES (?, ?, '10.0.0.1', 'root@pam', 'x')''', (CL, CL))
    seed.tenant('acme', [CL])
    m = api.set_manager(CL, api.make_fake_manager(CL, update_pool={'success': True}))
    m.config.name = CL
    return m


def _delegate(seed, name, *perms):
    """A member of acme with a custom role of admin.users plus `perms`, no more than that."""
    save_custom_roles({'global': {}, 'tenants': {
        'acme': {'account-manager': {'name': 'Account manager', 'permissions': ['admin.users', *perms]}}
    }})
    invalidate_roles_cache()
    return seed.user(name, role='account-manager', tenant_id='acme')


@pytest.mark.parametrize('key', ['add_members', 'remove_members'])
def test_admin_users_alone_writes_no_members(api, seed, mgr, key):
    resp = api.as_user(_delegate(seed, 'hank')).put(POOL, json={key: [101]})
    assert resp.status_code == 403, resp.get_data(as_text=True)
    assert resp.get_json().get('required') == 'pool.assign'
    mgr.update_pool.assert_not_called()


@pytest.mark.parametrize('key', ['add_members', 'remove_members'])
def test_a_guest_the_caller_cannot_see_is_refused(api, seed, mgr, key):
    """Holding pool.assign only opens the door; each guest is then judged as on the members routes."""
    resp = api.as_user(_delegate(seed, 'hank', 'pool.assign')).put(POOL, json={key: [101]})
    assert resp.status_code == 403, resp.get_data(as_text=True)
    assert 'Access denied to this VM' in resp.get_json()['error']
    mgr.update_pool.assert_not_called()


@pytest.mark.parametrize('member', ['101', ' 101 ', '1_01', 101.0, True])
def test_whatever_a_manager_reads_as_a_guest_is_weighed(api, seed, mgr, member):
    """For PVE's update_pool a guest is an int or a digit string, XCP-ng's runs int() on the entry."""
    resp = api.as_user(_delegate(seed, 'hank', 'pool.assign')).put(POOL, json={'add_members': [member]})
    assert resp.status_code == 403, resp.get_data(as_text=True)
    mgr.update_pool.assert_not_called()


def test_members_that_are_no_list_are_refused(api, seed, mgr):
    resp = api.as_user(_delegate(seed, 'hank', 'pool.assign')).put(POOL, json={'add_members': '101'})
    assert resp.status_code == 400, resp.get_data(as_text=True)
    mgr.update_pool.assert_not_called()


def test_the_comment_still_takes_admin_users_only(api, seed, mgr):
    resp = api.as_user(_delegate(seed, 'hank')).put(POOL, json={'comment': 'team a'})
    assert resp.status_code == 200, resp.get_data(as_text=True)
    mgr.update_pool.assert_called_once_with('team-a', comment='team a',
                                            members_to_add=None, members_to_remove=None)


def test_an_operator_who_reaches_the_guest_still_edits_the_members(api, seed, mgr):
    ops = _delegate(seed, 'ops', 'pool.assign', 'vm.view')
    resp = api.as_user(ops).put(POOL, json={'add_members': [101, 'local-zfs'], 'remove_members': [102]})
    assert resp.status_code == 200, resp.get_data(as_text=True)
    mgr.update_pool.assert_called_once_with('team-a', comment='', members_to_add=[101, 'local-zfs'],
                                            members_to_remove=[102])


def test_an_admin_is_unaffected(api, seed, mgr):
    resp = api.as_user(seed.user('root2', role='admin')).put(POOL, json={'add_members': [101]})
    assert resp.status_code == 200, resp.get_data(as_text=True)
    mgr.update_pool.assert_called_once()


def test_a_delegate_of_one_tenant_takes_no_guest_out_of_the_other_tenants_pool(api, seed, mgr):
    """A cluster both tenants hold: globex's pool team-b gives carol guest 201. An account
    manager of acme with admin.users alone took it out of the pool, and carol lost it."""
    seed.tenant('globex', [CL])
    seed.user('carol', role='user', tenant_id='globex')
    seed.pool(CL, 'team-b', 'carol', ['pool.admin'])
    url = f'/api/clusters/{CL}/pools/team-b'
    resp = api.as_user(_delegate(seed, 'hank')).put(url, json={'remove_members': [201]})
    assert resp.status_code == 403 and resp.get_json().get('required') == 'pool.assign', resp.get_json()
    mgr.update_pool.assert_not_called()


def _pve_pool():
    """ProxmoxManager.update_pool with the PUTs it sends to PVE kept."""
    from pegaprox.core.manager import PegaProxManager
    m = PegaProxManager.__new__(PegaProxManager)
    m.config = types.SimpleNamespace(host='10.0.0.1', api_port=8006, name='c')
    m.current_host = None
    m.is_connected = True
    m.logger = types.SimpleNamespace(error=lambda *a, **k: None)
    puts = []

    def put(url, data=None, **kw):
        puts.append(dict(data))
        return types.SimpleNamespace(status_code=200)
    m._api_put = put
    return m, puts


def test_an_add_and_a_removal_reach_pve_as_two_puts():
    """In one PUT the removal's vms replaced those of the add, and 'delete' then took the
    storages of the add out of the pool as well."""
    m, puts = _pve_pool()
    assert m.update_pool('team-a', comment='c', members_to_add=[101, 'local-zfs'],
                         members_to_remove=[102]) == {'success': True}
    assert puts == [{'comment': 'c', 'vms': '101', 'storage': 'local-zfs'}, {'vms': '102', 'delete': 1}]


def test_one_list_alone_is_the_one_put_it_was():
    m, puts = _pve_pool()
    m.update_pool('team-a', comment='c', members_to_remove=[102, 'nfs'])
    m.update_pool('team-a', comment='c', members_to_add=[101])
    assert puts == [{'comment': 'c', 'vms': '102', 'storage': 'nfs', 'delete': 1},
                    {'comment': 'c', 'vms': '101'}]
