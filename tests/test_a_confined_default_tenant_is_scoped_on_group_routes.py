"""The group routes treat a default tenant that has a cluster list as a tenant.

For _user_tenant() every account of the default tenant was unscoped. That is right only as
long as the tenant has no cluster list, when get_user_clusters() hands it every cluster.
Once it has one, its accounts get 403 on the clusters outside it, yet on the group routes
nothing held them back: with admin.groups such an account saw, changed and removed the
groups of all tenants, and it could move its own cluster into a global (admin-only) group
and arm that group's cross-cluster balancer, which then migrates another tenant's guests
onto its cluster. #986 closed that for every tenant but this one.

Scoped, it would make its new groups for the default tenant, which owns none: such a group
keeps the tenant on its clusters after the list is emptied. The delegate is refused that.
"""
import pytest

import pegaprox.utils.rbac as rbac
from tests.conftest import make_fake_manager

PERMS = ['admin.groups', 'cluster.view', 'cluster.config']


@pytest.fixture
def estate(api, seed):
    seed.tenant('default', clusters=[])
    seed.tenant('tenant_b', clusters=['cluster_2'])
    db = seed.db
    for cid in ('cluster_1', 'cluster_2'):
        api.set_manager(cid, make_fake_manager(cid))
        db.execute('''INSERT INTO clusters (id, name, host, user, pass_encrypted)
                      VALUES (?, ?, '10.0.0.1', 'root@pam', 'x')''', (cid, cid))
    for gid, name, tid in (('g_def', 'Default', 'default'),
                           ('g_b', 'Tenant B', 'tenant_b'),
                           ('g_glob', 'Global', None)):
        db.execute('''INSERT INTO cluster_groups (id, name, description, color, tenant_id,
                      sort_order, cross_cluster_lb_enabled, created_at, updated_at)
                      VALUES (?, ?, '', '#fff', ?, 0, 1, '2026-01-01', '2026-01-01')''',
                   (gid, name, tid))
    db.execute("UPDATE clusters SET group_id = 'g_glob' WHERE id = 'cluster_2'")
    return db


@pytest.fixture
def confined(seed, estate):
    seed.tenant('default', clusters=['cluster_1'])
    return seed.user('dora', role='user', permissions=PERMS)


def _group_of(db, cid='cluster_1'):
    return db.query_one('SELECT group_id FROM clusters WHERE id = ?', (cid,))['group_id']


def _row(db, gid):
    return db.query_one('SELECT * FROM cluster_groups WHERE id = ?', (gid,))


def test_it_is_held_to_its_list_on_the_cluster_routes(api, estate, confined):
    """What the rest of PegaProx does with the same account, or nothing here is proven."""
    assert api.as_user(confined).get('/api/clusters/cluster_2/resources').status_code == 403


def test_it_cannot_put_its_cluster_into_a_global_group(api, estate, confined):
    r = api.as_user(confined).put('/api/clusters/cluster_1/group', json={'group_id': 'g_glob'})
    assert _group_of(estate) is None, 'a confined default tenant got its cluster into a global group'
    assert r.status_code == 404, r.get_data(as_text=True)


@pytest.mark.parametrize('gid', ['g_glob', 'g_b'])
def test_it_cannot_arm_the_balancer_of_a_group_that_is_not_its_own(api, estate, confined, gid):
    r = api.as_user(confined).put(f'/api/cluster-groups/{gid}', json={
        'name': 'mine now', 'cross_cluster_dry_run': False, 'cross_cluster_threshold': 10})
    assert r.status_code == 404, r.get_data(as_text=True)
    assert _row(estate, gid)['name'] != 'mine now'
    assert _row(estate, gid)['cross_cluster_dry_run'] == 1


@pytest.mark.parametrize('gid', ['g_glob', 'g_b'])
def test_it_cannot_delete_balance_collapse_or_read_one_either(api, estate, confined, gid):
    c = api.as_user(confined)
    assert c.delete(f'/api/cluster-groups/{gid}').status_code == 404
    assert c.post(f'/api/cluster-groups/{gid}/balance-now').status_code == 404
    assert c.put(f'/api/cluster-groups/{gid}/collapse', json={'collapsed': True}).status_code == 404
    assert c.get(f'/api/cluster-groups/{gid}/lb-history').status_code == 404
    assert c.get(f'/api/cluster-groups/{gid}/status').status_code == 404
    assert _row(estate, gid) is not None
    assert _group_of(estate, 'cluster_2') == 'g_glob'


def test_it_lists_what_any_other_tenant_would(api, estate, confined):
    names = sorted(g['name'] for g in api.as_user(confined).get('/api/cluster-groups').get_json())
    assert names == ['Default', 'Global']


def test_it_keeps_its_own_groups(api, estate, confined):
    c = api.as_user(confined)
    assert c.put('/api/clusters/cluster_1/group', json={'group_id': 'g_def'}).status_code == 200
    assert _group_of(estate) == 'g_def'
    assert c.put('/api/cluster-groups/g_def', json={'name': 'Office'}).status_code == 200
    assert _row(estate, 'g_def')['name'] == 'Office'


def _group_count(db):
    return db.query_one('SELECT COUNT(*) AS n FROM cluster_groups')['n']


def test_it_makes_no_group_for_the_default_tenant(api, estate, confined):
    """The default tenant owns no group (groups._group_tenant refuses it an administrator too),
    and a global one would be out of the delegate's reach once made."""
    before = _group_count(estate)
    r = api.as_user(confined).post('/api/cluster-groups', json={'name': 'New'})
    assert r.status_code == 403, r.get_data(as_text=True)
    assert _group_count(estate) == before
    assert estate.query_one("SELECT COUNT(*) AS n FROM cluster_groups WHERE tenant_id = 'default'")['n'] == 1


def test_an_emptied_cluster_list_frees_the_tenant_whatever_its_delegate_did(api, seed, estate, confined):
    """A group of the default tenant with a cluster in it would keep every account of it on
    that cluster after the list that held them there is gone."""
    c = api.as_user(confined)
    made = c.post('/api/cluster-groups', json={'name': 'New'}).get_json() or {}
    if made.get('id'):
        c.put('/api/clusters/cluster_1/group', json={'group_id': made['id']})
    seed.tenant('default', clusters=[])
    rbac.invalidate_tenants_cache()      # seeding writes the table, the tenant routes drop this too
    r = c.get('/api/clusters/cluster_2/resources')
    assert r.status_code != 403, 'the default tenant is still held to the clusters of a group its delegate made'


def test_a_group_of_its_own_confines_it_like_a_cluster_list(api, seed, estate):
    """A cluster in one of the tenant's groups counts for get_user_clusters too."""
    estate.execute("UPDATE clusters SET group_id = 'g_def' WHERE id = 'cluster_1'")
    dora = seed.user('dora', role='user', permissions=PERMS)
    r = api.as_user(dora).put('/api/cluster-groups/g_b', json={'name': 'mine now'})
    assert r.status_code == 404, r.get_data(as_text=True)


def test_a_default_tenant_without_a_cluster_list_keeps_what_it_had(api, seed, estate):
    """No cluster is closed to it, so no group is either."""
    estate.execute("DELETE FROM cluster_groups WHERE id = 'g_def'")
    c = api.as_user(seed.user('dora', role='user', permissions=PERMS))
    assert len(c.get('/api/cluster-groups').get_json()) == 2
    assert c.put('/api/clusters/cluster_1/group', json={'group_id': 'g_glob'}).status_code == 200
    assert c.put('/api/cluster-groups/g_b', json={'name': 'renamed'}).status_code == 200
    made = c.post('/api/cluster-groups', json={'name': 'New'}).get_json()['id']
    assert _row(estate, made)['tenant_id'] is None


def test_an_admin_in_a_confined_default_tenant_is_still_unscoped(api, seed, estate):
    seed.tenant('default', clusters=['cluster_1'])
    c = api.as_user(seed.user('root', role='admin'))
    assert len(c.get('/api/cluster-groups').get_json()) == 3
    assert c.put('/api/cluster-groups/g_b', json={'name': 'renamed'}).status_code == 200
