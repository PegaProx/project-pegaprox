"""The default tenant is the one tenant whose empty cluster list means every cluster.

Deleting the last cluster of a default tenant that an admin limited used to store that
empty list, so every default-tenant account, viewers included, reached every other
tenant's clusters. The tenant now stays limited to no cluster, and opening it is still a
global admin's PUT /api/tenants/default.
"""
import pytest

from pegaprox.utils import rbac


def _mgr(api, cid):
    fake = api.make_fake_manager(cluster_id=cid)
    fake.config.name = cid
    fake.config.api_token_user = ''
    fake.get_nodes.return_value = []
    return api.set_manager(cid, fake)


@pytest.fixture
def estate(api, seed):
    seed.tenant('default', clusters=['c1'])
    seed.tenant('acme', clusters=['c2'])
    _mgr(api, 'c1')
    _mgr(api, 'c2')
    rbac.invalidate_tenants_cache()
    bert = seed.user('bert', role='user', permissions=['cluster.delete'])
    dora = seed.user('dora', role='viewer')
    root = seed.user('root', role='admin')
    return bert, dora, root


def _reach(name, db):
    u = db.get_user(name)
    u['username'] = name
    rbac.invalidate_tenants_cache()
    return rbac.get_user_clusters(u)


@pytest.mark.parametrize('who', ['bert', 'root'])
def test_the_last_cluster_going_leaves_the_default_tenant_limited(api, seed, estate, who):
    bert, dora, root = estate
    caller = {'bert': bert, 'root': root}[who]
    r = api.as_user(caller).delete('/api/clusters/c1')
    assert r.status_code == 200, r.get_data(as_text=True)

    stored = seed.db.get_all_tenants()
    default = next(t for t in stored if t['id'] == 'default')
    assert default['clusters'], 'the default tenant was opened to every cluster'
    assert 'c1' not in default['clusters']
    for name in ('bert', 'dora'):
        reach = _reach(name, seed.db)
        assert reach is not None and 'c2' not in reach, (name, reach)

    # nor does acme's cluster answer them
    assert api.as_user(dora).get('/api/clusters/c2/resources').status_code == 403
    assert api.as_user(bert).post('/api/clusters/c2/vms/pve1/qemu/500/stop').status_code == 403


def test_other_tenants_and_the_other_entries_are_pruned_as_before(api, seed):
    seed.tenant('default', clusters=['c1', 'c3'])
    seed.tenant('acme', clusters=['c1'])
    _mgr(api, 'c1')
    _mgr(api, 'c3')
    root = seed.user('root', role='admin')
    r = api.as_user(root).delete('/api/clusters/c1')
    assert r.status_code == 200, r.get_data(as_text=True)
    stored = {t['id']: t['clusters'] for t in seed.db.get_all_tenants()}
    assert stored['default'] == ['c3']
    assert stored['acme'] == []


def test_a_global_admin_still_opens_the_default_tenant_on_purpose(api, seed, estate):
    bert, dora, root = estate
    assert api.as_user(root).delete('/api/clusters/c1').status_code == 200
    r = api.as_user(root).put('/api/tenants/default', json={'clusters': []})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _reach('dora', seed.db) is None


def test_a_default_tenant_never_limited_still_sees_every_cluster(api, seed):
    seed.tenant('default', clusters=[])
    seed.tenant('acme', clusters=['c2'])
    _mgr(api, 'c2')
    dora = seed.user('dora', role='viewer')
    rbac.invalidate_tenants_cache()
    assert _reach('dora', seed.db) is None
