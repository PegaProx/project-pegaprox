"""A confined account reads no storage group of the cluster through the balancing routes.

GET .../storage-clusters refuses an account held to some guests of the cluster by a VM ACL
row or a pool grant. GET .../storage-balancing/stats gave it the id and name of every group
all the same, and with such an id GET .../storage-clusters/<id>/status gave the node, type,
size and fill of each member storage, on nodes none of its guests run on too. The stats are
refused now as the list is, and the status keeps a confined caller's recommendations for
its own guests but leaves out the member figures and the spread, and the group's name,
threshold, tolerance and enabled flag the list would have shown.
"""
import pytest

import pegaprox.utils.rbac as rbac

from test_guest_paths_low_oct2026 import _balance_cluster, _owner, _scoped

STATS = '/api/clusters/cluster_1/storage-balancing/stats'
STATUS = '/api/clusters/cluster_1/storage-clusters/sc1/status'
# what the group list says of a group
GROUP = ('name', 'threshold', 'tolerance', 'enabled')


@pytest.fixture
def groups(api, monkeypatch):
    storage = _balance_cluster(api, monkeypatch)
    try:
        yield storage
    finally:
        storage._storage_cache.invalidate('cluster_1')


def _acl_foreign(seed):
    # a customer of a tenant that owns no cluster, one VM ACL row on guest 100
    seed.tenant('globex', clusters=[])
    u = seed.user('mallory', role='user', tenant_id='globex', permissions=['storage.config'])
    seed.vm_acl('cluster_1', 100, ['mallory'])
    rbac.invalidate_vm_acls_cache()
    return u


def _acl_owning(seed):
    seed.tenant('provider', clusters=['cluster_1'])
    u = seed.user('mallory', role='user', tenant_id='provider', permissions=['storage.config'])
    seed.vm_acl('cluster_1', 100, ['mallory'])
    rbac.invalidate_vm_acls_cache()
    return u


def _pool(seed):
    return _scoped(seed, 'mallory', ['storage.view', 'storage.config', 'cluster.view'])


CONFINED = [_acl_foreign, _acl_owning, _pool]


@pytest.mark.parametrize('confine', CONFINED)
def test_the_balancing_stats_are_refused_as_the_group_list_is(api, seed, groups, confine):
    mal = api.as_user(confine(seed))
    assert mal.get('/api/clusters/cluster_1/storage-clusters').status_code == 403
    r = mal.get(STATS)
    assert r.status_code == 403, r.get_data(as_text=True)
    assert 'sc1' not in r.get_data(as_text=True)


@pytest.mark.parametrize('confine', CONFINED)
def test_the_group_status_keeps_her_recommendations_and_not_the_member_figures(api, seed, groups, confine):
    mal = api.as_user(confine(seed))
    r = mal.get(STATUS)
    assert r.status_code == 200, r.get_data(as_text=True)
    body = r.get_json()
    assert body['storages'] == [] and body['imbalance'] is None and body['read_error'] is None
    assert [body[k] for k in GROUP] == [None] * len(GROUP), body
    recs = body['recommendations']
    assert {x['vm_name'] for x in recs} == {'mine'}
    assert all('%' not in x['reason'] for x in recs), recs
    assert recs[0]['source'] == 'full' and recs[0]['target'] == 'empty'


def test_an_operator_and_an_admin_keep_both_whole(api, seed, groups):
    ops = _owner(seed, 'storops', ['storage.view', 'storage.config', 'cluster.view'])
    root = seed.user('root', role='admin')
    for who in (ops, root):
        c = api.as_user(who)
        r = c.get(STATS)
        assert r.status_code == 200, r.get_data(as_text=True)
        assert [g['id'] for g in r.get_json()['storage_clusters']] == ['sc1']
        body = c.get(STATUS).get_json()
        assert {s['storage'] for s in body['storages']} == {'full', 'empty'}
        assert body['imbalance'] == 80.0
        assert [body[k] for k in GROUP] == ['sc', 20, 5, True]
        assert {x['vm_name'] for x in body['recommendations']} == {'mine', 'theirs'}
        assert all('%' in x['reason'] for x in body['recommendations'])


def test_what_the_confined_caller_is_answered_leaves_the_cache_whole(api, seed, groups):
    # both seeded before the first request reads the tenants
    mal = api.as_user(_pool(seed))
    ops = api.as_user(_owner(seed, 'storops', ['storage.view', 'cluster.view']))
    assert mal.get(STATUS).get_json()['storages'] == []
    # the same 30 s cache answers the operator next
    r = ops.get(STATUS)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert {s['storage'] for s in r.get_json()['storages']} == {'full', 'empty'}


@pytest.mark.parametrize('confine', CONFINED)
def test_the_answer_without_recommendations_has_none_of_the_group_either(api, seed, groups, confine,
                                                                          monkeypatch):
    """The guest list read is over the rate limit: the answer stops before the moves."""
    mal = api.as_user(confine(seed))
    assert mal.get(STATUS).status_code == 200
    groups._storage_cache.invalidate('cluster_1', 'vm_list:cluster_1')
    monkeypatch.setattr(groups._api_rate_limiter, 'acquire', lambda cid: False)
    body = mal.get(STATUS).get_json()
    assert body.get('rate_limited') is True, body
    assert body['storages'] == [] and [body[k] for k in GROUP] == [None] * len(GROUP), body
