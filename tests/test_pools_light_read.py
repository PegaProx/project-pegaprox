"""The pool list without members, for a pool picker.

GET /pools reads every pool's members, one Proxmox VE request per pool. The create dialog
needs the pool names only, each time it opens; with ?members=0 it gets poolid and comment and
no member request is made. Who sees which pool does not change: a pool-scoped caller still
gets only the pools they hold a grant on.
"""
import pytest

CID = 'cluster_1'
POOLS = [{'poolid': 'prod', 'comment': 'Production'}, {'poolid': 'lab'}, {'poolid': 'team/web'}]


@pytest.fixture
def mgr(api, seed):
    m = api.make_fake_manager(CID, get_pools=[dict(p) for p in POOLS],
                              get_pool_members={'members': [{'type': 'qemu', 'vmid': 100}]})
    api.set_manager(CID, m)
    return m


def test_names_only_make_no_member_request(api, seed, mgr):
    viewer = api.as_user(seed.user('op', role='viewer', permissions=['cluster.view']))
    r = viewer.get(f'/api/clusters/{CID}/pools?members=0')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json() == [{'poolid': 'prod', 'comment': 'Production'}, {'poolid': 'lab', 'comment': ''},
                            {'poolid': 'team/web', 'comment': ''}]
    mgr.get_pool_members.assert_not_called()
    assert r.headers['Cache-Control'].startswith('no-cache')


def test_the_full_list_still_has_the_members(api, seed, mgr):
    viewer = api.as_user(seed.user('op', role='viewer', permissions=['cluster.view']))
    got = viewer.get(f'/api/clusters/{CID}/pools').get_json()
    assert [p['member_count'] for p in got] == [1, 1, 1]
    assert mgr.get_pool_members.call_count == 3


def test_a_pool_scoped_caller_sees_their_pools_only(api, seed, mgr):
    import time
    import pegaprox.utils.rbac as rbac
    seed.tenant('tenant_x', [CID])
    pooled = seed.user('pooluser', role='viewer', tenant_id='tenant_x', permissions=['cluster.view'])
    seed.pool(CID, 'lab', 'pooluser', ['pool.view', 'vm.view'])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[CID] = {'data': {'100:qemu': 'lab'}, 'timestamp': time.time(),
                                            'refreshing': False}
    r = api.as_user(pooled).get(f'/api/clusters/{CID}/pools?members=0')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json() == [{'poolid': 'lab', 'comment': ''}]
