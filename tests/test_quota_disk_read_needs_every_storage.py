"""The disk the tenant quota counts comes from every storage content list, or from none.

A storage whose content list did not answer counted as empty: the smaller sum was kept for
the whole cache time, the quota counted less disk than the tenant used and let more through.
Now a read without every list is no answer, and guest_disk_allocations keeps the last whole
one (or none) and asks again a minute later. And a display of the quota (observe=True) counts
the create holds as they stand without ending any: only the checks that place holds under
the tenant lock retire them.

MK Dec 2026
"""
from types import SimpleNamespace
from unittest.mock import MagicMock

from pegaprox.utils import rbac

GIB = 1024 ** 3


def _resp(status, data=None):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = {'data': data}
    return r


def _mgr(broken=()):
    stores = [{'storage': 'ceph', 'node': 'pve1', 'status': 'available', 'content': 'images,rootdir', 'shared': 1},
              {'storage': 'local-lvm', 'node': 'pve1', 'status': 'available', 'content': 'images'},
              {'storage': 'local-lvm', 'node': 'pve2', 'status': 'available', 'content': 'images'}]
    content = {'pve1/ceph': [{'content': 'images', 'vmid': 100, 'volid': 'ceph:vm-100-disk-0', 'size': 40 * GIB}],
               'pve1/local-lvm': [{'content': 'images', 'vmid': 100, 'volid': 'local-lvm:vm-100-disk-1', 'size': 200 * GIB}],
               'pve2/local-lvm': [{'content': 'images', 'vmid': 101, 'volid': 'local-lvm:vm-101-disk-0', 'size': 8 * GIB}]}

    def get(url, **kw):
        if url.endswith('/cluster/resources'):
            return _resp(200, stores)
        where = url.split('/nodes/', 1)[1].replace('/storage/', '/').replace('/content', '')
        return _resp(500) if where in broken else _resp(200, content[where])
    return SimpleNamespace(host='192.0.2.10', api_port=8006, cluster_type='proxmox', _api_get=MagicMock(side_effect=get))


def test_every_list_answered_gives_every_volume():
    got = rbac._read_disk_allocations(_mgr())

    assert got == {100: 240.0, 101: 8.0}


def test_one_list_that_did_not_answer_gives_no_answer():
    # before, VM 100 counted 40 GB here: its 200 GB data disk sits on the list that failed
    assert rbac._read_disk_allocations(_mgr(broken={'pve1/local-lvm'})) is None


def test_the_last_whole_read_stands_while_a_list_fails(monkeypatch):
    monkeypatch.setattr(rbac, '_disk_alloc_cache', {})
    whole, broken = _mgr(), _mgr(broken={'pve1/local-lvm'})
    assert rbac.guest_disk_allocations('c1', whole) == {100: 240.0, 101: 8.0}
    # the cache entry runs out; the next read misses a list
    key = ('c1', id(whole))
    rbac._disk_alloc_cache[key] = (0, rbac._disk_alloc_cache[key][1])
    broken_get = broken._api_get
    whole._api_get = broken_get

    assert rbac.guest_disk_allocations('c1', whole) == {100: 240.0, 101: 8.0}


def test_a_cold_cache_counts_what_the_lists_that_answered_hold(monkeypatch):
    """No whole read yet: VM 100's 40 GB on ceph and VM 101's 8 GB are on the storages all
    the same, a lower bound that beats maxdisk alone. It never stands in for a whole read."""
    monkeypatch.setattr(rbac, '_disk_alloc_cache', {})
    m = _mgr(broken={'pve1/local-lvm'})
    got = rbac.guest_disk_allocations('c1', m)
    assert got == {100: 40.0, 101: 8.0}
    assert rbac.guest_footprint({'vmid': 100, 'maxdisk': 10 * GIB}, got)['disk_gb'] == 40.0
    # the list answers again: the whole read replaces the lower bound
    key = ('c1', id(m))
    rbac._disk_alloc_cache[key] = (0, rbac._disk_alloc_cache[key][1])
    m._api_get = _mgr()._api_get
    assert rbac.guest_disk_allocations('c1', m) == {100: 240.0, 101: 8.0}
    # and a failed read later keeps that whole one, not a new lower bound
    rbac._disk_alloc_cache[key] = (0, rbac._disk_alloc_cache[key][1])
    m._api_get = _mgr(broken={'pve1/local-lvm'})._api_get
    assert rbac.guest_disk_allocations('c1', m) == {100: 240.0, 101: 8.0}


def _hold(tenant='t_obs'):
    return rbac.quota_hold(tenant, 'c1', {'vms': 1, 'cores': 2, 'memory_gb': 4, 'disk_gb': 32}, vmids=[105])


def test_a_display_counts_a_hold_and_leaves_it(monkeypatch):
    monkeypatch.setattr(rbac, '_quota_holds', {})
    tok = _hold()
    landed = {'c1': {105: {'vms': 1, 'cores': 2, 'memory_gb': 4, 'disk_gb': 32}}}

    # the guest shows: nothing is pending, and a display ends nothing
    assert rbac._pending_usage('t_obs', landed, retire=False)['vms'] == 0
    assert tok in rbac._quota_holds
    # still out of sight: the display counts it
    assert rbac._pending_usage('t_obs', {'c1': {}}, retire=False)['vms'] == 1
    assert tok in rbac._quota_holds


def test_a_check_retires_a_hold_that_landed(monkeypatch):
    monkeypatch.setattr(rbac, '_quota_holds', {})
    tok = _hold()

    assert rbac._pending_usage('t_obs', {'c1': {105: {'vms': 1, 'cores': 2, 'memory_gb': 4, 'disk_gb': 32}}})['vms'] == 0
    assert tok not in rbac._quota_holds


def test_check_tenant_quota_observe_hands_retire_false_on(monkeypatch):
    seen = []
    monkeypatch.setattr(rbac, 'tenants_db', {})   # check_tenant_quota puts its read here
    monkeypatch.setattr(rbac, 'load_tenants', lambda: {'t_obs': {'quota_max_vms': 5}})
    monkeypatch.setattr(rbac, 'get_user_clusters', lambda user: [])
    monkeypatch.setattr(rbac, '_pending_usage', lambda tenant, seen_rows, retire=True: seen.append(retire) or
                        {'vms': 0, 'cores': 0, 'memory_gb': 0, 'disk_gb': 0})

    with rbac.quota_tenant_lock('t_obs'):
        rbac.check_tenant_quota('t_obs', add_vms=0, observe=True)
        rbac.check_tenant_quota('t_obs', add_vms=0)

    assert seen == [False, True]


def test_a_check_outside_the_tenant_lock_ends_no_hold(monkeypatch):
    """A quota read that does not hold the lock (a usage display that did not say observe)
    read the guests before a growth hold was placed: the guest is not in what it read, which
    a check under the lock takes for "the guest went". It must not end the hold for good."""
    import threading
    monkeypatch.setattr(rbac, '_quota_holds', {})
    monkeypatch.setattr(rbac, 'tenants_db', {})
    monkeypatch.setattr(rbac, 'load_tenants', lambda: {'t_obs': {'quota_max_disk_gb': 500}})
    monkeypatch.setattr(rbac, 'get_user_clusters', lambda user: ['c1'])
    monkeypatch.setattr(rbac, 'guest_disk_allocations', lambda cid, mgr, max_age=0: None)
    import pegaprox.globals as ppglobals
    mgr = MagicMock()
    mgr.get_vm_resources.return_value = []          # read before guest 105 was there
    monkeypatch.setitem(ppglobals.cluster_managers, 'c1', mgr)
    tok = rbac.quota_hold('t_obs', 'c1', {'disk_gb': 100}, vmids=[105], grow=True,
                          base={'disk_gb': 32})

    rbac.check_tenant_quota('t_obs', add_vms=0)
    assert tok in rbac._quota_holds
    # nor from another thread while one holds the lock
    with rbac.quota_tenant_lock('t_obs'):
        t = threading.Thread(target=rbac.check_tenant_quota, args=('t_obs',), kwargs={'add_vms': 0})
        t.start()
        t.join()
    assert tok in rbac._quota_holds
    # the check that holds the lock decides
    with rbac.quota_tenant_lock('t_obs'):
        rbac.check_tenant_quota('t_obs', add_vms=0)
    assert tok not in rbac._quota_holds
