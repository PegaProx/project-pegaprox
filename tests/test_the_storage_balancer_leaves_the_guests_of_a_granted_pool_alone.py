"""The auto-balance worker leaves the guests of a granted pool where they are.

Nobody is signed in when the worker moves a disk, so a guest somebody fenced off with a
VM-ACL row or a pool grant is skipped (the route that moves a disk by hand asks vm.config
on it). The pool half read the membership map as {pool: [vmids]}, but it is
{'vmid:type': pool}: no key was ever a granted pool, no pool guest was fenced, and whoever
could arm a balancing group had the disks of other tenants' pool guests moved with
delete=1. A skip set that cannot be built (the VM ACLs not read) sits the cycle out rather
than move more.

The members of the granted pools are read for each cycle, pool by pool. The pool cache
takes a pool whose member read failed for a pool without guests, so with one pool read and
another not, the guests of the second one were moved; and a cycle that found no pool guest
at all was taken for a failed read, so a grant on a pool without guests (a new tenant's, or
one left on a pool that is gone) stopped the balancing of the cluster for good. Now a pool
list or a granted pool's members that did not come stop the cycle, and a granted pool that
is empty or gone fences nothing.
"""
import re
import types

import pytest

import pegaprox.utils.rbac as rbac
from pegaprox.core.manager import PegaProxManager
from pegaprox.globals import cluster_managers

from test_storage_balancing_members import (  # noqa: F401 (storage and pve are fixtures)
    CLUSTER, DISKS, _Pve, _cycles, _group, _guest, _resp, _store, pve, storage)

MOVE_100 = ('/nodes/n1/qemu/100/move_disk', {'disk': 'scsi0', 'storage': 'half', 'delete': 1})
MOVE_101 = ('/nodes/n1/qemu/101/move_disk', {'disk': 'scsi0', 'storage': 'half', 'delete': 1})


class _PoolsPve(_Pve):
    """_Pve with GET /pools and GET /pools/<id>: pools is {pool: [(vmid, type)]}, or an HTTP
    status for a pool whose read is refused; pool_list an HTTP status for the list."""

    def __init__(self, *a, pools=None, pool_list=200, **kw):
        super().__init__(*a, **kw)
        self.pools = dict(pools or {})
        self.pool_list = pool_list

    def get(self, url, **kw):
        path = url.split('/api2/json', 1)[1]
        if path == '/pools':
            self.gets.append(path)
            if self.pool_list != 200:
                return _resp(self.pool_list, text='')
            return _resp(200, [{'poolid': p} for p in self.pools])
        m = re.fullmatch(r'/pools/([^/?]+)', path)
        if m:
            self.gets.append(path)
            got = self.pools.get(m.group(1), 500)
            if isinstance(got, int):
                return _resp(got, text='')
            return _resp(200, {'poolid': m.group(1),
                               'members': [{'id': f'{t}/{v}', 'vmid': v, 'type': t, 'node': 'n1'} for v, t in got]})
        return super().get(url, **kw)


def _cluster(pve, monkeypatch, pools, pool_list=200):
    """100 and the stopped container 300 are listed before 101 and would go first. The pool
    reads are the manager's own, against the fake."""
    configs = {**DISKS, 300: {'rootfs': 'full:vm-300-disk-0,size=8G'}}
    fake = pve(_PoolsPve({'n1': [_store('full', 90), _store('half', 50)]},
                         guests=[_guest(100), _guest(300, 'lxc', status='stopped'), _guest(101)], configs=configs,
                         status={300: {'status': 'stopped'}}, pools=pools, pool_list=pool_list),
               [_group(['full', 'half'], auto_balance=True)])
    m = cluster_managers[CLUSTER]
    m._api_get.side_effect = fake.get
    for name in ('get_pools', 'get_pools_strict', 'get_pool_members'):
        setattr(m, name, types.MethodType(getattr(PegaProxManager, name), m))
    # nothing cached: what a cache would be built from is the same reads
    monkeypatch.delitem(rbac._pool_membership_cache, CLUSTER, raising=False)
    return fake


@pytest.fixture
def pools(seed):
    seed.pool(CLUSTER, 'customer-a', 'alice', ['pool.view', 'vm.config'])
    seed.pool(CLUSTER, 'customer-b', 'bob', ['pool.view', 'vm.config'])


def test_only_a_guest_outside_the_granted_pools_is_moved(storage, pve, monkeypatch, pools):
    fake = _cluster(pve, monkeypatch, {'customer-a': [(100, 'qemu')], 'customer-b': [(300, 'lxc')],
                                       'nobodys': [(101, 'qemu')]})

    _cycles(monkeypatch, storage)

    assert fake.posts == [MOVE_101]
    # a pool nobody holds a grant on is not asked for its members
    assert '/pools/nobodys' not in fake.gets


def test_a_granted_pool_whose_members_did_not_come_moves_nothing(storage, pve, monkeypatch, pools):
    # customer-a answers, customer-b does not: its container 300 is listed first
    fake = _cluster(pve, monkeypatch, {'customer-a': [(100, 'qemu')], 'customer-b': 500,
                                       'nobodys': [(101, 'qemu')]})

    _cycles(monkeypatch, storage)

    assert fake.posts == []


def test_a_pool_list_that_did_not_come_moves_nothing(storage, pve, monkeypatch, pools):
    fake = _cluster(pve, monkeypatch, {'customer-a': [(100, 'qemu')]}, pool_list=500)

    _cycles(monkeypatch, storage)

    assert fake.posts == []


def test_a_granted_pool_without_guests_or_gone_holds_nothing_up(storage, pve, monkeypatch, pools):
    # customer-a was just made for a tenant and has no guest yet, customer-b was deleted
    fake = _cluster(pve, monkeypatch, {'customer-a': []})

    _cycles(monkeypatch, storage)

    assert fake.posts == [MOVE_100]
    assert '/pools/customer-b' not in fake.gets


def test_a_cycle_whose_acls_were_not_read_moves_nothing(storage, pve, monkeypatch):
    # what the store answers when it did not load: empty, and marked so
    monkeypatch.setattr(rbac, 'get_vm_acls', lambda: rbac._Snapshot({}, unavailable=True))
    fake = _cluster(pve, monkeypatch, {})

    _cycles(monkeypatch, storage)

    assert fake.posts == []


def test_a_cluster_without_grants_balances_as_before(storage, pve, monkeypatch):
    fake = _cluster(pve, monkeypatch, {'customer-a': [(100, 'qemu')]})

    _cycles(monkeypatch, storage)

    assert fake.posts == [MOVE_100]
    assert not any(g.startswith('/pools') for g in fake.gets)


# --- the strict member read --------------------------------------------------------------

@pytest.mark.parametrize('answer', ['refused', 'raised', 'no data', 'offline'])
def test_a_strict_member_read_tells_a_pool_that_did_not_come_from_an_empty_one(answer):
    def get(url):
        if answer == 'raised':
            raise ConnectionError('reset')
        return _resp(500, text='') if answer == 'refused' else _resp(200, text='{}')
    m = types.SimpleNamespace(is_connected=answer != 'offline', connect_to_proxmox=lambda: False,
                              host='192.0.2.10', api_port=8006, _api_get=get,
                              logger=types.SimpleNamespace(error=lambda *a, **k: None))

    assert PegaProxManager.get_pool_members(m, 'customer-a', strict=True) is None
    # the default still answers {} as it did
    assert PegaProxManager.get_pool_members(m, 'customer-a') == {}

    m.is_connected = True
    m._api_get = lambda url: _resp(200, {'poolid': 'customer-a', 'members': []})
    assert PegaProxManager.get_pool_members(m, 'customer-a', strict=True) == {'poolid': 'customer-a', 'members': []}
