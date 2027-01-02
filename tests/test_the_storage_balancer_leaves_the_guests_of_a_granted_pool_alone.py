"""The auto-balance worker leaves the guests of a granted pool where they are.

Nobody is signed in when the worker moves a disk, so a guest somebody fenced off with a
VM-ACL row or a pool grant is skipped (the route that moves a disk by hand asks vm.config
on it). The pool half read the membership map as {pool: [vmids]}, but it is
{'vmid:type': pool}: no key was ever a granted pool, no pool guest was fenced, and whoever
could arm a balancing group had the disks of other tenants' pool guests moved with
delete=1. A skip set that cannot be built (the VM ACLs or the pool members not read) sits
the cycle out rather than move more.
"""
import time

import pytest

import pegaprox.utils.rbac as rbac

from test_storage_balancing_members import (  # noqa: F401 (storage and pve are fixtures)
    CLUSTER, DISKS, _Pve, _cycles, _group, _guest, _store, pve, storage)

MOVE_101 = ('/nodes/n1/qemu/101/move_disk', {'disk': 'scsi0', 'storage': 'half', 'delete': 1})


def _members(monkeypatch, data):
    monkeypatch.setitem(rbac._pool_membership_cache, CLUSTER,
                        {'data': dict(data), 'timestamp': time.time(), 'refreshing': False})


def _cluster(pve):
    """100 and the stopped container 300 are listed before 101 and would go first."""
    configs = {**DISKS, 300: {'rootfs': 'full:vm-300-disk-0,size=8G'}}
    return pve(_Pve({'n1': [_store('full', 90), _store('half', 50)]},
                    guests=[_guest(100), _guest(300, 'lxc', status='stopped'), _guest(101)], configs=configs,
                    status={300: {'status': 'stopped'}}),
               [_group(['full', 'half'], auto_balance=True)])


@pytest.fixture
def pools(seed):
    seed.pool(CLUSTER, 'customer-a', 'alice', ['pool.view', 'vm.config'])
    seed.pool(CLUSTER, 'customer-b', 'bob', ['pool.view', 'vm.config'])


def test_only_a_guest_outside_the_granted_pools_is_moved(storage, pve, monkeypatch, pools):
    _members(monkeypatch, {'100:qemu': 'customer-a', '300:lxc': 'customer-b', '101:qemu': 'nobodys'})
    fake = _cluster(pve)

    _cycles(monkeypatch, storage)

    assert fake.posts == [MOVE_101]


def test_a_cycle_whose_pool_members_were_not_read_moves_nothing(storage, pve, monkeypatch, pools):
    _members(monkeypatch, {})
    fake = _cluster(pve)

    _cycles(monkeypatch, storage)

    assert fake.posts == []


def test_a_cycle_whose_acls_were_not_read_moves_nothing(storage, pve, monkeypatch):
    # what the store answers when it did not load: empty, and marked so
    monkeypatch.setattr(rbac, 'get_vm_acls', lambda: rbac._Snapshot({}, unavailable=True))
    fake = _cluster(pve)

    _cycles(monkeypatch, storage)

    assert fake.posts == []


def test_a_cluster_without_grants_balances_as_before(storage, pve, monkeypatch):
    _members(monkeypatch, {})
    fake = _cluster(pve)

    _cycles(monkeypatch, storage)

    assert fake.posts and fake.posts[0][0] == '/nodes/n1/qemu/100/move_disk'

