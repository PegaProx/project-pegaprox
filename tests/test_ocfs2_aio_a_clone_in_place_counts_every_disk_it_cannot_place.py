"""A full clone with no target storage copies each disk onto its own storage, a disk on OCFS2
through a mirror that keeps the drive's aio. Which storages are on OCFS2 comes from the
database and the status cache; this is what the clone does where they do not tell it all.

The datastore table cannot be read: the managed datastores are not known, so every disk of the
VM on a dir storage counts, and a running VM with such a drive on io_uring is not cloned until
they are; a stopped one is, and the clone is followed so that its drives get aio once the table
reads again. A cluster the status loop knows to have no OCFS2 domain (its last domain list held
none, and no look or discovery holds one) clones as before, reading nothing and following
nothing. Before the loop read that list, and for a cluster in it, nothing is assumed.

A dir storage made below a known mount since the last look is not in the cache yet: the
storage list places it, as it does for the disks PegaProx creates. A storage list that does
not read leaves every disk on a dir storage counting. An OCFS2 storage is always a dir storage,
which names an image <vmid>/<file>: a VM whose disks are all on block storages (LVM, ZFS, RBD)
clones as before, whatever else cannot be read.

MK Nov 2026
"""
from unittest.mock import MagicMock

import pytest

from _ocfs2_guests import GuestApi, cache_domain
from _ocfs2_pve import CID, seed_domain
from pegaprox.background import ocfs2_aio as A
from pegaprox.background import ocfs2_health as H
from pegaprox.core import nodejobs, ocfs2_state
from pegaprox.core.manager import PegaProxManager
from pegaprox.globals import cluster_managers

ON_OCFS2 = 'ocfsdata:{v}/vm-{v}-disk-0.qcow2,size=8G'
ON_ALIAS = 'ocfschain:{v}/vm-{v}-disk-0.qcow2,size=8G'


@pytest.fixture(autouse=True)
def _room(monkeypatch):
    # every datastore has room here: the fill lock (core/ocfs2_fill.py) has tests of its own
    from pegaprox.core import ocfs2_fill
    for name in ('refusal', 'config_refusal', 'clone_refusal', 'drives_refusal', 'migrate_refusal',
                 'snapshot_refusal', 'restore_refusal'):
        monkeypatch.setattr(ocfs2_fill, name, lambda *a, **kw: None)


@pytest.fixture
def rig(db, monkeypatch):
    for name, empty in (('_dirty', {}), ('_follow', []), ('_tasks_seen', {}), ('_looked', {}), ('_fixed', {}),
                        ('_waiting', {}), ('_blocked', {}), ('_guest_locks', {})):
        monkeypatch.setattr(A, name, type(empty)())
    monkeypatch.setattr(A, '_board', nodejobs.Board('ocfs2-aio-test'))
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_discovered', {})
    monkeypatch.setattr(H, '_inflight', set())
    monkeypatch.setattr(H, '_domain_clusters', [None])
    import pegaprox.utils.audit as audit
    import pegaprox.utils.webhooks as webhooks
    monkeypatch.setattr(audit, 'log_audit', lambda *a, **kw: None)
    monkeypatch.setattr(webhooks, 'notify_lifecycle', lambda *a, **kw: None)
    seed_domain()
    yield GuestApi()
    cluster_managers.pop(CID, None)


class _Manager(PegaProxManager):
    host, api_port, is_connected = '192.0.2.200', 8006, True


def _manager(api):
    m = _Manager.__new__(_Manager)
    m.id, m.api_timeout = CID, 5
    m.logger, m.config = MagicMock(), MagicMock()
    m._no_agent_vms = set()
    m._api_get, m._api_put, m._api_post = api.get, api.put, api.post
    m._with_conntrack_state = lambda a, b: False
    return m


def _clones(api):
    return [d for p, d in api.posts if p.endswith('/clone')]


def _break_database(monkeypatch):
    broken = [True]
    real_ids, real_names = A._managed_storeids, ocfs2_state.managed_names

    def storeids(cid):
        if broken[0]:
            raise RuntimeError('database is locked')
        return real_ids(cid)

    def names():
        if broken[0]:
            raise RuntimeError('database is locked')
        return real_names()
    monkeypatch.setattr(A, '_managed_storeids', storeids)
    monkeypatch.setattr(ocfs2_state, 'managed_names', names)
    return broken


# ---------------------------------------------------------------------------
# the datastore table cannot be read
# ---------------------------------------------------------------------------

def test_a_running_vm_on_io_uring_is_not_cloned_while_the_datastores_cannot_be_read(rig, monkeypatch):
    _break_database(monkeypatch)
    rig.add(800, status='running', config={'scsi0': ON_OCFS2.format(v=800), 'scsi1': 'local-lvm:vm-800-disk-1,aio=native'})
    res = _manager(rig).clone_vm('node1', 800, 'qemu', 801)
    assert res['success'] is False and _clones(rig) == []
    assert 'scsi0' in res['error'] and 'scsi1' not in res['error'] and 'cannot tell' in res['error']


@pytest.mark.parametrize('status,aio', [('stopped', ''), ('running', ',aio=native')], ids=['stopped', 'native'])
def test_a_clone_that_copies_nothing_through_io_uring_goes_and_is_followed(rig, monkeypatch, status, aio):
    broken = _break_database(monkeypatch)
    rig.add(802, status=status, config={'scsi0': ON_OCFS2.format(v=802) + aio})
    m = _manager(rig)
    res = m.clone_vm('node1', 802, 'qemu', 803)
    assert res['success'] is True and len(_clones(rig)) == 1
    assert [(f['vmid'], f['drives']) for f in A._follow] == [(803, None)]
    # the table reads again by the time the clone is there
    broken[0] = False
    rig.add(803, config={'scsi0': ON_OCFS2.format(v=803)})
    rig.task_status[res['data']] = {'status': 'stopped', 'exitstatus': 'OK'}
    cluster_managers[CID] = rig.manager()
    A.run_once()
    assert rig.guests[803]['config']['scsi0'] == ON_OCFS2.format(v=803) + ',aio=native'
    assert A._follow == []


def test_a_cluster_the_status_loop_knows_without_ocfs2_clones_as_before(rig, monkeypatch):
    _break_database(monkeypatch)
    # the cycle's last domain list held domains of another cluster only
    H._domain_clusters[0] = frozenset({'cluster_2'})
    rig.add(804, status='running', config={'scsi0': 'local-lvm:vm-804-disk-0'})
    res = _manager(rig).clone_vm('node1', 804, 'qemu', 805)
    assert res['success'] is True and len(_clones(rig)) == 1
    assert rig.gets == [] and A._follow == []


@pytest.mark.parametrize('held', ['never-read', 'in-the-list', 'looked-at', 'discovered', 'look-under-way'])
def test_the_status_loop_vouches_for_no_cluster_it_cannot_speak_for(rig, monkeypatch, held):
    _break_database(monkeypatch)
    if held != 'never-read':
        H._domain_clusters[0] = frozenset({CID} if held == 'in-the-list' else ())
    if held == 'looked-at':
        cache_domain(rig)
    elif held == 'discovered':
        H._discovered[CID] = {'at': 1.0, 'domains': {'found': {'datastores': []}}}
    elif held == 'look-under-way':
        H._inflight.add(CID)
    assert H.without_ocfs2(CID) is False
    rig.add(806, status='running', config={'scsi0': 'local:806/vm-806-disk-0.qcow2'})
    res = _manager(rig).clone_vm('node1', 806, 'qemu', 807)
    assert res['success'] is False and _clones(rig) == []


def test_the_cycle_keeps_the_clusters_with_a_domain_and_a_standby_forgets_them(rig, monkeypatch):
    monkeypatch.setattr(H, 'targets', lambda managed: [])
    monkeypatch.setattr(H, '_cycle', dict(H._cycle))
    assert H.without_ocfs2('cluster_2') is False
    assert H.run_cycle() is True
    assert H.without_ocfs2('cluster_2') is True and H.without_ocfs2(CID) is False
    # a cycle that cannot read the domains keeps the list it had
    monkeypatch.setattr(ocfs2_state, 'list_domains', lambda *a: (_ for _ in ()).throw(RuntimeError('locked')))
    assert H.run_cycle() is False
    assert H.without_ocfs2('cluster_2') is True
    # one pass of the loop on a standby
    monkeypatch.setattr(H.ha, 'is_active', lambda: False)
    monkeypatch.setattr(H, '_stop', MagicMock(is_set=MagicMock(side_effect=[False, True, True])))
    monkeypatch.setattr(H, '_active_since', [None])
    H._loop()
    assert H._domain_clusters[0] is None and H.without_ocfs2('cluster_2') is False


# ---------------------------------------------------------------------------
# a dir storage below a known mount, not seen by a look yet
# ---------------------------------------------------------------------------

def test_a_drive_on_a_storage_below_a_known_mount_counts_before_a_look_found_it(rig):
    assert 'ocfschain' not in A.ocfs2_storages(CID)
    rig.add(810, status='running', config={'scsi0': ON_ALIAS.format(v=810), 'scsi1': 'local-lvm:vm-810-disk-1'})
    res = _manager(rig).clone_vm('node1', 810, 'qemu', 811)
    assert res['success'] is False and _clones(rig) == []
    assert 'scsi0' in res['error'] and 'scsi1' not in res['error'] and 'cannot tell' not in res['error']
    assert '/storage' in rig.gets


def test_a_storage_list_that_cannot_be_read_counts_every_disk_on_a_dir_storage(rig):
    rig.fail.add('/storage')
    rig.add(812, status='running', config={'scsi0': ON_ALIAS.format(v=812) + ',aio=native',
                                           'scsi1': 'local:812/vm-812-disk-1.qcow2',
                                           'scsi2': 'local-lvm:vm-812-disk-2'})
    res = _manager(rig).clone_vm('node1', 812, 'qemu', 813)
    assert res['success'] is False and 'scsi1' in res['error'] and 'cannot tell' in res['error']
    assert 'scsi2' not in res['error']
    rig.guests[812]['status'] = 'stopped'
    assert _manager(rig).clone_vm('node1', 812, 'qemu', 814)['success'] is True


@pytest.mark.parametrize('unread', ['storages', 'datastores'])
@pytest.mark.parametrize('config', [
    {'scsi0': 'local-lvm:vm-817-disk-0', 'efidisk0': 'local-lvm:vm-817-disk-1'},
    {'scsi0': 'local-zfs:vm-817-disk-0'},
    {'virtio0': 'rbd:base-700-disk-0/vm-817-disk-0'},
], ids=['lvm', 'zfs', 'rbd-linked'])
def test_a_vm_on_block_storages_only_clones_with_one_read(rig, monkeypatch, unread, config):
    # the cluster has OCFS2; the storage list, or the datastore table, cannot be read
    if unread == 'storages':
        rig.fail.add('/storage')
    else:
        _break_database(monkeypatch)
    rig.add(817, status='running', config=config)
    res = _manager(rig).clone_vm('node1', 817, 'qemu', 818)
    assert res['success'] is True and len(_clones(rig)) == 1
    assert rig.gets == ['/nodes/node1/qemu/817/config?current=1']


def test_drives_on_storages_the_cache_knows_ask_no_storage_list(rig):
    cache_domain(rig)
    rig.add(815, status='running', config={'scsi0': ON_ALIAS.format(v=815) + ',aio=native',
                                           'scsi1': ON_OCFS2.format(v=815) + ',aio=native'})
    assert _manager(rig).clone_vm('node1', 815, 'qemu', 816)['success'] is True
    assert '/storage' not in rig.gets
