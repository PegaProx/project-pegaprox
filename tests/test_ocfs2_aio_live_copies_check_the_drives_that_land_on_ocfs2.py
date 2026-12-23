"""Copies of a running VM onto OCFS2, and which of its drives they check.

A full clone of a running VM goes through a mirror that opens the target with each drive's own
aio, and it copies every disk, those on shared storage too: a drive on io_uring refuses it the
way it refuses a disk move. A full clone with no target storage copies each disk onto its own
storage, so the drives already on OCFS2 count; on a cluster without OCFS2 it reads nothing. A
clone from a snapshot goes through qemu-img, a stopped VM through a plain copy, a linked clone
copies nothing and a container has no mirror; those go as before. A migration's targetstorage
sends each source storage to its own target, a bare storage id taking the rest: an OCFS2 target
checks only the drives the map sends there. The map is split the way Proxmox VE splits a list,
at commas, semicolons and blanks. After an offline migration the drives that get aio are the
ones it copied onto OCFS2: a disk on a storage that is not shared, which the map sends there,
whatever storage it sat on before. A disk on a shared storage stays where it is.

MK Nov 2026
"""
from unittest.mock import MagicMock

import pytest

import _ocfs2_node as N
from _ocfs2_guests import GuestApi, cache_domain
from _ocfs2_pve import CID, seed_domain
from pegaprox.background import ocfs2_aio as A
from pegaprox.background import ocfs2_health as H
from pegaprox.core import nodejobs
from pegaprox.core.manager import PegaProxManager
from pegaprox.globals import cluster_managers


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


# ---------------------------------------------------------------------------
# a full clone
# ---------------------------------------------------------------------------

def test_a_full_clone_of_a_running_vm_with_a_drive_on_io_uring_is_refused(rig):
    # the drive on shared storage is mirrored as well, a migration would leave it where it is
    rig.add(600, status='running', config={'scsi0': 'shared:vm-600-disk-0,size=8G',
                                           'scsi1': 'local-lvm:vm-600-disk-1,aio=native'})
    res = _manager(rig).clone_vm('node1', 600, 'qemu', 601, name='copy', target_storage='ocfsdata')
    assert res['success'] is False
    assert 'scsi0' in res['error'] and 'io_uring' in res['error'] and 'scsi1' not in res['error']
    assert _clones(rig) == [] and A._follow == []


@pytest.mark.parametrize('status,aio,snapname', [
    ('running', ',aio=native', None),
    ('running', ',cache=writeback,aio=threads', None),
    ('stopped', '', None),
    # from a snapshot Proxmox VE copies with qemu-img, not through the running drive
    ('running', '', 'before-update'),
], ids=['native', 'threads', 'stopped', 'from-snapshot'])
def test_a_full_clone_that_does_not_copy_through_io_uring_goes_as_before(rig, status, aio, snapname):
    rig.add(602, status=status, config={'scsi0': f'shared:vm-602-disk-0,size=8G{aio}'})
    res = _manager(rig).clone_vm('node1', 602, 'qemu', 603, target_storage='ocfsdata', snapname=snapname)
    assert res['success'] is True
    sent, = _clones(rig)
    assert sent['storage'] == 'ocfsdata' and sent['format'] == 'qcow2'
    if snapname:
        assert sent['snapname'] == snapname and rig.gets == []


def test_a_linked_clone_and_a_clone_elsewhere_read_nothing(rig):
    rig.add(604, status='running', config={'scsi0': 'shared:vm-604-disk-0'})
    m = _manager(rig)
    assert m.clone_vm('node1', 604, 'qemu', 605, full=False, target_storage='ocfsdata')['success'] is True
    assert m.clone_vm('node1', 604, 'qemu', 606, target_storage='thick')['success'] is True
    assert rig.gets == [] and len(_clones(rig)) == 2


@pytest.mark.parametrize('read', ['status/current', 'config?current=1'])
def test_a_running_vm_that_cannot_be_read_is_not_cloned_onto_ocfs2(rig, read):
    rig.add(607, status='running', config={'scsi0': 'shared:vm-607-disk-0,aio=native'})
    rig.fail.add(f'/nodes/node1/qemu/607/{read}')
    res = _manager(rig).clone_vm('node1', 607, 'qemu', 608, target_storage='ocfsdata')
    assert res['success'] is False and _clones(rig) == []


def test_a_full_clone_with_no_target_checks_the_disks_already_on_ocfs2(rig):
    # each disk is copied onto its own storage: the one on OCFS2 goes through the mirror there
    rig.add(610, status='running', config={'scsi0': 'ocfsdata:610/vm-610-disk-0.qcow2,size=8G',
                                           'scsi1': 'shared:vm-610-disk-1,size=8G'})
    res = _manager(rig).clone_vm('node1', 610, 'qemu', 611, name='copy')
    assert res['success'] is False
    assert 'scsi0' in res['error'] and 'io_uring' in res['error'] and 'scsi1' not in res['error']
    assert _clones(rig) == []


@pytest.mark.parametrize('status,config,reads', [
    ('running', {'scsi0': 'ocfsdata:612/vm-612-disk-0.qcow2,aio=native'}, ['config?current=1', 'status/current']),
    ('stopped', {'scsi0': 'ocfsdata:612/vm-612-disk-0.qcow2'}, ['config?current=1', 'status/current']),
    # nothing on OCFS2: the config tells, block storages are no dir storage, the state is not asked
    ('running', {'scsi0': 'shared:vm-612-disk-0', 'scsi1': 'local-lvm:vm-612-disk-1'}, ['config?current=1']),
], ids=['native', 'stopped', 'nothing-on-ocfs2'])
def test_a_full_clone_with_no_target_that_copies_nothing_through_io_uring_on_ocfs2_goes(rig, status, config, reads):
    rig.add(612, status=status, config=config)
    res = _manager(rig).clone_vm('node1', 612, 'qemu', 613)
    assert res['success'] is True and len(_clones(rig)) == 1
    assert [p if p == '/storage' else p.split('/qemu/612/')[1] for p in rig.gets] == reads


@pytest.mark.parametrize('read', ['status/current', 'config?current=1'])
def test_a_full_clone_with_no_target_of_a_vm_that_cannot_be_read_is_refused(rig, read):
    rig.add(614, status='running', config={'scsi0': 'ocfsdata:614/vm-614-disk-0.qcow2,aio=native'})
    rig.fail.add(f'/nodes/node1/qemu/614/{read}')
    res = _manager(rig).clone_vm('node1', 614, 'qemu', 615)
    assert res['success'] is False and _clones(rig) == []
    if read.startswith('config'):
        # it does not know yet that a disk is on OCFS2, and says so
        assert 'cannot tell whether a disk' in res['error']


def test_a_full_clone_with_no_target_on_a_cluster_without_ocfs2_reads_nothing(rig):
    from pegaprox.core import ocfs2_state
    ocfs2_state.get_db().conn.execute('DELETE FROM ocfs2_domains')
    ocfs2_state.get_db().conn.commit()
    rig.add(620, status='running', config={'scsi0': 'shared:vm-620-disk-0'})
    assert _manager(rig).clone_vm('node1', 620, 'qemu', 621)['success'] is True
    assert rig.gets == [] and len(_clones(rig)) == 1 and A._follow == []


def test_a_full_clone_of_a_container_reads_no_vm(rig):
    res = _manager(rig).clone_vm('node1', 700, 'lxc', 701, snapname='before-update')
    assert res['success'] is True
    res = _manager(rig).clone_vm('node1', 702, 'lxc', 703)
    assert res['success'] is True
    assert rig.gets == [] and len(_clones(rig)) == 2


def test_a_clone_with_no_target_from_a_snapshot_or_linked_reads_nothing(rig):
    rig.add(616, status='running', config={'scsi0': 'ocfsdata:616/vm-616-disk-0.qcow2'})
    m = _manager(rig)
    assert m.clone_vm('node1', 616, 'qemu', 617, snapname='before-update')['success'] is True
    assert m.clone_vm('node1', 616, 'qemu', 618, full=False)['success'] is True
    assert rig.gets == [] and len(_clones(rig)) == 2


# ---------------------------------------------------------------------------
# a migration's storage map
# ---------------------------------------------------------------------------

def _migrate(api, vmid, targetstorage, online=True):
    return _manager(api).migrate_vm_manual('node1', vmid, 'qemu', 'node2', online=online,
                                           options={'targetstorage': targetstorage})


def test_a_drive_the_map_sends_elsewhere_does_not_refuse_the_migration(rig):
    rig.add(610, status='running', config={'scsi0': 'local-lvm:vm-610-disk-0',
                                           'scsi1': 'local:610/vm-610-disk-1.qcow2,aio=native'})
    res = _migrate(rig, 610, 'local-lvm:thick,local:ocfsdata')
    assert res['success'] is True
    assert [p for p, _d in rig.posts] == ['/nodes/node1/qemu/610/migrate']


def test_a_drive_the_map_sends_onto_ocfs2_still_refuses_it(rig):
    rig.add(611, status='running', config={'scsi0': 'local-lvm:vm-611-disk-0',
                                           'scsi1': 'local:611/vm-611-disk-1.qcow2'})
    res = _migrate(rig, 611, 'local-lvm:thick,local:ocfsdata')
    assert res['success'] is False and 'scsi1' in res['error'] and 'scsi0' not in res['error']
    assert rig.posts == []


def test_a_bare_storage_id_in_the_map_takes_every_storage_no_pair_names(rig):
    rig.add(612, status='running', config={'scsi0': 'local-lvm:vm-612-disk-0',
                                           'scsi1': 'local:612/vm-612-disk-1.qcow2'})
    res = _migrate(rig, 612, 'local-lvm:thick,ocfsdata')
    assert res['success'] is False and 'scsi1' in res['error'] and 'scsi0' not in res['error']
    # a bare storage id alone sends every local drive there, as before
    res = _migrate(rig, 612, 'ocfsdata')
    assert res['success'] is False and 'scsi0' in res['error'] and 'scsi1' in res['error']
    assert rig.posts == []


@pytest.mark.parametrize('targetstorage', ['local-lvm:ocfsdata;local:thick', 'local:thick local-lvm:ocfsdata',
                                           'local:thick;\tlocal-lvm:ocfsdata'])
def test_a_map_split_at_semicolons_or_blanks_finds_its_ocfs2_target(rig, targetstorage):
    rig.add(613, status='running', config={'scsi0': 'local-lvm:vm-613-disk-0'})
    res = _migrate(rig, 613, targetstorage)
    assert res['success'] is False and 'scsi0' in res['error'] and rig.posts == []
    # offline the copied disk is followed for its aio
    res = _migrate(rig, 613, targetstorage, online=False)
    assert res['success'] is True and [(f['vmid'], f['drives']) for f in A._follow] == [(613, ['scsi0'])]


def _followed():
    return [(f['vmid'], f['drives']) for f in A._follow]


def _chain_not_shared(api):
    # a dir storage on the OCFS2 mount, added without the shared flag
    api.storages = [dict(e, shared=0) if e['storage'] == 'ocfschain' else e for e in N.STORAGES]
    cache_domain(api, storages=api.storages)


def test_a_disk_the_map_moves_from_one_ocfs2_storage_to_another_is_followed(rig):
    _chain_not_shared(rig)
    rig.add(640, config={'scsi0': 'local-lvm:vm-640-disk-0', 'scsi1': 'ocfschain:640/vm-640-disk-1.qcow2',
                         'scsi2': 'ocfsdata:640/vm-640-disk-2.qcow2'})
    res = _migrate(rig, 640, 'local-lvm:ocfschain,ocfschain:ocfsdata,ocfsdata:ocfschain', online=False)
    assert res['success'] is True
    # scsi1 is copied from one OCFS2 storage onto the other; scsi2 is on a shared one and stays
    assert _followed() == [(640, ['scsi0', 'scsi1'])]


def test_a_shared_disk_the_map_does_not_send_anywhere_is_not_followed(rig):
    cache_domain(rig)
    rig.add(641, config={'scsi0': 'local-lvm:vm-641-disk-0', 'scsi1': 'ocfsdata:641/vm-641-disk-1.qcow2',
                         'scsi2': 'local:641/vm-641-disk-2.qcow2'})
    res = _migrate(rig, 641, 'local-lvm:ocfschain', online=False)
    assert res['success'] is True
    # local goes onto local on the target node, ocfsdata stays: neither is copied onto OCFS2
    assert _followed() == [(641, ['scsi0'])]


def test_a_storage_list_that_cannot_be_read_follows_a_drive_too_many_rather_than_one_too_few(rig):
    rig.fail.add('/storage')
    rig.add(642, config={'scsi0': 'local-lvm:vm-642-disk-0', 'scsi1': 'shared:vm-642-disk-1'})
    res = _migrate(rig, 642, 'ocfsdata', online=False)
    assert res['success'] is True and _followed() == [(642, ['scsi0', 'scsi1'])]


@pytest.mark.parametrize('value,want', [
    ('local-lvm:ocfsdata;local:thick', ['ocfsdata', 'thick']),
    (' local:thick ,, local-lvm:ocfsdata ', ['thick', 'ocfsdata']),
    ('1', []),
    ('local-lvm:', []),
])
def test_the_targets_of_a_map_split_as_proxmox_splits_it(value, want):
    assert A.storage_targets(value) == want


@pytest.mark.parametrize('value,source,want', [
    ('ocfsdata', 'local-lvm', 'ocfsdata'),
    ('local-lvm:thick,local:ocfsdata', 'local-lvm', 'thick'),
    ('local-lvm:thick,local:ocfsdata', 'local', 'ocfsdata'),
    ('local-lvm:thick,local:ocfsdata', 'other', 'other'),
    ('ocfsdata,local-lvm:thick', 'local-lvm', 'thick'),
    ('ocfsdata,local-lvm:thick', 'other', 'ocfsdata'),
    ('1', 'local', 'local'),
    (['local:thick', 'ocfsdata'], 'local-lvm', 'ocfsdata'),
])
def test_where_a_map_sends_a_storage(value, source, want):
    assert A.storage_route(value, source) == want
