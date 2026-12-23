"""Migrations and template imports onto OCFS2: every storage they write to counts.

A manual migration's targetstorage is one storage or a list of src:dst pairs; each target
on an OCFS2 datastore brings the refusal of a running drive on io_uring and the aio follow-up
of the copied disks. A migration onto OCFS2 whose drives could not be read does not start:
PegaProx would not know what to follow. qm importdisk names the volume it made in either of
the two forms Proxmox VE prints.

MK Nov 2026
"""
from unittest.mock import MagicMock

import pytest

from _ocfs2_guests import GuestApi
from _ocfs2_pve import CID, seed_domain
from pegaprox.background import ocfs2_aio as A
from pegaprox.background import ocfs2_health as H
from pegaprox.core import nodejobs
from pegaprox.core.manager import PegaProxManager
from pegaprox.globals import cluster_managers

DISK = 'ocfsdata:{v}/vm-{v}-disk-0.qcow2,size=32G'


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


@pytest.mark.parametrize('value,want', [
    ('ocfsdata', ['ocfsdata']),
    ('local-lvm:ocfsdata', ['ocfsdata']),
    ('local-lvm:ocfsdata,local:thick', ['ocfsdata', 'thick']),
    ('local-lvm:local-lvm,local:local-lvm', ['local-lvm']),
    (['local-lvm:ocfsdata'], ['ocfsdata']),
    ('', []), (None, []), (1, []),
])
def test_the_targets_of_a_targetstorage(value, want):
    assert A.storage_targets(value) == want


def test_a_pair_onto_ocfs2_refuses_a_running_drive_on_io_uring(rig):
    rig.add(501, status='running', config={'scsi0': 'local-lvm:vm-501-disk-0'})
    res = _manager(rig).migrate_vm_manual('node1', 501, 'qemu', 'node2', online=True,
                                          options={'targetstorage': 'local-lvm:ocfsdata'})
    assert res['success'] is False and 'io_uring' in res['error'] and rig.posts == []


def test_a_pair_onto_ocfs2_follows_the_disks_it_copies(rig):
    rig.add(502, config={'scsi0': 'local-lvm:vm-502-disk-0', 'scsi1': DISK.format(v=502)})
    res = _manager(rig).migrate_vm_manual('node1', 502, 'qemu', 'node2', online=False,
                                          options={'targetstorage': 'local-lvm:ocfsdata,local:thick'})
    assert res['success'] is True
    assert rig.posts[-1][1]['targetstorage'] == 'local-lvm:ocfsdata,local:thick'
    assert [(f['vmid'], f['drives']) for f in A._follow] == [(502, ['scsi0'])]


def test_a_migration_onto_ocfs2_whose_drives_cannot_be_read_does_not_start(rig):
    rig.add(503, config={'scsi0': 'local-lvm:vm-503-disk-0'})
    rig.fail.add('/nodes/node1/qemu/503/config?current=1')
    res = _manager(rig).migrate_vm_manual('node1', 503, 'qemu', 'node2', online=False,
                                          options={'targetstorage': 'ocfsdata'})
    assert res['success'] is False and 'config of VM 503' in res['error']
    assert rig.posts == [] and A._follow == []


def test_a_migration_elsewhere_reads_nothing_and_follows_nothing(rig):
    rig.add(504, status='running', config={'scsi0': 'local-lvm:vm-504-disk-0'})
    res = _manager(rig).migrate_vm_manual('node1', 504, 'qemu', 'node2', online=True,
                                          options={'targetstorage': 'local-lvm:thick'})
    assert res['success'] is True and rig.gets == [] and A._follow == []


@pytest.mark.parametrize('out,vol', [
    ("unused0: successfully imported disk 'ocfsdata:9101/vm-9101-disk-0.qcow2'", 'ocfsdata:9101/vm-9101-disk-0.qcow2'),
    ("Successfully imported disk as 'unused0:ocfsdata:9101/vm-9101-disk-0.qcow2'", 'ocfsdata:9101/vm-9101-disk-0.qcow2'),
    ("unused1: successfully imported disk 'local-lvm:vm-9101-disk-1'", 'local-lvm:vm-9101-disk-1'),
    # the same checks hold for the newer form: this VM, this storage
    ("unused0: successfully imported disk 'ocfsdata:9100/vm-9100-disk-0.qcow2'", 'ocfsdata:vm-9101-disk-0'),
    ("unused0: successfully imported disk 'other:9101/vm-9101-disk-0.qcow2'", 'ocfsdata:vm-9101-disk-0'),
])
def test_importdisk_names_its_volume_in_either_form(out, vol):
    import pegaprox.api.templates_lib as tpl
    storage = vol.split(':', 1)[0] if 'local-lvm' in vol else 'ocfsdata'
    assert tpl._imported_volume(out, storage, 9101) == vol
