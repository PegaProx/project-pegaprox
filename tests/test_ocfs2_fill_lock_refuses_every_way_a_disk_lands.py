"""Every way PegaProx puts a disk on an OCFS2 datastore stops at its fill limit (core/ocfs2_fill.py
and its callers): a new VM, an added disk, a disk a config change makes, a clone (onto a
storage or each disk onto its own), a migration with targetstorage, a disk move, a snapshot,
a restore (with a storage, and without one while a datastore is at its limit), an import from
another hypervisor, a guest arriving from another site, a container, a template deploy and a
guest copied over from another cluster of this PegaProx. Each answers OCFS2_FILL_LOCKED and
sends nothing to Proxmox VE. Below the limit, and on any other storage, all of it goes as
before; what frees space or adds none (a linked clone, a move away, a migration without
targetstorage) is never held.

MK Dec 2026
"""
from unittest.mock import MagicMock

import pytest

from _ocfs2_pve import CID, seed_domain
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_fill as FI
from pegaprox.core.manager import PegaProxManager
from test_ocfs2_fill_lock_reads_live_and_refuses_when_it_cannot_tell import FillApi

GIB = 1024 ** 3
DISK = 'ocfsdata:{v}/vm-{v}-disk-0.qcow2,iothread=1,aio=native,size=32G'


class _Manager(PegaProxManager):
    host, api_port, is_connected = '192.0.2.200', 8006, True


@pytest.fixture
def rig(db, monkeypatch):
    from pegaprox.background import ocfs2_aio as A
    for name, empty in (('_follow', []), ('_dirty', {})):
        monkeypatch.setattr(A, name, type(empty)())
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_discovered', {})
    monkeypatch.setattr(FI, '_rows', {})
    seed_domain()
    api = FillApi(used=78 * GIB)
    m = _Manager.__new__(_Manager)
    m.id, m.api_timeout = CID, 5
    m.logger, m.config = MagicMock(), MagicMock()
    m._no_agent_vms = set()
    m._api_get, m._api_put, m._api_post = api.get, api.put, api.post
    m._with_conntrack_state = lambda a, b: False
    api.m = m
    return api


def _open(rig):
    rig.used = 10 * GIB
    FI._rows.clear()


def _locked(res):
    return res['success'] is False and res.get('code') == 'OCFS2_FILL_LOCKED'


VM = {'vmid': 150, 'name': 'a', 'cores': 1, 'sockets': 1, 'memory': 512, 'disk_size': '16', 'bios': 'seabios'}


def test_a_new_vm_on_a_locked_datastore_is_refused(rig):
    assert _locked(rig.m.create_vm('node1', dict(VM, storage='ocfsdata')))
    assert rig.posts == []
    assert rig.m.create_vm('node1', dict(VM, storage='local-lvm'))['success'] is True
    _open(rig)
    assert rig.m.create_vm('node1', dict(VM, vmid=151, storage='ocfsdata'))['success'] is True


def test_an_added_disk_and_a_new_disk_in_a_config_change_are_refused(rig):
    rig.add(152, config={'scsi0': DISK.format(v=152)})
    assert _locked(rig.m.add_disk('node1', 152, 'qemu', {'disk_id': 'scsi1', 'storage': 'ocfsdata', 'size': 8}))
    assert _locked(rig.m.update_vm_config('node1', 152, 'qemu', {'scsi1': 'ocfsdata:8'}))
    assert rig.puts == []
    # a change that makes no volume, and a new disk elsewhere, are not held
    assert rig.m.update_vm_config('node1', 152, 'qemu', {'memory': 1024})['success'] is True
    assert rig.m.add_disk('node1', 152, 'qemu', {'disk_id': 'scsi2', 'storage': 'local-lvm', 'size': 8})['success']


def test_every_clone_onto_a_locked_datastore_is_refused(rig):
    rig.add(160, config={'scsi0': DISK.format(v=160)})
    assert _locked(rig.m.clone_vm('node1', 160, 'qemu', 161, target_storage='ocfsdata'))
    # each disk onto its own storage: the disk on the locked datastore is copied there
    assert _locked(rig.m.clone_vm('node1', 160, 'qemu', 162))
    # a linked clone adds its overlay there all the same
    assert _locked(rig.m.clone_vm('node1', 160, 'qemu', 163, full=False))
    assert rig.posts == []
    assert rig.m.clone_vm('node1', 160, 'qemu', 164, target_storage='local-lvm')['success'] is True


def test_a_linked_clone_counts_no_copy_below_the_limit(rig):
    rig.used = 50 * GIB       # a full copy of 32 GiB would cross the limit, a linked clone copies nothing
    rig.add(167, config={'scsi0': DISK.format(v=167)})
    assert _locked(rig.m.clone_vm('node1', 167, 'qemu', 168))
    assert rig.m.clone_vm('node1', 167, 'qemu', 169, full=False)['success'] is True


def test_a_clone_that_would_cross_the_limit_is_refused_by_its_size(rig):
    rig.used = 50 * GIB       # 62 % with the windows; 32 GiB more would be 94 %
    rig.add(165, config={'scsi0': DISK.format(v=165)})
    res = rig.m.clone_vm('node1', 165, 'qemu', 166, target_storage='ocfsdata')
    assert _locked(res) and 'after copying 32.0 GiB' in res['error']


def test_a_disk_move_onto_it_is_refused_a_move_away_is_not(rig):
    rig.add(170, config={'scsi0': 'local-lvm:vm-170-disk-0,size=8G', 'scsi1': DISK.format(v=170)})
    assert _locked(rig.m.move_disk('node1', 170, 'qemu', 'scsi0', 'ocfsdata'))
    assert rig.m.move_disk('node1', 170, 'qemu', 'scsi1', 'local-lvm')['success'] is True


def test_a_migration_with_targetstorage_onto_it_is_refused_one_without_is_not(rig):
    rig.add(180, config={'scsi0': 'local-lvm:vm-180-disk-0,size=8G'})
    res = rig.m.migrate_vm_manual('node1', 180, 'qemu', 'node2', online=False, options={'targetstorage': 'ocfsdata'})
    assert _locked(res)
    assert rig.m.migrate_vm_manual('node1', 180, 'qemu', 'node2', online=False)['success'] is True


def test_a_container_migration_with_target_storage_onto_it_is_refused(rig):
    """MK Dec 2026 - the fill check of a migration ran for a VM only: a container's root disk
    and mount points went onto a datastore at its limit with target-storage."""
    from _ocfs2_guests import _resp
    real = rig.m._api_get
    ct = {'hostname': 'ct', 'rootfs': 'local-lvm:vm-300-disk-0,size=8G',
          'mp0': 'local-lvm:vm-300-disk-1,mp=/srv,size=4G'}

    def get(url, timeout=None, **kw):
        if url.split('?')[0].endswith('/nodes/node1/lxc/300/config'):
            return _resp(200, dict(ct))
        return real(url, timeout=timeout, **kw)
    rig.m._api_get = get
    res = rig.m.migrate_vm_manual('node1', 300, 'lxc', 'node2', online=False, options={'targetstorage': 'ocfsdata'})
    assert _locked(res), res
    assert rig.posts == []
    # without target-storage nothing lands there, and below the limit it goes
    assert rig.m.migrate_vm_manual('node1', 300, 'lxc', 'node2', online=False)['success'] is True
    _open(rig)
    assert rig.m.migrate_vm_manual('node1', 300, 'lxc', 'node2', online=False,
                                   options={'targetstorage': 'ocfsdata'})['success'] is True


def test_a_snapshot_of_a_guest_with_a_volume_on_it_is_refused(rig):
    rig.add(190, config={'scsi0': DISK.format(v=190)})
    rig.add(191, config={'scsi0': 'local-lvm:vm-191-disk-0,size=8G'})
    assert _locked(rig.m.create_snapshot('node1', 190, 'qemu', 'before'))
    assert rig.m.create_snapshot('node1', 191, 'qemu', 'before')['success'] is True


def test_the_ram_of_a_snapshot_counts_where_it_goes(rig):
    rig.add(192, config={'scsi0': 'local-lvm:vm-192-disk-0,size=8G', 'vmstatestorage': 'ocfsdata'})
    assert rig.m.create_snapshot('node1', 192, 'qemu', 'before')['success'] is True
    assert _locked(rig.m.create_snapshot('node1', 192, 'qemu', 'withram', vmstate=True))


def test_a_snapshot_reads_no_config_while_every_datastore_has_room(rig):
    _open(rig)
    rig.add(193, config={'scsi0': DISK.format(v=193)})
    for k in range(20):
        assert rig.m.create_snapshot('node1', 193, 'qemu', f's{k}')['success'] is True
    assert not [p for p in rig.gets if p.endswith('/qemu/193/config')]
    assert rig.gets.count('/cluster/resources?type=storage') == 1


def test_a_restore_onto_it_and_one_without_a_storage_are_refused(rig):
    from pegaprox.core import batch_restore
    got = batch_restore.start_restore(rig.m, 'pbs:backup/vm/100/2026-11-30T10:00:00Z', 'node1', 200, 'ocfsdata', False)
    assert got['status'] == 409 and got['code'] == 'OCFS2_FILL_LOCKED'
    got = batch_restore.start_restore(rig.m, 'pbs:backup/vm/100/2026-11-30T10:00:00Z', 'node1', 200, '', False)
    assert got['status'] == 409 and 'Name the target storage' in got['error']
    assert rig.posts == []
    assert batch_restore.start_restore(rig.m, 'pbs:backup/vm/100/x', 'node1', 201, 'local-lvm', False).get('upid')


def test_an_import_and_a_guest_from_another_site_check_the_target_storage(rig):
    assert FI.refusal(rig.m, CID, ['ocfsdata'], 'import', {'ocfsdata': 16 * GIB})
    assert FI.refusal(rig.m, CID, ['local-lvm'], 'migration') is None


def test_a_container_with_its_root_disk_or_a_mount_point_on_it_is_refused(rig):
    ct = {'vmid': 300, 'template': 'local:vztmpl/debian-12.tar.zst', 'password': 'Secret-123-x', 'disk_size': '8'}
    assert _locked(rig.m.create_container('node1', dict(ct, storage='ocfsdata')))
    assert _locked(rig.m.create_container('node1', dict(ct, storage='local-lvm', additional_disks=[
        {'storage': 'ocfsdata', 'size': '4', 'path': '/srv'}])))
    assert rig.posts == []
    assert rig.m.create_container('node1', dict(ct, storage='local-lvm'))['success'] is True


def test_a_guest_copied_onto_another_cluster_counts_each_disk_where_the_map_sends_it(rig, monkeypatch):
    from pegaprox.globals import cluster_managers
    # the target's manager reads the levels; the source here is the same made-up API
    monkeypatch.setitem(cluster_managers, CID, rig.m)
    rig.add(310, config={'scsi0': 'local-lvm:vm-310-disk-0,size=8G', 'scsi1': 'local-lvm:vm-310-disk-1,size=4G'})
    assert 'counting the local alloc windows' in FI.remote_refusal(rig.m, 'node1', 310, 'qemu', CID, 'ocfsdata')
    assert 'counting the local alloc windows' in FI.remote_refusal(rig.m, 'node1', 310, 'qemu', CID,
                                                                   'local-lvm:ocfsdata')
    assert FI.remote_refusal(rig.m, 'node1', 310, 'qemu', CID, 'local-lvm') is None
    assert FI.remote_refusal(rig.m, 'node1', 310, 'qemu', CID, '1') is None
    _open(rig)
    rig.used = 60 * GIB       # 72 % with the windows: 12 GiB more crosses 80 % but not the limit of 90
    assert FI.remote_refusal(rig.m, 'node1', 310, 'qemu', CID, 'ocfsdata') is None
    rig.used = 70 * GIB
    FI._rows.clear()
    assert 'after copying 12.0 GiB' in FI.remote_refusal(rig.m, 'node1', 310, 'qemu', CID, 'ocfsdata')
    # a guest whose config cannot be read is not copied onto OCFS2 blind
    assert 'could not be read' in FI.remote_refusal(rig.m, 'node1', 399, 'qemu', CID, 'ocfsdata')


def test_the_hooks_sit_where_the_disks_land():
    import inspect
    import pegaprox.api.vmware as esxi_api
    from pegaprox.api import storage, templates_lib, vms, xhm
    from pegaprox.core import federation_migrate as fmig
    from pegaprox.background import cross_cluster_lb, site_recovery
    checks = {
        vms.restore_vm_backup: 'ocfs2_fill.restore_refusal(',
        storage.execute_storage_migration: 'ocfs2_fill.drives_refusal(',
        storage.run_auto_storage_balance: 'ocfs2_fill.balance_allows(',
        esxi_api._v2p_plan: 'ocfs2_fill.refusal(',
        xhm.xhm_start: 'ocfs2_fill.refusal(',
        fmig.mint_target: 'ocfs2_fill.refusal(',
        templates_lib.deploy: 'ocfs2_fill.refusal(',
        vms.cross_cluster_migrate_api: 'ocfs2_fill.remote_refusal(',
        vms._execute_replication: 'ocfs2_fill.remote_refusal(',
        cross_cluster_lb.run_cross_cluster_balance_check: 'ocfs2_fill.remote_refusal(',
        site_recovery._migrate_vm_cross_cluster: 'ocfs2_fill.remote_refusal(',
    }
    for fn, call in checks.items():
        assert call in inspect.getsource(inspect.unwrap(fn)), fn.__name__
