"""An incremental replication run writes only target volumes named after the replica.

Each target volume took the source volume's name with vm-<vmid>- swapped for the replica's
VMID. A volume without the guest's VMID in front (the disk of a clone, attached to the
guest by its owner) kept its name, and the run seeded the target volume of that name: on RBD
it removed the image with its snapshots and imported the source's data, on ZFS it received
with -F, into some other guest's disk on a cluster the guest's owner cannot reach. One name
on two source storages ended in one target volume, and the TPM state, which the relay does
not copy, went onto the replica as the source's volume id. Such a guest now takes the full
path, where Proxmox VE names the copies. A guest whose disks are all its own still goes
incremental, on RBD and on ZFS. MK Jan 2027
"""
import pytest

import pegaprox.api.vms as vms
import pegaprox.core.incremental_repl as incr
import pegaprox.globals as ppglobals

from test_xcincr_replica_tag import BASE, JOB, OURS, FakeMgr

REPLICA = 9100


@pytest.fixture
def run(db, monkeypatch):
    seen = {'status': [], 'rbd': [], 'zfs': []}
    monkeypatch.setattr(vms, '_wait_for_task', lambda *a, **k: (True, 'OK'))
    monkeypatch.setattr(vms, '_update_repl_status', lambda _db, job_id, status, error='':
                        seen['status'].append((status, error)))
    monkeypatch.setattr(vms, '_cleanup_snapshot', lambda *a, **k: None)
    monkeypatch.setattr(vms, '_xcincr_rbd_pool', lambda ssh, storage: storage)
    monkeypatch.setattr(vms, '_xcincr_zfs_pool', lambda ssh, storage: storage)

    def rbd(src_ssh, tgt_ssh, src_pool, src_image, tgt_pool, tgt_image, new_snap, base_snap=None, log=None):
        seen['rbd'].append(tgt_image)
        return {'ok': True, 'bytes': 1, 'mode': 'incremental' if base_snap else 'seed'}

    def zfs(src_ssh, tgt_ssh, src_ds, tgt_ds, new_snap, base_snap=None, log=None):
        seen['zfs'].append(tgt_ds.rsplit('/', 1)[-1])
        return {'ok': True, 'bytes': 1, 'mode': 'incremental' if base_snap else 'seed'}
    pruned = []
    monkeypatch.setattr(incr, 'rbd_replicate_disk', rbd)
    monkeypatch.setattr(incr, 'zfs_replicate_dataset', zfs)
    monkeypatch.setattr(incr, 'rbd_prune_snapshots', lambda ssh, pool, image, keep, prefix: pruned.append(image))
    monkeypatch.setattr(incr, 'zfs_prune_snapshots', lambda ssh, ds, keep, prefix: pruned.append(ds.rsplit('/', 1)[-1]))
    seen['pruned'] = pruned

    def go(src_cfg, kind='rbd'):
        t = kind if kind == 'rbd' else 'zfspool'
        src = FakeMgr('192.0.2.1', 's1', [100], {'fast': t, 'fast2': t}, {100: dict(src_cfg, name='web')})
        tgt = FakeMgr('192.0.2.2', 't1', [REPLICA], {'far': t}, {REPLICA: {'name': 'web', 'tags': OURS}})
        monkeypatch.setitem(ppglobals.cluster_managers, 'src', src)
        monkeypatch.setitem(ppglobals.cluster_managers, 'tgt', tgt)
        job = {'id': JOB, 'vmid': 100, 'vm_type': 'qemu', 'source_cluster': 'src',
               'target_cluster': 'tgt', 'target_storage': 'far', 'target_node': 't1',
               'target_vmid': REPLICA, 'last_snapshot': BASE, 'mode': 'incremental'}
        return vms._execute_replication_incremental(job), src, tgt
    return go, seen


@pytest.mark.parametrize('kind', ['rbd', 'zfs'])
@pytest.mark.parametrize('cfg', [
    # the disk of a clone, VMID 200, put on guest 100
    {'scsi0': 'fast:vm-100-disk-0,size=8G', 'scsi1': 'fast:vm-200-disk-0,size=8G'},
    # guest 1000 is not guest 100
    {'scsi0': 'fast:vm-100-disk-0,size=8G', 'virtio1': 'fast:vm-1000-disk-0,size=8G'},
    # a name that would reach past the pool or into a snapshot
    {'scsi0': 'fast:vm-100-disk-0/../vm-200-disk-0,size=8G'},
    {'scsi0': 'fast:vm-100-disk-0@base,size=8G'},
    # one name on two storages would be one target volume
    {'scsi0': 'fast:vm-100-disk-0,size=8G', 'scsi1': 'fast2:vm-100-disk-0,size=8G'},
    # the TPM state is not copied, and its name is another guest's on the target
    {'scsi0': 'fast:vm-100-disk-0,size=8G', 'tpmstate0': 'fast:vm-200-disk-0,size=4M,version=v2.0'},
])
def test_a_guest_with_a_volume_not_its_own_takes_the_full_path(run, cfg, kind):
    go, seen = run
    handled, src, tgt = go(cfg, kind)
    assert handled is False
    assert seen['rbd'] == [] and seen['zfs'] == [] and seen['pruned'] == []
    # nothing was started: no snapshot on the source, nothing on the target
    assert src.posts == [] and tgt.posts == [] and tgt.puts == []


@pytest.mark.parametrize('kind', ['rbd', 'zfs'])
def test_a_guest_whose_disks_are_its_own_still_goes_incremental(run, kind):
    go, seen = run
    handled, _src, _tgt = go({'scsi0': 'fast:vm-100-disk-0,size=8G', 'scsi1': 'fast:vm-100-disk-1,size=2G',
                              'tpmstate0': '/dev/tpmrm0'}, kind)
    assert handled is True
    shipped = seen['rbd'] if kind == 'rbd' else seen['zfs']
    assert sorted(shipped) == [f'vm-{REPLICA}-disk-0', f'vm-{REPLICA}-disk-1']
    # the prune of the target walks the same names
    assert {f'vm-{REPLICA}-disk-0', f'vm-{REPLICA}-disk-1'} <= set(seen['pruned'])
    assert not any(n.startswith('vm-200-') for n in seen['pruned'])
    assert seen['status'] == [('ok', '')]
