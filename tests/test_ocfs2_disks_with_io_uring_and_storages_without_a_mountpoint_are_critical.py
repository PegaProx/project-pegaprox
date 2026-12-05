"""Guest disks and PVE storages on an OCFS2 mount, judged from what the PVE API returns.

io_uring on OCFS2 over dm-multipath fails writes that grow a qcow2 with EIO, and Proxmox VE
picks io_uring for a dir storage whenever a disk has no aio of its own: either is critical.
A pending aio change counts only after a stop and start.

Several PVE storages can point into one OCFS2 mount (one at the mountpoint, one in a sub
directory with snapshots as volume chains). Each is checked: is_mountpoint must name the
OCFS2 mount, or Proxmox VE writes into the empty directory of an unmounted mountpoint;
its preallocation is told as information (a warning next to volume chains); shared,
content, nodes, and Proxmox VE 9 for volume chains. discard=on is fine on OCFS2.

MK Nov 2026
"""
import pytest

from pegaprox.core import ocfs2_eval as E
from _ocfs2_node import STORAGES

MP = '/mnt/pve/ocfsdata'
ON = E.storages_on_mounts(STORAGES, [MP])
V93 = {'node1': (9, 3, 1), 'node2': (9, 3, 1), 'node3': (9, 3, 1)}


def scan(config, kind='qemu', pending=None):
    # the items of one disk; the counted hints per storage have a test of their own
    return [i for i in E.disk_scan([{'node': 'node1', 'vmid': 101, 'type': kind, 'config': config,
                                     'pending': pending}], ON) if 'count' not in i]


def test_both_storages_on_the_mount_are_found_and_nothing_else():
    assert sorted(ON) == ['ocfschain', 'ocfsdata']
    assert ON['ocfschain']['mountpoint'] == MP and ON['ocfschain']['path'] == MP + '/chain'
    assert E.snapshot_mode(ON['ocfschain']['entry']) == 'volume-chain'
    assert E.snapshot_mode(ON['ocfsdata']['entry']) == 'internal'


@pytest.mark.parametrize('path', ['/mnt/pve/ocfsdata/../other', '/mnt/pve/ocfsdata2', 'mnt/pve/ocfsdata',
                                  '/mnt/pve', None])
def test_a_path_that_only_looks_like_it_is_not_on_the_mount(path):
    entry = {'storage': 'x', 'type': 'dir', 'path': path, 'content': 'images'}
    assert E.storages_on_mounts([entry], [MP]) == {}
    assert E.storages_on_mounts([dict(entry, path=MP + '/', type='nfs')], [MP]) == {}


def test_a_storage_in_a_mount_inside_another_belongs_to_the_inner_one():
    entry = {'storage': 'inner', 'type': 'dir', 'path': MP + '/nested/vm', 'content': 'images'}
    for order in ([MP, MP + '/nested'], [MP + '/nested', MP]):
        assert E.storages_on_mounts([entry], order)['inner']['mountpoint'] == MP + '/nested'


def test_a_path_that_walks_up_onto_the_mount_is_checked_and_flagged():
    entry = {'storage': 'sneaky', 'type': 'dir', 'path': '/mnt/pve/other/../ocfsdata/x', 'content': 'images',
             'is_mountpoint': MP, 'shared': 1, 'preallocation': 'off'}
    on = E.storages_on_mounts([entry], [MP])
    assert on['sneaky']['mountpoint'] == MP and on['sneaky']['unclear'] is True
    # its disks are scanned rather than left out
    guests = [{'node': 'node1', 'vmid': 7, 'type': 'qemu', 'config': {'scsi0': 'sneaky:7/vm-7-disk-0.qcow2'}}]
    assert E.disk_scan(guests, on)[0]['code'] == 'disk_io_uring'
    found = E.storage_items(on, V93)
    assert ('storage_path_unclear', 'warning') in {(i['code'], i['severity']) for i in found}
    assert ON['ocfsdata']['unclear'] is False


def test_a_disk_without_aio_is_critical_because_pve_then_picks_io_uring():
    item, = scan({'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,iothread=1,size=32G'})
    assert item['code'] == 'disk_io_uring' and item['severity'] == 'critical' and item['implicit'] is True
    assert item['vmid'] == 101 and item['disk'] == 'scsi0' and item['storage'] == 'ocfsdata'
    assert 'stop and start' in item['message']


def test_io_uring_set_by_hand_is_critical_and_native_or_threads_is_fine():
    item, = scan({'virtio1': 'ocfschain:101/vm-101-disk-1.qcow2,aio=io_uring,size=8G'})
    assert item['code'] == 'disk_io_uring' and item['implicit'] is False
    assert scan({'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,aio=native', 'sata1': 'ocfsdata:101/d1.raw,aio=threads'}) == []


def test_a_pending_fix_still_needs_a_stop_and_start():
    item, = scan({'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,size=32G'},
                 pending={'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,aio=native,size=32G'})
    assert item['severity'] == 'critical' and item['pending_fix'] is True and 'pending' in item['message']


def test_discard_on_is_fine_and_a_cdrom_or_another_storage_is_not_looked_at():
    items = scan({'scsi0': 'ocfschain:101/vm-101-disk-0.qcow2,aio=native,discard=on,iothread=1,size=10G',
                  'ide2': 'ocfsdata:101/vm-101-cloudinit.qcow2,media=cdrom',
                  'scsi1': 'local-lvm:vm-101-disk-1,size=4G',
                  'unused0': 'ocfsdata:101/vm-101-disk-9.qcow2',
                  'net0': 'virtio=BC:24:11:00:00:01,bridge=vmbr0', 'memory': 2048})
    assert items == []


def test_containers_and_drives_that_take_no_aio():
    item, = scan({'rootfs': 'ocfsdata:subvol-101-disk-0,size=8G'}, kind='lxc')
    assert item['code'] == 'container_on_ocfs2' and item['severity'] == 'warning'
    item, = scan({'efidisk0': 'ocfsdata:101/vm-101-disk-2.qcow2,efitype=4m,size=528K'})
    assert item['code'] == 'disk_no_aio_option' and item['severity'] == 'info'


def test_guests_that_are_no_dicts_or_have_no_config_are_skipped():
    assert E.disk_scan([None, {'vmid': 1}, {'vmid': 2, 'config': 'x'}], ON) == []


# --- the storages ------------------------------------------------------------------------------

def items(storages, versions=V93, **kw):
    kw.setdefault('domain_nodes', ['node1', 'node2', 'node3'])
    kw.setdefault('cluster_node_names', ['node1', 'node2', 'node3'])
    return E.storage_items(E.storages_on_mounts(storages, [MP]), versions, **kw)


def codes(found, severity=None):
    return {(i['code'], i.get('storage')) for i in found if severity is None or i['severity'] == severity}


def test_the_storages_as_the_wizard_creates_them_raise_only_information():
    found = items(STORAGES)
    assert codes(found) == {('snapshots_internal', 'ocfsdata'), ('snapshots_volume_chain', 'ocfschain'),
                            ('storages_share_mount', None), ('storage_preallocation_mode', 'ocfsdata'),
                            ('storage_preallocation_mode', 'ocfschain')}


def _with(sid, **change):
    out = []
    for e in STORAGES:
        e = dict(e)
        if e['storage'] == sid:
            for k, v in change.items():
                if v is None:
                    e.pop(k, None)
                else:
                    e[k] = v
        out.append(e)
    return out


@pytest.mark.parametrize('sid,change,code,severity', [
    ('ocfsdata', {'is_mountpoint': None}, 'storage_not_mountpoint', 'critical'),
    ('ocfsdata', {'is_mountpoint': 'no'}, 'storage_not_mountpoint', 'critical'),
    ('ocfschain', {'is_mountpoint': None}, 'storage_not_mountpoint', 'critical'),
    # some other mount being there says nothing about the OCFS2 one
    ('ocfschain', {'is_mountpoint': '/mnt/pve'}, 'storage_not_mountpoint', 'critical'),
    # waits for a mount that never comes: never active, but nothing is written either
    ('ocfschain', {'is_mountpoint': 'yes'}, 'storage_mountpoint_wrong_path', 'warning'),
    ('ocfschain', {'is_mountpoint': '/mnt/pve/ocfsdata/chain'}, 'storage_mountpoint_wrong_path', 'warning'),
    # a choice of the datastore; drift from it is the data path part's to tell. Metadata (PVE's
    # own default when the key is left out), falloc and full give each image its full length:
    # a note. Thin images grow, which the current kernels can lose writes of
    ('ocfsdata', {'preallocation': None}, 'storage_preallocation_mode', 'info'),
    ('ocfsdata', {'preallocation': 'metadata'}, 'storage_preallocation_mode', 'info'),
    ('ocfsdata', {'preallocation': 'falloc'}, 'storage_preallocation_mode', 'info'),
    ('ocfsdata', {'preallocation': 'full'}, 'storage_preallocation_mode', 'info'),
    ('ocfsdata', {'preallocation': 'off'}, 'preallocation_exposes_writes', 'critical'),
    ('ocfschain', {'preallocation': 'falloc'}, 'storage_falloc_chain', 'warning'),
    ('ocfschain', {'preallocation': 'full'}, 'storage_falloc_chain', 'warning'),
    ('ocfsdata', {'shared': None}, 'storage_not_shared', 'warning'),
    ('ocfsdata', {'content': 'images,rootdir,backup'}, 'storage_content_unsupported', 'warning'),
    ('ocfsdata', {'nodes': 'node1,node2,node3,node4'}, 'storage_nodes_outside_domain', 'warning'),
    ('ocfsdata', {'disable': 1}, 'storage_disabled', 'info'),
])
def test_each_setting_of_a_storage_on_the_mount(sid, change, code, severity):
    found = items(_with(sid, **change))
    assert (code, sid) in codes(found, severity)


def test_a_storage_offered_on_every_node_of_a_bigger_cluster():
    found = items(STORAGES, cluster_node_names=['node1', 'node2', 'node3', 'node4'])
    item = next(i for i in found if i['code'] == 'storage_nodes_outside_domain')
    assert item['storage'] == 'ocfschain' and item['nodes'] == ['node4']


def test_volume_chains_need_proxmox_ve_9_on_every_node():
    old = dict(V93, node2=(8, 4, 1))
    pre = items(STORAGES, versions=old, preflight=True)
    assert ('volume_chain_needs_pve9', 'ocfschain') in codes(pre, 'refusal')
    run = items(STORAGES, versions=old)
    assert ('volume_chain_needs_pve9', 'ocfschain') in codes(run, 'warning')
    # a version that cannot be read is no 9 before the storage exists, and no alarm after
    unknown = dict(V93, node3=None)
    assert ('volume_chain_needs_pve9', 'ocfschain') in codes(items(STORAGES, versions=unknown, preflight=True), 'refusal')
    assert ('volume_chain_needs_pve9', 'ocfschain') not in codes(items(STORAGES, versions=unknown))
    # internal snapshots have no such need
    assert ('volume_chain_needs_pve9', 'ocfsdata') not in codes(pre)


def test_the_snapshot_modes_say_what_they_cost():
    found = {i['code']: i for i in items(STORAGES)}
    assert '2.0 s' in found['snapshots_internal']['message'] and found['snapshots_internal']['mode'] == 'internal'
    assert 'technology preview' in found['snapshots_volume_chain']['message']
