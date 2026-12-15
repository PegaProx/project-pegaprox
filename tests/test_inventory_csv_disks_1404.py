"""Every volume of a guest in the inventory export: GET /api/inventory/guests?disks=1.

/cluster/resources says of a guest only what it uses on all. The volumes are in the
config of each guest, which Proxmox hands out one guest at a time, so they are what
the guest search index read from the configs anyway (background/guest_index.py), and
an export that asks for disks first reads the configs of its own guests that the index
holds none of, then those it read more than five minutes ago, within a budget per call.

  * the parser: a VM's drives with its EFI and TPM volumes and the ones it no longer
    uses, a container's root filesystem and mount points; no CD-ROM image, no device or
    directory handed through
  * the route: without the flag nothing changes and nothing is read per guest; with it
    every Proxmox guest carries its volumes or says that its config was not read, a
    guest of another kind of cluster says so, and only the guests of the export are read
  * the caller: a pool-confined account gets the volumes of its own guests only, and a
    standby serves them too

The clusters are faked at the API paths they are asked.
MK Dec 2026
"""
import inspect
import json
import os
import time
import types

import pytest

from pegaprox.background import guest_index

from test_overviews_storage_inventory import (  # noqa: F401
    C1_GUESTS, C1_STORAGE, C2_GUESTS, GUESTS, XEN_VMS, _Pve, _Xen, _admin, _inventory, _states,
    estate)
from test_ha_api import ha_env, _standby_of_active  # noqa: F401

GiB, MiB = 1024 ** 3, 1024 ** 2

WEB = {
    'name': 'web01',
    'scsi0': 'local-lvm:vm-101-disk-0,size=32G,iothread=1',
    'virtio0': 'rbd:pool1/vm-101-disk-1,size=100G,cache=writeback',
    'efidisk0': 'local-lvm:vm-101-disk-2,size=4M,efitype=4m,pre-enrolled-keys=1',
    'tpmstate0': 'local-lvm:vm-101-tpmstate-v0,size=4M,version=v3.0',
    'unused0': 'local-lvm:vm-101-disk-3',
    'ide2': 'local:iso/debian-12.1.0-amd64-netinst.iso,media=cdrom',
    'ide1': 'none,media=cdrom',
    'sata0': '/dev/disk/by-id/ata-WDC_WD40EFRX-68N32N0_WD-WCC4E1234567,serial=WD-WCC4E1234567',
    'scsihw': 'virtio-scsi-single',
    'net0': 'virtio=BC:24:11:2E:5A:61,bridge=vmbr0,firewall=1',
}
DB = {
    'hostname': 'db01',
    'rootfs': 'local-lvm:subvol-102-disk-0,size=8G',
    'mp0': 'local-lvm:subvol-102-disk-1,size=16G,mp=/data',
    'mp1': '/srv/bind,mp=/mnt',
    'mp2': '/dev/sdb,mp=/dev/sdb',
    'mp3': 'file-nfs:102/vm-102-disk-2,mp=/media',
    'unused0': 'local-lvm:vm-102-disk-3',
}
CONFIGS = {
    ('pve1', 'qemu', 101): WEB,
    ('pve2', 'lxc', 102): DB,
    ('pve2', 'qemu', 103): {'name': 'lab', 'virtio0': 'local-lvm:vm-103-disk-0,size=10G'},
    ('pve1', 'qemu', 900): {'name': 'tpl', 'scsi0': 'local-lvm:base-900-disk-0,size=20G',
                            'ide2': 'local:iso/virtio-win.iso,media=cdrom'},
}


def _serve(pve, node, vm_type, vmid, cfg):
    pve.paths[f'/nodes/{node}/{vm_type}/{vmid}/config'] = (200, dict(cfg))


def _serve_all(estate):
    """Every Proxmox guest of the estate answers with its config."""
    for (node, vm_type, vmid), cfg in CONFIGS.items():
        _serve(estate.c1, node, vm_type, vmid, cfg)
    _serve(estate.c2, 'b1', 'qemu', 201, {'name': 'erp', 'scsi0': 'local-zfs:vm-201-disk-0,size=100G'})


def _reads(pve):
    return [p for p in pve.calls if p.endswith('/config')]


def _guest(body, cluster_id, vmid):
    return next(g for g in body['guests'] if (g['cluster_id'], g['vmid']) == (cluster_id, vmid))


def _with_disks(body, cluster_id, vmid):
    """The row of one guest of an export with ?disks=1."""
    g = _guest(body, cluster_id, vmid)
    assert 'disks_state' in g, 'the export does not carry the volumes of a guest yet'
    return g


def _pending(body):
    assert 'disks_pending' in body, 'the export does not count the guests without volumes yet'
    return body['disks_pending']


def _volumes(disks):
    return [(d['slot'], d['storage'], d['volume'], d['size_bytes']) for d in disks]


def _parse():
    parse = getattr(guest_index, 'parse_volumes', None)
    assert parse, 'the index does not read the volumes of a config yet'
    return parse


# --- the parser -----------------------------------------------------------------------------

def test_a_vm_lists_its_drives_with_the_volumes_beside_them():
    assert _volumes(_parse()('qemu', WEB)) == [
        ('efidisk0', 'local-lvm', 'vm-101-disk-2', 4 * MiB),
        ('scsi0', 'local-lvm', 'vm-101-disk-0', 32 * GiB),
        ('tpmstate0', 'local-lvm', 'vm-101-tpmstate-v0', 4 * MiB),
        ('virtio0', 'rbd', 'pool1/vm-101-disk-1', 100 * GiB),
        # what the guest no longer uses comes after its drives
        ('unused0', 'local-lvm', 'vm-101-disk-3', None),
    ]


def test_a_container_lists_its_root_filesystem_and_its_mount_points():
    # the root filesystem first, as Proxmox VE shows it: 'mp' sorts before 'rootfs'
    assert _volumes(_parse()('lxc', DB)) == [
        ('rootfs', 'local-lvm', 'subvol-102-disk-0', 8 * GiB),
        ('mp0', 'local-lvm', 'subvol-102-disk-1', 16 * GiB),
        ('mp3', 'file-nfs', '102/vm-102-disk-2', None),
        ('unused0', 'local-lvm', 'vm-102-disk-3', None),
    ]


def test_a_storage_id_is_read_the_way_proxmox_accepts_one_and_a_path_is_none():
    cfg = {
        'scsi0': 'nfs_backup.1-a:101/vm-101-disk-4,size=500G',
        # a device handed through, with a colon in its path
        'virtio0': '/dev/disk/by-id/usb-SanDisk_Ultra_1234567890-0:0',
        # no storage of Proxmox starts with a digit, nor is one a single letter
        'scsi1': '1abc:vm-101-disk-0',
        'scsi2': 'a:vm-101-disk-0',
        # no volume behind the storage
        'scsi3': 'local-lvm:',
    }
    assert _volumes(_parse()('qemu', cfg)) == [('scsi0', 'nfs_backup.1-a', '101/vm-101-disk-4', 500 * GiB)]
    # a directory handed to a container, with a colon in its path
    assert _parse()('lxc', {'mp9': '/srv/a:b,mp=/mnt'}) == []


@pytest.mark.parametrize('line, volume, size', [
    # Proxmox VE takes the volume as the part without '=', wherever it stands in the line
    ('cache=none,local-lvm:vm-101-disk-0,size=32G', 'vm-101-disk-0', 32 * GiB),
    ('iothread=1,local-lvm:vm-101-disk-0', 'vm-101-disk-0', None),
    # file= and volume= are the volume by its name
    ('file=local-lvm:vm-101-disk-0,size=32G', 'vm-101-disk-0', 32 * GiB),
    ('volume=local-lvm:vm-101-disk-0', 'vm-101-disk-0', None),
    # import-from= is what a new disk is copied from, not the disk
    ('local-lvm:0,import-from=local-lvm:vm-100-disk-0', '0', None),
    ('file=local-lvm:0,import-from=nfs:200/vm-200-disk-0.qcow2', '0', None),
    # a part without '=' is the volume, also next to file=
    ('local-lvm:vm-100-disk-1,volume=local-lvm:vm-200-disk-0', 'vm-100-disk-1', None),
])
def test_the_volume_of_a_line_is_found_wherever_the_line_names_it(line, volume, size):
    assert _parse()('qemu', {'scsi1': line}) == [
        {'slot': 'scsi1', 'storage': 'local-lvm', 'volume': volume, 'size_bytes': size}]


@pytest.mark.parametrize('line, volume', [
    ('mp=/mnt/x,local-zfs:subvol-200-disk-0', 'subvol-200-disk-0'),
    ('volume=local-zfs:subvol-200-disk-0,mp=/mnt/x', 'subvol-200-disk-0'),
    ('mp=/mnt/x,size=8G', None),
])
def test_a_container_names_its_volume_the_same_way(line, volume):
    kept = _parse()('lxc', {'mp0': line})
    assert [d['volume'] for d in kept] == ([volume] if volume else [])


@pytest.mark.parametrize('line', ['none,media=cdrom', 'file=none,media=cdrom', 'media=cdrom,local:iso/x.iso'])
def test_a_cdrom_is_left_out_however_its_line_names_it(line):
    assert _parse()('qemu', {'ide2': line}) == []


def _partial(vm_type, cfg):
    """Whether the index takes the list of a config for one that says less than it."""
    entry = guest_index.parse_config(vm_type, cfg)
    assert 'disks_partial' in entry, 'the index does not say when a list is partial yet'
    return entry['disks_partial']


def test_what_a_config_may_hold_of_odd_values_is_no_volume_name_and_raises_nothing():
    """A cluster that answers with anything but a config: nothing of it raises, no name
    of it grows the index or reaches a spreadsheet, a sound line next to it stays, and
    the list says that it is partial."""

    class Text:
        def __str__(self):
            return 'local-lvm:vm-101-disk-7'
    crafted = {
        'scsi0': 12345,
        'scsi1': 'local-lvm:' + 'x' * 300,
        'scsi2': 'local-lvm:vm-101-disk-0;=CMD|x',
        'scsi3': 'local-lvm:vm-101-disk-"0',
        'scsi4': 'local-lvm:vm 101-disk-0',
        'scsi5': 'local-lvm:' + 'x' * 5000 + ',size=' + '9' * 5000,
        'scsi' + '9' * 5000: 'local-lvm:vm-101-disk-9',
        'scsi6': 'local-lvm:vm-101-disk-6,size=' + '9' * 5000,
        # no text either, whatever it prints as
        'scsi7': Text(),
    }
    # a volume whose name the export does not take counts, without the name
    assert _volumes(_parse()('qemu', crafted)) == [
        ('scsi1', 'local-lvm', None, None), ('scsi3', 'local-lvm', None, None),
        ('scsi4', 'local-lvm', None, None), ('scsi5', 'local-lvm', None, None),
        ('scsi6', 'local-lvm', 'vm-101-disk-6', None)]
    assert _partial('qemu', crafted)
    # a line that is no text says nothing, and the list is partial for it
    assert _partial('qemu', {'scsi0': 12345}) and _parse()('qemu', {'scsi0': 12345}) == []
    assert _parse()('qemu', {'rootfs': 'local-lvm:subvol-102-disk-0,size=8G'}) == []


def test_a_volume_of_an_unusual_name_is_counted_and_the_guest_is_partly_read():
    """Proxmox VE takes names a directory storage holds with a '+' or a space, and an
    ESXi import storage names a disk by its datastore path. The volume is listed with
    its slot, storage and size; only its name stays back, and the list says so."""
    cfg = {'scsi0': 'local:100/vm-100-disk-0+x.qcow2,size=1G',
           'scsi1': 'esxi:ha-datacenter/datastore1 (1)/vm/vm.vmdk,size=40G',
           'scsi2': 'local-lvm:vm-100-disk-2,size=8G'}
    assert _volumes(_parse()('qemu', cfg)) == [('scsi0', 'local', None, GiB), ('scsi1', 'esxi', None, 40 * GiB),
                                               ('scsi2', 'local-lvm', 'vm-100-disk-2', 8 * GiB)]
    assert _partial('qemu', cfg)
    # every name taken: the list is whole
    assert not _partial('qemu', WEB) and not _partial('lxc', DB) and not _partial('qemu', {})


def test_an_export_says_partial_for_a_guest_whose_list_holds_a_volume_without_its_name(estate):
    _serve_all(estate)
    _serve(estate.c1, 'pve1', 'qemu', 101, dict(WEB, scsi1='local:101/vm-101-disk-5+old.qcow2,size=2G'))
    code, body = _inventory(_admin(estate), '?disks=1')
    assert code == 200, body
    web = _with_disks(body, 'c1', 101)
    assert web['disks_state'] == 'partial'
    assert ('scsi1', 'local', None, 2 * GiB) in _volumes(web['disks']) and len(web['disks']) == 6
    # a partial list is a list: the guest is not one without, and the others are whole
    assert _pending(body) == 0 and _with_disks(body, 'c1', 103)['disks_state'] == 'ok'


@pytest.mark.parametrize('text, expected', [
    ('32G', 32 * GiB), ('1.5T', int(1.5 * 1024 ** 4)), ('500M', 500 * MiB), ('4MiB', 4 * MiB),
    ('512KiB', 512 * 1024), ('1073741824', 1073741824), (' 16G ', 16 * GiB), ('0.5G', 512 * MiB),
])
def test_a_size_is_read_the_way_proxmox_writes_it(text, expected):
    size = getattr(guest_index, 'size_bytes', None)
    assert size, 'the index reads no size yet'
    assert size(text) == expected


@pytest.mark.parametrize('text', ['', None, 'abc', '32 GG', '-8G', '8G,cache=none',
                                  # what Proxmox takes neither: another case, a B alone, P or E
                                  '32g', '512KB', '1.5TB', '16P', '8E', '1' * 21])
def test_what_names_no_size_is_no_size(text):
    size = getattr(guest_index, 'size_bytes', None)
    assert size, 'the index reads no size yet'
    assert size(text) is None


@pytest.mark.parametrize('vm_type, cfg', [('qemu', {}), ('lxc', None), ('xcpng', WEB), (None, WEB)])
def test_a_config_that_names_no_volume_keeps_an_empty_list(vm_type, cfg):
    assert _parse()(vm_type, cfg) == []


def test_a_value_the_config_quotes_is_read_like_any_other():
    quoted = dict(WEB, scsi0='"local-lvm:vm-101-disk-0,size=32G"')
    assert [d['volume'] for d in _parse()('qemu', quoted) if d['slot'] == 'scsi0'] == ['vm-101-disk-0']


def test_no_more_volumes_are_kept_than_the_index_holds_for_one_guest():
    many = {f'unused{n}': f'local-lvm:vm-101-disk-{n},size=1M' for n in range(guest_index.VOLUMES_MAX + 100)}
    kept = _parse()('qemu', many)
    assert len(kept) == guest_index.VOLUMES_MAX
    # a list cut there says that it is partial; one just below the bound is whole
    assert _partial('qemu', many)
    assert not _partial('qemu', {k: many[k] for k in list(many)[:guest_index.VOLUMES_MAX]})
    # a drive is kept before the volumes the guest no longer uses
    with_drive = _parse()('qemu', dict(many, virtio0='local-lvm:vm-101-disk-0,size=8G'))
    assert len(with_drive) == guest_index.VOLUMES_MAX and 'virtio0' in [d['slot'] for d in with_drive]


def test_every_volume_a_config_can_name_is_kept():
    """Proxmox VE takes 4 IDE, 6 SATA, 31 SCSI and 16 VirtIO drives of a VM, plus
    efidisk0 and tpmstate0, and up to 256 volumes it no longer uses; of a container its
    root filesystem, 256 mount points and 256 unused volumes, 513 in all. A list cut
    before that leaves volumes of a full guest out of the export without a word."""
    full = {f'{bus}{n}': f'local-lvm:vm-101-disk-{bus}{n},size=1G'
            for bus, count in (('ide', 4), ('sata', 6), ('scsi', 31), ('virtio', 16)) for n in range(count)}
    full.update(efidisk0='local-lvm:vm-101-disk-efi,size=4M', tpmstate0='local-lvm:vm-101-disk-tpm,size=4M')
    full.update({f'unused{n}': f'local-lvm:vm-101-disk-u{n}' for n in range(256)})
    kept = _parse()('qemu', full)
    assert len(kept) == len(full) == 315, 'a full VM has volumes left out of its list'
    assert {d['slot'] for d in kept} == set(full)
    ct = {'rootfs': 'local-lvm:subvol-101-rootfs,size=8G'}
    ct.update({f'mp{n}': f'local-lvm:subvol-101-disk-{n},size=1G' for n in range(256)})
    ct.update({f'unused{n}': f'local-lvm:subvol-101-disk-u{n}' for n in range(256)})
    kept = _parse()('lxc', ct)
    assert len(kept) == len(ct) == 513, 'a container with every mount point has volumes left out of its list'
    assert {d['slot'] for d in kept} == set(ct)


# --- the index ------------------------------------------------------------------------------

def test_the_index_takes_the_volumes_of_a_config_it_reads_anyway():
    wanted = _parse()('qemu', WEB)
    guest_index.ingest('c1', 'qemu', 101, WEB)
    entry = guest_index.snapshot('c1')[('qemu', 101)]
    assert entry['disks'] == wanted and entry['notes'] == ''
    # a failed read keeps what the entry had, and says so with no volumes for a new one
    guest_index._mark_tried('c1', ('qemu', 101))
    assert guest_index.snapshot('c1')[('qemu', 101)]['disks'] == entry['disks']
    guest_index._mark_tried('c1', ('lxc', 900))
    assert guest_index.snapshot('c1')[('lxc', 900)]['disks'] is None


def test_a_guest_needing_disks_is_one_the_index_holds_no_volumes_of():
    guest_index.ingest('c1', 'qemu', 101, WEB)
    guest_index._mark_tried('c1', ('qemu', 103))
    # read from the guest that had the id before
    guest_index.ingest('c1', 'qemu', 900, dict(WEB, name='old900'))
    due = getattr(guest_index, 'due_disks', None)
    assert due, 'the index names no guests whose volumes it lacks'
    rows = [{'vmid': 101, 'type': 'qemu', 'node': 'pve1', 'name': 'web01', 'status': 'running'},
            {'vmid': 102, 'type': 'lxc', 'node': 'pve2', 'name': 'db01', 'status': 'running'},
            {'vmid': 103, 'type': 'qemu', 'node': 'pve2', 'name': 'lab', 'status': 'stopped'},
            {'vmid': 900, 'type': 'qemu', 'node': 'pve1', 'name': 'tpl', 'status': 'stopped'},
            # a guest of a node that is down, and a row without a guest id
            {'vmid': 104, 'type': 'qemu', 'node': 'pve9', 'name': 'gone', 'status': 'unknown'},
            {'vmid': 'abc', 'type': 'qemu', 'node': 'pve1', 'name': 'odd', 'status': 'running'}]
    # 103 was asked about a moment ago and not answered: it waits
    assert due('c1', rows) == [(('lxc', 102), 'pve2', None), (('qemu', 900), 'pve1', 'tpl')]
    _age('c1', {('qemu', 103): _stale()})
    assert due('c1', rows) == [(('lxc', 102), 'pve2', None), (('qemu', 103), 'pve2', None),
                               (('qemu', 900), 'pve1', 'tpl')]


def test_a_guest_that_was_renamed_is_read_at_once_until_a_read_aimed_at_it_fails():
    """The index holds the guest that had the id before, read a moment ago. The listed guest
    is due at once, with the name the list shows for it; when that read fails, the guest
    waits like any other that was asked about a moment ago."""
    guest_index.ingest('c1', 'qemu', 101, dict(WEB, name='old01', scsi0='old-lvm:vm-101-disk-9,size=1G'))
    due = guest_index.due_disks
    row = [{'vmid': 101, 'type': 'qemu', 'node': 'pve1', 'name': 'web01', 'status': 'running'}]
    assert due('c1', row) == [(('qemu', 101), 'pve1', 'web01')]
    # the read aimed at the listed guest failed a moment ago
    guest_index._mark_tried('c1', ('qemu', 101), 'web01')
    assert due('c1', row) == []
    assert guest_index.snapshot('c1')[('qemu', 101)]['disks'], 'what the entry had did not stay'
    assert 'old-lvm' in [d['storage'] for d in guest_index.snapshot('c1')[('qemu', 101)]['disks']]
    # asked about longer ago than the freshness: due again
    _age('c1', {('qemu', 101): _stale()})
    assert due('c1', row) == [(('qemu', 101), 'pve1', 'web01')]
    # a read that failed for the guest under an earlier name does not hold the listed one
    guest_index._mark_tried('c1', ('qemu', 101), 'web00')
    assert due('c1', row) == [(('qemu', 101), 'pve1', 'web01')]


def test_a_failed_read_names_the_guest_it_aimed_at_only_when_it_knew_it():
    assert 'asked' in inspect.signature(guest_index._mark_tried).parameters, \
        'a failed read cannot name the guest it aimed at yet'
    guest_index.ingest('c1', 'qemu', 101, WEB)
    guest_index._mark_tried('c1', ('qemu', 101))
    assert 'asked' not in guest_index.snapshot('c1')[('qemu', 101)]
    guest_index._mark_tried('c1', ('qemu', 101), 'web01')
    assert guest_index.snapshot('c1')[('qemu', 101)]['asked'] == 'web01'


def test_a_guest_without_a_name_is_told_apart_the_way_proxmox_lists_it():
    """vmstatus lists a guest without a name as 'VM <id>' or 'CT<id>'. An entry read from
    a guest of another name is not the listed guest's, named or not."""
    lists_as = getattr(guest_index, 'lists_as', None)
    assert lists_as, 'the index cannot tell a listed guest by its name yet'
    assert lists_as({'name': ''}, 'qemu', 101, 'VM 101')
    assert lists_as({'name': ''}, 'qemu', 101, 'VM101')
    assert lists_as({'name': ''}, 'lxc', 102, 'CT102')
    assert lists_as({'name': 'web01'}, 'qemu', 101, ' web01 ')
    assert lists_as({'name': 'My CT'}, 'lxc', 7, 'my ct')
    assert not lists_as({'name': 'my ct'}, 'lxc', 7, 'myct'), 'two names that differ in a space are two guests'
    assert not lists_as({'name': 'old01'}, 'qemu', 101, 'VM 101')
    assert not lists_as({'name': 'CT 7'}, 'qemu', 101, 'VM 101'), 'the stand-in of another guest is a name'
    assert not lists_as({'name': ''}, 'qemu', 101, 'web01')
    assert not lists_as({'name': 'old01'}, 'qemu', 101, 'web01')


def _age(cluster_id, older_by):
    """Move the read of the named entries into the past: {(vm_type, vmid)}: monotonic seconds."""
    with guest_index._lock:
        for key, at in older_by.items():
            guest_index._index[cluster_id][key]['at'] = at


def _stale():
    """A moment older than the freshness of an export."""
    fresh = getattr(guest_index, 'DISKS_FRESH', None)
    assert fresh, 'the index has no freshness for an export yet'
    return time.monotonic() - fresh - 1


def test_a_list_the_index_read_longer_ago_than_the_freshness_is_read_again_the_oldest_first():
    guest_index.ingest('c1', 'qemu', 101, WEB)
    guest_index.ingest('c1', 'lxc', 102, DB)
    guest_index.ingest('c1', 'qemu', 103, {'name': 'lab', 'virtio0': 'local-lvm:vm-103-disk-0,size=10G'})
    due = getattr(guest_index, 'due_disks', None)
    assert due, 'the index names no guests whose volumes it lacks'
    rows = [{'vmid': 101, 'type': 'qemu', 'node': 'pve1', 'name': 'web01', 'status': 'running'},
            {'vmid': 102, 'type': 'lxc', 'node': 'pve2', 'name': 'db01', 'status': 'running'},
            {'vmid': 103, 'type': 'qemu', 'node': 'pve2', 'name': 'lab', 'status': 'running'}]
    # read a moment ago: nothing to read
    assert due('c1', rows) == []
    _age('c1', {('lxc', 102): _stale(), ('qemu', 103): _stale() - 90})
    # 103 is the older one of the two, and 101 is still fresh
    assert due('c1', rows) == [(('qemu', 103), 'pve2', None), (('lxc', 102), 'pve2', None)]
    # a guest without any volumes still comes first
    new = {'vmid': 104, 'type': 'qemu', 'node': 'pve1', 'name': 'new', 'status': 'running'}
    assert due('c1', rows + [new]) == [(('qemu', 104), 'pve1', None), (('qemu', 103), 'pve2', None),
                                       (('lxc', 102), 'pve2', None)]


def test_the_top_up_reads_round_robin_and_stops_at_its_budget(estate):
    top_up = getattr(guest_index, 'top_up', None)
    assert top_up, 'the index has no top-up for an export'
    _serve_all(estate)
    read = top_up([('c1', estate.c1, [(('qemu', 101), 'pve1'), (('lxc', 102), 'pve2'),
                                      (('qemu', 103), 'pve2'), (('qemu', 900), 'pve1')]),
                   ('c2', estate.c2, [(('qemu', 201), 'b1')])], budget=3, deadline=30)
    assert read == 3
    assert _reads(estate.c1) == ['/nodes/pve1/qemu/101/config', '/nodes/pve2/lxc/102/config']
    assert _reads(estate.c2) == ['/nodes/b1/qemu/201/config']
    assert sorted(guest_index.snapshot('c1')) == [('lxc', 102), ('qemu', 101)]
    assert guest_index.snapshot('c2')[('qemu', 201)]['disks'][0]['size_bytes'] == 100 * GiB


def test_the_top_up_reads_nothing_where_nothing_is_due(estate):
    top_up = getattr(guest_index, 'top_up', None)
    assert top_up, 'the index has no top-up for an export'
    assert top_up([('c1', estate.c1, []), ('c2', estate.c2, [])]) == 0
    assert (_reads(estate.c1), _reads(estate.c2)) == ([], [])


# --- the route ------------------------------------------------------------------------------

def test_without_the_flag_no_guest_carries_disks_and_nothing_is_read_per_guest(estate):
    _serve_all(estate)
    code, body = _inventory(_admin(estate))
    assert code == 200, body
    assert len(body['guests']) == 6 and not any('disks' in g or 'disks_state' in g for g in body['guests'])
    assert 'disks_pending' not in body
    assert (estate.c1.calls, estate.c2.calls) == ([GUESTS], [GUESTS]) and estate.x1.reads == [('vms', 60)]


def test_with_the_flag_a_guest_the_index_knows_carries_its_volumes_and_is_not_read_again(estate):
    guest_index.ingest('c1', 'qemu', 101, WEB)
    code, body = _inventory(_admin(estate), '?disks=1')
    assert code == 200, body
    web = _with_disks(body, 'c1', 101)
    assert (web['disks_state'], web['disks']) == ('ok', _parse()('qemu', WEB))
    # the row is the row of the export, and the volumes are added to it
    assert (web['name'], web['disk_allocated'], web['ip_addresses']) == ('web01', 32 * GiB, ['10.0.0.11', 'fd00::11'])
    assert '/nodes/pve1/qemu/101/config' not in estate.c1.calls
    # the others were tried and not read: the config route of the fake answers 404 for
    # them. The guest of the XCP-ng pool is not one of them
    assert _pending(body) == 4 and all(g['disks'] is None for g in body['guests'] if g is not web)
    assert body['guests'][1] is web and body['clusters'][0]['count'] == 1


def test_with_the_flag_a_guest_the_index_does_not_know_is_read_for_the_export(estate):
    _serve_all(estate)
    code, body = _inventory(_admin(estate), '?disks=1')
    assert code == 200, body
    by = {(g['cluster_id'], g['vmid']): _with_disks(body, g['cluster_id'], g['vmid']) for g in body['guests']}
    assert by[('c1', 101)]['disks'][1] == {'slot': 'scsi0', 'storage': 'local-lvm', 'volume': 'vm-101-disk-0',
                                         'size_bytes': 32 * GiB}
    assert _volumes(by[('c1', 102)]['disks'])[0] == ('rootfs', 'local-lvm', 'subvol-102-disk-0', 8 * GiB)
    assert by[('c2', 201)]['disks_state'] == 'ok' and len(by[('c2', 201)]['disks']) == 1
    assert _pending(body) == 0
    assert (by[('c1', 101)]['disk_used'], by[('c1', 101)]['tags']) == (12 * GiB, ['prod', 'web'])
    # one read per cluster, then one per guest of the two Proxmox clusters, the pool not
    assert sorted(_reads(estate.c1)) == ['/nodes/pve1/qemu/101/config', '/nodes/pve1/qemu/900/config',
                                         '/nodes/pve2/lxc/102/config', '/nodes/pve2/qemu/103/config']
    assert _reads(estate.c2) == ['/nodes/b1/qemu/201/config'] and estate.x1.reads == [('vms', 60)]


def test_a_guest_whose_config_cannot_be_read_stays_pending_and_is_counted(estate):
    _serve_all(estate)
    estate.c1.paths['/nodes/pve1/qemu/101/config'] = (500, None)
    code, body = _inventory(_admin(estate), '?disks=1')
    assert code == 200, body
    web = _with_disks(body, 'c1', 101)
    assert (web['disks_state'], web['disks']) == ('pending', None)
    assert _pending(body) == 1 and _with_disks(body, 'c1', 103)['disks_state'] == 'ok'


def test_an_export_reads_at_most_the_budget_and_says_how_many_guests_are_left(estate, monkeypatch):
    _serve_all(estate)
    real, calls = getattr(guest_index, 'top_up', None), []
    assert real, 'the index has no top-up for an export'

    def two_at_a_time(queues):
        calls.append(len(queues))
        return real(queues, budget=2, deadline=30)
    monkeypatch.setattr(guest_index, 'top_up', two_at_a_time)
    c = _admin(estate)
    code, body = _inventory(c, '?disks=1')
    assert code == 200 and _pending(body) == 3
    assert (_reads(estate.c1), _reads(estate.c2)) == (['/nodes/pve1/qemu/101/config'], ['/nodes/b1/qemu/201/config'])
    # the next export goes on where this one stopped, and the last one reads the rest
    assert _pending(_inventory(c, '?disks=1')[1]) == 1
    assert _pending(_inventory(c, '?disks=1')[1]) == 0
    assert len(_reads(estate.c1)) == 4 and calls == [2, 1, 1]
    # with every volume known, an export reads no config at all
    assert _pending(_inventory(c, '?disks=1')[1]) == 0 and len(_reads(estate.c1)) == 4


def test_an_entry_read_from_a_guest_that_had_the_id_before_is_not_handed_out(estate):
    _serve_all(estate)
    guest_index.ingest('c1', 'qemu', 101, dict(WEB, name='old01', scsi0='old-lvm:vm-101-disk-9,size=1G'))
    code, body = _inventory(_admin(estate), '?disks=1')
    assert code == 200, body
    web = _with_disks(body, 'c1', 101)
    assert web['disks_state'] == 'ok'
    assert [d['storage'] for d in web['disks']] == ['local-lvm', 'local-lvm', 'local-lvm', 'rbd', 'local-lvm']
    assert '/nodes/pve1/qemu/101/config' in estate.c1.calls


def _had_the_id_before():
    # the index read the id while another guest had it, with another disk
    guest_index.ingest('c1', 'qemu', 101, dict(WEB, name='old01', scsi0='old-lvm:vm-101-disk-9,size=1G'))


def _is_not_the_old_guests_list(body):
    web = _with_disks(body, 'c1', 101)
    assert (web['disks_state'], web['disks']) == ('pending', None), 'the volumes of the guest that had the id before'


def test_the_volumes_of_the_guest_that_had_the_id_before_stay_back_when_the_read_fails(estate):
    _serve_all(estate)
    _had_the_id_before()
    estate.c1.paths['/nodes/pve1/qemu/101/config'] = (500, None)
    code, body = _inventory(_admin(estate), '?disks=1')
    assert code == 200 and '/nodes/pve1/qemu/101/config' in estate.c1.calls
    _is_not_the_old_guests_list(body)


def test_the_volumes_of_the_guest_that_had_the_id_before_stay_back_when_its_node_is_down(estate):
    estate.c1.paths[GUESTS] = (200, [dict(C1_GUESTS[0], node='pve9', status='unknown'),
                                     dict(C1_GUESTS[1]), dict(C1_GUESTS[2])])
    _serve_all(estate)
    _had_the_id_before()
    code, body = _inventory(_admin(estate), '?disks=1')
    assert code == 200 and '/nodes/pve1/qemu/101/config' not in estate.c1.calls
    _is_not_the_old_guests_list(body)


def test_the_volumes_of_the_guest_that_had_the_id_before_stay_back_when_the_budget_is_spent(estate, monkeypatch):
    _serve_all(estate)
    _had_the_id_before()
    real = getattr(guest_index, 'top_up', None)
    assert real, 'the index has no top-up for an export'
    monkeypatch.setattr(guest_index, 'top_up', lambda queues: real(queues, budget=0, deadline=30))
    code, body = _inventory(_admin(estate), '?disks=1')
    assert code == 200 and _reads(estate.c1) == []
    _is_not_the_old_guests_list(body)


def test_a_nameless_guest_on_the_id_of_a_named_one_is_read_before_anything_is_handed_out(estate):
    """The list shows a guest without a name as 'VM <id>': that is not the old guest's
    entry, whatever same_guest makes of two names of which one is missing."""
    _serve_all(estate)
    guest_index.ingest('c1', 'qemu', 101, dict(WEB, name='old01', scsi0='secret:vm-101-disk-9,size=1G'))
    estate.c1.paths[GUESTS] = (200, [dict(C1_GUESTS[0], name='VM 101'), dict(C1_GUESTS[1]), dict(C1_GUESTS[2])])
    _serve(estate.c1, 'pve1', 'qemu', 101, {k: v for k, v in WEB.items() if k != 'name'})
    web = _with_disks(_inventory(_admin(estate), '?disks=1')[1], 'c1', 101)
    assert (web['disks_state'], [d['storage'] for d in web['disks']]) == (
        'ok', ['local-lvm', 'local-lvm', 'local-lvm', 'rbd', 'local-lvm'])
    assert '/nodes/pve1/qemu/101/config' in estate.c1.calls
    # and nothing of the old guest when the config cannot be read
    estate.c1.paths['/nodes/pve1/qemu/101/config'] = (500, None)
    guest_index.ingest('c1', 'qemu', 101, dict(WEB, name='old01', scsi0='secret:vm-101-disk-9,size=1G'))
    _is_not_the_old_guests_list(_inventory(_admin(estate), '?disks=1')[1])


# --- a guest that started since the index read it ---------------------------------------------

def _ingest_in_state(cluster_id, vm_type, vmid, cfg, status):
    """ingest with the state the list showed for the guest at the read."""
    assert 'status' in inspect.signature(guest_index.ingest).parameters, \
        'the index does not keep the state a guest was read in'
    guest_index.ingest(cluster_id, vm_type, vmid, cfg, status)


def _read_earlier(cluster_id, key, seconds):
    """Move the read of one entry into the past by seconds: the time of the ask that
    waits since, and that of the read itself where the entry says so."""
    at = time.monotonic() - seconds
    with guest_index._lock:
        entry = guest_index._index[cluster_id][key]
        entry['at'] = at
        if 'read' in entry:
            entry['read'] = at


def test_a_list_read_before_the_guest_started_is_of_no_use():
    """The uptime /cluster/resources shows is shorter than the age of the entry: the
    guest on the id began after the read. Whether it is the same guest restarted or
    another one on the freed id, the list was not read from this run."""
    ran = getattr(guest_index, 'ran_before', None)
    assert ran, 'the index cannot tell a list read before the guest started'
    now = time.monotonic()
    entry = {'name': 'web01', 'at': now - 200}
    assert ran(entry, 50, now) and ran(entry, 50.9, now)
    # running since before the read, or a list that lags a moment behind
    assert not ran(entry, 200, now) and not ran(entry, 199, now)
    assert not ran(entry, 200 - guest_index.RESTART_SLACK, now)
    # a guest that is stopped says nothing, nor does junk, nor an entry without an age
    for uptime in (0, 0.0, None, '', 'x', -5, [5]):
        assert not ran(entry, uptime, now), uptime
    assert not ran({'name': 'web01'}, 50, now) and not ran({}, 50, now) and not ran(None, 50, now)
    # a read that failed since leaves the time of the read that filled the entry
    assert ran({'name': 'web01', 'read': now - 200, 'at': now}, 50, now)
    assert 0 < guest_index.RESTART_SLACK <= guest_index.DISKS_FRESH


def test_a_guest_that_started_since_the_index_read_it_is_read_at_once():
    """The guest on the id began after the read: its list is not trusted and it is due at
    once, as a guest of another name is; a read that then fails holds it like theirs."""
    guest_index.ingest('c1', 'qemu', 101, dict(WEB, scsi0='old-lvm:vm-101-disk-9,size=1G'))
    _read_earlier('c1', ('qemu', 101), 200)
    row = {'vmid': 101, 'type': 'qemu', 'node': 'pve1', 'name': 'web01', 'status': 'running', 'uptime': 50}
    assert guest_index.due_disks('c1', [row]) == [(('qemu', 101), 'pve1', 'web01')]
    # the read aimed at it failed a moment ago: it waits, and what the entry had stays
    guest_index._mark_tried('c1', ('qemu', 101), 'web01')
    assert guest_index.due_disks('c1', [row]) == []
    assert guest_index.snapshot('c1')[('qemu', 101)]['disks']
    # and the failed read did not make the old list good: the guest began after the read
    assert guest_index.ran_before(guest_index.snapshot('c1')[('qemu', 101)], 50)
    # running since before the read, or stopped: the list is good as any other
    for uptime in (9000, 199, 0, None, ''):
        assert guest_index.due_disks('c1', [dict(row, uptime=uptime)]) == [], uptime


@pytest.mark.parametrize('listed, had', [('VM 101', None), ('web01', 'web01'), ('web01', None)])
def test_the_volumes_of_a_guest_on_a_freed_id_stay_back(estate, listed, had):
    """A guest deleted outside PegaProx and another one on its id: named the same, or
    not named at all, the two go by one name, so the name tells them apart no longer.
    The entry was read before the new guest started: its volumes are not handed out."""
    _serve_all(estate)
    old = dict(WEB, scsi0='secret:vm-101-disk-9,size=1G')
    if had is None:
        old.pop('name')
    guest_index.ingest('c1', 'qemu', 101, old)
    _read_earlier('c1', ('qemu', 101), 200)
    estate.c1.paths[GUESTS] = (200, [dict(C1_GUESTS[0], name=listed, uptime=50), dict(C1_GUESTS[1]),
                                     dict(C1_GUESTS[2])])
    estate.c1.paths['/nodes/pve1/qemu/101/config'] = (500, None)
    code, body = _inventory(_admin(estate), '?disks=1')
    assert code == 200 and '/nodes/pve1/qemu/101/config' in estate.c1.calls, (listed, had)
    web = _with_disks(body, 'c1', 101)
    assert (web['disks_state'], web['disks']) == ('pending', None), (listed, had)
    assert _pending(body) == 1
    # the new guest's config read: its volumes, and none of the guest that had the id
    new = {k: v for k, v in WEB.items() if listed != 'VM 101' or k != 'name'}
    _serve(estate.c1, 'pve1', 'qemu', 101, new)
    # asked about longer ago than the freshness: read again
    _age('c1', {('qemu', 101): _stale()})
    web = _with_disks(_inventory(_admin(estate), '?disks=1')[1], 'c1', 101)
    assert (web['disks_state'], [d['storage'] for d in web['disks']]) == (
        'ok', ['local-lvm', 'local-lvm', 'local-lvm', 'rbd', 'local-lvm'])


def test_a_guest_that_merely_restarted_is_read_once_more_and_then_listed_as_before(estate):
    """A restart begins a new run too: the next export reads the config again, and from
    then on the list is good as any other."""
    _serve_all(estate)
    guest_index.ingest('c1', 'qemu', 101, WEB)
    _read_earlier('c1', ('qemu', 101), 200)
    estate.c1.paths[GUESTS] = (200, [dict(C1_GUESTS[0], uptime=50), dict(C1_GUESTS[1]), dict(C1_GUESTS[2])])
    c = _admin(estate)
    web = _with_disks(_inventory(c, '?disks=1')[1], 'c1', 101)
    assert (web['disks_state'], [d['storage'] for d in web['disks']]) == (
        'ok', ['local-lvm', 'local-lvm', 'local-lvm', 'rbd', 'local-lvm'])
    reads = _reads(estate.c1)
    assert '/nodes/pve1/qemu/101/config' in reads
    # asked about a moment ago: the next export reads nothing more
    assert _with_disks(_inventory(c, '?disks=1')[1], 'c1', 101)['disks_state'] == 'ok'
    assert _reads(estate.c1) == reads


def test_an_export_hands_out_the_list_of_every_guest_it_does_not_read(estate, monkeypatch):
    """The uptime a row shows is that of the moment the guest list came. An export judges
    its guests against that moment, when it picks the ones to read and again when it hands
    the lists out, so the reads in between, up to DISKS_DEADLINE and one READ_TIMEOUT,
    do not turn a guest it left alone into one it holds back unread."""
    _serve_all(estate)
    guest_index.ingest('c1', 'qemu', 101, WEB)
    # read four minutes ago, so not due for its age, and started anew 100 s after the
    # read: within RESTART_SLACK, the list holds for it
    _read_earlier('c1', ('qemu', 101), 240)
    estate.c1.paths[GUESTS] = (200, [dict(C1_GUESTS[0], uptime=140), dict(C1_GUESTS[1]),
                                     dict(C1_GUESTS[2]), dict(C1_GUESTS[3])])
    top_up = guest_index.top_up

    def slow(queues, *a, **kw):
        got = top_up(queues, *a, **kw)
        # the reads of the other guests took half a minute: the clock went on, the list
        # stays as it came
        clock = types.SimpleNamespace(monotonic=lambda: time.monotonic() + 30,
                                      time=lambda: time.time() + 30, sleep=time.sleep)
        monkeypatch.setattr(guest_index, 'time', clock)
        return got
    monkeypatch.setattr(guest_index, 'top_up', slow)
    code, body = _inventory(_admin(estate), '?disks=1')
    assert code == 200
    reads = _reads(estate.c1)
    assert '/nodes/pve2/lxc/102/config' in reads, 'the export read nothing, so it took no time'
    assert '/nodes/pve1/qemu/101/config' not in reads
    web = _with_disks(body, 'c1', 101)
    assert (web['disks_state'], [d['storage'] for d in web['disks'] or ()]) == (
        'ok', ['local-lvm', 'local-lvm', 'local-lvm', 'rbd', 'local-lvm']), \
        'a guest the export did not read is held back as if its list were another guest\'s'
    assert _pending(body) == 0


def test_a_guest_in_another_state_than_at_the_read_is_not_trusted_with_the_old_list():
    """A guest that is stopped has no uptime to tell by, so the state the list shows does
    it: a list read while the guest ran is not the stopped guest's, and the other way
    round. The list saying nothing, or 'unknown', says nothing."""
    other = getattr(guest_index, 'other_state', None)
    assert other, 'the index cannot tell a guest that is in another state than at the read'
    running = {'name': 'web01', 'status': 'running'}
    stopped = {'name': 'web01', 'status': 'stopped'}
    assert other(running, 'stopped') and other(stopped, 'running') and other(stopped, 'paused')
    assert not other(running, 'running') and not other(stopped, 'stopped')
    assert not other(running, 'unknown') and not other(running, '') and not other(running, None)
    # an entry read without its state, or no entry, is no stopped guest's
    assert other({'name': 'web01'}, 'stopped') and other(None, 'stopped')
    assert not other({'name': 'web01'}, 'running') and not other(None, 'running')


def test_a_guest_that_was_started_or_stopped_since_the_read_is_read_at_once():
    """Read while it ran, stopped now: due at once, as after a restart; the read that then
    fails holds the guest like any other that was asked about a moment ago."""
    _ingest_in_state('c1', 'qemu', 101, dict(WEB, scsi0='old-lvm:vm-101-disk-9,size=1G'), 'running')
    _read_earlier('c1', ('qemu', 101), 200)
    stopped = {'vmid': 101, 'type': 'qemu', 'node': 'pve1', 'name': 'web01', 'status': 'stopped', 'uptime': 0}
    assert guest_index.due_disks('c1', [stopped]) == [(('qemu', 101), 'pve1', 'web01')]
    # the state it was read in stays with the entry through a failed read
    guest_index._mark_tried('c1', ('qemu', 101), 'web01')
    entry = guest_index.snapshot('c1')[('qemu', 101)]
    assert (entry['status'], entry['asked']) == ('running', 'web01')
    assert guest_index.due_disks('c1', [stopped]) == []
    # in the state it was read in: nothing to read
    running = dict(stopped, status='running', uptime=9000)
    assert guest_index.due_disks('c1', [running]) == []


def test_the_state_a_guest_was_read_in_is_kept_with_its_entry(estate, monkeypatch):
    """Every read of the index that works from a guest list keeps the state the list
    showed: by an export, by the refresher, by the drift sweep."""
    _serve_all(estate)
    assert _inventory(_admin(estate), '?disks=1')[0] == 200
    got = guest_index.snapshot('c1')
    assert (got[('qemu', 101)].get('status'), got[('qemu', 103)].get('status')) == ('running', 'stopped'), \
        'an export does not keep the state of the guest it read'
    # the refresher: read again once its entry is older than it lets one get
    _age('c1', {('qemu', 101): time.monotonic() - guest_index.STALE_AFTER - 1})
    monkeypatch.setattr(guest_index, 'cluster_managers', {'c1': estate.c1})
    guest_index.refresh_pass()
    assert guest_index.snapshot('c1')[('qemu', 101)].get('status') == 'running', 'the refresher does not keep the state'
    # the drift sweep, which reads the same configs for its own sake
    from pegaprox.api import drift
    from test_guest_search_index import CONFIGS as _configs, VMS as _vms
    from test_guest_search_index import _Pve as _DriftPve
    guest_index.forget('c1')
    drift._fetch_state(_DriftPve([dict(v) for v in _vms], _configs), 'c1')
    got = guest_index.snapshot('c1')
    assert sorted((k, v.get('status')) for k, v in got.items()) == [
        (('lxc', 900), 'stopped'), (('qemu', 100), 'running'), (('qemu', 101), 'stopped')]


def test_the_refresher_reads_the_guests_a_node_was_emptied_of_without_waiting_an_hour(monkeypatch):
    """A live migration, an HA relocate or an evacuation starts the guest anew on its
    target: its uptime begins again, as for a guest started on a freed id, and nothing in
    the guest list tells the two apart. So an export does not hand out their lists. The
    refresher reads such guests right after the ones it never read, not once their
    entries are an hour old, and an export after it finds them listed."""
    from test_guest_search_index import _Pve as _ListPve
    moved = [{'vmid': 100 + n, 'type': 'qemu', 'node': 'pve2', 'name': f'g{n}', 'status': 'running',
              'uptime': 600} for n in range(3)]
    configs = {('qemu', g['vmid']): {'name': g['name'], 'scsi0': f'local-lvm:vm-{g["vmid"]}-disk-0,size=8G'}
               for g in moved}
    for g in moved:
        _ingest_in_state('c1', 'qemu', g['vmid'], configs[('qemu', g['vmid'])], 'running')
        # read on the node they ran on half an hour ago
        _read_earlier('c1', ('qemu', g['vmid']), 1800)
    assert [d[0] for d in guest_index.due_disks('c1', moved)] == [('qemu', 100), ('qemu', 101), ('qemu', 102)]
    pve = _ListPve(moved, configs)
    monkeypatch.setattr(guest_index, 'cluster_managers', {'c1': pve})
    assert guest_index.refresh_pass() == 3, 'the refresher waits for the moved guests to go stale'
    assert sorted(pve.reads) == [('qemu', 100), ('qemu', 101), ('qemu', 102)]
    assert guest_index.due_disks('c1', moved) == []
    # read a moment ago: the next pass leaves them alone
    assert guest_index.refresh_pass() == 0


def test_the_refresher_reads_moved_guests_after_new_ones_and_gives_its_list_the_age_it_may_have():
    now = time.monotonic()
    entry = {'name': 'g', 'status': 'running', 'disks': [], 'read': now - 1800, 'at': now - 1800}
    row = {'vmid': 100, 'type': 'qemu', 'node': 'pve2', 'name': 'g', 'status': 'running'}

    def due(uptime, at=None):
        held = dict(entry, at=entry['at'] if at is None else at)
        return guest_index._due('c1', [dict(row, uptime=uptime)], {('qemu', 100): held}, now)
    assert due(600) == [(('qemu', 100), 'pve2')]
    # began 1500 s ago by a list that may be LIST_MAX_AGE old: maybe before the read, maybe not
    assert due(1500) == []
    assert due(9000) == [] and due(0) == []
    # asked about a moment ago, or a read that failed without a list: left to their turn
    assert due(600, at=now - 10) == []
    assert guest_index._due('c1', [dict(row, uptime=600)], {('qemu', 100): dict(entry, disks=None)}, now) == []
    # a guest never read first, the moved one next, the oldest last
    rows = [dict(row, vmid=300, uptime=9000), dict(row, vmid=100, uptime=600), dict(row, vmid=200, uptime=600)]
    held = {('qemu', 300): dict(entry, at=now - guest_index.STALE_AFTER - 1, read=now - guest_index.STALE_AFTER - 1),
            ('qemu', 100): dict(entry)}
    assert guest_index._due('c1', rows, held, now) == [
        (('qemu', 200), 'pve2'), (('qemu', 100), 'pve2'), (('qemu', 300), 'pve2')]


def _listed_pve(guests, configs, age):
    """A manager whose guest list came `age` seconds ago and is kept the way
    get_vm_resources keeps it: (the wall clock time it came, the list)."""
    from test_guest_search_index import _Pve as _ListPve

    class _Listed(_ListPve):
        def get_vm_resources(self, max_age=0.0):
            rows = super().get_vm_resources(max_age)
            self._vm_resources_cache = (time.time() - age, rows)
            return rows
    return _Listed(guests, configs)


def _moved(vmid, uptime):
    return {'vmid': vmid, 'type': 'qemu', 'node': 'pve2', 'name': f'g{vmid}', 'status': 'running',
            'uptime': uptime}


def _held_for(*rows):
    """Each guest of `rows` read half an hour ago, while it ran; their configs."""
    configs = {}
    for r in rows:
        configs[('qemu', r['vmid'])] = {'name': r['name'], 'scsi0': f'local-lvm:vm-{r["vmid"]}-disk-0,size=8G'}
        _ingest_in_state('c1', 'qemu', r['vmid'], configs[('qemu', r['vmid'])], 'running')
        _read_earlier('c1', ('qemu', r['vmid']), 1800)
    return configs


@pytest.mark.parametrize('moved_after', [150, 300, 400])
def test_the_refresher_reads_a_guest_moved_minutes_after_its_read_that_an_export_holds_back(
        monkeypatch, moved_after):
    """An export holds back the list of a guest that started anew more than RESTART_SLACK
    after the read. The refresher judges its list by the same rule, so a guest moved two
    to seven minutes after its read is read on the next pass too, not once its entry is
    an hour old; a guest that moved within the slack is handed out and left alone."""
    row, near = _moved(100, 1800 - moved_after), _moved(101, 1800 - 100)
    configs = _held_for(row, near)
    held = guest_index.snapshot('c1')
    assert not guest_index.stands_for(held[('qemu', 100)], row), 'an export hands the list out'
    assert guest_index.stands_for(held[('qemu', 101)], near)
    pve = _listed_pve([row, near], configs, age=0)
    monkeypatch.setattr(guest_index, 'cluster_managers', {'c1': pve})
    assert guest_index.refresh_pass() == 1, \
        f'a guest moved {moved_after} s after its read waits for its entry to go stale'
    assert pve.reads == [('qemu', 100)]
    assert guest_index.stands_for(guest_index.snapshot('c1')[('qemu', 100)], row)


def test_the_refresher_judges_a_list_the_manager_kept_against_the_moment_it_came(monkeypatch):
    """The refresher takes the guest list the manager kept, up to LIST_MAX_AGE old. The
    uptimes in it are those of the moment it came, so it is judged against that moment:
    a guest that ran since before its read is left alone and one moved after it is read,
    as an export judges both from a list of its own."""
    # the list came 250 s ago: 100 ran since 100 s before its read, 101 moved 150 s after it
    ran, moved = _moved(100, 1800 - 250 + 100), _moved(101, 1800 - 250 - 150)
    configs = _held_for(ran, moved)
    pve = _listed_pve([ran, moved], configs, age=250)
    monkeypatch.setattr(guest_index, 'cluster_managers', {'c1': pve})
    assert guest_index.refresh_pass() == 1
    assert pve.reads == [('qemu', 101)], 'the refresher judged its list as if it came now'


def test_a_list_the_manager_does_not_date_is_taken_as_old_as_the_refresher_takes_one():
    rows, most = [{'vmid': 100}], guest_index.LIST_MAX_AGE
    mgr = types.SimpleNamespace()
    assert guest_index._list_age(mgr, rows) == most
    mgr._vm_resources_cache = (time.time() - 40, rows)
    assert 39 < guest_index._list_age(mgr, rows) < 60
    # the manager keeps another list by now, or the wall clock was set back since
    for cached in ((time.time() - 40, list(rows)), (time.time() + 600, rows), ('x', rows),
                   (None, rows), [time.time(), rows], None):
        mgr._vm_resources_cache = cached
        assert guest_index._list_age(mgr, rows) == most, cached
    # older than the refresher asks for counts as the oldest it takes
    mgr._vm_resources_cache = (time.time() - 4000, rows)
    assert guest_index._list_age(mgr, rows) == most


def test_a_stopped_guest_on_a_freed_id_is_told_apart_when_the_old_one_ran(estate):
    """A guest deleted outside PegaProx and another one on its id, stopped and named the
    same: no uptime tells them apart, the state does. The list read while the old guest
    ran is not handed out."""
    _serve_all(estate)
    _ingest_in_state('c1', 'qemu', 101, dict(WEB, scsi0='secret:vm-101-disk-9,size=1G'), 'running')
    _read_earlier('c1', ('qemu', 101), 200)
    estate.c1.paths[GUESTS] = (200, [dict(C1_GUESTS[0], status='stopped', uptime=0), dict(C1_GUESTS[1]),
                                     dict(C1_GUESTS[2])])
    estate.c1.paths['/nodes/pve1/qemu/101/config'] = (500, None)
    c = _admin(estate)
    _is_not_the_old_guests_list(_inventory(c, '?disks=1')[1])
    assert '/nodes/pve1/qemu/101/config' in estate.c1.calls
    # the failed read does not make the old list good
    _is_not_the_old_guests_list(_inventory(c, '?disks=1')[1])
    # the config answers: the new guest's list
    _serve(estate.c1, 'pve1', 'qemu', 101, WEB)
    _age('c1', {('qemu', 101): _stale()})
    web = _with_disks(_inventory(c, '?disks=1')[1], 'c1', 101)
    assert (web['disks_state'], [d['storage'] for d in web['disks']]) == (
        'ok', ['local-lvm', 'local-lvm', 'local-lvm', 'rbd', 'local-lvm'])


def test_a_stopped_guest_whose_entry_says_no_state_is_read_again_first(estate):
    """An entry made where the guest's state was not at hand (a config opened in the
    interface whose status read failed) is no stopped guest's list: the export reads the
    config again, once."""
    _serve_all(estate)
    guest_index.ingest('c1', 'qemu', 101, WEB)
    _read_earlier('c1', ('qemu', 101), 200)
    estate.c1.paths[GUESTS] = (200, [dict(C1_GUESTS[0], status='stopped', uptime=0), dict(C1_GUESTS[1]),
                                     dict(C1_GUESTS[2])])
    c = _admin(estate)
    _inventory(c, '?disks=1')
    assert guest_index.snapshot('c1')[('qemu', 101)].get('status') == 'stopped'
    reads = len(estate.c1.calls)
    assert _with_disks(_inventory(c, '?disks=1')[1], 'c1', 101)['disks_state'] == 'ok'
    assert not [p for p in estate.c1.calls[reads:] if p.endswith('/config')], 'the guest was read again'


def test_the_limit_a_stopped_guest_on_a_freed_id_shows_the_old_list_when_the_old_one_was_stopped_too(estate):
    """What remains: the old guest was stopped when it was read, and the new one is
    stopped too, named the same or not named at all. Nothing tells the two apart before
    the next read, which an export does once the entry is older than the freshness."""
    _serve_all(estate)
    _ingest_in_state('c1', 'qemu', 101, dict(WEB, scsi0='secret:vm-101-disk-9,size=1G'), 'stopped')
    _read_earlier('c1', ('qemu', 101), 200)
    estate.c1.paths[GUESTS] = (200, [dict(C1_GUESTS[0], status='stopped', uptime=0), dict(C1_GUESTS[1]),
                                     dict(C1_GUESTS[2])])
    c = _admin(estate)
    _inventory(c, '?disks=1')
    reads = len(estate.c1.calls)
    web = _with_disks(_inventory(c, '?disks=1')[1], 'c1', 101)
    assert (web['disks_state'], [d['storage'] for d in web['disks']][:2]) == ('ok', ['local-lvm', 'secret']), \
        'the limit is gone: two stopped guests on one id are told apart now'
    assert not [p for p in estate.c1.calls[reads:] if p.endswith('/config')], 'an export read the stopped guest'
    # the entry older than the freshness: read again, and from then on the new guest's
    _age('c1', {('qemu', 101): _stale()})
    web = _with_disks(_inventory(c, '?disks=1')[1], 'c1', 101)
    assert (web['disks_state'], [d['storage'] for d in web['disks']]) == (
        'ok', ['local-lvm', 'local-lvm', 'local-lvm', 'rbd', 'local-lvm'])


def test_many_exports_do_not_repeat_a_read_that_failed_a_moment_ago(estate):
    _serve_all(estate)
    for failed in ('/nodes/pve1/qemu/101/config', '/nodes/pve1/qemu/900/config'):
        estate.c1.paths[failed] = (500, None)
    c = _admin(estate)
    first = _inventory(c, '?disks=1')[1]
    assert _pending(first) == 2 and len(_reads(estate.c1)) == 4
    for _ in range(3):
        assert _pending(_inventory(c, '?disks=1')[1]) == 2
    assert len(_reads(estate.c1)) == 4, 'a read that failed was repeated at every export'
    # asked about longer ago than the freshness, the two are tried again
    _age('c1', {('qemu', 101): _stale(), ('qemu', 900): _stale()})
    assert _pending(_inventory(c, '?disks=1')[1]) == 2 and len(_reads(estate.c1)) == 6


def test_the_next_export_does_not_repeat_a_read_that_failed_for_a_renamed_guest(estate):
    _serve_all(estate)
    _had_the_id_before()
    estate.c1.paths['/nodes/pve1/qemu/101/config'] = (500, None)
    c = _admin(estate)
    _is_not_the_old_guests_list(_inventory(c, '?disks=1')[1])
    assert '/nodes/pve1/qemu/101/config' in estate.c1.calls
    before = len(estate.c1.calls)
    for _ in range(3):
        _is_not_the_old_guests_list(_inventory(c, '?disks=1')[1])
    assert '/nodes/pve1/qemu/101/config' not in estate.c1.calls[before:], 'the read was repeated at every export'
    # asked about longer ago than the freshness, it is tried again
    _age('c1', {('qemu', 101): _stale()})
    _is_not_the_old_guests_list(_inventory(c, '?disks=1')[1])
    assert '/nodes/pve1/qemu/101/config' in estate.c1.calls[before:]


def test_a_guest_whose_read_fails_takes_not_the_first_read_of_every_export(estate, monkeypatch):
    """With a budget of one config per cluster and export, a renamed guest whose config
    cannot be read takes the read of the first export; the next one goes to a guest the
    index never asked."""
    _serve_all(estate)
    _had_the_id_before()
    estate.c1.paths['/nodes/pve1/qemu/101/config'] = (500, None)
    real = guest_index.top_up
    monkeypatch.setattr(guest_index, 'top_up', lambda queues: real(queues, budget=2, deadline=30))
    c = _admin(estate)
    _is_not_the_old_guests_list(_inventory(c, '?disks=1')[1])
    assert _reads(estate.c1) == ['/nodes/pve1/qemu/101/config'], 'the renamed guest is not the first read'
    _is_not_the_old_guests_list(_inventory(c, '?disks=1')[1])
    later = _reads(estate.c1)[1:]
    assert later and '/nodes/pve1/qemu/101/config' not in later, 'the failed read was repeated before the others'
    assert _with_disks(_inventory(c, '?disks=1')[1], 'c1', 102)['disks_state'] == 'ok'


def test_a_config_is_asked_for_once_while_its_read_is_under_way(estate, monkeypatch):
    """Two exports at a time, or an export and the refresher: while one read of a config
    waits for its answer, a second read of the same guest sends nothing. The hold ends
    with the read, also with one that fails and one that raises."""
    _serve_all(estate)
    real = estate.c1._api_get
    seen = []

    def during(path, **kw):
        answer = real(path, **kw)
        if path.endswith('/qemu/101/config'):
            # what a second export asks for while this read waits
            seen.append(guest_index._read_config(estate.c1, 'c1', ('qemu', 101), 'pve1'))
            seen.append(guest_index._read_config(estate.c1, 'c1', ('qemu', 103), 'pve2'))
        return answer
    monkeypatch.setattr(estate.c1, '_api_get', during)
    assert guest_index._read_config(estate.c1, 'c1', ('qemu', 101), 'pve1') is True
    assert seen == [None, True], 'the guest was asked for twice, or another guest was held back'
    assert _reads(estate.c1) == ['/nodes/pve1/qemu/101/config', '/nodes/pve2/qemu/103/config']
    # after the read the guest is free again, also after a read that failed
    estate.c1.paths['/nodes/pve1/qemu/101/config'] = (500, None)
    assert guest_index._read_config(estate.c1, 'c1', ('qemu', 101), 'pve1') is True
    assert guest_index._read_config(estate.c1, 'c1', ('qemu', 101), 'pve1') is True

    def down(path, **kw):
        raise OSError('down')
    monkeypatch.setattr(estate.c1, '_api_get', down)
    assert guest_index._read_config(estate.c1, 'c1', ('qemu', 101), 'pve1') is False
    monkeypatch.setattr(estate.c1, '_api_get', real)
    assert guest_index._read_config(estate.c1, 'c1', ('qemu', 101), 'pve1') is True


def test_a_read_that_breaks_before_its_request_leaves_no_hold_behind():
    """The hold on a guest is taken first. Whatever breaks after it, also before the
    request goes out, ends the read as one without an answer and frees the guest: a
    hold left behind would keep the guest from ever being read again."""

    class NoHost:
        api_port = 8006

        @property
        def host(self):
            raise RuntimeError('the manager lost its host')
    key = ('qemu', 101)
    try:
        try:
            got = guest_index._read_config(NoHost(), 'c1', key, 'pve1')
        except RuntimeError:
            got = 'raised'
        assert ('c1', key) not in guest_index._reading, 'the guest stays held after the read broke'
        assert got is False, got
    finally:
        guest_index._reading.discard(('c1', key))


def test_the_top_up_counts_no_read_for_a_guest_left_to_another_read(estate, monkeypatch):
    monkeypatch.setattr(guest_index, '_read_config', lambda *args, **kw: None)
    read = guest_index.top_up([('c1', estate.c1, [(('qemu', 101), 'pve1'), (('lxc', 102), 'pve2')])],
                              budget=5, deadline=30)
    assert read == 0 and _reads(estate.c1) == []


def test_an_export_reads_a_config_again_that_the_index_read_long_ago(estate):
    _serve_all(estate)
    # the index knows the guest with one disk less, read longer ago than the freshness
    guest_index.ingest('c1', 'qemu', 101, dict(WEB, virtio0='none'))
    _age('c1', {('qemu', 101): _stale()})
    c = _admin(estate)
    code, body = _inventory(c, '?disks=1')
    assert code == 200, body
    web = _with_disks(body, 'c1', 101)
    assert web['disks_state'] == 'ok'
    assert [d['storage'] for d in web['disks']] == ['local-lvm', 'local-lvm', 'local-lvm', 'rbd', 'local-lvm']
    # the others were read too: the index knew none of them
    assert sorted(_reads(estate.c1)) == ['/nodes/pve1/qemu/101/config', '/nodes/pve1/qemu/900/config',
                                         '/nodes/pve2/lxc/102/config', '/nodes/pve2/qemu/103/config']
    # read a moment ago, it is left alone by the next export
    assert _inventory(c, '?disks=1')[1]['disks_pending'] == 0 and len(_reads(estate.c1)) == 4


def test_an_export_does_not_fail_when_the_top_up_raises(estate, monkeypatch):
    _serve_all(estate)
    assert getattr(guest_index, 'top_up', None), 'the index has no top-up for an export'

    def broken(queues, budget, deadline):
        raise RuntimeError('the index is broken')
    monkeypatch.setattr(guest_index, '_drain', broken)
    code, body = _inventory(_admin(estate), '?disks=1')
    assert code == 200, body
    assert _pending(body) == 5 and not any(g['disks'] for g in body['guests'])


def test_a_guest_on_a_node_that_is_down_is_not_read(estate):
    # the container sits on a node that is down now, the VM next to it on one that answers
    estate.c1.paths[GUESTS] = (200, [dict(C1_GUESTS[0]), dict(C1_GUESTS[1], node='pve9', status='unknown'),
                                     dict(C1_GUESTS[2])])
    _serve_all(estate)
    code, body = _inventory(_admin(estate), '?cluster=c1&disks=1')
    assert code == 200, body
    assert (_with_disks(body, 'c1', 102)['disks_state'], _pending(body)) == ('pending', 1)
    assert _with_disks(body, 'c1', 103)['disks_state'] == 'ok'
    assert sorted(_reads(estate.c1)) == ['/nodes/pve1/qemu/101/config', '/nodes/pve2/qemu/103/config']


def test_a_pool_confined_caller_gets_the_volumes_of_its_own_guests_only(estate):
    from test_audit_bola_high_2026_09 import _seed_pool_membership
    estate.seed.tenant('t_confined', [])
    estate.seed.pool('c1', 'pool1', 'pooled', ['vm.view'])
    _seed_pool_membership('c1', {102: ('lxc', 'pool1'), 101: ('qemu', 'other')})
    _serve_all(estate)
    c = estate.api.as_user(estate.seed.user('pooled', role='user', tenant_id='t_confined'))
    code, body = _inventory(c, '?disks=1')
    assert code == 200, body
    assert [(g['cluster_id'], g['vmid']) for g in body['guests']] == [('c1', 102)]
    assert _with_disks(body, 'c1', 102)['disks_state'] == 'ok' and _pending(body) == 0
    # its own guest's config, and no other: not the guests of the cluster it may not see
    assert _reads(estate.c1) == ['/nodes/pve2/lxc/102/config'] and estate.c2.calls == []
    assert estate.api.anon().get('/api/inventory/guests?disks=1').status_code == 401


def test_a_guest_of_an_xcp_ng_pool_has_no_volumes_and_is_not_asked(estate):
    _serve_all(estate)
    code, body = _inventory(_admin(estate), '?disks=1')
    assert code == 200, body
    xen = _with_disks(body, 'x1', 301)
    assert (xen['disks_state'], xen['disks']) == ('unsupported', None)
    assert _pending(body) == 0 and estate.x1.reads == [('vms', 60)]


def test_true_turns_the_flag_on_and_anything_else_leaves_it_off(estate):
    _serve_all(estate)
    c = _admin(estate)
    assert _pending(_inventory(c, '?disks=true')[1]) == 0
    before = len(_reads(estate.c1))
    code, body = _inventory(c, '?disks=0')
    assert code == 200 and 'disks_pending' not in body and 'disks' not in body['guests'][0]
    assert len(_reads(estate.c1)) == before


def test_the_route_says_what_it_reads_at_most_and_the_reference_says_what_the_flag_does():
    import pegaprox.api.clusters as clusters_mod
    said = getattr(clusters_mod.get_guest_inventory, '__doc__', '') or ''
    assert 'At most' in said, 'the route says nothing of a budget'
    assert f"At most {guest_index.DISKS_BUDGET} configs" in said
    reference = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'docs', 'openapi.json')
    op = json.load(open(reference, encoding='utf-8'))['paths']['/api/inventory/guests']['get']
    assert 'description' in op, 'the API reference does not describe the flag'
    assert op['summary'] == 'The guests behind the inventory CSV'
    assert '?cluster=<id>' in op['description'] and '?disks=1' in op['description']
    assert 'disks_pending' in op['description'] and 'unsupported' in op['description']
    assert 'started since' in op['description'], 'the API reference says nothing of a guest that started since'
    assert f"at most {guest_index.VOLUMES_MAX} volumes" in said, 'the route says nothing of how long a list is'
    assert f"at most {guest_index.VOLUMES_MAX} volumes" in op['description']
    # the reference says what the route says, word for word, as the generator writes it
    from pegaprox.cli.gen_openapi import _doc
    assert (op['summary'], op['description']) == _doc(clusters_mod.get_guest_inventory), \
        'the API reference and the route say different things'
    # what it does not promise: a moved guest is read again, and two minutes of slack
    flat = ' '.join(said.split())
    assert 'a move to another node' in flat and 'more than two minutes after the read' in flat
    assert 'whatever many exports ask' not in flat
    # the query of the route is named where a client and a generated SDK look: the generator
    # derives path parameters, the query is filled in by hand
    query = {p['name']: p for p in op.get('parameters', []) if p.get('in') == 'query'}
    assert set(query) == {'cluster', 'disks'}, 'the API reference does not name the query of the route'
    # 1 or true turns the disks on; anything else (0, no, off) leaves the answer as it is, so
    # the schema names no enum: a client that validates would refuse a call the route takes
    assert 'enum' not in query['disks']['schema'], query['disks']
    assert '1 or true' in query['disks']['description'] and 'Anything else' in query['disks']['description']
    assert not query['disks']['required'] and not query['cluster']['required']


def test_a_standby_serves_the_volumes_and_reads_what_the_index_lacks(ha_env, seed, db):  # noqa: F811
    api = ha_env.api
    m = api.set_manager('c1', _Pve('Testi', C1_STORAGE, C1_GUESTS))
    _serve(m, 'pve1', 'qemu', 101, WEB)
    c = api.as_user(seed.user('root', role='admin'))
    _standby_of_active(ha_env)
    before = db.conn.execute('SELECT COUNT(*) FROM audit_log').fetchone()[0]
    code, body = _inventory(c, '?disks=1')
    assert code == 200 and _with_disks(body, 'c1', 101)['disks_state'] == 'ok' and _pending(body) == 3
    # it tried every guest it holds no volumes of; the fake answers 404 for the others
    assert sorted(_reads(m)) == ['/nodes/pve1/qemu/101/config', '/nodes/pve1/qemu/900/config',
                                 '/nodes/pve2/lxc/102/config', '/nodes/pve2/qemu/103/config']
    assert db.conn.execute('SELECT COUNT(*) FROM audit_log').fetchone()[0] == before
