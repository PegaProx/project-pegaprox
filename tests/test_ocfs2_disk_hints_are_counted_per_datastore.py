"""What guest disk settings cost on a shared filesystem (ocfs2_eval.disk_scan), counted per
storage: at 10 000 guests one item per disk would bury everything else in the status.

cache=unsafe is a warning on the disk itself: a host crash loses writes the guest saw as
done. The host page cache, a SCSI controller other than VirtIO SCSI single (an unset scsihw
is LSI), a disk without iothread and an emulated bus are one info item per storage and code,
with the number of disks and at most 64 guest ids. cdroms, efidisk0 and tpmstate0 take no
such setting. discard=on is fine on OCFS2.

MK Dec 2026
"""
import pytest

from pegaprox.core import ocfs2_eval as E
from _ocfs2_node import STORAGES

ON = E.storages_on_mounts(STORAGES, ['/mnt/pve/ocfsdata'])
DISK = 'ocfsdata:{v}/vm-{v}-disk-{n}.qcow2,aio=native,size=8G'


def scan(*guests):
    return E.disk_scan([{'node': 'node1', 'vmid': v, 'type': 'qemu', 'config': cfg} for v, cfg in guests], ON)


def hints(items):
    return {(i['code'], i['storage']): (i['count'], i['vmids']) for i in items if 'count' in i}


def test_a_well_set_disk_raises_nothing():
    assert scan((101, {'scsihw': 'virtio-scsi-single', 'scsi0': DISK.format(v=101, n=0) + ',iothread=1,discard=on'})) == []


def test_cache_unsafe_is_a_warning_on_the_disk_itself():
    found = scan((101, {'scsihw': 'virtio-scsi-single', 'scsi0': DISK.format(v=101, n=0) + ',iothread=1,cache=unsafe'}))
    (it,) = found
    assert (it['code'], it['severity'], it['vmid'], it['disk']) == ('disk_cache_unsafe', 'warning', 101, 'scsi0')


@pytest.mark.parametrize('cfg,code', [
    ({'scsihw': 'virtio-scsi-single', 'scsi0': DISK.format(v=1, n=0) + ',iothread=1,cache=writeback'}, 'disk_cache_buffered'),
    ({'scsihw': 'virtio-scsi-single', 'scsi0': DISK.format(v=1, n=0) + ',iothread=1,cache=writethrough'}, 'disk_cache_buffered'),
    # no scsihw is LSI, which runs every disk on one thread
    ({'scsi0': DISK.format(v=1, n=0) + ',iothread=1'}, 'disk_controller_shared'),
    ({'scsihw': 'virtio-scsi-pci', 'scsi0': DISK.format(v=1, n=0) + ',iothread=1'}, 'disk_controller_shared'),
    ({'scsihw': 'virtio-scsi-single', 'scsi0': DISK.format(v=1, n=0)}, 'disk_no_iothread'),
    ({'virtio0': DISK.format(v=1, n=0)}, 'disk_no_iothread'),
    ({'sata0': DISK.format(v=1, n=0)}, 'disk_emulated_bus'),
    ({'ide1': DISK.format(v=1, n=0)}, 'disk_emulated_bus'),
])
def test_each_hint_is_counted_on_its_storage(cfg, code):
    found = scan((1, cfg))
    assert hints(found) == {(code, 'ocfsdata'): (1, [1])}
    assert all(i['severity'] == 'info' for i in found)


def test_ten_thousand_disks_make_one_item_per_storage_and_code():
    guests = [(v, {'scsi0': DISK.format(v=v, n=0), 'scsi1': f'ocfschain:{v}/vm-{v}-disk-1.qcow2,aio=native'})
              for v in range(1000, 6000)]
    found = scan(*guests)
    assert len(found) == 2
    h = hints(found)
    for sid in ('ocfsdata', 'ocfschain'):
        count, vmids = h[('disk_controller_shared', sid)]
        assert count == 5000 and len(vmids) == 64 and vmids == list(range(1000, 1064))


def test_two_disks_of_one_guest_count_twice_and_name_it_once():
    found = scan((7, {'scsi0': DISK.format(v=7, n=0), 'scsi1': DISK.format(v=7, n=1)}))
    assert hints(found) == {('disk_controller_shared', 'ocfsdata'): (2, [7])}


def test_cdroms_efi_and_tpm_disks_and_other_storages_take_no_hint():
    found = scan((9, {'ide2': 'ocfsdata:9/vm-9-cloudinit.qcow2,media=cdrom',
                      'efidisk0': 'ocfsdata:9/vm-9-disk-1.qcow2,efitype=4m',
                      'tpmstate0': 'ocfsdata:9/vm-9-disk-2.raw,version=v2.0',
                      'sata3': 'local-lvm:vm-9-disk-3,cache=unsafe'}))
    assert [i['code'] for i in found] == ['disk_no_aio_option', 'disk_no_aio_option']


def test_the_io_uring_item_and_its_text_stay_as_they_were():
    found = scan((5, {'scsi0': 'ocfsdata:5/vm-5-disk-0.qcow2,size=8G'}))
    crit = [i for i in found if i['severity'] == 'critical']
    assert [(i['code'], i['implicit']) for i in crit] == [('disk_io_uring', True)]
    assert 'io_uring (no aio set, the Proxmox VE default)' in crit[0]['message']
    assert not [i for i in found if i['code'] == 'disk_discard_on']
