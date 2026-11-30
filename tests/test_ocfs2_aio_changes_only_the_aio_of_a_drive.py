"""The aio fix changes the aio of a drive and nothing else.

A drive string is read by its keys: the aio part is replaced where it is, or one is added at
the end, and every other option keeps its place and its bytes. aio=native where the cache mode
is a direct one (none, directsync, or no cache key, which is none), aio=threads next to any
other cache mode - QEMU refuses native without O_DIRECT. A drive that names native or threads
already stays as it is. A drive that does not read whole (quotes, an empty part, a part
without '=', a key twice, an aio or cache mode PegaProx does not know) is never rewritten.

Which drives of a guest: disks on the given storages; no CD-ROM, no EFI or TPM state, no
drive that is deleted with the next start, and no drive with another change pending - writing
on top of it would replace that change.

MK Nov 2026
"""
import pytest

from pegaprox.background import ocfs2_aio as A

ON = {'ocfsdata', 'ocfschain'}


@pytest.mark.parametrize('before,after', [
    ('ocfsdata:101/vm-101-disk-0.qcow2,size=32G',
     'ocfsdata:101/vm-101-disk-0.qcow2,size=32G,aio=native'),
    ('ocfsdata:101/vm-101-disk-0.qcow2,aio=io_uring,discard=on,iothread=1,size=32G',
     'ocfsdata:101/vm-101-disk-0.qcow2,aio=native,discard=on,iothread=1,size=32G'),
    ('ocfsdata:101/vm-101-disk-0.qcow2,iothread=1,cache=writeback,size=32G,ssd=1',
     'ocfsdata:101/vm-101-disk-0.qcow2,iothread=1,cache=writeback,size=32G,ssd=1,aio=threads'),
    ('ocfsdata:101/vm-101-disk-0.qcow2,cache=writethrough,aio=io_uring,serial=ABC-1',
     'ocfsdata:101/vm-101-disk-0.qcow2,cache=writethrough,aio=threads,serial=ABC-1'),
    ('ocfsdata:101/vm-101-disk-0.qcow2,cache=unsafe', 'ocfsdata:101/vm-101-disk-0.qcow2,cache=unsafe,aio=threads'),
    ('ocfsdata:101/vm-101-disk-0.qcow2,cache=none', 'ocfsdata:101/vm-101-disk-0.qcow2,cache=none,aio=native'),
    ('ocfsdata:101/vm-101-disk-0.qcow2,cache=directsync,mbps_rd=100,iops_wr_max=500',
     'ocfsdata:101/vm-101-disk-0.qcow2,cache=directsync,mbps_rd=100,iops_wr_max=500,aio=native'),
    ('file=ocfsdata:101/vm-101-disk-0.qcow2,backup=0,replicate=0',
     'file=ocfsdata:101/vm-101-disk-0.qcow2,backup=0,replicate=0,aio=native'),
    ('ocfsdata:32,format=qcow2', 'ocfsdata:32,format=qcow2,aio=native'),
    ('ocfsdata:0,import-from=local:import/disk.vmdk,format=qcow2',
     'ocfsdata:0,import-from=local:import/disk.vmdk,format=qcow2,aio=native'),
], ids=lambda v: v[-40:])
def test_only_the_aio_part_changes(before, after):
    new, old, aio = A.with_aio(before)
    assert new == after
    # every part but aio as it was, in its order
    assert [p for p in new.split(',') if not p.startswith('aio=')] == \
        [p for p in before.split(',') if not p.startswith('aio=')]
    assert aio == ('threads' if 'cache=write' in before or 'cache=unsafe' in before else 'native')
    assert old == ('io_uring' if 'aio=io_uring' in before else None)


@pytest.mark.parametrize('value', [
    'ocfsdata:101/vm-101-disk-0.qcow2,aio=native,size=32G',
    'ocfsdata:101/vm-101-disk-0.qcow2,cache=writeback,aio=threads',
    # an explicit choice stays even next to a cache it does not suit: that is the user's
    'ocfsdata:101/vm-101-disk-0.qcow2,aio=threads,cache=none',
])
def test_a_drive_with_native_or_threads_stays(value):
    assert A.with_aio(value)[0] is None
    assert A.drive_aio(value) == value


@pytest.mark.parametrize('value', [
    'ocfsdata:101/vm-101-disk-0.qcow2,serial="a,b"',
    'ocfsdata:101/vm-101-disk-0.qcow2,,size=32G',
    'ocfsdata:101/vm-101-disk-0.qcow2,size=32G,',
    'ocfsdata:101/vm-101-disk-0.qcow2,discard',
    'ocfsdata:101/vm-101-disk-0.qcow2,aio=io_uring,aio=io_uring',
    'ocfsdata:101/vm-101-disk-0.qcow2,aio=fast',
    'ocfsdata:101/vm-101-disk-0.qcow2,aio=',
    'ocfsdata:101/vm-101-disk-0.qcow2,cache=fast',
    'ocfsdata:101/vm-101-disk-0.qcow2, aio=io_uring',
    'ocfsdata:101/vm-101-disk-0.qcow2,size=32G\nscsi1: x',
    '',
    None,
    'x' * 5000,
])
def test_a_drive_that_does_not_read_whole_is_left_alone(value):
    with pytest.raises(A.DriveUnreadable):
        A.with_aio(value)
    assert A.drive_aio(value) == value


def _rows(config, pending=None, delete=()):
    rows = [{'key': k, 'value': v} for k, v in config.items()]
    for k, v in (pending or {}).items():
        row = next((r for r in rows if r['key'] == k), None)
        if row is None:
            rows.append({'key': k, 'pending': v})
        else:
            row['pending'] = v
    for r in rows:
        if r['key'] in delete:
            r['delete'] = 1
    return rows


def test_only_disks_on_the_given_storages_are_planned():
    plan = A.plan_drives(_rows({
        'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,size=32G',
        'scsi1': 'local-lvm:vm-101-disk-1,size=8G',
        'virtio2': 'ocfschain:101/vm-101-disk-2.qcow2,aio=io_uring,size=8G',
        'sata1': 'ocfsdata:101/vm-101-disk-3.qcow2,aio=native,size=8G',
        'ide2': 'ocfsdata:iso/x.iso,media=cdrom',
        'efidisk0': 'ocfsdata:101/vm-101-disk-4.qcow2,efitype=4m,size=528K',
        'tpmstate0': 'ocfsdata:101/vm-101-disk-5.raw,version=v2.0,size=4M',
        'unused0': 'ocfsdata:101/vm-101-disk-6.qcow2',
        'net0': 'virtio=BC:24:11:00:00:01,bridge=vmbr0',
    }), ON)
    assert [(k, new) for k, _cur, new, _o, _n in plan['change']] == [
        ('scsi0', 'ocfsdata:101/vm-101-disk-0.qcow2,size=32G,aio=native'),
        ('virtio2', 'ocfschain:101/vm-101-disk-2.qcow2,aio=native,size=8G')]
    assert plan['refused'] == [] and plan['waiting'] == []
    assert plan['stores'] == {'scsi0': 'ocfsdata', 'virtio2': 'ocfschain', 'sata1': 'ocfsdata'}


def test_a_drive_with_another_change_pending_is_refused_not_overwritten():
    plan = A.plan_drives(_rows({'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,size=32G'},
                               {'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,size=32G,iops_rd=100'}), ON)
    assert plan['change'] == []
    assert [k for k, _why in plan['refused']] == ['scsi0']


def test_a_pending_aio_fix_waits_for_the_stop_and_start():
    plan = A.plan_drives(_rows({'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,size=32G'},
                               {'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,size=32G,aio=native'}), ON)
    assert plan['change'] == [] and plan['refused'] == [] and plan['waiting'] == ['scsi0']


def test_a_drive_deleted_with_the_next_start_and_a_drive_not_asked_for_are_left_out():
    rows = _rows({'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2', 'scsi1': 'ocfsdata:101/vm-101-disk-1.qcow2'},
                 delete=('scsi0',))
    assert [c[0] for c in A.plan_drives(rows, ON)['change']] == ['scsi1']
    assert A.plan_drives(rows, ON, only={'scsi0'})['change'] == []


def test_a_drive_that_does_not_read_whole_is_named_not_changed():
    plan = A.plan_drives(_rows({'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,aio=io_uring,aio=threads'}), ON)
    assert plan['change'] == [] and plan['refused'][0][0] == 'scsi0'


def test_the_write_is_judged_by_what_the_config_reads_back():
    old, new = 'ocfsdata:1/a.qcow2', 'ocfsdata:1/a.qcow2,aio=native'
    change = [('scsi0', old, new, None, 'native')]
    assert A.verify([{'key': 'scsi0', 'value': new}], change, running=False) == {'scsi0': 'applied'}
    assert A.verify([{'key': 'scsi0', 'value': old, 'pending': new}], change, running=True) == {'scsi0': 'pending'}
    # a running VM whose config took it at once still runs the device it was started with
    assert A.verify([{'key': 'scsi0', 'value': new}], change, running=True) == {'scsi0': 'pending'}
    assert A.verify([{'key': 'scsi0', 'value': old}], change, running=False) == {'scsi0': 'unverified'}
    assert A.verify(None, change, running=False) == {'scsi0': 'unverified'}
    assert A.verify([], change, running=False) == {'scsi0': 'unverified'}


def test_a_drive_proxmox_wrote_back_in_its_own_order_reads_as_written():
    # what a clone onto OCFS2 gave: aio appended, read back before size
    old = 'ocfsdata:9995/vm-9995-disk-0.qcow2,size=3584M'
    new, _old, aio = A.with_aio(old)
    change = [('scsi0', old, new, None, aio)]
    back = 'ocfsdata:9995/vm-9995-disk-0.qcow2,aio=native,size=3584M'
    assert new != back
    assert A.verify([{'key': 'scsi0', 'value': back}], change, running=False) == {'scsi0': 'applied'}
    assert A.verify([{'key': 'scsi0', 'value': old, 'pending': back}], change, running=True) == {'scsi0': 'pending'}
    # another value, another volume or an option more is not what was written
    for other in ('ocfsdata:9995/vm-9995-disk-0.qcow2,aio=threads,size=3584M',
                  'ocfsdata:9995/vm-9995-disk-1.qcow2,aio=native,size=3584M',
                  'ocfsdata:9995/vm-9995-disk-0.qcow2,aio=native,size=3584M,ssd=1'):
        assert A.verify([{'key': 'scsi0', 'value': other}], change, running=False) == {'scsi0': 'unverified'}
