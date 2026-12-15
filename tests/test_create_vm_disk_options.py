"""The Advanced options of a new VM disk, as PVE's disk dialog sets them.

PVE's create wizard has, per disk: read-only (SCSI and VirtIO Block only), "Backup" and
"Skip replication", async IO, and read/write limits in MB/s and operations per second with
their bursts. The create took none of them. They are body fields of the first disk
(disk_<name>) and of each additional disk (<name>) now, checked before the drive string is
built: read-only on a bus qemu-server has no ro for is refused, as are an async IO mode PVE
does not have, a limit below what PVE's dialog takes (1 MB/s, 10 operations), and a burst
without its limit or below it (QEMU refuses both when the VM starts).
"""
import pytest

from test_create_vm_sends_what_pve_does import _created
from test_start_after_create import VM, _manager

FIRST = 'local-lvm:8'


def _field(**config):
    m = _manager()
    res = m.create_vm('n1', dict(dict(VM, storage='local-lvm', disk_size='8'), **config))
    assert res['success'] is False and res['code'] == 'INVALID_CREATE', res
    assert m.posted == []
    return res['field']


def _first(**opts):
    data = _created(**{f'disk_{k}': v for k, v in opts.items()})
    return data[f"{opts.get('type', 'scsi')}0"]


def _extra(bus='scsi', **opts):
    data = _created(additional_disks=[dict({'type': bus, 'size': '4', 'discard': False, 'iothread': False}, **opts)])
    return data[f'{bus}1']


@pytest.mark.parametrize('bus', ['scsi', 'virtio'])
def test_read_only_on_scsi_and_virtio(bus):
    assert _created(disk_type=bus, disk_ro=True)[f'{bus}0'] == f'{FIRST},ro=1'
    assert _extra(bus, ro=True) == 'local-lvm:4,ro=1'


@pytest.mark.parametrize('bus', ['sata', 'ide'])
def test_read_only_elsewhere_is_refused(bus):
    assert _field(disk_type=bus, disk_ro=True) == 'disk_ro'
    assert _field(additional_disks=[{'type': bus, 'size': '4', 'ro': True}]) == 'additional_disks[0].ro'


@pytest.mark.parametrize('key', ['backup', 'replicate'])
def test_out_of_backups_and_replication_only_when_unticked(key):
    assert _first(**{key: False}) == f'{FIRST},{key}=0'
    assert _first(**{key: '0'}) == f'{FIRST},{key}=0'
    assert _first(**{key: True}) == FIRST
    assert _first() == FIRST
    assert _extra(**{key: False}) == f'local-lvm:4,{key}=0'
    assert _extra() == 'local-lvm:4'


@pytest.mark.parametrize('aio', ['io_uring', 'native', 'threads'])
def test_async_io_modes(aio):
    assert _first(aio=aio) == f'{FIRST},aio={aio}'
    assert _extra(aio=aio) == f'local-lvm:4,aio={aio}'


@pytest.mark.parametrize('aio', ['posix', 'NATIVE', 'native,cache=unsafe'])
def test_an_async_io_mode_pve_does_not_have_is_refused(aio):
    assert _field(disk_aio=aio) == 'disk_aio'
    assert _field(additional_disks=[{'size': '4', 'aio': aio}]) == 'additional_disks[0].aio'


def test_the_unsafe_cache_is_taken():
    assert _first(cache='unsafe') == f'{FIRST},cache=unsafe'


@pytest.mark.parametrize('opts, sent', [
    ({'mbps_rd': 100}, 'mbps_rd=100'),
    ({'mbps_wr': '12.5'}, 'mbps_wr=12.5'),
    ({'mbps_rd': 1.125}, 'mbps_rd=1.125'),
    ({'iops_rd': 10}, 'iops_rd=10'),
    ({'iops_wr': '5000'}, 'iops_wr=5000'),
    ({'mbps_rd': 100, 'mbps_rd_max': 200}, 'mbps_rd=100,mbps_rd_max=200'),
    ({'mbps_wr': 50, 'mbps_wr_max': 50}, 'mbps_wr=50,mbps_wr_max=50'),
    ({'iops_rd': 100, 'iops_rd_max': 1000}, 'iops_rd=100,iops_rd_max=1000'),
    ({'iops_wr': 100, 'iops_wr_max': '100'}, 'iops_wr=100,iops_wr_max=100'),
    ({'mbps_rd': 10, 'mbps_wr': 20, 'iops_rd': 30, 'iops_wr': 40},
     'mbps_rd=10,mbps_wr=20,iops_rd=30,iops_wr=40'),
    ({'mbps_rd': '', 'mbps_rd_max': ''}, ''),
])
def test_limits_and_bursts(opts, sent):
    tail = f',{sent}' if sent else ''
    assert _first(**opts) == FIRST + tail
    assert _extra(**opts) == 'local-lvm:4' + tail


@pytest.mark.parametrize('opts, bad', [
    ({'mbps_rd': 0.5}, 'mbps_rd'),
    ({'mbps_wr': '1.2345'}, 'mbps_wr'),
    ({'mbps_rd': '10,iops_rd=1'}, 'mbps_rd'),
    ({'mbps_rd': 10 ** 7}, 'mbps_rd'),
    ({'mbps_rd': True}, 'mbps_rd'),
    ({'iops_rd': 9}, 'iops_rd'),
    ({'iops_wr': 12.5}, 'iops_wr'),
    ({'mbps_rd_max': 100}, 'mbps_rd_max'),
    ({'iops_wr_max': 100}, 'iops_wr_max'),
    ({'mbps_wr': 100, 'mbps_wr_max': 50}, 'mbps_wr_max'),
    ({'iops_rd': 100, 'iops_rd_max': 99}, 'iops_rd_max'),
])
def test_a_limit_pve_or_qemu_would_not_take_is_refused(opts, bad):
    assert _field(**{f'disk_{k}': v for k, v in opts.items()}) == f'disk_{bad}'
    assert _field(additional_disks=[{'size': '4'}, dict({'size': '4'}, **opts)]) == f'additional_disks[1].{bad}'


def test_slots_stay_as_they_were():
    data = _created(disk_type='scsi', disk_ro=True, virtio_iso='local:iso/virtio.iso',
                    additional_disks=[{'type': 'ide', 'size': '4', 'backup': False},
                                      {'type': 'scsi', 'size': '4', 'aio': 'threads'},
                                      {'type': 'sata', 'size': '4', 'mbps_rd': 5}])
    disks = {k: v for k, v in data.items() if str(v).startswith('local-lvm:')}
    assert disks == {'scsi0': 'local-lvm:8,ro=1', 'ide1': 'local-lvm:4,discard=on,backup=0',
                     'scsi1': 'local-lvm:4,discard=on,aio=threads', 'sata1': 'local-lvm:4,discard=on,mbps_rd=5'}
    assert data['ide2'] == 'none,media=cdrom' and data['ide3'] == 'local:iso/virtio.iso,media=cdrom'
