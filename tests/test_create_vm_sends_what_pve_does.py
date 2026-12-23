"""A VM made in the create dialog gets what Proxmox VE's own wizard gives it.

- Ballooning unticked with a minimum typed kept ballooning on (the minimum was read first),
  and shares=1000 was written into every config. Off is now balloon=0; a minimum equal to
  the memory is none; shares go out only below the memory and only when not PVE's 1000.
- scsihw went out only when the first disk was SCSI, so a SCSI disk next to a VirtIO or
  SATA first disk sat on PVE's default LSI controller.
- The IO thread went to SCSI disks only. PVE offers it for VirtIO Block too, and on SCSI
  only behind VirtIO SCSI single (qemu-server ignores it elsewhere, with a warning at each
  start).
- With BIOS OVMF a chosen i440fx machine was turned into q35. PVE runs OVMF on i440fx;
  only a VM without a chosen machine gets q35.
- VGA "Serial N" left out the serial port the terminal needs (PVE adds serialN=socket).
- "No ISO" made no CD drive at all; PVE's "Do not use any media" makes an empty one.
- An additional IDE disk took ide2 or ide3, the CD drives' slots.
"""
import pytest

from test_start_after_create import VM, _manager


def _created(**config):
    m = _manager()
    res = m.create_vm('n1', dict(dict(VM, storage='local-lvm', disk_size='8', memory=4096), **config))
    assert res['success'] is True, res
    return m.posted[0][1]


def _refused(**config):
    m = _manager()
    res = m.create_vm('n1', dict(dict(VM, storage='local-lvm', disk_size='8', memory=4096), **config))
    assert res['success'] is False and res['code'] == 'INVALID_CREATE', res
    assert m.posted == []
    return res['error']


# ---- ballooning ---------------------------------------------------------------------------

@pytest.mark.parametrize('min_memory', ['', None, 1024, 4096])
def test_ballooning_off_is_balloon_0_whatever_minimum_was_typed(min_memory):
    data = _created(ballooning=False, min_memory=min_memory, shares=2000)
    assert data['balloon'] == 0
    assert 'shares' not in data


def test_a_minimum_below_the_memory_is_sent_with_shares_other_than_the_default():
    data = _created(ballooning=True, min_memory=1024, shares=2000)
    assert data['balloon'] == 1024 and data['shares'] == 2000
    data = _created(ballooning=True, min_memory=1024, shares=1000)
    assert data['balloon'] == 1024 and 'shares' not in data


@pytest.mark.parametrize('min_memory', ['', None, 4096, '4096'])
def test_no_minimum_or_the_memory_itself_writes_neither_balloon_nor_shares(min_memory):
    data = _created(ballooning=True, min_memory=min_memory, shares=1000)
    assert 'balloon' not in data and 'shares' not in data
    data = _created(min_memory=min_memory, shares=3000)
    assert 'balloon' not in data and 'shares' not in data


def test_a_minimum_above_the_memory_is_refused():
    assert 'Minimum memory' in _refused(ballooning=True, min_memory=8192)


# ---- the SCSI controller --------------------------------------------------------------------

@pytest.mark.parametrize('first', ['virtio', 'sata', 'ide'])
def test_a_scsi_disk_next_to_another_first_disk_gets_the_chosen_controller(first):
    data = _created(disk_type=first, scsihw='virtio-scsi-single', additional_disks=[{'type': 'scsi', 'size': '4'}])
    assert data['scsihw'] == 'virtio-scsi-single'
    assert data['scsi1'].startswith('local-lvm:4')


def test_no_scsi_disk_no_controller():
    data = _created(disk_type='virtio', scsihw='virtio-scsi-single', additional_disks=[{'type': 'sata', 'size': '4'}])
    assert 'scsihw' not in data


def test_a_scsi_first_disk_still_sends_it():
    assert _created(disk_type='scsi', scsihw='megasas')['scsihw'] == 'megasas'


# ---- IO threads ---------------------------------------------------------------------------

def _opts(drive):
    return drive.split(',')[1:]


def test_a_virtio_block_disk_gets_its_io_thread():
    data = _created(disk_type='virtio', disk_iothread=True, additional_disks=[{'type': 'virtio', 'size': '4'}])
    assert 'iothread=1' in _opts(data['virtio0'])
    assert 'iothread=1' in _opts(data['virtio1'])


@pytest.mark.parametrize('hw,want', [('virtio-scsi-single', True), ('virtio-scsi-pci', False), ('lsi', False),
                                     ('megasas', False)])
def test_scsi_disks_get_it_behind_virtio_scsi_single_only(hw, want):
    data = _created(disk_type='scsi', scsihw=hw, disk_iothread=True, additional_disks=[{'type': 'scsi', 'size': '4'}])
    assert ('iothread=1' in _opts(data['scsi0'])) is want
    assert ('iothread=1' in _opts(data['scsi1'])) is want


@pytest.mark.parametrize('bus', ['sata', 'ide'])
def test_sata_and_ide_have_none(bus):
    data = _created(disk_type=bus, disk_iothread=True, additional_disks=[{'type': bus, 'size': '4'}])
    assert not [d for d in (data[f'{bus}0'], data[f'{bus}1']) if 'iothread=1' in d]


def test_the_box_unticked_gives_none():
    data = _created(disk_type='virtio', disk_iothread=False, additional_disks=[{'type': 'virtio', 'size': '4',
                                                                                 'iothread': False}])
    assert 'iothread=1' not in data['virtio0'] and 'iothread=1' not in data['virtio1']


# ---- machine with OVMF ------------------------------------------------------------------------

@pytest.mark.parametrize('machine,want', [('i440fx', 'pc'), ('pc', 'pc'), ('q35', 'q35'),
                                          ('pc-i440fx-9.2+pve1', 'pc-i440fx-9.2+pve1'), (None, 'q35'), ('', 'q35')])
def test_ovmf_keeps_the_chosen_machine(machine, want):
    data = _created(bios='ovmf', machine=machine)
    assert data['machine'] == want
    assert data['efidisk0'].startswith('local-lvm:1,efitype=4m')


def test_seabios_without_a_machine_sends_none():
    assert 'machine' not in _created(bios='seabios', machine='')


# ---- serial display ---------------------------------------------------------------------------

@pytest.mark.parametrize('n', ['0', '3'])
def test_a_serial_display_gets_its_socket(n):
    data = _created(vga=f'serial{n}')
    assert data['vga'] == f'serial{n}' and data[f'serial{n}'] == 'socket'


@pytest.mark.parametrize('vga', ['std', 'qxl', 'virtio', 'none'])
def test_other_displays_get_no_serial_port(vga):
    assert not [k for k in _created(vga=vga) if k.startswith('serial')]


# ---- the CD drive -----------------------------------------------------------------------------

@pytest.mark.parametrize('iso', ['', None, False, 'none', 'absent'])
def test_no_iso_still_makes_an_empty_cd_drive(iso):
    data = _created(**({} if iso == 'absent' else {'iso': iso}))
    assert data['ide2'] == 'none,media=cdrom'
    assert data['boot'] == 'order=scsi0;ide2;net0'


def test_an_iso_goes_into_that_drive():
    data = _created(iso='local:iso/debian-13.iso', disk_type='virtio')
    assert data['ide2'] == 'local:iso/debian-13.iso,media=cdrom'
    assert data['boot'] == 'order=virtio0;ide2;net0'


# ---- IDE slots --------------------------------------------------------------------------------

def test_ide_disks_go_around_the_cd_drives():
    data = _created(disk_type='ide', additional_disks=[{'type': 'ide', 'size': '4'}, {'type': 'ide', 'size': '5'}])
    assert data['ide0'].startswith('local-lvm:8') and data['ide1'].startswith('local-lvm:4')
    assert data['ide2'] == 'none,media=cdrom'
    assert data['ide3'].startswith('local-lvm:5')


def test_with_a_driver_cd_there_is_one_ide_slot_left():
    common = dict(disk_type='scsi', virtio_iso='local:iso/virtio-win.iso')
    data = _created(additional_disks=[{'type': 'ide', 'size': '4'}], **common)
    assert data['ide1'].startswith('local-lvm:4') and data['ide3'] == 'local:iso/virtio-win.iso,media=cdrom'
    assert 'IDE slot' in _refused(additional_disks=[{'type': 'ide', 'size': '4'}, {'type': 'ide', 'size': '4'}],
                                  **common)


@pytest.mark.parametrize('bus,extra', [('scsi', 30), ('virtio', 15), ('sata', 5)])
def test_a_bus_takes_as_many_disks_as_pve_has_slots(bus, extra):
    data = _created(disk_type=bus, additional_disks=[{'type': bus, 'size': '1'}] * extra)
    assert f'{bus}{extra}' in data
    _refused(disk_type=bus, additional_disks=[{'type': bus, 'size': '1'}] * (extra + 1))
