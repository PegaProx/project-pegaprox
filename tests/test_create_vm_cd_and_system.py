"""The CD drive, firmware, display, machine and CPU of a new VM as PVE's wizard sets them.

- PVE's OS step has three choices for the CD drive: an ISO, the node's physical drive, no
  media. The create took an ISO or nothing; cd_mode picks one of the three now.
- "Add EFI Disk" can be unticked in PVE's wizard; an OVMF VM always got an efidisk0 here.
  efi_disk=false leaves it out (the machine still becomes q35 when none was chosen).
- bios, ostype, machine, vga and cpu went into PVE as given. A machine or a CPU type with a
  comma added options of their own (viommu=, flags outside the VM-specific set); each is
  checked against qemu-server's enum or pattern now.
- cpu_flags sets the VM-specific CPU flags of qemu-server's CPUFlags.pm: cpu=<type>,flags=+a;-b.
  nested-virt came with qemu-server 9.0.27; an older node refuses the create with it.
"""
import pytest

from pegaprox.core import migration_tunnel
from test_create_vm_sends_what_pve_does import _created, _refused
from test_start_after_create import VM, _manager


@pytest.fixture(autouse=True)
def _fresh_versions():
    migration_tunnel.reset_for_tests()
    yield
    migration_tunnel.reset_for_tests()


def _field(**config):
    m = _manager()
    res = m.create_vm('n1', dict(dict(VM, storage='local-lvm', disk_size='8'), **config))
    assert res['success'] is False and res['code'] == 'INVALID_CREATE', res
    assert m.posted == []
    return res['field']


# ---- CD drive -------------------------------------------------------------------------------

@pytest.mark.parametrize('config, ide2', [
    ({'cd_mode': 'iso', 'iso': 'local:iso/debian.iso'}, 'local:iso/debian.iso,media=cdrom'),
    ({'cd_mode': 'cdrom'}, 'cdrom,media=cdrom'),
    ({'cd_mode': 'cdrom', 'iso': 'local:iso/debian.iso'}, 'cdrom,media=cdrom'),
    ({'cd_mode': 'none'}, 'none,media=cdrom'),
    ({'cd_mode': 'none', 'iso': 'local:iso/debian.iso'}, 'none,media=cdrom'),
    ({'iso': 'local:iso/debian.iso'}, 'local:iso/debian.iso,media=cdrom'),
    ({}, 'none,media=cdrom'),
])
def test_the_cd_drive_takes_each_of_pves_three_choices(config, ide2):
    data = _created(**config)
    assert data['ide2'] == ide2
    assert data['boot'] == 'order=scsi0;ide2;net0'


@pytest.mark.parametrize('iso', [None, '', 'none'])
def test_the_iso_choice_without_an_iso_is_refused(iso):
    assert _field(cd_mode='iso', iso=iso) == 'iso'


@pytest.mark.parametrize('mode', ['usb', 'CDROM', '/dev/sr0', 'cdrom,media=disk'])
def test_a_cd_choice_pve_does_not_have_is_refused(mode):
    assert _field(cd_mode=mode) == 'cd_mode'


# ---- EFI disk -------------------------------------------------------------------------------

@pytest.mark.parametrize('off', [False, 0, '0'])
def test_ovmf_without_the_efi_disk(off):
    data = _created(bios='ovmf', efi_disk=off)
    assert 'efidisk0' not in data
    assert data['bios'] == 'ovmf' and data['machine'] == 'q35'


@pytest.mark.parametrize('on', [True, None])
def test_ovmf_keeps_its_efi_disk_by_default(on):
    config = {'bios': 'ovmf', 'efi_pre_enroll': True}
    if on is not None:
        config['efi_disk'] = on
    assert _created(**config)['efidisk0'] == 'local-lvm:1,efitype=4m,pre-enrolled-keys=1'


# ---- firmware, OS, machine, display ---------------------------------------------------------

@pytest.mark.parametrize('bios', ['uefi', 'OVMF', 'seabios,x=1'])
def test_a_firmware_pve_does_not_have_is_refused(bios):
    assert _field(bios=bios) == 'bios'


@pytest.mark.parametrize('ostype', ['linux', 'win12', 'l26,x=1'])
def test_an_os_type_pve_does_not_have_is_refused(ostype):
    assert _field(ostype=ostype) == 'ostype'


@pytest.mark.parametrize('ostype', ['l26', 'win11', 'w2k', 'solaris', 'other'])
def test_pves_os_types_are_taken(ostype):
    assert _created(ostype=ostype)['ostype'] == ostype


@pytest.mark.parametrize('machine, sent', [('q35', 'q35'), ('i440fx', 'pc'), ('pc', 'pc'),
                                           ('pc-q35-10.1+pve1', 'pc-q35-10.1+pve1'),
                                           ('pc-i440fx-9.2', 'pc-i440fx-9.2'), ('pc-9.0', 'pc-9.0')])
def test_machine_types_pve_takes(machine, sent):
    assert _created(machine=machine)['machine'] == sent


@pytest.mark.parametrize('machine', ['q35,viommu=intel', 'pc-q35-10.1,enable-s3=1', 'q36', 'pc-q35', 7,
                                     'pc-q35-' + '1.' * 20 + '1'])
def test_a_machine_with_options_or_another_name_is_refused(machine):
    assert _field(machine=machine) == 'machine'


@pytest.mark.parametrize('vga', ['std', 'qxl2', 'virtio-gl', 'none', 'cirrus'])
def test_a_display_type_goes_out_as_it_is(vga):
    assert _created(vga=vga)['vga'] == vga


@pytest.mark.parametrize('n', range(4))
def test_a_serial_display_gets_its_port(n):
    data = _created(vga=f'serial{n}')
    assert data['vga'] == f'serial{n}' and data[f'serial{n}'] == 'socket'


@pytest.mark.parametrize('vga', ['std,memory=512', 'serial0,clipboard=vnc', 'Std', 'qxl;x', ['std']])
def test_a_display_with_options_is_refused(vga):
    assert _field(vga=vga) == 'vga'


# ---- CPU type and flags ---------------------------------------------------------------------

@pytest.mark.parametrize('cpu', ['x86-64-v2-AES', 'host', 'Skylake-Server-noTSX-IBRS', 'EPYC-v4',
                                 'custom-lab.1', 'max'])
def test_cpu_models_are_taken(cpu):
    assert _created(cpu=cpu)['cpu'] == cpu


@pytest.mark.parametrize('cpu', ['host,flags=+aes', 'host,reported-model=kvm64', '-host', 'host flags',
                                 'x' * 65, ['host']])
def test_a_cpu_type_with_options_is_refused(cpu):
    assert _field(cpu=cpu) == 'cpu'


def test_cpu_flags_go_into_the_cpu_option():
    data = _created(cpu='x86-64-v2-AES', cpu_flags={'pcid': '-', 'aes': '+', 'md-clear': ''})
    assert data['cpu'] == 'x86-64-v2-AES,flags=+aes;-pcid'
    assert _created(cpu='host', cpu_flags={})['cpu'] == 'host'
    assert _created(cpu='host', cpu_flags={'aes': None})['cpu'] == 'host'


@pytest.mark.parametrize('flags', [{'vmx': '+'}, {'aes': 'on'}, {'aes;+vmx': '+'}, ['+aes'], '+aes'])
def test_a_flag_outside_the_vm_specific_set_is_refused(flags):
    assert _field(cpu='host', cpu_flags=flags) == 'cpu_flags'


def test_flags_need_a_cpu_type():
    assert _field(cpu_flags={'aes': '+'}) == 'cpu'


def test_nested_virt_needs_qemu_server_9_0_27(monkeypatch):
    for have, ok in (((9, 0, 26), False), ((9, 0, 27), True), (None, True)):
        monkeypatch.setattr(migration_tunnel, 'packages',
                            lambda mgr, node, h=have: {'qemu-server': h} if h else None)
        m = _manager()
        res = m.create_vm('n1', dict(VM, cpu='host', cpu_flags={'nested-virt': '+'}))
        if ok:
            assert res['success'] is True, res
            assert m.posted[0][1]['cpu'] == 'host,flags=+nested-virt'
        else:
            assert res['success'] is False and res['field'] == 'cpu_flags', res
            assert '9.0.27' in res['error'] and '9.0.26' in res['error']
            assert m.posted == []


def test_other_flags_ask_no_version(monkeypatch):
    monkeypatch.setattr(migration_tunnel, 'packages', lambda mgr, node: pytest.fail('versions read'))
    assert _created(cpu='host', cpu_flags={'aes': '+'})['cpu'] == 'host,flags=+aes'
