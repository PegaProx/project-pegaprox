"""Names of a create are ASCII as Proxmox VE's patterns are, and a switch written as text is
read the way it says.

- The tag, storage, ISO, template and HA group patterns of the create were compiled with
  IGNORECASE. Python folds Unicode there: [a-z] also matched the long s (U+017F), the Kelvin
  sign (U+212A) and the dotted and dotless i, so 'K8s' with a Kelvin sign went to Proxmox VE as
  a tag the UI refuses. They spell out A-Z now and take ASCII only.
- protection was read as truthy, so 'false' from an API client sent protection=1, and the
  other switches of the create knew no 'false' either: ro, quota, net_none, host-managed and
  the container features turned on, backup and replication stayed on. False, 0, '0', 'false',
  'off' and 'no' are off for every one of them now. A privileged container is still only made
  for an explicit false or 0: 'unprivileged' keeps its reading.
"""
import pytest

from pegaprox.core.manager import CreateRefused, ct_create_params, guest_tags, vm_create_params
from test_start_after_create import CT, VM

FOLDED = ['ſ', 'K', 'ı', 'İ']     # long s, Kelvin sign, dotless i, dotted I
OFF = [False, 0, '0', 'false', 'False', 'off', 'no', ' false ']
ON = [True, 1, '1', 'true', 'on', 'yes']
KINDS = [('qemu', VM), ('lxc', CT)]


def _built(kind, base, **more):
    return (vm_create_params if kind == 'qemu' else ct_create_params)(dict(base, **more), 100)


def _field(kind, base, **more):
    with pytest.raises(CreateRefused) as e:
        _built(kind, base, **more)
    return e.value.field


@pytest.mark.parametrize('ch', FOLDED)
def test_a_tag_with_a_letter_that_folds_to_ascii_is_refused(ch):
    with pytest.raises(CreateRefused):
        guest_tags([f'{ch}8s'])
    with pytest.raises(CreateRefused):
        guest_tags(f'web;{ch}')
    assert guest_tags(['K8s', 'web_1', 'a.b+c-d']) == ['K8s', 'web_1', 'a.b+c-d']


@pytest.mark.parametrize('kind, base', KINDS, ids=['vm', 'ct'])
@pytest.mark.parametrize('ch', FOLDED)
def test_storage_names_with_such_a_letter_are_refused(kind, base, ch):
    assert _field(kind, base, storage=f'local-{ch}vm') == 'storage'
    assert _built(kind, base, storage='Local-LVM')


@pytest.mark.parametrize('ch', FOLDED)
def test_iso_and_template_names_with_such_a_letter_are_refused(ch):
    assert _field('qemu', VM, iso=f'{ch}ocal:iso/a.iso') == 'iso'
    assert _field('lxc', CT, template=f'{ch}ocal:vztmpl/x.tar.zst') == 'template'
    assert _built('qemu', VM, iso='local:iso/a.iso')['ide2'].startswith('local:iso/a.iso')


@pytest.mark.parametrize('kind, base', KINDS, ids=['vm', 'ct'])
@pytest.mark.parametrize('value', OFF, ids=repr)
def test_protection_off(kind, base, value):
    assert 'protection' not in _built(kind, base, protection=value)


@pytest.mark.parametrize('kind, base', KINDS, ids=['vm', 'ct'])
@pytest.mark.parametrize('value', ON, ids=repr)
def test_protection_on(kind, base, value):
    assert _built(kind, base, protection=value)['protection'] == '1'


@pytest.mark.parametrize('value', OFF, ids=repr)
def test_the_vm_switches_off_by_default_stay_off(value):
    data = _built('qemu', VM, storage='local-lvm', disk_size='8', disk_type='scsi', disk_ro=value, net_none=value,
                  additional_disks=[{'type': 'scsi', 'size': '4', 'ro': value}])
    assert 'ro=1' not in data['scsi0'] and 'ro=1' not in data['scsi1'], data
    assert 'net0' in data


@pytest.mark.parametrize('value', OFF, ids=repr)
def test_the_vm_switches_on_by_default_go_off(value):
    data = _built('qemu', VM, storage='local-lvm', disk_size='8', disk_backup=value, disk_replicate=value,
                  allow_ksm=value, bios='ovmf', efi_disk=value)
    assert 'backup=0' in data['scsi0'] and 'replicate=0' in data['scsi0'], data
    assert data['allow-ksm'] == 0 and 'efidisk0' not in data, data
    assert _built('qemu', VM, ballooning=value)['balloon'] == 0


@pytest.mark.parametrize('value', OFF, ids=repr)
def test_the_container_switches(value):
    data = _built('lxc', CT, unprivileged=False, rootfs_quota=value, rootfs_replicate=value, mknod=value,
                  keyctl=value, nesting=value, net_host_managed=value,
                  additional_disks=[{'size': '2', 'path': '/srv', 'ro': value, 'backup': value}])
    assert 'quota=1' not in data['rootfs'] and 'replicate=0' in data['rootfs'], data
    assert 'ro=1' not in data['mp0'] and 'backup=1' not in data['mp0'], data
    assert 'features' not in data, data
    assert 'host-managed' not in data['net0'], data


@pytest.mark.parametrize('value', ON, ids=repr)
def test_the_switches_on(value):
    vm = _built('qemu', VM, storage='local-lvm', disk_size='8', disk_type='scsi', disk_ro=value)
    assert 'ro=1' in vm['scsi0']
    assert 'net0' not in _built('qemu', VM, net_none=value)
    ct = _built('lxc', CT, unprivileged=False, rootfs_quota=value, mknod=value)
    assert 'quota=1' in ct['rootfs'] and ct['features'] == 'mknod=1', ct


@pytest.mark.parametrize('value', ['false', 'off', 'no', None, ''], ids=repr)
def test_unprivileged_keeps_its_reading(value):
    # only an explicit false or 0 makes a privileged container, as before
    assert _built('lxc', CT, unprivileged=value)['unprivileged'] == '1'
    assert _built('lxc', CT, unprivileged=False)['unprivileged'] == '0'
