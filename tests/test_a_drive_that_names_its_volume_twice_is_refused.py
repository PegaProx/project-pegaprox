"""A drive or mount point value that names its volume twice is refused by the config route.

Proxmox VE keeps a volume= written after a bare or file= volume: 'vm-100-disk-0,volume=
local-lvm:500' is a new 500 GB disk to it. The tenant quota (rbac.drive_property), the create's
storage check and the OCFS2 fill check read the first volume of a string and counted the
existing disk, nothing. No client of ours writes a volume twice, so the config route turns
such a value down before any of them reads it, whoever the caller is. MK Jan 2027
"""
import pytest

import pegaprox.utils.rbac as rbac
from pegaprox.api.vms import _volume_named_twice

from tests.test_trustfix_attack_quota import CL, _mgr, _tenant, _tina

TWICE = [
    ('qemu', {'scsi3': 'file=local-lvm:vm-100-disk-0,volume=local-lvm:500'}),
    ('qemu', {'scsi3': 'local-lvm:vm-100-disk-0,volume=local-lvm:500'}),
    ('qemu', {'scsi3': 'volume=local-lvm:vm-100-disk-0,volume=local-lvm:500'}),
    ('qemu', {'scsi3': 'ssd=1,local-lvm:vm-100-disk-0,discard=on,volume=local-lvm:500'}),
    ('qemu', {'virtio2': 'file=ocfsdata:vm-100-disk-0,volume=ocfsdata:500'}),
    ('qemu', {'scsi3': 'file=local-lvm:vm-100-disk-0,volume=/dev/sda'}),
    ('lxc', {'mp1': 'local-lvm:vm-100-disk-1,volume=local-lvm:500,mp=/data'}),
    ('lxc', {'rootfs': 'volume=local-lvm:vm-100-disk-0,volume=local-lvm:500'}),
]

ONCE = [
    ('qemu', {'scsi0': 'local-lvm:vm-100-disk-0,ssd=1,discard=on'}),
    ('qemu', {'scsi0': 'file=local-lvm:vm-100-disk-0,ssd=1'}),
    ('qemu', {'scsi0': 'iothread=1,volume=local-lvm:vm-100-disk-0'}),
    ('qemu', {'ide2': 'none,media=cdrom'}),
    ('lxc', {'mp0': 'local-lvm:vm-100-disk-1,mp=/data,backup=1'}),
]


@pytest.mark.parametrize('vm_type,updates', TWICE)
def test_the_helper_names_the_key(vm_type, updates):
    assert _volume_named_twice(updates) == next(iter(updates))


@pytest.mark.parametrize('vm_type,updates', ONCE + [
    ('qemu', {'scsi1': 'local-lvm:0,import-from=local:import/disk.qcow2'}),
    ('qemu', {'net0': 'virtio,bridge=vmbr0', 'description': 'a,b,c'}),
])
def test_a_volume_written_once_is_no_double(vm_type, updates):
    assert _volume_named_twice(updates) is None


def test_the_quota_reader_still_counts_the_first_volume():
    """What the route keeps away from it: the first volume counts, the existing disk is 0 GB."""
    assert rbac.drive_new_gb('scsi3', 'file=local-lvm:vm-100-disk-0,volume=local-lvm:500') == 0.0


@pytest.mark.parametrize('confined', [False, True], ids=['tenant-admin', 'confined-user'])
@pytest.mark.parametrize('vm_type,updates', TWICE)
def test_the_config_route_refuses_a_volume_named_twice(api, seed, vm_type, updates, confined):
    _tenant(seed.db)                                  # disk 20 of 20 GB in use
    m = _mgr(api)
    if confined:
        seed.tenant('default', [])
        u = seed.user('alice', role='user', tenant_id='acme')
        seed.vm_acl(CL, 100, ['alice'], permissions=['vm.view', 'vm.config'])
    else:
        u = _tina(seed)
    r = api.as_user(u).put(f'/api/clusters/{CL}/vms/pve1/{vm_type}/100/config', json=updates)
    assert r.status_code == 400, r.get_data(as_text=True)
    assert 'names its volume more than once' in r.get_json()['error']
    m.update_vm_config.assert_not_called()


@pytest.mark.parametrize('vm_type,updates', ONCE)
def test_a_drive_written_once_still_goes_out(api, seed, vm_type, updates):
    _tenant(seed.db, quota_max_disk_gb=1000)
    m = _mgr(api)
    r = api.as_user(_tina(seed)).put(f'/api/clusters/{CL}/vms/pve1/{vm_type}/100/config', json=updates)
    assert r.status_code == 200, r.get_data(as_text=True)
    m.update_vm_config.assert_called_once()
