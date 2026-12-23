"""The tenant quota counts every disk a VM or container create asks for.

The create routes counted `disk_size` alone: the first disk of a VM, the rootfs of a
container. Additional disks, mount points and the EFI and TPM volumes went to Proxmox VE
uncounted, so a tenant with a disk quota could add a 2 TB mount point to an 8 GB container.
A size that was no plain number ('32,backup=1') made float() raise and the quota skip its
whole check, while the manager glued the text into the drive string as it was.

The routes now build the request as the manager sends it and count each new volume of it;
a size that is no number is a 400 before anything is counted or created.
"""
import pytest

import pegaprox.utils.rbac as rbac

CID = 'cluster_1'
TEMPLATE = 'local:vztmpl/debian-13-standard_13.1-1_amd64.tar.zst'


def _tenant(db, disk_gb, enforce='block'):
    db.save_tenant('acme', {'id': 'acme', 'name': 'Acme', 'clusters': [CID], 'quota_enforcement': enforce,
                            'quota_max_vms': 0, 'quota_max_cores': 0, 'quota_max_memory_gb': 0,
                            'quota_max_disk_gb': disk_gb})
    rbac.invalidate_tenants_cache()


@pytest.fixture
def rig(api, seed):
    seed.tenant('default', [])
    m = api.make_fake_manager(CID, create_vm={'success': True, 'vmid': 120},
                              create_container={'success': True, 'vmid': 121})
    m.is_connected = True
    m.config.name = CID
    m.host, m.api_port = '192.0.2.10', 8006
    m.get_vm_resources = lambda max_age=0: []        # the tenant has no guest yet
    api.set_manager(CID, m)
    user = api.as_user(seed.user('tina', role='admin', tenant_id='acme'))

    class Rig:
        mgr = m

        @staticmethod
        def vm(**body):
            return user.post(f'/api/clusters/{CID}/nodes/pve1/qemu',
                             json=dict({'vmid': 120, 'name': 'a', 'cores': 1, 'memory': 512,
                                        'storage': 'local-lvm', 'disk_size': '32'}, **body))

        @staticmethod
        def ct(**body):
            return user.post(f'/api/clusters/{CID}/nodes/pve1/lxc',
                             json=dict({'vmid': 121, 'hostname': 'a', 'template': TEMPLATE, 'password': 'root-pw-1',
                                        'cores': 1, 'memory': 512, 'storage': 'local-lvm', 'disk_size': '8'},
                                       **body))
    return Rig


def _over(r):
    assert r.status_code == 403, r.get_data(as_text=True)
    assert r.get_json()['quota']['violations'] == ['disk']


def test_an_additional_disk_counts(rig, seed):
    _tenant(seed.db, 40)
    _over(rig.vm(additional_disks=[{'type': 'scsi', 'storage': 'local-lvm', 'size': '16'}]))
    rig.mgr.create_vm.assert_not_called()
    assert rig.vm(additional_disks=[{'type': 'scsi', 'storage': 'local-lvm', 'size': '8'}]).status_code == 200


def test_every_additional_disk_counts(rig, seed):
    _tenant(seed.db, 40)
    _over(rig.vm(disk_size='8', additional_disks=[{'size': '16'}, {'size': '16', 'type': 'sata'}, {'size': '4G'}]))
    assert rig.vm(disk_size='8', additional_disks=[{'size': '16'}, {'size': '16'}]).status_code == 200


@pytest.mark.parametrize('extra', [{'bios': 'ovmf'}, {'tpm_storage': 'local-lvm'}], ids=['efi', 'tpm'])
def test_the_efi_and_tpm_volumes_count(rig, seed, extra):
    # a few MiB each, past a quota the disk alone fills exactly
    _tenant(seed.db, 32)
    _over(rig.vm(**extra))
    assert rig.vm(bios='seabios').status_code == 200


def test_a_mount_point_counts(rig, seed):
    _tenant(seed.db, 100)
    _over(rig.ct(additional_disks=[{'storage': 'local-lvm', 'size': '2000', 'path': '/srv'}]))
    rig.mgr.create_container.assert_not_called()
    assert rig.ct(additional_disks=[{'storage': 'local-lvm', 'size': '50', 'path': '/srv'}]).status_code == 200


def test_every_mount_point_counts(rig, seed):
    _tenant(seed.db, 100)
    _over(rig.ct(additional_disks=[{'size': '50', 'path': '/a'}, {'size': '50', 'path': '/b'}]))


def test_a_disk_without_a_size_counts_at_the_size_it_gets(rig, seed):
    # the manager creates 32 GiB for a VM and 8 GiB for a container without a size
    _tenant(seed.db, 20)
    _over(rig.vm(disk_size=None))
    _tenant(seed.db, 7)
    _over(rig.ct(disk_size=None))


def test_a_warning_quota_counts_the_same_and_lets_it_through(rig, seed):
    _tenant(seed.db, 40, enforce='warn')
    r = rig.vm(additional_disks=[{'size': '16'}])
    assert r.status_code == 200
    rig.mgr.create_vm.assert_called_once()


ODD_SIZES = ['32,backup=1', '32,import-from=/dev/sda', 'nan', 'inf', '-5', '0', '1e3', '0x20', '', ' ', '32 GB',
             True, [32], {'size': 32}]


@pytest.mark.parametrize('size', ODD_SIZES)
@pytest.mark.parametrize('where', ['disk', 'additional'])
def test_a_vm_size_that_is_no_number_is_refused_not_skipped(rig, seed, size, where):
    _tenant(seed.db, 1000)
    r = rig.vm(disk_size=size) if where == 'disk' else rig.vm(additional_disks=[{'size': size}])
    assert r.status_code == 400, r.get_data(as_text=True)
    assert r.get_json()['code'] == 'INVALID_CREATE'
    rig.mgr.create_vm.assert_not_called()


@pytest.mark.parametrize('size', ODD_SIZES)
@pytest.mark.parametrize('where', ['rootfs', 'mount'])
def test_a_container_size_that_is_no_number_is_refused_not_skipped(rig, seed, size, where):
    _tenant(seed.db, 1000)
    r = rig.ct(disk_size=size) if where == 'rootfs' else rig.ct(additional_disks=[{'size': size, 'path': '/srv'}])
    assert r.status_code == 400, r.get_data(as_text=True)
    rig.mgr.create_container.assert_not_called()


def test_the_hold_takes_the_whole_size(rig, seed, monkeypatch):
    _tenant(seed.db, 1000)
    held = []
    real = rbac.quota_hold
    monkeypatch.setattr(rbac, 'quota_hold', lambda tid, cid, adds, **kw: held.append(adds) or real(tid, cid, adds, **kw))
    assert rig.vm(bios='ovmf', tpm_storage='local-lvm',
                  additional_disks=[{'size': '16'}, {'size': '0.5'}]).status_code == 200
    assert round(held[0]['disk_gb'], 4) == round(32 + 16 + 0.5 + 2 * 4 / 1024, 4)
    assert held[0]['cores'] == 1 and held[0]['memory_gb'] == 0.5


@pytest.mark.parametrize('sizes,gb', [(['8', '8G', 8, 8.0], 32), (['0.5', '1.25'], 1.75)])
def test_sizes_pve_takes_are_counted_as_given(rig, seed, monkeypatch, sizes, gb):
    _tenant(seed.db, 1000)
    held = []
    real = rbac.quota_hold
    monkeypatch.setattr(rbac, 'quota_hold', lambda tid, cid, adds, **kw: held.append(adds) or real(tid, cid, adds, **kw))
    assert rig.ct(disk_size=sizes[0],
                  additional_disks=[{'size': s, 'path': f'/m{i}'} for i, s in enumerate(sizes[1:])]).status_code == 200
    assert held[0]['disk_gb'] == gb
