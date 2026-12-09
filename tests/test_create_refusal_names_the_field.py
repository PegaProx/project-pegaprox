"""A refused create names the body field it is about.

The create routes answered a value they refused with its reason only. A dialog with eight
steps could show the reason but not take the user to the step and the field it was about,
and for a disk among several it could not even tell which one. The 400 (INVALID_CREATE) now
carries 'field': the body field as the request has it, 'additional_disks[1].size' for a disk
or mount point after the first.
"""
import pytest

from test_create_storage_must_take_the_disk import _node, _vm, _ct
from test_start_after_create import CID, VM, CT


def _field(res_m):
    res, m = res_m
    assert res['success'] is False and res['code'] == 'INVALID_CREATE', res
    assert m.posted == []
    return res.get('field')


@pytest.mark.parametrize('body, field', [
    ({'disk_size': 'big'}, 'disk_size'),
    ({'storage': 'a,b'}, 'storage'),
    ({'disk_format': 'vdi'}, 'disk_format'),
    ({'disk_type': 'nvme'}, 'disk_type'),
    ({'memory': 8}, 'memory'),
    ({'net_tag': 5000}, 'net_tag'),
    ({'net_macaddr': '01:00:00:00:00:01'}, 'net_macaddr'),
    ({'net_bridge': 'vmbr0,tag=5'}, 'net_bridge'),
    ({'iso': '/dev/sda'}, 'iso'),
    ({'additional_disks': [{'size': '4'}, {'size': 'x'}]}, 'additional_disks[1].size'),
    ({'additional_disks': [{'size': '4', 'cache': 'fast'}]}, 'additional_disks[0].cache'),
    ({'bios': 'ovmf', 'efi_format': 'vdi'}, 'efi_format'),
    ({'tpm_storage': 'local-lvm', 'tpm_version': 'v3'}, 'tpm_version'),
], ids=lambda v: v if isinstance(v, str) else None)
def test_a_vm_value_names_its_field(body, field):
    assert _field(_vm(**body)) == field


@pytest.mark.parametrize('body, field', [
    ({'additional_disks': [{'storage': 'nfs-img', 'size': '4'}, {'storage': 'pbs-wui', 'size': '4'}]},
     'additional_disks[1].storage'),
    ({'storage': 'off'}, 'storage'),
    ({'disk_format': 'qcow2'}, 'disk_format'),
    ({'bios': 'ovmf', 'efi_storage': 'local-lvm', 'efi_format': 'qcow2'}, 'efi_format'),
    ({'tpm_storage': 'pbs-wui'}, 'tpm_storage'),
], ids=['extra disk storage', 'first disk storage', 'first disk format', 'efi format', 'tpm storage'])
def test_what_the_storage_list_refuses_names_its_field(body, field):
    assert _field(_vm(**body)) == field


@pytest.mark.parametrize('body, field', [
    ({'template': ''}, 'template'),
    ({'password': 'abc'}, 'password'),
    ({'disk_size': '-1'}, 'disk_size'),
    ({'storage': 'ct-only', 'additional_disks': [{'size': '4', 'path': 'srv'}]}, 'additional_disks[0].path'),
    ({'additional_disks': [{'size': '4', 'idmap': 'u:0'}]}, 'additional_disks[0].idmap'),
    ({'storage': 'pbs-wui'}, 'storage'),
    ({'additional_disks': [{'size': '4', 'storage': 'nfs-img'}]}, 'additional_disks[0].storage'),
    ({'net_ip_type': 'static', 'net_ip': '10.0.0.1'}, 'net_ip'),
], ids=['template', 'password', 'size', 'mp path', 'mp idmap', 'rootfs storage', 'mp storage', 'ip'])
def test_a_container_value_names_its_field(body, field):
    assert _field(_ct(**body)) == field


def test_a_mount_point_option_the_node_lacks_names_its_mount_point(monkeypatch):
    from pegaprox.core import migration_tunnel
    monkeypatch.setattr(migration_tunnel, 'packages', lambda mgr, node: {'pve-container': (6, 0, 9)})
    body = {'additional_disks': [{'size': '4'}, {'size': '4', 'keepattrs': True}]}
    assert _field(_ct(**body)) == 'additional_disks[1].keepattrs'


@pytest.fixture
def client(api, seed):
    m = api.make_fake_manager(CID, create_vm={'success': True, 'vmid': 100},
                              create_container={'success': True, 'vmid': 100})
    m.is_connected = True
    api.set_manager(CID, m)
    return m, api.as_user(seed.user('root', role='admin'))


@pytest.mark.parametrize('kind, body, field', [
    ('qemu', dict(VM, additional_disks=[{'size': '1,import-from=/etc/shadow'}]), 'additional_disks[0].size'),
    ('qemu', dict(VM, net_tag='x'), 'net_tag'),
    ('lxc', dict(CT, swap=-1), 'swap'),
    ('lxc', dict(CT, password='', ssh_public_keys=''), 'password'),
    ('lxc', dict(CT, password=12345), 'password'),
])
def test_the_routes_answer_the_field(client, kind, body, field):
    m, admin = client
    r = admin.post(f'/api/clusters/{CID}/nodes/n1/{kind}', json=body)
    assert r.status_code == 400, r.get_data(as_text=True)
    got = r.get_json()
    assert got['code'] == 'INVALID_CREATE' and got['field'] == field, got
    m.create_vm.assert_not_called()
    m.create_container.assert_not_called()

