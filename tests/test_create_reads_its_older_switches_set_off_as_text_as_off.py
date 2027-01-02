"""The older switches of a create read 'false' as text as off too, and so do the permission
checks of start and HA.

The switches the redesign's create added read False, 0, '0', 'false', 'off' and 'no' as off
(_switched_off in manager.py). The older ones were read as truthy: 'false' from an API client
gave onboot=1, start=1, numa=1, agent=1, pre-enrolled EFI keys, a NIC with firewall=1 or
link_down=1, discard, ssd and an IO thread on a disk, and keepattrs=1 on a mount point. The
checks of start and HA read 'false' the same way, so a create that sent it asked for vm.start
(xapi.vm.power on XCP-ng) and ha.config, and the guest was started and put into HA. Now each
reads the switch as the builders do: 'false' starts nothing, adds nothing to HA and needs
neither permission, on Proxmox VE and on XCP-ng.

The machine type takes ASCII digits only, as Proxmox VE's pattern and the wizard's do: Python's
\\d also matched other scripts' digits ('pc-q35-٨.٠').

MK Dec 2026
"""
from unittest.mock import MagicMock

import pytest

from pegaprox.core import manager as M
from pegaprox.core.xcpng import XcpngManager
from test_create_adds_ha_the_way_pve_does import _cluster, _ha_posts
from test_create_names_are_ascii_and_a_false_switch_is_off import OFF, ON, _built, _field
from test_start_after_create import CID, CT, VM, _manager


def _vm(value):
    return _built('qemu', VM, storage='local-lvm', disk_size='8', disk_type='scsi', scsihw='virtio-scsi-single',
                  bios='ovmf', onboot=value, start=value, numa=value, agent=value, efi_pre_enroll=value,
                  net_firewall=value, net_disconnect=value, disk_discard=value, disk_ssd=value,
                  disk_iothread=value,
                  additional_disks=[{'type': 'scsi', 'size': '4', 'discard': value, 'ssd': value,
                                     'iothread': value}])


def _ct(value):
    return _built('lxc', CT, onboot=value, start=value, net_firewall=value, net_disconnected=value,
                  additional_disks=[{'size': '2', 'path': '/srv', 'keepattrs': value}])


@pytest.mark.parametrize('value', OFF, ids=repr)
def test_the_older_vm_switches_off(value):
    data = _vm(value)
    for key in ('onboot', 'start', 'numa', 'agent'):
        assert key not in data, (key, data)
    assert 'pre-enrolled-keys' not in data['efidisk0'], data
    assert 'firewall=1' not in data['net0'] and 'link_down=1' not in data['net0'], data
    for disk in ('scsi0', 'scsi1'):
        for opt in ('discard=on', 'ssd=1', 'iothread=1'):
            assert opt not in data[disk], (disk, opt, data)


@pytest.mark.parametrize('value', ON, ids=repr)
def test_the_older_vm_switches_on(value):
    data = _vm(value)
    for key in ('onboot', 'start', 'numa', 'agent'):
        assert data[key] == '1', (key, data)
    assert 'pre-enrolled-keys=1' in data['efidisk0']
    assert 'firewall=1' in data['net0'] and 'link_down=1' in data['net0']
    for disk in ('scsi0', 'scsi1'):
        for opt in ('discard=on', 'ssd=1', 'iothread=1'):
            assert opt in data[disk], (disk, opt, data)


def test_an_additional_disk_keeps_its_defaults():
    # discard and an IO thread are on for an additional disk unless set off, ssd is off
    data = _built('qemu', VM, storage='local-lvm', disk_size='8', scsihw='virtio-scsi-single',
                  additional_disks=[{'type': 'scsi', 'size': '4'}])
    assert 'discard=on' in data['scsi1'] and 'iothread=1' in data['scsi1'] and 'ssd=1' not in data['scsi1']


@pytest.mark.parametrize('value', OFF, ids=repr)
def test_the_older_container_switches_off(value):
    data = _ct(value)
    assert 'onboot' not in data and 'start' not in data, data
    assert 'firewall=1' not in data['net0'] and 'link_down=1' not in data['net0'], data
    assert 'keepattrs' not in data['mp0'], data
    # a device that is not disconnected takes no SLAAC as host-managed
    assert _field('lxc', CT, net_host_managed=True, net_ip6_type='slaac', net_disconnected=value) == \
        'net_host_managed'


@pytest.mark.parametrize('value', ON, ids=repr)
def test_the_older_container_switches_on(value):
    data = _ct(value)
    assert data['onboot'] == '1' and data['start'] == '1'
    assert 'firewall=1' in data['net0'] and 'link_down=1' in data['net0']
    assert 'keepattrs=1' in data['mp0']


@pytest.mark.parametrize('kind, create, base', [('qemu', 'create_vm', VM), ('lxc', 'create_container', CT)])
@pytest.mark.parametrize('value', ['false', 'off', 'no', '0'])
def test_a_create_with_start_and_ha_off_as_text_starts_nothing_and_adds_nothing_to_ha(kind, create, base, value):
    m = _manager()
    assert getattr(m, create)('n1', dict(base, start=value))['success'] is True
    assert 'start' not in m.posted[0][1]
    m = _cluster()
    res = getattr(m, create)('n1', dict(base, ha_enabled=value))
    assert res['success'] is True and 'ha-managed' not in m.posted[0][1] and _ha_posts(m) == []
    assert M.ha_create_plan(m, 'n1', kind, {'ha_enabled': value}, {}) is None


@pytest.mark.parametrize('machine', ['pc-q35-٨.٠', 'pc-i440fx-١٠.٠', 'virt-٩.٢', 'pc-q35-9.2+pve١', 'pc-q35-８.0'])
def test_a_machine_type_with_digits_of_another_script_is_refused(machine):
    assert _field('qemu', VM, machine=machine) == 'machine'
    assert M._QEMU_MACHINE.fullmatch(machine) is None


def test_the_machine_types_proxmox_ve_names_still_go():
    for machine in ('q35', 'pc', 'i440fx', 'pc-q35-10.1+pve1', 'pc-i440fx-9.2', 'pc-q35-8.0.pxe', 'virt-9.2'):
        assert M._QEMU_MACHINE.fullmatch(machine), machine


# --- the permission checks of the create routes ---------------------------------------------------

def _fake(api, cluster_type='proxmox'):
    result = {'success': True, 'vmid': 100}
    fake = api.make_fake_manager(CID, cluster_type=cluster_type, create_vm=result, create_container=result)
    fake.is_connected = True
    api.set_manager(CID, fake)
    return fake


def _body(kind, **more):
    body = dict(VM if kind == 'qemu' else CT, **more)
    return body


@pytest.mark.parametrize('kind', ['qemu', 'lxc'])
@pytest.mark.parametrize('value', ['false', 'off', 'no', '0'])
def test_start_and_ha_off_as_text_need_no_permission(api, seed, kind, value):
    fake = _fake(api)
    called = fake.create_vm if kind == 'qemu' else fake.create_container
    client = api.as_user(seed.user('creator', role='viewer', permissions=['vm.create']))
    for key in ('start', 'ha_enabled'):
        r = client.post(f'/api/clusters/{CID}/nodes/n1/{kind}', json=_body(kind, **{key: value}))
        assert r.status_code == 200, (key, r.get_data(as_text=True))
    assert called.call_count == 2


@pytest.mark.parametrize('kind', ['qemu', 'lxc'])
@pytest.mark.parametrize('value', ['true', 'on', 'yes', '1'])
def test_start_and_ha_on_as_text_still_need_their_permission(api, seed, kind, value):
    fake = _fake(api)
    called = fake.create_vm if kind == 'qemu' else fake.create_container
    client = api.as_user(seed.user('creator', role='viewer', permissions=['vm.create']))
    for key, needed in (('start', 'vm.start'), ('ha_enabled', 'ha.config')):
        r = client.post(f'/api/clusters/{CID}/nodes/n1/{kind}', json=_body(kind, **{key: value}))
        assert r.status_code == 403 and r.get_json()['required'] == needed, (key, r.get_data(as_text=True))
    called.assert_not_called()


def test_on_xcpng_start_off_as_text_needs_no_power_permission(api, seed):
    fake = _fake(api, 'xcpng')
    client = api.as_user(seed.user('xo', role='viewer', permissions=['vm.create', 'xapi.vm.create']))
    r = client.post(f'/api/clusters/{CID}/nodes/n1/qemu', json={'name': 'a', 'start': 'false'})
    assert r.status_code == 200, r.get_data(as_text=True)
    r = client.post(f'/api/clusters/{CID}/nodes/n1/qemu', json={'name': 'a', 'start': 'true'})
    assert r.status_code == 403 and r.get_json()['required'] == 'xapi.vm.power'
    fake.create_vm.assert_called_once()


@pytest.mark.parametrize('value, started', [('false', False), ('off', False), ('0', False), (False, False),
                                            ('true', True), (True, True)])
def test_on_xcpng_start_off_as_text_starts_nothing(db, value, started):
    x = object.__new__(XcpngManager)
    x.id, x.logger = 'xcp1', MagicMock()
    api = MagicMock()
    api.VM.get_uuid.return_value = '0c2b5a3e-0000-4000-8000-000000000001'
    # a template, not a snapshot (XAPI flags a snapshot a template as well)
    api.VM.get_is_a_snapshot.return_value = False
    # the clone is a task of the pool, over at the first look
    api.task.get_status.return_value = 'success'
    api.task.get_result.return_value = '<value>OpaqueRef:new</value>'
    x._api = lambda: api
    res = x.create_vm('h1', {'template': 'tpl-uuid', 'name': 'a', 'start': value})
    assert res.get('success') is True, res
    assert api.Async.VM.start.called is started
