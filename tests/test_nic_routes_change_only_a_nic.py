"""The NIC routes change a NIC and nothing else of the guest.

manager.add_network and update_network write net_id as the config key and every field of
the body into the netN string, remove_network and remove_disk send their id as PVE's delete
list. With any key there, a caller holding vm.config on one guest set any other setting of
it past every check the config route makes: a drive with another guest's volume, memory
past the tenant quota, QEMU args or a host disk on a cluster connected with root@pam's own
password. A comma in a field added options to the string. The unlock and fix-args routes
wrote the lock and args, root-only keys, as root for such a caller too.

The manager methods run for real here against a recording PVE, so the asserts read what
would have reached the cluster. MK Dec 2026
"""
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from pegaprox.core.manager import PegaProxManager

from test_lxc_features_passthrough import FakePVE, CID, VM
from test_root_changes_confined import _who, _config_manager, ROOT_PW

CT = f'/api/clusters/{CID}/vms/pve1/lxc/101'
NETS = f'{VM}/networks'
STORED = {'net0': 'virtio=BC:24:11:00:00:01,bridge=vmbr0,trunks=10;20',
          'scsi0': 'local:100/vm-100-disk-0.qcow2,size=8G'}


def _nic_manager(api):
    """The fake cluster of the config tests, with the real NIC and disk methods on it"""
    m = _config_manager(api, FakePVE(), **ROOT_PW)
    sent = []

    def _rec(verb):
        return lambda url, data=None, **k: sent.append((verb, url.rsplit('/', 3)[1], dict(data or {}))) or \
            SimpleNamespace(status_code=200, text='')
    m._api_post, m._api_put, m._api_delete = _rec('post'), _rec('put'), _rec('delete')
    m._api_get = lambda url, **k: SimpleNamespace(status_code=200, json=lambda: {'data': dict(STORED)})
    m.get_vm_config = MagicMock(return_value={'success': True, 'config': {'raw': dict(STORED),
                                                                          'status': {'status': 'stopped'}}})
    m._net_kept_parts = PegaProxManager._net_kept_parts
    for name in ('add_network', 'update_network', 'remove_network', 'toggle_network_link', 'remove_disk'):
        setattr(m, name, getattr(PegaProxManager, name).__get__(m))
    return m, sent


VICTIM = 'local:2000/vm-2000-disk-0.qcow2'

# the requests of the report, and the other keys and spellings the same hole took
OTHER_KEYS = [
    ('post', NETS, {'net_id': 'scsi5', 'model': VICTIM}),
    ('put', f'{NETS}/scsi6', {'model': VICTIM}),
    ('post', NETS, {'net_id': 'memory', 'model': '65536'}),
    ('post', NETS, {'net_id': 'cores', 'model': '64'}),
    ('post', NETS, {'net_id': 'args', 'model': '-chardev file,id=x,path=/etc/shadow'}),
    ('post', NETS, {'net_id': 'hookscript', 'model': 'local:snippets/x.sh'}),
    ('post', NETS, {'net_id': 'scsi7', 'model': '/dev/pve/root'}),
    ('post', NETS, {'net_id': 'scsi7', 'model': 'local-lvm:500'}),
    ('post', NETS, {'net_id': 'tags', 'model': 'plb_pin_pve3'}),
    ('post', NETS, {'net_id': 'net1,scsi5', 'model': 'virtio'}),
    ('post', NETS, {'net_id': 'net01', 'model': 'virtio'}),
    ('post', NETS, {'net_id': 'net32', 'model': 'virtio'}),
    ('post', NETS, {'net_id': None, 'model': 'virtio'}),
    ('put', f'{NETS}/memory', {'model': '65536'}),
    ('put', f'{NETS}/args', {'model': '-S'}),
]
# a field of a real NIC that carries an option or a key of its own
OPTIONS = [
    {'net_id': 'net1', 'model': 'virtio,bridge=vmbr9'},
    {'net_id': 'net1', 'model': 'virtio', 'bridge': 'vmbr0,trunks=1-4094'},
    {'net_id': 'net1', 'model': 'virtio', 'tag': '5,link_down=0'},
    {'net_id': 'net1', 'model': 'virtio', 'macaddr': 'BC:24:11:00:00:02,bridge=vmbr9'},
    {'net_id': 'net1', 'model': 'virtio', 'rate': '1 2'},
    {'net_id': 'net1', 'model': 'virtio', 'queues': True},
    {'net_id': 'net1', 'model': 'virtio', 'mtu': ['1500']},
    {'net_id': 'net1', 'model': ''},
    {'net_id': 'net1', 'model': None},
]


@pytest.mark.parametrize('verb,path,body', OTHER_KEYS)
def test_a_nic_route_sets_no_other_key_of_the_guest(api, seed, verb, path, body):
    who = _who(api, seed)
    m, sent = _nic_manager(api)
    for caller in ('pool', 'acl', 'owner', 'admin'):
        r = getattr(who[caller], verb)(path, json=dict(body))
        assert r.status_code == 400, (caller, body, r.data)
    assert not sent


@pytest.mark.parametrize('body', OPTIONS)
def test_a_nic_field_is_one_value(api, seed, body):
    who = _who(api, seed)
    m, sent = _nic_manager(api)
    for caller in ('pool', 'owner'):
        assert who[caller].post(NETS, json=dict(body)).status_code == 400, (caller, body)
        edit = {k: v for k, v in body.items() if k != 'net_id'}
        assert who[caller].put(f'{NETS}/net0', json=edit).status_code == 400, (caller, body)
    assert not sent


@pytest.mark.parametrize('body', [
    {'net_id': 'net1', 'name': 'eth1,mp=/mnt', 'bridge': 'vmbr0'},
    {'net_id': 'net1', 'name': 'eth1', 'bridge': 'vmbr0', 'ip': 'dhcp,local:2000/subvol-2000-disk-0'},
    {'net_id': 'net1', 'name': 'eth1', 'bridge': 'vmbr0', 'gw': '10.0.0.1 ', 'ip': '10.0.0.5/24'},
    {'net_id': 'net1', 'name': 'eth1', 'bridge': 'vmbr0', 'hwaddr': 'not-a-mac'},
    {'net_id': 'mp0', 'name': 'eth1', 'bridge': 'vmbr0'},
    {'net_id': 'features', 'name': 'eth1'},
])
def test_a_container_nic_is_held_to_the_same(api, seed, body):
    who = _who(api, seed)
    m, sent = _nic_manager(api)
    assert who['acl'].post(f'{CT}/networks', json=dict(body)).status_code == 400, body
    assert not sent


@pytest.mark.parametrize('net_id', ['scsi0', 'args', 'lock', 'memory', 'net1,scsi0', 'net1;lock', 'net1 hookscript'])
def test_removing_or_unplugging_takes_a_nic_only(api, seed, net_id):
    who = _who(api, seed)
    m, sent = _nic_manager(api)
    for caller in ('pool', 'acl', 'owner'):
        assert who[caller].delete(f'{NETS}/{net_id}').status_code == 400, (caller, net_id)
        r = who[caller].put(f'{NETS}/{net_id}/link', json={'link_down': True})
        assert r.status_code == 400, (caller, net_id, r.data)
    assert not sent


@pytest.mark.parametrize('disk_id', ['args', 'hookscript', 'lock', 'affinity', 'memory', 'net0',
                                     'scsi1,args', 'scsi1;lock', 'scsi1 hookscript'])
def test_removing_a_disk_takes_a_drive_only(api, seed, disk_id):
    """The disk id went out as PVE's delete list too, where args or the lock could stand"""
    who = _who(api, seed)
    m, sent = _nic_manager(api)
    for caller in ('pool', 'acl', 'owner'):
        assert who[caller].delete(f'{VM}/disks/{disk_id}').status_code == 400, (caller, disk_id)
    assert who['acl'].delete(f'{CT}/disks/{disk_id}').status_code == 400, disk_id
    assert not sent


def test_the_dialogs_still_add_change_and_remove_a_nic(api, seed):
    who = _who(api, seed)
    m, sent = _nic_manager(api)
    c = who['pool']
    # the add dialog sends the fields of both kinds, the empty ones as ''
    r = c.post(NETS, json={'net_id': 'net1', 'bridge': 'vmbr0', 'model': 'virtio', 'macaddr': '',
                           'firewall': True, 'tag': '', 'rate': '', 'mtu': '', 'queues': '', 'name': 'eth1',
                           'ip': 'dhcp', 'gw': '', 'ip6': '', 'gw6': '', 'hwaddr': ''})
    assert r.status_code == 200, r.data
    r = c.post(NETS, json={'net_id': 'net31', 'bridge': 'vnet_a1', 'model': 'e1000-82540em',
                           'macaddr': 'bc:24:11:aa:bb:cc', 'tag': 20, 'rate': 12.5, 'queues': '4',
                           'mtu': 1500, 'link_down': True})
    assert r.status_code == 200, r.data
    # the edit dialog sends what it read back, and the parts it does not own stay
    r = c.put(f'{NETS}/net0', json={'bridge': 'vmbr1', 'model': 'virtio', 'macaddr': 'BC:24:11:00:00:01',
                                    'firewall': False, 'tag': '', 'rate': '', 'mtu': '', 'queues': '',
                                    'link_down': False, 'name': 'eth0', 'ip': 'dhcp', 'gw': '', 'hwaddr': ''})
    assert r.status_code == 200, r.data
    assert c.put(f'{NETS}/net0/link', json={'link_down': True}).status_code == 200
    assert c.delete(f'{NETS}/net1').status_code == 200
    assert sent == [
        ('post', 'qemu', {'net1': 'virtio,bridge=vmbr0,firewall=1'}),
        ('post', 'qemu', {'net31': 'e1000-82540em=bc:24:11:aa:bb:cc,bridge=vnet_a1,tag=20,rate=12.5,'
                                   'queues=4,mtu=1500,link_down=1'}),
        ('put', 'qemu', {'net0': 'virtio=BC:24:11:00:00:01,bridge=vmbr1,trunks=10;20'}),
        ('put', 'qemu', {'net0': 'virtio=BC:24:11:00:00:01,bridge=vmbr0,trunks=10;20,link_down=1'}),
        ('put', 'qemu', {'delete': 'net1'}),
    ]


def test_a_container_nic_still_goes_through(api, seed):
    who = _who(api, seed)
    m, sent = _nic_manager(api)
    c = who['acl']
    r = c.post(f'{CT}/networks', json={'net_id': 'net1', 'name': 'eth1', 'bridge': 'vmbr0', 'model': 'virtio',
                                       'hwaddr': 'BC:24:11:00:00:03', 'ip': '10.0.0.5/24', 'gw': '10.0.0.1',
                                       'ip6': 'fd00::5/64', 'gw6': 'fd00::1', 'tag': '7', 'firewall': True,
                                       'rate': '', 'mtu': '', 'macaddr': '', 'queues': ''})
    assert r.status_code == 200, r.data
    r = c.put(f'{CT}/networks/net1', json={'name': 'eth1', 'bridge': 'vmbr0', 'ip': 'manual', 'ip6': 'auto'})
    assert r.status_code == 200, r.data
    assert c.delete(f'{CT}/networks/net1').status_code == 200
    assert [s[:2] for s in sent] == [('put', 'lxc')] * 3
    assert sent[0][2] == {'net1': 'name=eth1,bridge=vmbr0,hwaddr=BC:24:11:00:00:03,ip=10.0.0.5/24,'
                                  'gw=10.0.0.1,ip6=fd00::5/64,gw6=fd00::1,tag=7,firewall=1'}
    assert sent[2][2] == {'delete': 'net1'}


@pytest.mark.parametrize('disk_id', ['scsi1', 'virtio3', 'ide2', 'unused0', 'efidisk0', 'tpmstate0'])
def test_a_drive_is_still_removed(api, seed, disk_id):
    who = _who(api, seed)
    m, sent = _nic_manager(api)
    assert who['pool'].delete(f'{VM}/disks/{disk_id}').status_code == 200, disk_id
    assert sent == [('put', 'qemu', {'delete': disk_id})]


def test_a_mount_point_is_still_removed(api, seed):
    who = _who(api, seed)
    m, sent = _nic_manager(api)
    for disk_id in ('mp0', 'unused1'):
        assert who['acl'].delete(f'{CT}/disks/{disk_id}').status_code == 200, disk_id
    assert sent == [('put', 'lxc', {'delete': 'mp0'}), ('put', 'lxc', {'delete': 'unused1'})]


def test_xcpng_keeps_its_vif_numbers(api, seed):
    """XCP-ng names a VIF by its device number and builds no config string"""
    who = _who(api, seed)
    m, _sent = _nic_manager(api)
    m.cluster_type = 'xcpng'
    for name in ('add_network', 'update_network', 'remove_network'):
        setattr(m, name, MagicMock(return_value={'success': True, 'message': 'ok'}))
    c = who['admin']
    assert c.post(NETS, json={'network': 'Pool-wide network', 'net_id': '1'}).status_code == 200
    assert c.put(f'{NETS}/1', json={'network': 'Pool-wide network'}).status_code == 200
    assert c.delete(f'{NETS}/1').status_code == 200


def test_a_bridge_and_a_rate_take_what_pve_takes(api, seed):
    who = _who(api, seed)
    m, sent = _nic_manager(api)
    r = who['pool'].post(NETS, json={'net_id': 'net2', 'model': 'virtio', 'bridge': '_br-0.1', 'rate': '.5'})
    assert r.status_code == 200, r.data
    assert sent == [('post', 'qemu', {'net2': 'virtio,bridge=_br-0.1,rate=.5'})]


# --- the two doors that write a root-only key as root, whatever the cluster login ------------

def test_a_confined_caller_drops_no_lock(api, seed):
    """unlock_vm deletes the lock with skiplock, or runs qm/pct unlock over SSH as root: the
    config route keeps the lock from a confined caller, PVE keeps it from every token"""
    who = _who(api, seed)
    m, _sent = _nic_manager(api)
    m.unlock_vm = MagicMock(return_value={'success': True, 'message': 'Unlocked', 'was_locked': True,
                                          'lock_reason': 'backup'})
    for caller, path in (('pool', f'{VM}/unlock'), ('acl', f'{VM}/unlock'), ('acl', f'{CT}/unlock')):
        r = who[caller].post(path, json={})
        assert r.status_code == 403 and r.get_json()['code'] == 'PVE_ROOT_CLUSTER_WIDE', (caller, r.data)
    assert not m.unlock_vm.called
    for caller in ('owner', 'admin'):
        assert who[caller].post(f'{VM}/unlock', json={}).status_code == 200, caller
    assert m.unlock_vm.call_count == 2


def test_a_confined_caller_rewrites_no_qemu_args(api, seed, monkeypatch):
    """fix-args writes args with qm set over SSH as root, over the ones an admin set"""
    import pegaprox.core.v2p as v2p
    rebuilt = []
    monkeypatch.setattr(v2p, '_rebuild_sector_args', lambda mgr, node, vmid: rebuilt.append(vmid) or
                        (True, '-set device.scsi0.logical_block_size=512', None))
    who = _who(api, seed)
    _nic_manager(api)
    for caller in ('pool', 'acl'):
        r = who[caller].post(f'{VM}/fix-args', json={})
        assert r.status_code == 403 and r.get_json()['code'] == 'PVE_ROOT_CLUSTER_WIDE', (caller, r.data)
    assert not rebuilt
    for caller in ('owner', 'admin'):
        assert who[caller].post(f'{VM}/fix-args', json={}).status_code == 200, caller
    assert rebuilt == [100, 100]
