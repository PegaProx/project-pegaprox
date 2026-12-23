"""What the create dialogs send is checked before it goes into a Proxmox VE property string.

create_vm and create_container glued the request's values into drive and NIC strings
('local-lvm:32,discard=on', 'virtio,bridge=vmbr0'). A comma in a storage, size, format,
bridge, MAC or VLAN value added options of its own: '32,import-from=/dev/sda' copied a disk
of the host into the guest, an ISO of '/dev/sda' passed the host's disk through as a CD, on
a cluster connected as root@pam. Each value is now checked against the format PVE has for
it (pve-storage-id, pve-bridge-id, mac-addr, the NIC models, the idmap pattern ...) and the
create is refused with a 400 before anything is sent. The all-zero MAC 00:00:00:00:00:00 fits
the mac-addr pattern and PVE takes it, but QEMU reads it as unset and gives the NIC an address
of its own, so the create refuses it.
"""
import pytest

from test_start_after_create import VM, CT, CID, _manager


def _vm(**config):
    m = _manager()
    res = m.create_vm('n1', dict(dict(VM, storage='local-lvm', disk_size='8'), **config))
    return res, m.posted


def _ct(**config):
    m = _manager()
    m.get_pve_version_tuple = lambda: (9, 2)
    res = m.create_container('n1', dict(CT, **config))
    return res, m.posted


def _refused(res, posted):
    assert res['success'] is False and res['code'] == 'INVALID_CREATE', res
    assert posted == []


@pytest.mark.parametrize('config', [
    {'storage': '/dev/sda'}, {'storage': 'local,import-from=/dev/sda'}, {'storage': 'local-lvm:0'},
    {'storage': ''}, {'storage': 'a'}, {'storage': 7},
    {'disk_format': 'qcow2,import-from=/dev/sda'}, {'disk_format': 'qcow'},
    {'disk_cache': 'none,aio=io_uring'}, {'disk_type': 'nvme'}, {'scsihw': 'virtio-scsi-pci,x=1'},
    {'iso': '/dev/sda'}, {'iso': 'local:iso/a.iso,file=/dev/sda'}, {'iso': 'local:images/100/vm-100-disk-0.raw'},
    {'iso': 'local:iso/../../etc/shadow'}, {'iso': 'local:iso/a.iso\nb.iso'}, {'virtio_iso': '/dev/cdrom'},
    {'bios': 'ovmf', 'efi_storage': '/dev/sdb'}, {'bios': 'ovmf', 'efi_format': 'raw,x=1'},
    {'tpm_storage': 'local-lvm,import-from=/x'}, {'tpm_storage': 'local-lvm', 'tpm_version': 'v3'},
    {'net_bridge': 'vmbr0,tag=5'}, {'net_bridge': ''}, {'net_model': 'virtio,bridge=vmbr9'},
    {'net_model': 'e1000x'}, {'net_macaddr': 'not-a-mac'}, {'net_macaddr': '01:00:5e:00:00:01'},
    {'net_macaddr': '00:00:00:00:00:00'}, {'net_macaddr': ' 00:00:00:00:00:00 '},
    {'net_macaddr': 'BC:24:11:00:00:01,bridge=vmbr9'}, {'net_tag': '5,trunks=1-4094'}, {'net_tag': 4095},
    {'net_mtu': 70000}, {'net_mtu': '1500,queues=8'}, {'net_rate': 'fast'}, {'net_rate': -1},
    {'memory': '2048,x=1'}, {'cores': 'all'}, {'sockets': 0}, {'min_memory': 'half'}, {'min_memory': 256, 'shares': 60000},
    {'vmid': [100]}, {'vmid': 99},
    {'additional_disks': [{'storage': 'local,import-from=/dev/sda', 'size': '4'}]},
    {'additional_disks': [{'type': 'nvme', 'size': '4'}]},
    {'additional_disks': [{'format': 'raw,cache=unsafe', 'size': '4'}]},
    {'additional_disks': 'scsi1'}, {'additional_disks': ['local-lvm:4']},
], ids=lambda c: ','.join(f'{k}={v}' for k, v in c.items())[:60])
def test_a_vm_value_pve_would_not_read_as_that_value_is_refused(config):
    _refused(*_vm(**config))


@pytest.mark.parametrize('config', [
    {'template': '/var/lib/vz/template/cache/x.tar.zst'}, {'template': '-'}, {'template': ['local:vztmpl/x']},
    {'storage': '/srv'}, {'storage': 'local,mountoptions=noatime'},
    {'additional_disks': [{'storage': '/etc', 'size': '4', 'path': '/srv'}]},
    {'additional_disks': [{'size': '4', 'path': 'srv'}]},
    {'additional_disks': [{'size': '4', 'path': '/srv,ro=1'}]},
    {'additional_disks': [{'size': '4', 'path': '/srv/../etc'}]},
    {'additional_disks': [{'size': '4', 'path': '/srv', 'idmap': 'u 0 100000 65536'}]},
    {'additional_disks': [{'size': '4', 'path': '/srv', 'idmap': 'u:0:0:0'}]},
    {'additional_disks': [{'size': '4', 'path': '/srv', 'idmap': 'u:1000:1000:1,backup=0'}]},
    {'net_bridge': 'vmbr0,host-managed=1'}, {'net_ip_type': 'static', 'net_ip': '192.0.2.10'},
    {'net_ip_type': 'static', 'net_ip': '192.0.2.10/24,gw=192.0.2.1'},
    {'net_ip_type': 'static', 'net_ip': '192.0.2.10/24', 'net_gw': '192.0.2.1,trunks=5'},
    {'net_ip6_type': 'static', 'net_ip6': '2001:db8::10'}, {'net_ip6_type': 'static', 'net_ip6': '192.0.2.1/24'},
    {'net_ip6_type': 'static', 'net_ip6': '2001:db8::10/64', 'net_gw6': 'gw'},
    {'net_macaddr': 'ff:ff:ff:ff:ff:ff'}, {'net_macaddr': '00:00:00:00:00:00'},
    {'net_tag': 'x'}, {'net_mtu': 63}, {'net_rate': '1,x=2'},
    {'mount': 'nfs,force_rw_sys=1'}, {'memory': '512M'}, {'swap': -1}, {'cores': 0},
], ids=lambda c: ','.join(f'{k}={v}' for k, v in c.items())[:60])
def test_a_container_value_pve_would_not_read_as_that_value_is_refused(config):
    _refused(*_ct(**config))


def test_the_values_pve_takes_go_out_as_before():
    res, posted = _vm(disk_size='32G', disk_format='qcow2', disk_cache='writeback', disk_discard=True,
                      iso='local:iso/debian 13.iso', virtio_iso='nas-1.iso:iso/virtio-win.iso',
                      net_bridge='vnet_a.1', net_model='e1000e', net_macaddr='bc:24:11:AA:00:01', net_tag='5',
                      net_mtu=1450, net_rate='12.5', net_firewall=True,
                      additional_disks=[{'type': 'sata', 'storage': 'ceph-pool', 'size': 0.5}])
    assert res['success'] is True, res
    data = posted[0][1]
    assert data['scsi0'] == 'local-lvm:32,format=qcow2,cache=writeback,discard=on'
    assert data['sata1'] == 'ceph-pool:0.5,discard=on'
    assert data['ide2'] == 'local:iso/debian 13.iso,media=cdrom'
    assert data['ide3'] == 'nas-1.iso:iso/virtio-win.iso,media=cdrom'
    assert data['net0'] == 'e1000e,bridge=vnet_a.1,firewall=1,tag=5,macaddr=bc:24:11:AA:00:01,mtu=1450,rate=12.5'


def test_an_empty_tag_mtu_and_rate_mean_none():
    res, posted = _vm(net_tag='', net_mtu=0, net_rate='')
    assert res['success'] is True
    assert posted[0][1]['net0'] == 'virtio,bridge=vmbr0'


def test_the_container_values_pve_takes_go_out_as_before():
    res, posted = _ct(storage='local-zfs', disk_size=4, net_ip_type='static', net_ip='192.0.2.10/24',
                      net_gw='192.0.2.1', net_ip6_type='static', net_ip6='2001:db8::10/64', net_gw6='2001:db8::1',
                      net_tag=7, net_macaddr='BC:24:11:00:00:02', net_mtu='9000', mount='nfs;cifs',
                      additional_disks=[{'size': '2', 'path': '/srv/data', 'idmap': 'u:1000:1000:1;g:1000:1000:1'},
                                        {'size': 1, 'path': '/opt', 'idmap': 'passthrough', 'keepattrs': True}])
    assert res['success'] is True, res
    data = posted[0][1]
    assert data['rootfs'] == 'local-zfs:4'
    assert data['net0'] == ('name=eth0,bridge=vmbr0,ip=192.0.2.10/24,gw=192.0.2.1,ip6=2001:db8::10/64,'
                            'gw6=2001:db8::1,tag=7,hwaddr=BC:24:11:00:00:02,mtu=9000')
    assert data['mp0'].startswith('local-zfs:2,mp=/srv/data') and 'idmap=u:1000:1000:1;g:1000:1000:1' in data['mp0']
    assert 'idmap=passthrough' in data['mp1'] and 'keepattrs=1' in data['mp1']
    assert data['features'] == 'mount=nfs;cifs'


class TestRoute:
    """The route says why, before the quota or the manager sees the request"""

    @pytest.fixture
    def admin(self, api, seed):
        m = api.make_fake_manager(CID, create_vm={'success': True, 'vmid': 100},
                                  create_container={'success': True, 'vmid': 100})
        m.is_connected = True
        api.set_manager(CID, m)
        return api.as_user(seed.user('root', role='admin')), m

    def test_vm(self, admin):
        client, m = admin
        r = client.post(f'/api/clusters/{CID}/nodes/n1/qemu', json=dict(VM, iso='/dev/sda'))
        assert r.status_code == 400 and r.get_json()['code'] == 'INVALID_CREATE'
        assert 'ISO image' in r.get_json()['error']
        m.create_vm.assert_not_called()

    def test_container(self, admin):
        client, m = admin
        r = client.post(f'/api/clusters/{CID}/nodes/n1/lxc', json=dict(CT, net_bridge='vmbr0,host-managed=1'))
        assert r.status_code == 400 and 'Bridge' in r.get_json()['error']
        m.create_container.assert_not_called()

    def test_xcpng_requests_keep_their_own_shape(self, api, seed):
        m = api.make_fake_manager(CID, cluster_type='xcpng', create_vm={'success': True, 'vmid': 'u-1'})
        m.is_connected = True
        api.set_manager(CID, m)
        r = api.as_user(seed.user('root', role='admin')).post(
            f'/api/clusters/{CID}/nodes/h1/qemu', json={'name': 'a', 'sr': 'OpaqueRef:1', 'network': 'xenbr0,x'})
        assert r.status_code == 200, r.get_data(as_text=True)
