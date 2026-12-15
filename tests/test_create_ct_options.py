"""The container options of PVE's wizard, for the container create.

- CPU limit (0 to 8192, two decimals) and weight (1 to 10000), PVE's defaults sending nothing.
- Root disk and mount points: quota, ACLs (default, on, off), mount options, replication; a
  mount point also read-only. pve-container's mount options are discard, lazytime, noatime,
  nodev, noexec, nosuid; its dialog offers no nodev and noexec for the root disk. A quota needs
  a privileged container on a storage other than ZFS (PVE's dialog greys it out otherwise).
  Two mount points on one path are refused.
- The NIC's name (lxc.network.name, at most the 15 characters of a Linux interface name) and
  host-managed networking, which pve-container took with 6.0.15 and which has no SLAAC.
- mknod, a feature flag only root@pam may set, as keyctl and FUSE.
- DNS domain and servers went into PVE as typed; they are DNS names and IP addresses now,
  joined with spaces. Each line of the SSH keys is an OpenSSH public key, 64 KiB at most.
"""
import types

import pytest

from pegaprox.core import migration_tunnel
from test_container_create_root_only_features import TOKEN
from test_start_after_create import CT, CID, _manager

KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0yTestKey ops@example'


@pytest.fixture(autouse=True)
def _fresh_versions():
    migration_tunnel.reset_for_tests()
    yield
    migration_tunnel.reset_for_tests()


def _ok(data):
    return types.SimpleNamespace(status_code=200, text='', json=lambda: {'data': data})


STORES = [
    {'storage': 'local', 'type': 'dir', 'content': 'rootdir,images,vztmpl', 'enabled': 1, 'active': 1},
    {'storage': 'tank', 'type': 'zfspool', 'content': 'rootdir,images', 'enabled': 1, 'active': 1},
]


def _node():
    m = _manager()
    m._api_get = lambda url, **kw: (_ok([dict(s) for s in STORES]) if url.endswith('/nodes/n1/storage')
                                    else types.SimpleNamespace(status_code=404, text='', json=lambda: {}))
    return m


def _sent(**config):
    m = _node()
    res = m.create_container('n1', dict(CT, **config))
    assert res['success'] is True, res
    return m.posted[0][1]


def _refused(**config):
    m = _node()
    res = m.create_container('n1', dict(CT, **config))
    assert res['success'] is False and res['code'] == 'INVALID_CREATE', res
    assert m.posted == []
    return res


def _field(**config):
    return _refused(**config).get('field')


# ---- CPU ------------------------------------------------------------------------------------

def test_cpu_limit_and_weight():
    data = _sent(cpulimit='1.5', cpuunits=500)
    assert data['cpulimit'] == '1.5' and data['cpuunits'] == 500
    data = _sent(cpulimit=0, cpuunits=100)
    assert 'cpulimit' not in data and 'cpuunits' not in data
    assert _sent(cpulimit=8192)['cpulimit'] == '8192'


@pytest.mark.parametrize('config, field', [({'cpulimit': 8193}, 'cpulimit'), ({'cpulimit': '0.125'}, 'cpulimit'),
                                           ({'cpuunits': 0}, 'cpuunits'), ({'cpuunits': 10001}, 'cpuunits')])
def test_cpu_values_pve_does_not_take_are_refused(config, field):
    assert _field(**config) == field


# ---- root disk ------------------------------------------------------------------------------

def test_root_disk_options():
    data = _sent(storage='local', unprivileged=False, rootfs_quota=True, rootfs_acl='1',
                 rootfs_mountoptions=['noatime', 'discard'], rootfs_replicate=False)
    assert data['rootfs'] == 'local:4,quota=1,acl=1,mountoptions=discard;noatime,replicate=0'
    assert _sent(storage='local', rootfs_acl=False)['rootfs'] == 'local:4,acl=0'
    assert _sent(storage='local', rootfs_acl='', rootfs_mountoptions=[], rootfs_replicate=True)['rootfs'] == 'local:4'


@pytest.mark.parametrize('opts', [['nodev'], ['noexec'], ['noatime', 'ro'], 'noatime;bind'])
def test_root_disk_mount_options_pve_does_not_offer_are_refused(opts):
    assert _field(storage='local', rootfs_mountoptions=opts) == 'rootfs_mountoptions'


def test_a_quota_needs_a_privileged_container():
    res = _refused(storage='local', rootfs_quota=True)
    assert res['field'] == 'rootfs_quota' and 'privileged' in res['error']


def test_a_quota_on_zfs_is_refused():
    res = _refused(storage='tank', unprivileged=False, rootfs_quota=True)
    assert res['field'] == 'rootfs_quota' and 'ZFS' in res['error']
    res = _refused(storage='local', unprivileged=False, additional_disks=[{'storage': 'tank', 'size': 2,
                                                                         'path': '/srv', 'quota': True}])
    assert res['field'] == 'additional_disks[0].quota'


@pytest.mark.parametrize('acl', ['yes', 2, 'on'])
def test_an_acl_value_pve_does_not_have_is_refused(acl):
    assert _field(storage='local', rootfs_acl=acl) == 'rootfs_acl'


# ---- mount points ---------------------------------------------------------------------------

def test_mount_point_options():
    data = _sent(storage='local', unprivileged=False, additional_disks=[
        {'size': 2, 'path': '/srv', 'ro': True, 'quota': True, 'acl': 0,
         'mountoptions': ['nosuid', 'nodev', 'noexec'], 'replicate': False}])
    assert data['mp0'] == 'local:2,mp=/srv,backup=1,ro=1,quota=1,acl=0,mountoptions=nodev;noexec;nosuid,replicate=0'


def test_a_mount_point_without_options_stays_as_it_was():
    assert _sent(storage='local', additional_disks=[{'size': 2, 'path': '/srv'}])['mp0'] == 'local:2,mp=/srv,backup=1'


@pytest.mark.parametrize('mp, field', [
    ({'mountoptions': ['rw']}, 'additional_disks[0].mountoptions'),
    ({'mountoptions': 'noatime,ro=1'}, 'additional_disks[0].mountoptions'),
    ({'acl': 'maybe'}, 'additional_disks[0].acl'),
    ({'quota': True}, 'additional_disks[0].quota'),
])
def test_a_mount_point_option_pve_does_not_take_is_refused(mp, field):
    assert _field(storage='local', additional_disks=[dict({'size': 2, 'path': '/srv'}, **mp)]) == field


@pytest.mark.parametrize('second', ['/srv', '/srv/'])
def test_two_mount_points_on_one_path_are_refused(second):
    res = _refused(storage='local', additional_disks=[{'size': 2, 'path': '/srv'}, {'size': 2, 'path': second}])
    assert res['field'] == 'additional_disks[1].path'
    assert _sent(storage='local', additional_disks=[{'size': 2}, {'size': 2}])['mp1'].startswith('local:2,mp=/mnt/data1')


# ---- network --------------------------------------------------------------------------------

def test_the_nic_name():
    assert _sent(net_name='lan0')['net0'].startswith('name=lan0,bridge=vmbr0')
    assert _sent()['net0'].startswith('name=eth0,')


@pytest.mark.parametrize('name', ['', 'a' * 16, 'eth 0', 'eth0,bridge=x', 'eth/0', 5])
def test_a_nic_name_linux_would_not_take_is_refused(name):
    assert _field(net_name=name) == 'net_name'


def test_host_managed_on_pve_container_6_0_15(monkeypatch):
    monkeypatch.setattr(migration_tunnel, 'packages', lambda mgr, node: {'pve-container': (6, 0, 15)})
    assert _sent(net_host_managed=True)['net0'].endswith(',host-managed=1')
    assert 'host-managed' not in _sent(net_host_managed=False)['net0']


def test_host_managed_on_an_older_node_is_refused(monkeypatch):
    monkeypatch.setattr(migration_tunnel, 'packages', lambda mgr, node: {'pve-container': (6, 0, 14)})
    res = _refused(net_host_managed=True)
    assert res['field'] == 'net_host_managed' and '6.0.15' in res['error'] and '6.0.14' in res['error']


def test_host_managed_takes_no_slaac():
    assert _field(net_host_managed=True, net_ip6_type='slaac') == 'net_host_managed'
    assert 'host-managed=1' in _sent(net_host_managed=True, net_ip6_type='slaac', net_disconnected=True)['net0']


# ---- features -------------------------------------------------------------------------------

def test_mknod_is_a_feature_flag():
    assert _sent(nesting=True, mknod=True)['features'] == 'nesting=1,mknod=1'


def test_mknod_goes_the_root_path(api, seed):
    m = api.make_fake_manager(CID, create_container={'success': True, 'vmid': 100})
    m.is_connected = True
    api.set_manager(CID, m)
    m.pve_root_access.return_value = dict(TOKEN)
    r = api.as_user(seed.user('root', role='admin')).post(f'/api/clusters/{CID}/nodes/n1/lxc',
                                                         json=dict(CT, mknod=True))
    assert r.status_code == 403 and r.get_json()['code'] == 'PVE_ROOT_REQUIRED'
    assert 'mknod' in r.get_json()['error']
    m.create_container.assert_not_called()


# ---- DNS and keys ---------------------------------------------------------------------------

def test_dns_domain_and_servers():
    data = _sent(dns_domain='example.org  lab.example.org', dns_servers='192.0.2.53, 2001:db8::53;fe80::1%eth0')
    assert data['searchdomain'] == 'example.org lab.example.org'
    assert data['nameserver'] == '192.0.2.53 2001:db8::53 fe80::1%eth0'


@pytest.mark.parametrize('domain', ['exa mple_.org', 'example.org,x=1', '-a.org', ['example.org']])
def test_a_dns_domain_that_is_no_dns_name_is_refused(domain):
    assert _field(dns_domain=domain) == 'dns_domain'


@pytest.mark.parametrize('servers', ['dns.example.org', '192.0.2.300', '192.0.2.1/24', '2001:db8::1%eth0', ['1.1.1.1']])
def test_a_dns_server_that_is_no_address_is_refused(servers):
    assert _field(dns_servers=servers) == 'dns_servers'


def test_ssh_key_lines():
    keys = f'{KEY}\n\n  ecdsa-sha2-nistp256 AAAAE2VjZHNh x@y  \nsk-ssh-ed25519@openssh.com AAAAGnNr\n'
    assert _sent(ssh_public_keys=keys)['ssh-public-keys'] == keys


@pytest.mark.parametrize('keys, line', [
    ('not a key', 1), (f'{KEY}\n# a comment', 2), (f'{KEY}\n-----BEGIN OPENSSH PRIVATE KEY-----', 2),
    ('ssh-ed25519', 1),
])
def test_a_line_that_is_no_public_key_is_refused(keys, line):
    res = _refused(ssh_public_keys=keys)
    assert res['field'] == 'ssh_public_keys' and f'line {line}' in res['error']


def test_ssh_keys_take_64_kib():
    many = '\n'.join([KEY] * ((64 * 1024) // (len(KEY) + 1)))
    assert _sent(ssh_public_keys=many)
    assert _field(ssh_public_keys=many + '\n' + KEY + '\n' + KEY) == 'ssh_public_keys'
