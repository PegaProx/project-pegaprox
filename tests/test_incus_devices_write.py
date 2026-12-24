"""The device writes of an Incus guest (core/incus_config.py) on the protocol fake: the root
disk grows by a local device of its name and never shrinks, a custom volume by a PATCH of
its size with If-Match; a volume is attached by pool and name, and one that is not the
caller's reads the same as one that is missing; a new volume is made for the guest and taken
back when the attach does not go through; a disk goes with its volume on delete_data; an ISO
goes into the CD-ROM; NICs join managed networks, never two on one, and one of a profile is
overridden by a local one or, by an admin, hidden.

MK Dec 2026 (#542)
"""
import pytest

from _incus_env import manager_from_db, store, trusted_identity
from _incus_fake import IncusFake
from pegaprox.core import incus_config
from pegaprox.core import incus_policy as pol

CID = 'inc0devw'
ADMIN = pol.Caller(pol.ADMIN, 'root', CID)
USER = pol.Caller(pol.USER, 'alice', CID)
CONFINED = pol.Caller(pol.CONFINED, 'bob', CID)
GIB = 1 << 30


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_network('incusbr1', config={'ipv4.address': '10.62.0.1/24'})
    f.add_network('ovn1', type='ovn', config={})
    web1 = f.add_instance('web1', location='incus1',
                          devices={'data': {'type': 'disk', 'pool': 'local', 'source': 'data1', 'path': '/data'}})
    f.add_instance('vm1', itype='virtual-machine', status='Stopped', location='incus1')
    f.add_instance('db1', location='incus1',
                   devices={'shared': {'type': 'disk', 'pool': 'local', 'source': 'shared', 'path': '/srv'}})
    uid = web1['config']['volatile.uuid']
    f.add_volume('local', 'data1', config={'size': '1GiB', pol.OWNER_KEY: uid}, location='incus1')
    f.add_volume('local', 'data2', config={'size': '2GiB'}, location='incus1')
    f.add_volume('local', 'shared', config={'size': '1GiB', pol.OWNER_KEY: uid}, location='incus1')
    f.add_volume('local', 'alpine.iso', content_type='iso', config={'size': '60MiB'}, location='incus1')
    yield f
    f.stop()


@pytest.fixture
def mgr(db, fake):
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    yield m
    m.stop()


def _vmid(mgr, name):
    return next(r['vmid'] for r in mgr.get_vm_resources() if r['name'] == name)


def _writes(fake):
    return [c for c in fake.calls if c.method != 'GET']


def _devices(fake, name):
    return fake.instance(name)['devices']


def _volume(fake, name):
    return next((v for (p, _proj, n, _loc), v in fake.volumes.items() if p == 'local' and n == name), None)


# -- the root disk and custom volumes grow -------------------------------------------------

def test_a_root_disk_of_a_profile_grows_by_a_local_one_of_its_name(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    assert 'root' not in _devices(fake, 'web1'), 'the root disk comes from the default profile'
    # its size is not known: + has nothing to grow from
    got = mgr.resize_vm_disk('incus1', vmid, 'lxc', 'rootfs', '+1G', caller=USER)
    assert got['success'] is False and got['http_status'] == 400, got
    got = mgr.resize_vm_disk('incus1', vmid, 'lxc', 'rootfs', '8G', caller=USER)
    assert got['success'], got
    assert _devices(fake, 'web1')['root'] == {'type': 'disk', 'path': '/', 'pool': 'local', 'size': '8192MiB'}
    assert mgr.resize_vm_disk('incus1', vmid, 'lxc', 'root', '+2G', caller=CONFINED)['success']
    assert _devices(fake, 'web1')['root']['size'] == '10240MiB'
    fake.clear_calls()
    small = mgr.resize_vm_disk('incus1', vmid, 'lxc', 'root', '5G', caller=ADMIN)
    assert small['success'] is False and small['http_status'] == 400 and 'only grows' in small['error']
    same = mgr.resize_vm_disk('incus1', vmid, 'lxc', 'root', '10G', caller=USER)
    assert same['success'] and 'already' in same['message']
    assert _writes(fake) == []
    for bad in ('-1G', '10X', 'lots', '', None, True):
        assert mgr.resize_vm_disk('incus1', vmid, 'lxc', 'root', bad, caller=USER)['http_status'] == 400, bad
    assert mgr.resize_vm_disk('incus1', vmid, 'lxc', 'nope', '+1G', caller=USER)['http_status'] == 404


def test_a_custom_volume_grows_by_a_patch_of_its_size_with_if_match(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    fake.clear_calls()
    got = mgr.resize_vm_disk('incus1', vmid, 'lxc', 'data', '+1G', caller=CONFINED)
    assert got['success'], got
    (patch,) = _writes(fake)
    assert patch.method == 'PATCH' and patch.path == '/1.0/storage-pools/local/volumes/custom/data1'
    assert patch.headers.get('If-Match') and patch.json == {'config': {'size': '2048MiB'}}
    assert patch.query.get('target') == 'incus1'
    assert _volume(fake, 'data1')['config']['size'] == '2048MiB'
    # the guest's own device stays as it was: no PUT of the instance
    assert _devices(fake, 'web1')['data'] == {'type': 'disk', 'pool': 'local', 'source': 'data1', 'path': '/data'}
    fake.clear_calls()
    assert mgr.resize_vm_disk('incus1', vmid, 'lxc', 'data', '1G', caller=CONFINED)['http_status'] == 400
    assert _writes(fake) == []


def test_an_iso_and_a_disk_of_the_host_do_not_grow(mgr, fake):
    vm = _vmid(mgr, 'vm1')
    assert mgr.set_cdrom('incus1', vm, 'local/alpine.iso', caller=ADMIN)['success']
    _devices(fake, 'vm1')['host'] = {'type': 'disk', 'source': '/srv/x', 'path': '/x'}
    fake.clear_calls()
    iso = mgr.resize_vm_disk('incus1', vm, 'qemu', 'cdrom', '+1G', caller=ADMIN)
    assert iso['http_status'] == 400 and 'ISO' in iso['error']
    assert mgr.resize_vm_disk('incus1', vm, 'qemu', 'host', '+1G', caller=ADMIN)['http_status'] == 400
    assert _writes(fake) == []


def test_a_volume_that_is_not_yours_does_not_grow(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    _volume(fake, 'data1')['config'][pol.OWNER_KEY] = '00000000-0000-4000-8000-000000000000'
    fake.clear_calls()
    got = mgr.resize_vm_disk('incus1', vmid, 'lxc', 'data', '+1G', caller=CONFINED)
    assert got['code'] == pol.FOREIGN_VOLUME and got['http_status'] == 403 and _writes(fake) == []
    # a user may: the guest is the only one that holds it
    assert mgr.resize_vm_disk('incus1', vmid, 'lxc', 'data', '+1G', caller=USER)['success']


# -- attach, make, detach ----------------------------------------------------------------

def test_a_volume_is_attached_by_pool_and_name(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    got = mgr.add_disk('incus1', vmid, 'lxc', {'storage': 'local', 'volume': 'data2', 'path': '/srv/two'},
                       caller=USER)
    assert got == {'success': True, 'message': 'Disk disk1 added'}, got
    assert _devices(fake, 'web1')['disk1'] == {'type': 'disk', 'pool': 'local', 'source': 'data2',
                                               'path': '/srv/two'}
    # the disk dialog of Proxmox VE: its drive key is no device name, the next free one is taken
    got = mgr.add_disk('incus1', _vmid(mgr, 'vm1'), 'qemu', {'storage': 'local', 'volume': 'alpine.iso',
                                                            'disk_id': 'scsi1', 'cache': 'none', 'ssd': 1},
                       caller=ADMIN)
    assert got['success'], got
    assert _devices(fake, 'vm1')['disk1'] == {'type': 'disk', 'pool': 'local', 'source': 'alpine.iso'}
    taken = mgr.add_disk('incus1', vmid, 'lxc', {'storage': 'local', 'volume': 'data2', 'name': 'eth0'},
                         caller=ADMIN)
    assert taken['http_status'] == 409, 'a device of the profile has that name'


@pytest.mark.parametrize('caller,theirs', [(CONFINED, 'data2'), (USER, 'shared'), (CONFINED, 'shared')])
def test_a_foreign_volume_reads_the_same_as_a_missing_one(mgr, fake, caller, theirs):
    vmid = _vmid(mgr, 'web1')
    fake.clear_calls()

    def attach(vol):
        got = mgr.add_disk('incus1', vmid, 'lxc', {'storage': 'local', 'volume': vol, 'name': 'extra'},
                           caller=caller)
        return dict(got, error=got['error'].replace(vol, '<v>'))
    missing, foreign = attach('nothere'), attach(theirs)
    assert missing == foreign == {'success': False, 'code': pol.FOREIGN_VOLUME, 'http_status': 403,
                                  'error': 'Storage volume local/<v> is not one this guest may use'}
    assert _writes(fake) == [] and 'extra' not in _devices(fake, 'web1')


def test_a_new_volume_is_made_for_the_guest(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    uid = fake.instance('web1')['config']['volatile.uuid']
    fake.clear_calls()
    got = mgr.add_disk('incus1', vmid, 'lxc', {'storage': 'local', 'size': '4'}, caller=CONFINED)
    assert got['success'], got
    post, put = _writes(fake)
    assert post.method == 'POST' and post.path == '/1.0/storage-pools/local/volumes/custom'
    # the token of this attach, which alone lets the take-back delete the volume
    mark = post.json['config'].pop(incus_config.ATTEMPT_KEY)
    assert len(mark) == 32
    assert post.json == {'name': 'web1-disk1', 'type': 'custom', 'content_type': 'filesystem',
                         'config': {'size': '4096MiB', pol.OWNER_KEY: uid}}
    assert post.query.get('target') == 'incus1' and put.method == 'PUT'
    assert _devices(fake, 'web1')['disk1'] == {'type': 'disk', 'pool': 'local', 'source': 'web1-disk1',
                                               'path': '/mnt/disk1'}
    # a VM gets a block volume, without a mount path
    vm = _vmid(mgr, 'vm1')
    assert mgr.add_disk('incus1', vm, 'qemu', {'storage': 'local', 'size': 2}, caller=USER)['success']
    assert _volume(fake, 'vm1-disk1')['content_type'] == 'block'
    assert 'path' not in _devices(fake, 'vm1')['disk1']
    bad = mgr.add_disk('incus1', vm, 'qemu', {'storage': 'local', 'size': 2, 'path': '/x'}, caller=USER)
    assert bad['http_status'] == 400


def test_a_new_volume_whose_attach_fails_is_taken_back(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    fake.plan_operation(outcome='failure', err='Failed to add device "disk1": the fake was told to fail')
    got = mgr.add_disk('incus1', vmid, 'lxc', {'storage': 'local', 'size': 4}, caller=USER)
    assert got['success'] is False and got['http_status'] == 400 and 'told to fail' in got['error'], got
    assert _volume(fake, 'web1-disk1') is None, 'the volume made for the attach is gone again'
    assert 'disk1' not in _devices(fake, 'web1')
    deletes = [c for c in fake.calls if c.method == 'DELETE']
    assert [c.path for c in deletes] == ['/1.0/storage-pools/local/volumes/custom/web1-disk1']


@pytest.mark.parametrize('owner', ['other', 'guest'])
def test_a_volume_of_that_name_that_is_there_is_never_taken_back(mgr, fake, owner):
    vmid = _vmid(mgr, 'web1')
    # one of another, or one left of the guest's own earlier: not made by this attach
    uid = fake.instance('web1')['config']['volatile.uuid'] if owner == 'guest' else 'x'
    fake.add_volume('local', 'web1-disk1', config={'size': '1GiB', pol.OWNER_KEY: uid}, location='incus1')
    got = mgr.add_disk('incus1', vmid, 'lxc', {'storage': 'local', 'size': 4}, caller=ADMIN)
    assert got['success'] is False and got['http_status'] == 409, got
    assert _volume(fake, 'web1-disk1') is not None
    assert [c for c in fake.calls if c.method == 'DELETE'] == []


@pytest.mark.parametrize('meanwhile', ['attached', 'not ours'])
def test_the_take_back_deletes_only_a_volume_still_ours_and_unused(mgr, fake, monkeypatch, meanwhile):
    """The attach answered with a failure that does not say it was not applied (the answer
    broke off), or the volume is another one by then: the take-back leaves it."""
    from pegaprox.core.incus_client import IncusError
    vmid = _vmid(mgr, 'web1')
    client = mgr._client
    real = client.put

    def put(path, body=None, **kw):
        if meanwhile == 'attached':
            real(path, body, **kw)
            fake.settle()
        else:
            _volume(fake, 'web1-disk1')['config'][pol.OWNER_KEY] = 'someone-else'
        raise IncusError('The connection to Incus broke', code='INCUS_UNREACHABLE')
    monkeypatch.setattr(client, 'put', put)
    got = mgr.add_disk('incus1', vmid, 'lxc', {'storage': 'local', 'size': 4}, caller=USER)
    assert got['success'] is False and got['http_status'] == 502 and 'stays' in got['error'], got
    assert _volume(fake, 'web1-disk1') is not None
    assert [c for c in fake.calls if c.method == 'DELETE'] == []


def test_a_disk_goes_and_with_delete_data_its_volume_after_it(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    root = mgr.remove_disk('incus1', vmid, 'lxc', 'rootfs', caller=ADMIN)
    assert root['http_status'] == 400 and 'stays' in root['error']
    got = mgr.remove_disk('incus1', vmid, 'lxc', 'data', True, caller=CONFINED)
    assert got['success'] and 'deleted' in got['message'], got
    assert 'data' not in _devices(fake, 'web1') and _volume(fake, 'data1') is None
    # detached only, the volume stays
    assert mgr.add_disk('incus1', vmid, 'lxc', {'storage': 'local', 'volume': 'data2', 'name': 'two'},
                        caller=ADMIN)['success']
    assert mgr.remove_disk('incus1', vmid, 'lxc', 'two', caller=USER)['success']
    assert 'two' not in _devices(fake, 'web1') and _volume(fake, 'data2') is not None


def test_delete_data_needs_the_right_to_delete_the_volume(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    # a confined caller deletes its guest's own volumes only, nobody but an admin an ISO
    assert mgr.add_disk('incus1', vmid, 'lxc', {'storage': 'local', 'volume': 'data2', 'name': 'two'},
                        caller=ADMIN)['success']
    fake.clear_calls()
    got = mgr.remove_disk('incus1', vmid, 'lxc', 'two', True, caller=CONFINED)
    assert got['code'] == pol.FOREIGN_VOLUME and _writes(fake) == []
    vm = _vmid(mgr, 'vm1')
    assert mgr.set_cdrom('incus1', vm, 'local/alpine.iso', caller=ADMIN)['success']
    got = mgr.remove_disk('incus1', vm, 'qemu', 'cdrom', True, caller=USER)
    assert got['code'] == pol.ADMIN_ONLY and 'cdrom' in _devices(fake, 'vm1')
    # an admin's goes, ISO or not
    assert mgr.remove_disk('incus1', vm, 'qemu', 'cdrom', True, caller=ADMIN)['success']
    assert _volume(fake, 'alpine.iso') is None


def test_a_volume_that_does_not_go_with_its_disk_says_so(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    fake.fail('/1.0/storage-pools/local/volumes/custom/data1', method='DELETE', status=500,
              message='Failed deleting the volume')
    got = mgr.remove_disk('incus1', vmid, 'lxc', 'data', True, caller=USER)
    assert got['success'] is False and got['detached'] is True and 'Failed deleting the volume' in got['error']
    assert 'data' not in _devices(fake, 'web1') and _volume(fake, 'data1') is not None


# -- the CD-ROM ----------------------------------------------------------------------------

def test_an_iso_goes_into_the_cdrom_and_out_again(mgr, fake):
    vm = _vmid(mgr, 'vm1')
    got = mgr.set_cdrom('incus1', vm, 'local/alpine.iso', 'ide2', caller=CONFINED)
    assert got == {'success': True, 'message': 'CD-ROM mounted'}, got
    assert _devices(fake, 'vm1')['cdrom'] == {'type': 'disk', 'pool': 'local', 'source': 'alpine.iso'}
    _devices(fake, 'vm1')['cdrom']['boot.priority'] = '10'
    fake.add_volume('local', 'other.iso', content_type='iso', location='incus1')
    assert mgr.set_cdrom('incus1', vm, 'local/other.iso', caller=USER)['success']
    assert _devices(fake, 'vm1')['cdrom'] == {'type': 'disk', 'pool': 'local', 'source': 'other.iso',
                                              'boot.priority': '10'}, 'the boot order stays'
    assert mgr.set_cdrom('incus1', vm, None, caller=USER) == {'success': True, 'message': 'CD-ROM ejected'}
    assert 'cdrom' not in _devices(fake, 'vm1')
    assert mgr.set_cdrom('incus1', vm, None, caller=USER)['success'], 'ejecting an empty drive is no error'


def test_only_an_iso_goes_into_the_cdrom(mgr, fake):
    vm = _vmid(mgr, 'vm1')
    fake.clear_calls()
    assert mgr.set_cdrom('incus1', vm, 'local/data2', caller=ADMIN)['http_status'] == 400
    assert mgr.set_cdrom('incus1', vm, 'local/nothere', caller=ADMIN)['http_status'] == 404
    # for a non-admin a missing one and a foreign one read alike, before anything else
    missing = mgr.set_cdrom('incus1', vm, 'local/nothere', caller=CONFINED)
    foreign = mgr.set_cdrom('incus1', vm, 'local/data2', caller=CONFINED)
    assert missing['code'] == foreign['code'] == pol.FOREIGN_VOLUME
    assert missing['error'].replace('nothere', 'x') == foreign['error'].replace('data2', 'x')
    for bad in ('alpine.iso', 'local:iso/alpine.iso', 'local/a/b', '../x/y'):
        assert mgr.set_cdrom('incus1', vm, bad, caller=ADMIN)['http_status'] == 400, bad
    assert mgr.set_cdrom('incus1', _vmid(mgr, 'web1'), 'local/alpine.iso', caller=ADMIN)['http_status'] == 400
    assert _writes(fake) == []


# -- NICs ----------------------------------------------------------------------------------

def test_a_nic_joins_a_managed_network_once(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    got = mgr.add_network('incus1', vmid, 'lxc', {'network': 'incusbr1', 'name': 'eth1', 'mtu': 1400}, caller=CONFINED)
    assert got == {'success': True, 'message': 'Network eth1 added'}, got
    assert _devices(fake, 'web1')['eth1'] == {'type': 'nic', 'network': 'incusbr1', 'name': 'eth1', 'mtu': '1400'}
    fake.clear_calls()
    twice = mgr.add_network('incus1', vmid, 'lxc', {'network': 'incusbr0'}, caller=ADMIN)
    assert twice['code'] == pol.NIC_TWICE and twice['http_status'] == 400 and 'eth0' in twice['error']
    host = mgr.add_network('incus1', vmid, 'lxc', {'network': 'eth0'}, caller=USER)
    assert host['code'] == pol.DEVICE_REFUSED and host['http_status'] == 403
    ovn = mgr.add_network('incus1', vmid, 'lxc', {'network': 'ovn1'}, caller=CONFINED)
    assert ovn['code'] == pol.DEVICE_REFUSED
    assert _writes(fake) == []
    assert mgr.add_network('incus1', vmid, 'lxc', {'network': 'ovn1'}, caller=USER)['success']


def test_the_nic_dialog_of_proxmox_ve_is_read_as_incus_has_it(mgr, fake):
    vm = _vmid(mgr, 'vm1')
    body = {'net_id': 'net1', 'model': 'virtio', 'bridge': 'incusbr1', 'macaddr': '00:16:3E:AA:BB:CC',
            'firewall': 0, 'rate': 10, 'tag': '', 'link_down': False}
    assert mgr.add_network('incus1', vm, 'qemu', body, caller=USER)['success']
    assert _devices(fake, 'vm1')['net1'] == {'type': 'nic', 'network': 'incusbr1', 'hwaddr': '00:16:3E:AA:BB:CC',
                                             'limits.max': '80Mbit'}
    for bad in ({'bridge': 'incusbr1', 'firewall': 1}, {'bridge': 'incusbr1', 'queues': 4},
                {'bridge': 'incusbr1', 'macaddr': 'nope'}, {'bridge': 'bad/net'}, {'model': 'e1000'},
                {'bridge': 'incusbr1', 'net_id': 'a/b'}, {'bridge': 'incusbr1', 'parent': 'eth0'}):
        assert mgr.add_network('incus1', vm, 'qemu', bad, caller=ADMIN)['http_status'] == 400, bad
    # a VLAN tag is no field of a NIC on a managed network for a non-admin
    assert mgr.add_network('incus1', vm, 'qemu', {'bridge': 'ovn1', 'tag': 10}, caller=USER)['code'] == \
        pol.DEVICE_REFUSED


def test_a_nic_of_a_profile_is_overridden_and_only_an_admin_hides_it(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    got = mgr.update_network('incus1', vmid, 'lxc', 'eth0', {'mtu': '1400', 'hwaddr': '00:16:3e:00:00:09'},
                             caller=USER)
    assert got['success'], got
    assert _devices(fake, 'web1')['eth0'] == {'type': 'nic', 'name': 'eth0', 'network': 'incusbr0', 'mtu': '1400',
                                              'hwaddr': '00:16:3e:00:00:09'}
    # '' takes a field away, what is not given stays
    assert mgr.update_network('incus1', vmid, 'lxc', 'eth0', {'mtu': ''}, caller=USER)['success']
    assert 'mtu' not in _devices(fake, 'web1')['eth0'] and _devices(fake, 'web1')['eth0']['hwaddr']
    moved = mgr.update_network('incus1', vmid, 'lxc', 'eth0', {'network': 'eth0'}, caller=USER)
    assert moved['code'] == pol.DEVICE_REFUSED
    # the local one goes, the profile's is back
    assert mgr.remove_network('incus1', vmid, 'lxc', 'eth0', caller=USER)['success']
    assert 'eth0' not in _devices(fake, 'web1')
    fake.clear_calls()
    hide = mgr.remove_network('incus1', vmid, 'lxc', 'eth0', caller=USER)
    assert hide['code'] == pol.ADMIN_ONLY and _writes(fake) == []
    assert mgr.remove_network('incus1', vmid, 'lxc', 'eth0', caller=ADMIN)['success']
    assert _devices(fake, 'web1')['eth0'] == {'type': 'none'}
    assert mgr.remove_network('incus1', vmid, 'lxc', 'nope', caller=ADMIN)['http_status'] == 404
    assert mgr.update_network('incus1', vmid, 'lxc', 'data', {'mtu': '1400'}, caller=ADMIN)['http_status'] == 404


def test_a_disk_of_a_profile_is_hidden_by_an_admin_only(mgr, fake):
    fake.add_profile('extra', devices={'scratch': {'type': 'disk', 'pool': 'local', 'source': 'data2',
                                                   'path': '/scratch'}})
    fake.instance('web1')['profiles'] = ['default', 'extra']
    vmid = _vmid(mgr, 'web1')
    assert mgr.remove_disk('incus1', vmid, 'lxc', 'scratch', caller=USER)['code'] == pol.ADMIN_ONLY
    assert mgr.remove_disk('incus1', vmid, 'lxc', 'scratch', True, caller=ADMIN)['http_status'] == 400, \
        'the volume of a profile does not go with a guest'
    assert mgr.remove_disk('incus1', vmid, 'lxc', 'scratch', caller=ADMIN)['success']
    assert _devices(fake, 'web1')['scratch'] == {'type': 'none'}


def test_every_device_write_is_one_put_with_if_match(mgr, fake, monkeypatch):
    """None goes by PATCH: what a PATCH leaves out Incus keeps (instance_patch.go)."""
    monkeypatch.setattr(incus_config, 'CONFIG_WAIT', 5.0)
    vmid, vm = _vmid(mgr, 'web1'), _vmid(mgr, 'vm1')
    fake.clear_calls()
    assert mgr.add_network('incus1', vmid, 'lxc', {'network': 'incusbr1'}, caller=ADMIN)['success']
    assert mgr.update_network('incus1', vmid, 'lxc', 'eth1', {'mtu': '1500'}, caller=ADMIN)['success']
    assert mgr.remove_network('incus1', vmid, 'lxc', 'eth1', caller=ADMIN)['success']
    assert mgr.set_cdrom('incus1', vm, 'local/alpine.iso', caller=ADMIN)['success']
    assert mgr.remove_disk('incus1', vmid, 'lxc', 'data', caller=ADMIN)['success']
    writes = [c for c in _writes(fake) if c.path.startswith('/1.0/instances/')]
    assert [c.method for c in writes] == ['PUT'] * 5
    assert all(c.headers.get('If-Match') for c in writes)


# -- Lab (Incus 7.0.2, 24.12.2026) ------------------------------------------------------

def _run(fake, name, status):
    from _incus_fake import _set_status
    with fake.lock:
        _set_status(fake.instance(name), status, fake.now())


def test_a_block_volume_of_a_running_vm_is_refused_before_anything_is_sent(mgr, fake):
    """The lab answered the new size of a block volume of a running VM with 500 "In use", and
    PegaProx passed that on as a bare 502 "In use"."""
    fake.add_volume('local', 'blk1', content_type='block', config={'size': '1GiB'}, location='incus1')
    _devices(fake, 'vm1')['blk1'] = {'type': 'disk', 'pool': 'local', 'source': 'blk1'}
    vm = _vmid(mgr, 'vm1')
    _run(fake, 'vm1', 'Running')
    fake.clear_calls()
    got = mgr.resize_vm_disk('incus1', vm, 'qemu', 'blk1', '+1G', caller=ADMIN)
    assert got['http_status'] == 409 and got['code'] == 'INCUS_RUNNING' and f'stop VM {vm} first' in got['error'], got
    assert _writes(fake) == []
    # another running VM has it too: Incus says In use, and the answer is the same
    _run(fake, 'vm1', 'Stopped')
    fake.add_instance('vm2', itype='virtual-machine', location='incus1',
                      devices={'blk1': {'type': 'disk', 'pool': 'local', 'source': 'blk1'}})
    got = mgr.resize_vm_disk('incus1', vm, 'qemu', 'blk1', '+1G', caller=ADMIN)
    assert got['http_status'] == 409 and got['code'] == 'INCUS_RUNNING', got
    _run(fake, 'vm2', 'Stopped')
    assert mgr.resize_vm_disk('incus1', vm, 'qemu', 'blk1', '+1G', caller=ADMIN)['success']
    assert _volume(fake, 'blk1')['config']['size'] == '2048MiB'


def test_the_root_disk_of_a_running_vm_grows_at_its_next_start_and_says_so(mgr, fake):
    """The lab VM still had 10 GiB after "Disk root resized to 12G" (volatile.root.apply_quota),
    and 12 GiB after its next start."""
    vm = _vmid(mgr, 'vm1')
    _run(fake, 'vm1', 'Running')
    got = mgr.resize_vm_disk('incus1', vm, 'qemu', 'root', '12G', caller=ADMIN)
    assert got['success'] and got['message'] == (f'Disk root grows to 12G when VM {vm} starts next: Incus does not '
                                                 f'grow the root disk of a running VM'), got
    assert fake.instance('vm1')['config']['volatile.root.apply_quota'] == 'true'
    # stopped, it is resized at once
    _run(fake, 'vm1', 'Stopped')
    got = mgr.resize_vm_disk('incus1', vm, 'qemu', 'root', '14G', caller=ADMIN)
    assert got['success'] and got['message'] == 'Disk root resized to 14G', got
    # and a running container grows at once as well
    got = mgr.resize_vm_disk('incus1', _vmid(mgr, 'web1'), 'lxc', 'rootfs', '8G', caller=ADMIN)
    assert got['success'] and got['message'] == 'Disk root resized to 8G', got


# -- what a removed local device uncovers, and the volume of an attach (review of #542) ---------

PROFILE_ROOT = {'path': '/', 'pool': 'local', 'type': 'disk'}
PROFILE_NIC = {'name': 'eth0', 'network': 'incusbr0', 'type': 'nic'}


def test_a_removed_disk_that_uncovers_a_host_disk_of_a_profile_is_an_admins(mgr, fake):
    """web1's own volume shadows a host disk the profile gives under the same name: removing
    the volume hands out the host disk, which a non-admin does not add."""
    fake.add_profile('default', devices={'root': PROFILE_ROOT, 'eth0': PROFILE_NIC,
                                         'data': {'type': 'disk', 'source': '/srv/secret', 'path': '/data'}})
    vmid = _vmid(mgr, 'web1')
    fake.clear_calls()
    for caller in (USER, CONFINED):
        got = mgr.remove_disk('incus1', vmid, 'lxc', 'data', caller=caller)
        assert (got['success'], got['code']) == (False, pol.DEVICE_REFUSED), got
        assert 'disk of the host' in got['error']
    assert _writes(fake) == [] and 'data' in _devices(fake, 'web1')
    got = mgr.remove_disk('incus1', vmid, 'lxc', 'data', caller=ADMIN)
    assert got['success'], got
    assert 'data' not in _devices(fake, 'web1')


def test_a_removed_disk_that_uncovers_nothing_needs_no_admin(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    got = mgr.remove_disk('incus1', vmid, 'lxc', 'data', caller=USER)
    assert got['success'], got


def test_the_profiles_not_read_leave_a_removal_unchecked_and_unsent(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    fake.fail('/1.0/profiles/default', status=500, times=None)
    fake.clear_calls()
    got = mgr.remove_disk('incus1', vmid, 'lxc', 'data', caller=USER)
    assert got['success'] is False and 'Could not check the write' in got['error'], got
    assert _writes(fake) == [] and 'data' in _devices(fake, 'web1')


def test_a_removed_nic_that_uncovers_one_of_a_profile_on_the_same_network_is_refused(mgr, fake):
    """The profile's eth0 is on incusbr0, web1 moved it to incusbr1 and has eth1 on incusbr0:
    removing the local eth0 brings the profile's back, the second NIC on incusbr0."""
    devs = _devices(fake, 'web1')
    devs['eth0'] = {'type': 'nic', 'network': 'incusbr1', 'name': 'eth0'}
    devs['eth1'] = {'type': 'nic', 'network': 'incusbr0', 'name': 'eth1'}
    vmid = _vmid(mgr, 'web1')
    fake.clear_calls()
    got = mgr.remove_network('incus1', vmid, 'lxc', 'eth0', caller=ADMIN)
    assert (got['success'], got['http_status'], got['code']) == (False, 400, pol.NIC_TWICE), got
    assert 'eth0 and eth1' in got['error'] and _writes(fake) == []
    # without eth1 on it the profile's NIC comes back alone
    del devs['eth1']
    assert mgr.remove_network('incus1', vmid, 'lxc', 'eth0', caller=USER)['success']


def test_a_volume_of_the_guest_whose_refusal_was_lost_is_not_taken_back(mgr, fake, monkeypatch):
    """An unused volume of the guest's own from before has the name: Incus refuses the create
    with 409 and that answer is lost. The take-back finds a volume the guest owns and nobody
    uses, but not one this attach made: it stays."""
    from pegaprox.core.incus_client import IncusError
    vmid = _vmid(mgr, 'web1')
    uid = fake.instance('web1')['config']['volatile.uuid']
    fake.add_volume('local', 'web1-disk1', config={'size': '1GiB', pol.OWNER_KEY: uid}, location='incus1')
    client = mgr._client
    real = client.post

    def post(path, body=None, **kw):
        if path.endswith('/volumes/custom'):
            with pytest.raises(IncusError):
                real(path, body, **kw)
            raise IncusError('The connection to Incus broke', code='INCUS_UNREACHABLE')
        return real(path, body, **kw)
    monkeypatch.setattr(client, 'post', post)
    got = mgr.add_disk('incus1', vmid, 'lxc', {'storage': 'local', 'size': 4}, caller=USER)
    assert got['success'] is False and 'stays' in got['error'], got
    assert _volume(fake, 'web1-disk1') is not None
    assert [c for c in fake.calls if c.method == 'DELETE'] == []


def test_a_new_volume_whose_attach_fails_as_a_task_is_taken_back_then(mgr, fake, monkeypatch):
    """The attach outlived CONFIG_WAIT and went on as a task; it failed after the answer."""
    monkeypatch.setattr(incus_config, 'CONFIG_WAIT', 0.3)
    vmid = _vmid(mgr, 'web1')
    fake.plan_operation(hold=True)
    got = mgr.add_disk('incus1', vmid, 'lxc', {'storage': 'local', 'size': 4}, caller=USER)
    assert got['success'] and got['task'] and 'still applying' in got['message'], got
    assert _volume(fake, 'web1-disk1') is not None
    fake.finish_operation(got['task'], outcome='failure', err='Failed to add device "disk1": told to fail')
    from _incus_env import wait_for
    assert wait_for(lambda: _volume(fake, 'web1-disk1') is None), 'the volume of the failed attach is gone'
    assert 'disk1' not in _devices(fake, 'web1')


def test_a_new_volume_whose_attach_lands_as_a_task_stays(mgr, fake, monkeypatch):
    monkeypatch.setattr(incus_config, 'CONFIG_WAIT', 0.3)
    vmid = _vmid(mgr, 'web1')
    fake.plan_operation(hold=True)
    got = mgr.add_disk('incus1', vmid, 'lxc', {'storage': 'local', 'size': 4}, caller=USER)
    assert got['success'] and got['task'], got
    fake.finish_operation(got['task'])
    from _incus_env import wait_for
    assert wait_for(lambda: not mgr.task_running(got['task']))
    assert _volume(fake, 'web1-disk1') is not None and 'disk1' in _devices(fake, 'web1')
