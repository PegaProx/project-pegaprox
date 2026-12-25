"""Who may write what on an Incus guest (core/incus_policy.py), by kind of caller: config keys
on the diff of a write (removing a key needs the right to set it), the devices a non-admin
may hold, the profile list, and what a create may name. A volume that is missing reads the
same as one that is not the caller's; two NICs on one managed network are refused for
everyone, Incus starts no such guest.

MK Dec 2026 (#542)
"""
import pytest

from pegaprox.core import incus_policy as pol

CID = 'inc0pmat'
UUID = '6e0a4b0e-0c1a-4d2d-9a5e-0123456789ab'
OTHER = '7f1b5c1f-1d2b-4e3e-8b6f-123456789abc'
GUEST = {'name': 'web1', 'project': 'default', 'uuid': UUID}

ADMIN, USER, CONFINED = (pol.Caller(k, 'u', CID) for k in (pol.ADMIN, pol.USER, pol.CONFINED))
PORTAL = pol.Caller(pol.PORTAL, 'u', CID)
WRITERS = {'admin': ADMIN, 'user': USER, 'confined': CONFINED}


def _who(check):
    """The kinds `check(caller)` lets through."""
    return {name for name, caller in WRITERS.items() if check(caller) is None}


EVERYONE = {'admin', 'user', 'confined'}
NOBODY = set()


# -- config keys -------------------------------------------------------------------------

@pytest.mark.parametrize('key,value,allowed', [
    ('volatile.uuid', OTHER, NOBODY),
    ('volatile.eth0.hwaddr', '00:16:3e:00:00:01', NOBODY),
    ('raw.lxc', 'lxc.apparmor.profile=unconfined', NOBODY),
    ('raw.qemu', '-device foo', NOBODY),
    ('raw.idmap', 'both 0 0', NOBODY),
    ('security.privileged', 'true', {'admin'}),
    ('security.nesting', 'true', {'admin'}),
    ('security.syscalls.intercept.mount', 'true', {'admin'}),
    ('linux.kernel_modules', 'ip_tables', {'admin'}),
    ('linux.sysctl.net.ipv4.ip_forward', '1', {'admin'}),
    ('limits.kernel.nofile', '1048576', {'admin'}),
    ('environment.http_proxy', 'http://x', {'admin'}),
    ('cluster.evacuate', 'stop', {'admin'}),
    ('nvidia.runtime', 'true', {'admin'}),
    ('boot.kernel.cmdline', 'init=/bin/sh', {'admin'}),
    ('agent.nic_config', 'true', {'admin'}),
    ('made.up.key', 'x', {'admin'}),
    ('security.secureboot', 'false', EVERYONE),
    ('security.csm', 'true', EVERYONE),
    ('security.protection.delete', 'true', EVERYONE),
    ('limits.cpu', '2', EVERYONE),
    ('limits.cpu.allowance', '50%', EVERYONE),
    ('limits.memory', '2GiB', EVERYONE),
    ('limits.memory.swap', 'false', EVERYONE),
    ('limits.processes', '500', EVERYONE),
    ('boot.autostart', 'true', EVERYONE),
    ('boot.autostart.delay', '10', EVERYONE),
    ('boot.host_shutdown_timeout', '60', EVERYONE),
    ('snapshots.schedule', '@daily', EVERYONE),
    ('snapshots.expiry', '2w', EVERYONE),
    ('migration.stateful', 'true', EVERYONE),
    ('user.note', 'hello', EVERYONE),
    # cloud-init runs code in the guest: an admin's after the create, in either spelling
    ('cloud-init.user-data', '#cloud-config\nruncmd: [id]', {'admin'}),
    ('cloud-init.network-config', 'version: 2', {'admin'}),
    ('cloud-init.vendor-data', '#cloud-config', {'admin'}),
    ('user.user-data', '#cloud-config\nruncmd: [id]', {'admin'}),
    ('user.vendor-data', '#cloud-config', {'admin'}),
    ('user.network-config', 'version: 2', {'admin'}),
    ('user.meta-data', 'instance-id: x', {'admin'}),
])
def test_who_sets_a_config_key(key, value, allowed):
    assert _who(lambda c: pol.check_config(c, {'image.os': 'Debian'}, {'image.os': 'Debian', key: value},
                                           itype='container')) == allowed


@pytest.mark.parametrize('key,allowed', [
    ('raw.lxc', NOBODY), ('volatile.base_image', NOBODY), ('security.nesting', {'admin'}),
    ('cloud-init.user-data', {'admin'}), ('user.user-data', {'admin'}), ('limits.cpu', EVERYONE),
    ('user.note', EVERYONE),
])
def test_removing_a_key_needs_the_right_to_set_it(key, allowed):
    old = {'volatile.uuid': UUID, key: 'x'}
    assert _who(lambda c: pol.check_config(c, old, {'volatile.uuid': UUID})) == allowed
    # and changing what is there as well
    assert _who(lambda c: pol.check_config(c, old, dict(old, **{key: 'y'}))) == allowed


def test_raw_lxc_goes_through_for_nobody_in_any_spelling_of_the_write():
    """The counterproof of the plan: an allowlist turned round lets raw.lxc through."""
    for caller in (ADMIN, USER, CONFINED):
        for old, new in (({}, {'raw.lxc': 'lxc.cap.drop='}), ({'raw.lxc': 'a'}, {}),
                         ({'raw.lxc': 'a'}, {'raw.lxc': 'b'})):
            why = pol.check_config(caller, old, new)
            assert why is not None and why.code == pol.KEY_REFUSED and why.http == 403, (caller.kind, old, new)
        assert pol.check_config(caller, {}, {'raw.lxc': 'x'}, create=True).code == pol.KEY_REFUSED


def test_what_a_write_leaves_as_it_was_is_not_asked_about():
    # the volatile keys and an admin's key go back as they were read
    old = {'volatile.uuid': UUID, 'volatile.idmap.current': '[]', 'security.nesting': 'true',
           'raw.lxc': 'x', 'limits.cpu': '1'}
    for caller in (USER, CONFINED):
        assert pol.check_config(caller, old, dict(old, **{'limits.cpu': '2'})) is None


def test_cloud_init_at_create_is_a_users_and_never_a_confined_callers():
    for key in ('cloud-init.user-data', 'cloud-init.network-config'):
        assert _who(lambda c: pol.check_config(c, {}, {key: '#cloud-config'}, create=True)) == {'admin', 'user'}
    for key in ('cloud-init.vendor-data', 'user.user-data', 'user.meta-data'):
        assert _who(lambda c: pol.check_config(c, {}, {key: '#cloud-config'}, create=True)) == {'admin'}


def test_a_key_or_value_incus_would_not_take_is_a_400():
    for new in ({'bad key': 'x'}, {'limits..cpu': '1'}, {'limits.cpu': 2}, {'user.x': 'y' * (pol.VALUE_MAX + 1)}):
        why = pol.check_config(ADMIN, {}, new)
        assert why is not None and why.http == 400, new


def test_without_a_caller_nothing_is_checked_through():
    for check in (lambda c: pol.check_config(c, {}, {'limits.cpu': '1'}),
                  lambda c: pol.check_devices(c, {}, {}),
                  lambda c: pol.check_profiles(c, ['default'], None),
                  lambda c: pol.check_create(c, _create())):
        for caller in (None, PORTAL, {'kind': 'admin'}, pol.Caller('root', 'u', CID)):
            why = check(caller)
            assert why is not None and why.code == pol.NO_CALLER and why.http == 403, caller


# -- devices -----------------------------------------------------------------------------

def _volumes(**vols):
    return lambda pool, name: vols.get(name)


def _vol(content='filesystem', used_by=(), owner=None):
    cfg = {pol.OWNER_KEY: owner} if owner else {}
    return {'type': 'custom', 'content_type': content, 'used_by': list(used_by), 'config': cfg}


NETWORKS = {'incusbr0': {'name': 'incusbr0', 'type': 'bridge', 'managed': True},
            'ovn1': {'name': 'ovn1', 'type': 'ovn', 'managed': True},
            'uplink': {'name': 'uplink', 'type': 'physical', 'managed': True},
            'eth0': {'name': 'eth0', 'type': 'physical', 'managed': False}}
ROOT = {'type': 'disk', 'path': '/', 'pool': 'local', 'size': '10GiB'}


def _devs(caller, old, new, itype='container', base=None, volume=None):
    return pol.check_devices(caller, old, new, itype=itype, base=base, guest=GUEST, volume=volume,
                             network=NETWORKS.get)


@pytest.mark.parametrize('dev,allowed', [
    ({'type': 'disk', 'source': '/srv/data', 'path': '/data'}, {'admin'}),
    ({'type': 'disk', 'source': 'ceph:pool/vol', 'path': '/data'}, {'admin'}),
    ({'type': 'disk', 'pool': 'local', 'source': 'data1', 'path': '/data', 'shift': 'true'}, {'admin'}),
    ({'type': 'disk', 'pool': 'local', 'source': 'data1', 'path': '/data', 'raw.mount.options': 'x'}, {'admin'}),
    ({'type': 'disk', 'pool': 'local', 'source': 'data1', 'path': '/data', 'propagation': 'shared'}, {'admin'}),
    ({'type': 'disk', 'pool': 'local', 'source': 'data1/snap0', 'path': '/data'}, {'admin'}),
    ({'type': 'nic', 'network': 'incusbr0'}, EVERYONE),
    ({'type': 'nic', 'network': 'incusbr0', 'name': 'eth1', 'hwaddr': '00:16:3e:00:00:09', 'mtu': '1400',
      'ipv4.address': '10.10.10.9', 'limits.max': '100Mbit'}, EVERYONE),
    ({'type': 'nic', 'network': 'ovn1'}, {'admin', 'user'}),
    ({'type': 'nic', 'network': 'uplink'}, {'admin'}),
    ({'type': 'nic', 'network': 'eth0'}, {'admin'}),
    ({'type': 'nic', 'network': 'missing0'}, {'admin'}),
    ({'type': 'nic', 'nictype': 'macvlan', 'parent': 'eth0'}, {'admin'}),
    ({'type': 'nic', 'network': 'incusbr0', 'security.mac_filtering': 'false'}, {'admin'}),
    ({'type': 'nic', 'network': 'incusbr0', 'vlan': '10'}, {'admin'}),
    ({'type': 'proxy', 'listen': 'tcp:0.0.0.0:80', 'connect': 'tcp:127.0.0.1:80'}, {'admin'}),
    ({'type': 'unix-char', 'source': '/dev/kvm'}, {'admin'}),
    ({'type': 'unix-block', 'source': '/dev/sda'}, {'admin'}),
    ({'type': 'gpu'}, {'admin'}),
    ({'type': 'usb', 'vendorid': '1234'}, {'admin'}),
    ({'type': 'pci', 'address': '0000:00:02.0'}, {'admin'}),
    ({'type': 'infiniband', 'parent': 'ib0'}, {'admin'}),
    ({'type': 'none'}, {'admin'}),
])
def test_who_adds_a_device(dev, allowed):
    assert _who(lambda c: _devs(c, {}, {'dev1': dev}, volume=_volumes(data1=_vol(owner=UUID)))) == allowed


def test_a_tpm_is_everyones_on_a_vm_and_an_admins_on_a_container():
    assert _who(lambda c: _devs(c, {}, {'tpm0': {'type': 'tpm'}}, itype='virtual-machine')) == EVERYONE
    assert _who(lambda c: _devs(c, {}, {'tpm0': {'type': 'tpm', 'path': '/dev/tpm0'}})) == {'admin'}


def test_removing_or_changing_a_device_needs_the_right_to_have_it():
    host = {'type': 'disk', 'source': '/srv/data', 'path': '/data'}
    assert _who(lambda c: _devs(c, {'data': host}, {})) == {'admin'}
    assert _who(lambda c: _devs(c, {'data': host}, {'data': dict(host, readonly='true')})) == {'admin'}
    # replacing it by a device of another kind takes it away just the same, and so does
    # turning it into one a user may have
    assert _who(lambda c: _devs(c, {'data': host}, {'data': {'type': 'nic', 'network': 'incusbr0'}})) == {'admin'}
    vol = {'type': 'disk', 'pool': 'local', 'source': 'data1', 'path': '/data'}
    assert _who(lambda c: _devs(c, {'data': host}, {'data': vol}, volume=_volumes(data1=_vol(owner=UUID)))) == \
        {'admin'}
    macvlan = {'type': 'nic', 'nictype': 'macvlan', 'parent': 'eth0'}
    assert _who(lambda c: _devs(c, {'eth1': macvlan}, {'eth1': {'type': 'nic', 'network': 'incusbr0'}})) == {'admin'}
    nic = {'type': 'nic', 'network': 'incusbr0'}
    assert _who(lambda c: _devs(c, {'eth1': nic}, {})) == EVERYONE
    assert _who(lambda c: _devs(c, {'eth1': nic}, {'eth1': dict(nic, mtu='1400')})) == EVERYONE
    assert _who(lambda c: _devs(c, {'eth1': nic}, {'eth1': dict(nic, network='uplink')})) == {'admin'}


def test_the_root_disk_grows_and_stays():
    base = {'root': ROOT}
    grow = {'root': dict(ROOT, size='20GiB')}
    # a root disk of a profile is overridden by a local one of its name: a change of it
    assert _who(lambda c: _devs(c, {}, grow, base=base)) == EVERYONE
    assert _who(lambda c: _devs(c, base, grow)) == EVERYONE
    assert _who(lambda c: _devs(c, base, {'root': dict(ROOT, size='5GiB')})) == {'admin'}
    assert _who(lambda c: _devs(c, base, {'root': {k: v for k, v in ROOT.items() if k != 'size'}})) == {'admin'}
    assert _who(lambda c: _devs(c, base, {'root': dict(ROOT, pool='fast')})) == {'admin'}
    assert _who(lambda c: _devs(c, base, {'root': dict(ROOT, **{'limits.read': '100MB', 'io.bus': 'nvme'})},
                                itype='virtual-machine')) == EVERYONE
    assert _who(lambda c: _devs(c, base, {'root': dict(ROOT, **{'initial.uid': '0'})})) == {'admin'}
    assert _who(lambda c: _devs(c, base, {})) == {'admin'}
    assert _who(lambda c: _devs(c, base, {'root': {'type': 'nic', 'network': 'incusbr0'}})) == {'admin'}
    # a root disk without a size had none: any size is more
    bare = {'root': {'type': 'disk', 'path': '/', 'pool': 'local'}}
    assert _who(lambda c: _devs(c, bare, {'root': dict(bare['root'], size='8GiB')})) == EVERYONE


def test_hiding_a_device_of_a_profile_is_an_admins():
    base = {'eth0': {'type': 'nic', 'network': 'incusbr0'}}
    assert _who(lambda c: _devs(c, {}, {'eth0': {'type': 'none'}}, base=base)) == {'admin'}
    why = _devs(USER, {}, {'eth0': {'type': 'none'}}, base=base)
    assert why.code == pol.ADMIN_ONLY and why.http == 403


@pytest.mark.parametrize('vol,allowed', [
    (_vol(), {'admin', 'user'}),
    (_vol(owner=UUID), EVERYONE),
    (_vol(owner=OTHER), {'admin', 'user'}),
    (_vol(owner=UUID.upper()), EVERYONE),
    (_vol(used_by=['/1.0/instances/web1'], owner=UUID), EVERYONE),
    (_vol(used_by=['/1.0/instances/web1/snapshots/snap0'], owner=UUID), EVERYONE),
    (_vol(used_by=['/1.0/instances/db1'], owner=UUID), {'admin'}),
    (_vol(used_by=['/1.0/instances/web1?project=tenant-a'], owner=UUID), {'admin'}),
    (_vol(used_by=['/1.0/profiles/default'], owner=UUID), {'admin'}),
    (_vol(content='block', owner=UUID), EVERYONE),
    # an ISO is read-only, a library of them is shared
    (_vol(content='iso', used_by=['/1.0/instances/db1', '/1.0/instances/vm2']), EVERYONE),
    (dict(_vol(owner=UUID), type='virtual-machine'), {'admin'}),
    # an admin's attach of one that is missing is for Incus to answer
    (None, {'admin'}),
])
def test_who_attaches_a_custom_volume(vol, allowed):
    dev = {'data': {'type': 'disk', 'pool': 'local', 'source': 'data1', 'path': '/data'}}
    assert _who(lambda c: _devs(c, {}, dev, volume=_volumes(data1=vol))) == allowed


def test_a_volume_that_is_missing_reads_the_same_as_one_that_is_not_yours():
    dev = {'data': {'type': 'disk', 'pool': 'local', 'source': 'data1', 'path': '/data'}}
    for caller, foreign in ((USER, _vol(used_by=['/1.0/instances/db1'])), (CONFINED, _vol(owner=OTHER)),
                            (CONFINED, _vol())):
        missing = _devs(caller, {}, dev, volume=_volumes())
        theirs = _devs(caller, {}, dev, volume=_volumes(data1=foreign))
        assert missing == theirs and missing.code == pol.FOREIGN_VOLUME and missing.http == 403, caller.kind
        assert 'local/data1' in missing.message


def test_a_volume_is_looked_up_once_per_check():
    asked = []

    def volume(pool, name):
        asked.append((pool, name))
        return _vol(owner=UUID)
    dev = {'type': 'disk', 'pool': 'local', 'source': 'data1', 'path': '/data'}
    assert _devs(CONFINED, {'data': dev}, {'data': dict(dev, readonly='true')}, volume=volume) is None
    assert asked == [('local', 'data1')]


def test_two_nics_on_one_managed_network_are_refused_for_everyone():
    base = {'eth0': {'type': 'nic', 'network': 'incusbr0'}}
    second = {'eth1': {'type': 'nic', 'network': 'incusbr0'}}
    for caller in (ADMIN, USER, CONFINED):
        why = _devs(caller, {}, second, base=base)
        assert why is not None and why.code == pol.NIC_TWICE and why.http == 400, caller.kind
        assert 'eth0' in why.message and 'eth1' in why.message
    # on another network, or with the first one hidden, it is one per network again
    for caller in (ADMIN, USER):
        assert _devs(caller, {}, {'eth1': {'type': 'nic', 'network': 'ovn1'}}, base=base) is None, caller.kind
    assert _devs(ADMIN, {}, dict(second, eth0={'type': 'none'}), base=base) is None
    # a guest that has two already is not refused a write of something else
    both = dict(base, eth1={'type': 'nic', 'network': 'incusbr0'})
    assert _devs(USER, both, dict(both, data={'type': 'disk', 'pool': 'local', 'source': 'data1', 'path': '/d'}),
                 volume=_volumes(data1=_vol())) is None


def test_a_device_incus_would_not_take_is_a_400():
    for new in ({'bad/name': {'type': 'nic', 'network': 'incusbr0'}}, {'eth1': {'network': 'incusbr0'}},
                {'eth1': {'type': 'nic', 'mtu': 1400}}, {'eth1': 'nic'}, {'eth1': {}}):
        why = pol.check_devices(ADMIN, {}, new, network=NETWORKS.get)
        assert why is not None and why.http == 400, new


# -- profiles and create -----------------------------------------------------------------

def test_the_profile_list_is_an_admins():
    assert _who(lambda c: pol.check_profiles(c, ['default'], ['default', 'gpu'])) == {'admin'}
    assert _who(lambda c: pol.check_profiles(c, ['default', 'gpu'], ['default'])) == {'admin'}
    assert _who(lambda c: pol.check_profiles(c, ['default'], ['default'])) == EVERYONE
    assert _who(lambda c: pol.check_profiles(c, ['default'], None)) == EVERYONE
    assert pol.check_profiles(USER, ['default'], ['x']).code == pol.ADMIN_ONLY
    assert pol.check_profiles(ADMIN, ['default'], ['a', 'a']).http == 400
    assert pol.check_profiles(ADMIN, ['default'], ['a/b']).http == 400


def _create(**kw):
    post = {'name': 'web2', 'type': 'container', 'source': {'type': 'image', 'alias': 'debian/13'},
            'profiles': ['default'], 'config': {'limits.cpu': '2'},
            'devices': {'root': {'type': 'disk', 'path': '/', 'pool': 'local', 'size': '8GiB'},
                        'eth0': {'type': 'nic', 'network': 'incusbr0'}}}
    post.update(kw)
    return post


def _make(caller, post, project='default', volume=None, granted=frozenset({'default'})):
    # MK Dec 2026 - phase 3b (B2): a confined caller creates in a project of its grants only,
    # here it holds one on default (Caller.projects, as the manager hands it on)
    return pol.check_create(caller, post, project=project, granted=granted, volume=volume, network=NETWORKS.get)


def test_a_create_from_a_local_image_is_everyones():
    assert _who(lambda c: _make(c, _create())) == EVERYONE
    fp = 'a' * 64
    assert _who(lambda c: _make(c, _create(source={'type': 'image', 'fingerprint': fp}))) == EVERYONE
    assert _who(lambda c: _make(c, _create(source={'type': 'none'}, type='virtual-machine'))) == EVERYONE


@pytest.mark.parametrize('extra', ['server', 'protocol', 'secret', 'certificate', 'mode', 'base-image'])
def test_no_create_names_an_image_server_not_even_an_admins(extra):
    src = {'type': 'image', 'alias': 'debian/13', extra: 'https://images.example' if extra == 'server' else 'x'}
    for caller in (ADMIN, USER, CONFINED):
        why = _make(caller, _create(source=src))
        assert why is not None and why.code == pol.KEY_REFUSED and why.http == 403, (caller.kind, extra)


def test_a_non_admins_create_goes_to_default_with_the_default_profile():
    # MK Dec 2026 - phase 3b (B2): any project the certificate allows for a user, a project of
    # its grants for a confined caller (the owner's decision for 3b)
    assert _who(lambda c: _make(c, _create(), project='tenant-a')) == {'admin', 'user'}
    assert _make(CONFINED, _create(), project='tenant-a').code == pol.NOT_GRANTED
    assert _make(CONFINED, _create(), granted=None).code == pol.NOT_GRANTED
    assert _who(lambda c: _make(c, _create(profiles=['default', 'gpu']))) == {'admin'}
    assert _who(lambda c: _make(c, _create(profiles=[]))) == {'admin'}
    # given, not left to Incus: no profiles key means the default one there, [] none
    post = _create()
    del post['profiles']
    assert _who(lambda c: _make(c, post)) == {'admin'}
    assert _who(lambda c: _make(c, _create(ephemeral=True))) == {'admin'}
    assert _make(USER, _create(profiles=['default', 'gpu']), project='tenant-a').code == pol.ADMIN_ONLY


def test_a_create_is_checked_as_a_write_of_its_config_and_devices():
    ud = {'cloud-init.user-data': '#cloud-config\npackages: [htop]'}
    assert _who(lambda c: _make(c, _create(config=ud))) == {'admin', 'user'}
    assert _who(lambda c: _make(c, _create(config={'security.privileged': 'true'}))) == {'admin'}
    assert _who(lambda c: _make(c, _create(config={'volatile.uuid': UUID}))) == NOBODY
    host = dict(_create()['devices'], data={'type': 'disk', 'source': '/srv', 'path': '/srv'})
    assert _who(lambda c: _make(c, _create(devices=host))) == {'admin'}
    # a guest not made yet owns no volume: a confined caller attaches an ISO only
    iso = dict(_create()['devices'], iso={'type': 'disk', 'pool': 'local', 'source': 'alpine.iso',
                                         'boot.priority': '10'})
    assert _who(lambda c: _make(c, _create(devices=iso, type='virtual-machine'),
                                volume=_volumes(**{'alpine.iso': _vol(content='iso')}))) == EVERYONE
    data = dict(_create()['devices'], data={'type': 'disk', 'pool': 'local', 'source': 'data1', 'path': '/d'})
    assert _who(lambda c: _make(c, _create(devices=data), volume=_volumes(data1=_vol(owner=UUID)))) == \
        {'admin', 'user'}


@pytest.mark.parametrize('post', [
    _create(type='vm'), _create(name='bad_name'), _create(name='123'), _create(source='debian/13'),
    _create(source={'type': 'migration'}), _create(source={'type': 'image'}),
    _create(source={'type': 'image', 'alias': 'debian/13', 'fingerprint': 'a' * 64}),
    _create(source={'type': 'image', 'alias': '../x'}), _create(source={'type': 'copy', 'source': 'a/b'}),
    _create(instance_type='t2.micro'), _create(start='yes'), _create(config=[]),
])
def test_a_create_incus_would_not_take_is_a_400(post):
    why = _make(ADMIN, post)
    assert why is not None and why.http == 400, post
