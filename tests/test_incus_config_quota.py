"""What the tenant quota counts of an Incus guest and adds for a config write
(core/incus_config.py guest_footprint, config_growth, resize_growth, add_disk_growth,
rollback_growth), on the protocol fake: limits as Incus reads them (a container without one
runs on its member, a VM gets one CPU and 1 GiB), a removed limit falls back to the guest's
profiles and is more than any quota when they cannot be read, a disk grows by what lies
above its size now, an attached volume adds its size and an ISO nothing.

MK Dec 2026 (#542)
"""
import pytest

from _incus_env import manager_from_db, store, trusted_identity
from _incus_fake import IncusFake
from pegaprox.utils.rbac import QUOTA_UNKNOWN

CID = 'inc0cfgq'
GIB = 1 << 30


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.set_member('incus1', _cpus=8, _memory=32 * GIB)
    f.add_instance('web1', location='incus1', config={'limits.memory': '1GiB'},
                   devices={'data': {'type': 'disk', 'pool': 'local', 'source': 'data1', 'path': '/data'}})
    f.add_instance('vm1', itype='virtual-machine', status='Stopped', location='incus1',
                   config={'limits.cpu': '2', 'limits.memory': '2GiB'},
                   devices={'root': {'type': 'disk', 'path': '/', 'pool': 'local', 'size': '10GiB'},
                            'data': {'type': 'disk', 'pool': 'local', 'source': 'data1'},
                            'cdrom': {'type': 'disk', 'pool': 'local', 'source': 'alpine.iso'}})
    f.add_volume('local', 'data1', content_type='block', config={'size': '1GiB'}, location='incus1')
    f.add_volume('local', 'data2', config={}, location='incus1')
    f.add_volume('local', 'alpine.iso', content_type='iso', config={'size': '60MiB'}, location='incus1')
    yield f
    f.stop()


@pytest.fixture
def mgr(db, fake):
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    assert (m._cache.get('resources') or {}).get('incus1', {}).get('cpus') == 8
    yield m
    m.stop()


def _vmid(mgr, name):
    return next(r['vmid'] for r in mgr.get_vm_resources() if r['name'] == name)


def test_a_limit_adds_what_lies_above_the_one_now(mgr):
    ct, vm = _vmid(mgr, 'web1'), _vmid(mgr, 'vm1')
    # a container without a CPU limit runs on all 8 of its member
    assert mgr.config_growth('incus1', ct, 'lxc', {'limits.cpu': '2'}) == {'cores': -6}
    assert mgr.config_growth('incus1', ct, 'lxc', {'cores': 12}) == {'cores': 4}
    assert mgr.config_growth('incus1', vm, 'qemu', {'cores': 4, 'memory': 4096}) == {'cores': 2, 'memory_gb': 2.0}
    assert mgr.config_growth('incus1', vm, 'qemu', {'limits.cpu': '0-5'}) == {'cores': 4}
    assert mgr.config_growth('incus1', ct, 'lxc', {'limits.memory': '50%'}) == {'memory_gb': 15.0}
    # what touches no limit adds nothing, and the guest is not read for it
    assert mgr.config_growth('incus1', ct, 'lxc', {'boot.autostart': 'true', 'description': 'x'}) is None
    assert mgr.config_growth('incus1', ct, 'lxc', {'cores': 'lots'}) is None


def test_a_removed_limit_falls_back_to_the_profiles(mgr, fake):
    ct, vm = _vmid(mgr, 'web1'), _vmid(mgr, 'vm1')
    # no profile sets it: the container gets its member's memory, a VM what Incus gives it
    assert mgr.config_growth('incus1', ct, 'lxc', {'delete': 'memory'}) == {'memory_gb': 31.0}
    assert mgr.config_growth('incus1', vm, 'qemu', {'delete': 'cores,memory'}) == {'cores': -1, 'memory_gb': -1.0}
    fake.add_profile('default', config={'limits.memory': '4GiB', 'limits.cpu': '3'})
    assert mgr.config_growth('incus1', ct, 'lxc', {'limits.memory': None}) == {'memory_gb': 3.0}
    assert mgr.config_growth('incus1', vm, 'qemu', {'delete': ['limits.cpu']}) == {'cores': 1}
    # a key the guest does not have itself stays what its profile says
    assert mgr.config_growth('incus1', ct, 'lxc', {'delete': 'cores'}) == {'cores': 0}


def test_a_removed_limit_whose_profile_does_not_answer_is_more_than_any_quota(mgr, fake):
    ct = _vmid(mgr, 'web1')
    fake.fail('/1.0/profiles/default', status=500, times=None)
    assert mgr.config_growth('incus1', ct, 'lxc', {'delete': 'memory'}) == {'memory_gb': float(QUOTA_UNKNOWN)}


def test_a_container_on_a_member_not_read_is_more_than_any_quota(mgr):
    ct = _vmid(mgr, 'web1')
    mgr._cache['resources'] = {}
    assert mgr.config_growth('incus1', ct, 'lxc', {'delete': 'memory'}) == {'memory_gb': float(QUOTA_UNKNOWN)}
    assert mgr.config_growth('incus1', ct, 'lxc', {'delete': 'cores'}) == {'cores': 0}
    # and a limit set on it lowers nothing it cannot tell
    assert mgr.config_growth('incus1', ct, 'lxc', {'limits.cpu': '2'})['cores'] < 0


def test_a_guest_that_cannot_be_read_grows_by_nothing_said(mgr, fake):
    assert mgr.config_growth('incus1', 99999, 'lxc', {'limits.cpu': '2'}) is None
    assert mgr.resize_growth('incus1', 99999, 'lxc', 'root', '+1G') is None
    assert mgr.guest_footprint('incus1', 99999, 'lxc') == {}
    assert mgr.rollback_growth('incus1', 99999, 'lxc', 'snap0') is None


def test_a_disk_grows_by_what_lies_above_its_size_now(mgr):
    vm, ct = _vmid(mgr, 'vm1'), _vmid(mgr, 'web1')
    assert mgr.resize_growth('incus1', vm, 'qemu', 'root', '+2G') == {'disk_gb': 2.0}
    assert mgr.resize_growth('incus1', vm, 'qemu', 'root', '20G') == {'disk_gb': 10.0}
    assert mgr.resize_growth('incus1', vm, 'qemu', 'root', '5G') is None, 'the resize refuses it'
    assert mgr.resize_growth('incus1', vm, 'qemu', 'data', '+1G') == {'disk_gb': 1.0}
    assert mgr.resize_growth('incus1', vm, 'qemu', 'data', '3G') == {'disk_gb': 2.0}
    # a root disk of no known size grows by all of the new one at most
    assert mgr.resize_growth('incus1', ct, 'lxc', 'rootfs', '8G') == {'disk_gb': 8.0}
    assert mgr.resize_growth('incus1', ct, 'lxc', 'rootfs', '+1G') == {'disk_gb': 1.0}
    assert mgr.resize_growth('incus1', vm, 'qemu', 'root', 'lots') is None
    assert mgr.resize_growth('incus1', vm, 'qemu', 'nope', '+1G') is None


def test_an_attached_volume_adds_its_size_and_an_iso_nothing(mgr):
    ct = _vmid(mgr, 'web1')
    assert mgr.add_disk_growth('incus1', ct, 'lxc', {'storage': 'local', 'size': 4}) == {'disk_gb': 4.0}
    assert mgr.add_disk_growth('incus1', ct, 'lxc', {'storage': 'local'}) == {'disk_gb': 32.0}
    assert mgr.add_disk_growth('incus1', ct, 'lxc', {'storage': 'local', 'volume': 'data1'}) == {'disk_gb': 1.0}
    assert mgr.add_disk_growth('incus1', ct, 'lxc', {'storage': 'local', 'volume': 'alpine.iso'}) == \
        {'disk_gb': 0.0}
    # one without a size can hold anything
    assert mgr.add_disk_growth('incus1', ct, 'lxc', {'storage': 'local', 'volume': 'data2'}) == \
        {'disk_gb': float(QUOTA_UNKNOWN)}
    assert mgr.add_disk_growth('incus1', ct, 'lxc', {'storage': 'bad/pool'}) is None
    assert mgr.add_disk_growth('incus1', ct, 'lxc', {'storage': 'local', 'volume': 'nothere'}) is None


def test_the_footprint_is_the_limits_the_root_disk_and_the_volumes(mgr):
    vm, ct = _vmid(mgr, 'vm1'), _vmid(mgr, 'web1')
    assert mgr.guest_footprint('incus1', vm, 'qemu') == {'cores': 2, 'memory_gb': 2.0, 'disk_gb': 11.0}
    # a container without a CPU limit has its member's 8; its root has no size, its volume one
    fp = mgr.guest_footprint('incus1', ct, 'lxc')
    assert fp['cores'] == 8 and fp['memory_gb'] == 1.0 and fp['disk_gb'] >= 1.0


def test_a_rollback_adds_the_snapshots_limits_and_root_against_the_guests_now(mgr, fake, monkeypatch):
    vm = _vmid(mgr, 'vm1')
    client = mgr._client
    real = client.get
    snap = {'name': 'snap0', 'expanded_config': {'limits.cpu': '4', 'limits.memory': '1GiB'},
            'expanded_devices': {'root': {'type': 'disk', 'path': '/', 'pool': 'local', 'size': '16GiB'}}}

    def get(path, **kw):
        if path == '/1.0/instances/vm1/snapshots/snap0':
            return snap
        return real(path, **kw)
    monkeypatch.setattr(client, 'get', get)
    assert mgr.rollback_growth('incus1', vm, 'qemu', 'snap0') == {'cores': 2, 'memory_gb': -1.0, 'disk_gb': 6.0}
    assert mgr.rollback_growth('incus1', vm, 'qemu', 'bad/name') is None
