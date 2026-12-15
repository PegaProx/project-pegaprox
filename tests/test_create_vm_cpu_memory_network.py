"""The Advanced CPU, memory and network options of PVE's wizard for a new VM.

- vcpus, cpulimit and cpuunits were not taken at all. They are now, in PVE's ranges (vcpus up
  to sockets x cores, cpulimit 0 to 128, cpuunits 1 to 10000 under cgroup v2); a value equal
  to PVE's default (every vCPU, no limit, weight 100) writes no line.
- The CPU affinity went into PVE as typed; it is checked as a pve-cpuset now, ranges low to
  high, CPUs below 8192.
- "Allow KSM" off is allow-ksm=0. qemu-server took it with 9.0.27 for root@pam only and for
  every user from 9.0.30: an older node refuses the create with the versions in the reason.
- "No network device" makes a VM without net0 and without net0 in the boot order.
- Multiqueue: queues=1..64 on a VirtIO NIC; qemu-server gives other models none.
- MTU: 1 (the bridge's) or 576 to 65520; below 576 qemu-server refuses to start a VirtIO NIC.
- Intel E1000E is one of PVE's NIC models and is taken.
"""
import pytest

from pegaprox.core import migration_tunnel
from test_create_vm_sends_what_pve_does import _created
from test_start_after_create import VM, _manager


@pytest.fixture(autouse=True)
def _fresh_versions():
    migration_tunnel.reset_for_tests()
    yield
    migration_tunnel.reset_for_tests()


def _field(**config):
    m = _manager()
    res = m.create_vm('n1', dict(dict(VM, storage='local-lvm', disk_size='8'), **config))
    assert res['success'] is False and res['code'] == 'INVALID_CREATE', res
    assert m.posted == []
    return res['field']


# ---- CPU ------------------------------------------------------------------------------------

def test_active_vcpus_below_the_total():
    assert _created(sockets=2, cores=4, vcpus=3)['vcpus'] == 3
    assert 'vcpus' not in _created(sockets=2, cores=4, vcpus=8)
    assert 'vcpus' not in _created(sockets=2, cores=4, vcpus='')


@pytest.mark.parametrize('vcpus', [9, 0, '2.5', True])
def test_vcpus_outside_one_to_the_total_are_refused(vcpus):
    assert _field(sockets=2, cores=4, vcpus=vcpus) == 'vcpus'


@pytest.mark.parametrize('limit, sent', [(0.5, '0.5'), ('2.25', '2.25'), (128, '128'), ('1.50', '1.5')])
def test_a_cpu_limit(limit, sent):
    assert _created(cpulimit=limit)['cpulimit'] == sent


@pytest.mark.parametrize('limit', [0, '0', '0.00', ''])
def test_no_cpu_limit_writes_none(limit):
    assert 'cpulimit' not in _created(cpulimit=limit)


@pytest.mark.parametrize('limit', [128.5, -1, '1.125', '1,cpuunits=5', True])
def test_a_cpu_limit_pve_does_not_take_is_refused(limit):
    assert _field(cpulimit=limit) == 'cpulimit'


def test_a_cpu_weight():
    assert _created(cpuunits=2048)['cpuunits'] == 2048
    assert _created(cpuunits='1')['cpuunits'] == 1
    assert 'cpuunits' not in _created(cpuunits=100)
    assert 'cpuunits' not in _created(cpuunits='')


@pytest.mark.parametrize('units', [0, 10001, '1.5', 'heavy'])
def test_a_cpu_weight_outside_one_to_ten_thousand_is_refused(units):
    assert _field(cpuunits=units) == 'cpuunits'


@pytest.mark.parametrize('cpus', ['0', '0-3', '0,5,8-11', '8191', ' 2-3 '])
def test_affinity_takes_a_cpuset(cpus):
    assert _created(cpu_affinity=cpus)['affinity'] == cpus.strip()


@pytest.mark.parametrize('cpus', ['3-1', '0-8192', '0,,1', '0;1', '1-', 'all', '0,1,numa=1', '0 1', ['0']])
def test_affinity_that_is_no_cpuset_is_refused(cpus):
    assert _field(cpu_affinity=cpus) == 'cpu_affinity'


# ---- memory ---------------------------------------------------------------------------------

def test_ksm_off_is_allow_ksm_0(monkeypatch):
    monkeypatch.setattr(migration_tunnel, 'packages', lambda mgr, node: {'qemu-server': (9, 0, 30)})
    assert _created(allow_ksm=False)['allow-ksm'] == 0
    assert _created(allow_ksm='0')['allow-ksm'] == 0
    assert 'allow-ksm' not in _created(allow_ksm=True)
    assert 'allow-ksm' not in _created()


@pytest.mark.parametrize('have', [(9, 0, 29), (9, 0, 26), (8, 4, 5)])
def test_ksm_off_on_an_older_qemu_server_is_refused(monkeypatch, have):
    monkeypatch.setattr(migration_tunnel, 'packages', lambda mgr, node: {'qemu-server': have})
    m = _manager()
    res = m.create_vm('n1', dict(VM, allow_ksm=False))
    assert res['success'] is False and res['field'] == 'allow_ksm', res
    assert '9.0.30' in res['error'] and '.'.join(map(str, have)) in res['error']
    assert m.posted == []


def test_ksm_on_asks_no_version(monkeypatch):
    monkeypatch.setattr(migration_tunnel, 'packages', lambda mgr, node: pytest.fail('versions read'))
    assert 'allow-ksm' not in _created(allow_ksm=True)


# ---- network --------------------------------------------------------------------------------

def test_no_network_device():
    data = _created(net_none=True, net_bridge='bad,bridge', net_tag='x', net_model='virtio')
    assert 'net0' not in data
    assert data['boot'] == 'order=scsi0;ide2'


def test_a_network_device_by_default():
    data = _created()
    assert data['net0'] == 'virtio,bridge=vmbr0' and data['boot'] == 'order=scsi0;ide2;net0'


@pytest.mark.parametrize('queues', [1, 4, '64'])
def test_multiqueue_on_virtio(queues):
    assert _created(net_model='virtio', net_queues=queues)['net0'] == f'virtio,bridge=vmbr0,queues={queues}'


@pytest.mark.parametrize('model', ['e1000', 'e1000e', 'rtl8139', 'vmxnet3'])
def test_multiqueue_on_another_model_is_refused(model):
    assert _field(net_model=model, net_queues=2) == 'net_queues'


@pytest.mark.parametrize('queues', [65, -1, '2,firewall=0'])
def test_multiqueue_outside_one_to_sixty_four_is_refused(queues):
    assert _field(net_queues=queues) == 'net_queues'


def test_no_queues_send_none():
    assert _created(net_queues='')['net0'] == 'virtio,bridge=vmbr0'
    assert _created(net_queues=0)['net0'] == 'virtio,bridge=vmbr0'


def test_e1000e_is_taken():
    assert _created(net_model='e1000e')['net0'] == 'e1000e,bridge=vmbr0'


@pytest.mark.parametrize('mtu', [1, 576, 1500, 9000, 65520])
def test_an_mtu_pve_starts_with(mtu):
    assert _created(net_mtu=mtu)['net0'] == f'virtio,bridge=vmbr0,mtu={mtu}'


@pytest.mark.parametrize('mtu', [2, 100, 575, 65521])
def test_an_mtu_qemu_server_would_not_start_is_refused(mtu):
    assert _field(net_mtu=mtu) == 'net_mtu'
