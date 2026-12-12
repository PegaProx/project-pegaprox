"""An ESXi host whose API hangs holds back neither the other hosts' pushes nor a pile of threads.

The broadcast loop pushed the ESXi host list and guests every 10th tick, the watched guests'
details every 5th and a keepalive every 240th, each in a fresh thread that walked every ESXi
host, with no look at the thread before. A host that keeps TCP up but lets its API hang held
the push of every host behind it (a healthy host's guests went 30 s stale on REST), and every
10 s another thread joined the wait: three at a time on REST, and on SOAP, where pyVmomi sets
no socket timeout of its own, one more for good every 10 s (about 360 descriptors an hour).

Each host's push now runs in a thread of its own, a push whose last one for that host is
still out is skipped, and SOAP connects with httpConnectionTimeout.

MK Dec 2026
"""
import types

import gevent
import gevent.event
import pytest

import pegaprox.background.broadcast as bc
import pegaprox.globals as g


class _Host:
    def __init__(self, name, hang=None):
        self.name, self.host, self.connected, self.linked_clusters = name, name, True, []
        self.hang = hang
        self.calls = 0

    def get_vms(self):
        self.calls += 1
        if self.hang is not None:
            self.hang.wait()
        return {'data': [{'id': 'vm-1', 'name': f'{self.name}-guest'}]}

    def get_vm(self, vm_id):
        self.get_vms()
        return {'data': {'id': vm_id}}

    def get_vm_guest_info(self, vm_id):
        return {'data': {}}

    def get_vm_performance(self, vm_id):
        return {'data': {}}

    def ensure_connected(self):
        return True


@pytest.fixture
def hosts(monkeypatch):
    hang = gevent.event.Event()
    stuck, healthy = _Host('stuck', hang), _Host('healthy')
    monkeypatch.setitem(g.vmware_managers, 'stuck', stuck)
    monkeypatch.setitem(g.vmware_managers, 'healthy', healthy)
    monkeypatch.setattr(bc.broadcast_resources_loop, '_vmw_counter', 0, raising=False)
    monkeypatch.setattr(bc.broadcast_resources_loop, '_vmw_watched', {}, raising=False)
    pushed = []
    monkeypatch.setattr(bc, 'broadcast_sse',
                        lambda kind, data, **kw: pushed.append((kind, data.get('vmware_id')
                                                                if isinstance(data, dict) else None)))
    try:
        yield types.SimpleNamespace(stuck=stuck, healthy=healthy, hang=hang, pushed=pushed)
    finally:
        hang.set()
        gevent.sleep(0.05)


def _ticks(n):
    for _ in range(n):
        bc._vmware_tick()
        gevent.sleep(0)         # what the second between two ticks gives the threads


def test_a_hung_host_gets_one_call_out_and_the_healthy_one_every_push(hosts):
    _ticks(100)             # ten pushes of the guests
    assert hosts.stuck.calls == 1, f'{hosts.stuck.calls} calls out to the hung host'
    assert hosts.healthy.calls == 10
    assert hosts.pushed.count(('vmware_vms', 'healthy')) == 10
    # once it answers, the next push asks it again
    hosts.hang.set()
    gevent.sleep(0.01)
    _ticks(10)
    assert hosts.stuck.calls == 2
    assert ('vmware_vms', 'stuck') in hosts.pushed


def test_the_detail_push_of_a_hung_host_waits_for_its_last_one(hosts):
    import time
    bc.broadcast_resources_loop._vmw_watched.update({('stuck', 'vm-1'): time.time(),
                                                     ('healthy', 'vm-1'): time.time()})
    _ticks(50)              # ten detail pushes, five guest pushes
    # one detail call and one guest call out to the hung host, never more
    assert hosts.stuck.calls == 2, hosts.stuck.calls
    assert hosts.pushed.count(('vmware_vm_detail', 'healthy')) == 10


def test_soap_connects_with_a_timeout(monkeypatch):
    from pegaprox.core import vmware
    assert vmware._soap_call_timeout() == 300.0
    monkeypatch.setenv('PEGAPROX_VMWARE_SOAP_TIMEOUT', '45')
    assert vmware._soap_call_timeout() == 45.0
    for bad in ('nan', 'inf', '-5', '0', 'soon'):
        monkeypatch.setenv('PEGAPROX_VMWARE_SOAP_TIMEOUT', bad)
        assert vmware._soap_call_timeout() == 300.0, bad
    import inspect
    src = inspect.getsource(vmware.VMwareManager._connect_soap)
    assert 'httpConnectionTimeout=_soap_call_timeout()' in src
