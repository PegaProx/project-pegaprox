"""An XCP-ng config change reads all its values before it sets any of them.

XAPI takes no whole config: update_vm_config sets name, description, vCPUs and memory with a
call each, in that order, and read each value just before its own call. A memory that is no
size, or vCPUs past the maximum of a running guest, was refused with the keys before it on the
guest already, and the route audits a change that went through and nothing else: a new name
and more vCPUs, a 500, no line in the trail, the quota hold given back. Sent again and again,
that grew a guest past a blocking core quota.

All values are read first now, and a request PegaProx refuses itself writes nothing. A call
XAPI refuses later still fails the request, its answer names the keys set up to then, and the
route writes those into the trail. The audit line of a change names the keys the pool set,
so keys it ignores cannot push a rename out of the first five.
"""
import logging
import types

import pytest

from pegaprox.core.xcpng import XcpngManager

CID = 'xcp1'
URL = f'/api/clusters/{CID}/vms/h1/qemu/100/config'


class _Xapi:
    """Stands in for the VM calls of update_vm_config; the setter named by `refuses` raises"""

    def __init__(self, power='Halted', vcpus_max='2', refuses=None):
        self.power, self.vcpus_max, self.refuses, self.written = power, vcpus_max, refuses, []
        self.VM = self

    def get_power_state(self, ref):
        return self.power

    def get_VCPUs_max(self, ref):
        return self.vcpus_max

    def __getattr__(self, name):
        if not name.startswith('set_'):
            raise AttributeError(name)

        def call(ref, *args):
            if name == self.refuses:
                raise RuntimeError('MEMORY_CONSTRAINT_VIOLATION')
            self.written.append(name)
        return call


def _update(xapi, updates):
    m = XcpngManager.__new__(XcpngManager)
    m.logger = logging.getLogger('test')
    m._api = lambda: xapi
    m._resolve_vm = lambda vmid: 'OpaqueRef:vm'
    m._cached_vms = ['stale']
    return m, XcpngManager.update_vm_config(m, 'h1', 100, 'qemu', updates)


@pytest.mark.parametrize('power, updates, error', [
    ('Halted', {'name': 'ledger', 'vcpus': 16, 'memory': 'x'}, "Invalid value: memory 'x'"),
    ('Halted', {'name': 'ledger', 'description': 'd', 'vcpus': 'many'}, 'Invalid value'),
    ('Running', {'name': 'ledger', 'vcpus': 16}, 'Cannot hot-add beyond VCPUs_max (2)'),
])
def test_a_value_that_is_refused_leaves_the_keys_before_it_unset(power, updates, error):
    xapi = _Xapi(power=power)
    _, result = _update(xapi, updates)
    assert not result['success'] and result['error'].startswith(error), result
    assert xapi.written == []
    assert 'applied' not in result


def test_a_change_that_reads_goes_through_as_before():
    xapi = _Xapi()
    m, result = _update(xapi, {'name': 'ledger', 'vcpus': 0, 'memory': '2G'})
    assert result == {'success': True, 'applied': ['name', 'vcpus', 'memory'],
                      'message': 'Configuration updated (name, vcpus=1, memory)'}
    assert xapi.written == ['set_name_label', 'set_VCPUs_max', 'set_VCPUs_at_startup', 'set_memory_limits']
    assert m._cached_vms is None


@pytest.mark.parametrize('power, refuses', [('Halted', 'set_memory_limits'),
                                            ('Running', 'set_memory_dynamic_range')])
def test_what_xapi_refuses_later_names_the_keys_set_before_it(power, refuses):
    xapi = _Xapi(power=power, refuses=refuses)
    m, result = _update(xapi, {'name': 'ledger', 'vcpus': 2, 'memory': '2G'})
    assert not result['success']
    assert result['applied'] == ['name', 'vcpus']
    assert 'MEMORY_CONSTRAINT_VIOLATION' in result['error'] and 'already set: name, vcpus=2' in result['error']
    assert m._cached_vms is None


def _rows(api, seed):
    admin = api.as_user(seed.user('root', role='admin'))
    return [e['details'] for e in admin.get('/api/audit?limit=50').get_json()
            if e.get('action') == 'vm.config_changed']


def _pool(api, answer):
    m = api.make_fake_manager(cluster_id=CID, cluster_type='xcpng', update_vm_config=answer,
                              get_vm_config={'name': 'x'},
                              get_vm_resources=[{'vmid': 100, 'type': 'qemu', 'node': 'h1'}])
    m.is_connected = True
    m.config = types.SimpleNamespace(name='pool')
    return api.set_manager(CID, m)


def test_the_route_audits_the_keys_that_were_set_before_a_refusal(api, seed):
    _pool(api, {'success': False, 'error': 'boom (already set: name)', 'applied': ['name']})
    r = api.as_user(seed.user('ops', role='admin')).put(URL, json={'name': 'ledger', 'memory': '2G'})
    assert r.status_code == 500, r.get_data(as_text=True)
    assert _rows(api, seed) == ['QEMU 100 config partly updated: name=ledger [pool]']


def test_a_refusal_with_nothing_set_has_no_audit_line(api, seed):
    _pool(api, {'success': False, 'error': "Invalid value: memory 'x'"})
    r = api.as_user(seed.user('ops', role='admin')).put(URL, json={'name': 'ledger', 'memory': 'x'})
    assert r.status_code == 500, r.get_data(as_text=True)
    assert _rows(api, seed) == []


def test_the_line_of_a_change_names_what_the_pool_set_not_what_it_ignored(api, seed):
    _pool(api, {'success': True, 'message': 'Configuration updated (name)', 'applied': ['name']})
    junk = {f'x{i}': i for i in range(6)}
    r = api.as_user(seed.user('ops', role='admin')).put(URL, json={**junk, 'name': 'ledger'})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _rows(api, seed) == ['QEMU 100 config updated: name=ledger [pool]']


def test_a_sequence_of_refused_requests_grows_no_guest():
    # what the blocking quota never saw: the same bad request sent over and over
    xapi = _Xapi()
    for _ in range(8):
        _, result = _update(xapi, {'name': 'ledger', 'vcpus': 16, 'memory': 'x'})
        assert not result['success']
    assert xapi.written == []
