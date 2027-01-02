"""XCP-ng: the storages and ISOs of a host are that host's, not the pool's.

.../nodes/<node>/storage and .../nodes/<node>/isos let a confined account ask about the host
one of its guests runs on and refuse it every other (require_guest_node). XcpngManager's
get_storages and get_iso_list never read the node and walked SR.get_all: the answer for the
caller's own host carried name, type, size, usage and UUID of the local SRs of the hosts it was
refused, and the ISOs on their local ISO SRs.

A node now picks the SRs with a PBD on that host, its local ones and the shared ones (a shared
SR has a PBD per host). Without a node the answer is the pool, as before.
"""
import logging
import types

import pytest

from pegaprox.core.xcpng import XcpngManager

HOSTS = {
    'OpaqueRef:h1': {'hostname': 'xcp1', 'name_label': 'first host',
                     'PBDs': ['OpaqueRef:p-l1', 'OpaqueRef:p-nfs1', 'OpaqueRef:p-i1', 'OpaqueRef:p-lib1']},
    'OpaqueRef:h2': {'hostname': 'xcp2', 'name_label': 'second host',
                     'PBDs': ['OpaqueRef:p-l2', 'OpaqueRef:p-nfs2', 'OpaqueRef:p-i2', 'OpaqueRef:p-lib2',
                              'OpaqueRef:p-dvd2']},
}
SRS = {
    'OpaqueRef:l1': {'name_label': 'xcp1 local', 'type': 'ext', 'shared': False, 'uuid': 'u-l1',
                     'PBDs': ['OpaqueRef:p-l1'], 'physical_size': '1000', 'physical_utilisation': '250'},
    'OpaqueRef:l2': {'name_label': 'xcp2 local', 'type': 'lvm', 'shared': False, 'uuid': 'u-l2',
                     'PBDs': ['OpaqueRef:p-l2'], 'physical_size': '2000', 'physical_utilisation': '1500'},
    'OpaqueRef:nfs': {'name_label': 'nfs-vms', 'type': 'nfs', 'shared': True, 'uuid': 'u-nfs',
                      'PBDs': ['OpaqueRef:p-nfs1', 'OpaqueRef:p-nfs2'],
                      'physical_size': '9000', 'physical_utilisation': '10'},
    'OpaqueRef:i1': {'name_label': 'xcp1 isos', 'type': 'iso', 'shared': False, 'uuid': 'u-i1',
                     'PBDs': ['OpaqueRef:p-i1'], 'VDIs': ['OpaqueRef:v1']},
    'OpaqueRef:i2': {'name_label': 'xcp2 isos', 'type': 'iso', 'shared': False, 'uuid': 'u-i2',
                     'PBDs': ['OpaqueRef:p-i2'], 'VDIs': ['OpaqueRef:v2']},
    'OpaqueRef:lib': {'name_label': 'iso library', 'type': 'iso', 'shared': True, 'uuid': 'u-lib',
                      'PBDs': ['OpaqueRef:p-lib1', 'OpaqueRef:p-lib2'], 'VDIs': ['OpaqueRef:v3']},
    # a udev SR stays out of the storages even on the host it is plugged into
    'OpaqueRef:dvd': {'name_label': 'DVD drives', 'type': 'udev', 'shared': False, 'uuid': 'u-dvd',
                      'PBDs': ['OpaqueRef:p-dvd2']},
}
VDIS = {
    'OpaqueRef:v1': {'name_label': 'debian-13.iso', 'virtual_size': '700', 'uuid': 'u-v1'},
    'OpaqueRef:v2': {'name_label': 'customer-b-install.iso', 'virtual_size': '900', 'uuid': 'u-v2'},
    'OpaqueRef:v3': {'name_label': 'virtio-win.iso', 'virtual_size': '500', 'uuid': 'u-v3'},
}


def _pool(host_fail=None):
    """A real XcpngManager over a fake XAPI that serves the records above, nothing connected."""
    def host_pbds(ref):
        if host_fail:
            raise host_fail
        return list(HOSTS[ref]['PBDs'])

    api = types.SimpleNamespace(
        host=types.SimpleNamespace(get_all=lambda: list(HOSTS),
                                   get_hostname=lambda ref: HOSTS[ref]['hostname'],
                                   get_name_label=lambda ref: HOSTS[ref]['name_label'],
                                   get_PBDs=host_pbds),
        SR=types.SimpleNamespace(get_all=lambda: list(SRS),
                                 get_record=lambda ref: dict(SRS[ref]),
                                 get_type=lambda ref: SRS[ref]['type'],
                                 get_name_label=lambda ref: SRS[ref]['name_label'],
                                 get_PBDs=lambda ref: list(SRS[ref]['PBDs']),
                                 get_VDIs=lambda ref: list(SRS[ref].get('VDIs', []))),
        VDI=types.SimpleNamespace(get_record=lambda ref: dict(VDIS[ref])))
    m = object.__new__(XcpngManager)
    m.logger = logging.getLogger('test.xcpng')
    m._api = lambda: api
    return m


def _names(rows, key='storage'):
    return sorted(r[key] for r in rows)


@pytest.mark.parametrize('read', ['get_storages', 'get_storage_list'])
def test_the_storages_of_a_host_are_its_local_and_the_shared_ones(read):
    m = _pool()
    assert _names(getattr(m, read)('xcp1')) == ['nfs-vms', 'xcp1 local']
    assert _names(getattr(m, read)('xcp2')) == ['nfs-vms', 'xcp2 local']


def test_a_row_of_a_host_is_the_row_the_pool_list_has():
    m = _pool()
    row = next(s for s in m.get_storages('xcp1') if s['storage'] == 'xcp1 local')
    assert row == {'storage': 'xcp1 local', 'type': 'ext', 'total': 1000, 'used': 250, 'avail': 750,
                   'status': 'available', 'shared': False, 'content': 'images', 'uuid': 'u-l1'}
    assert row in m.get_storages()


def test_without_a_node_the_answer_is_the_pool_as_before():
    m = _pool()
    assert _names(m.get_storages()) == ['nfs-vms', 'xcp1 local', 'xcp2 local']
    assert _names(m.get_storage_list()) == ['nfs-vms', 'xcp1 local', 'xcp2 local']
    assert _names(m.get_iso_list(None), 'name') == ['customer-b-install.iso', 'debian-13.iso', 'virtio-win.iso']


def test_the_isos_of_a_host_are_those_of_its_iso_storages():
    m = _pool()
    assert _names(m.get_iso_list('xcp1'), 'name') == ['debian-13.iso', 'virtio-win.iso']
    assert _names(m.get_iso_list('xcp2'), 'name') == ['customer-b-install.iso', 'virtio-win.iso']
    # asking by name for an ISO storage of the other host gets nothing
    assert m.get_iso_list('xcp1', 'xcp2 isos') == []
    assert _names(m.get_iso_list('xcp2', 'xcp2 isos'), 'volid') == ['xcp2 isos:iso/customer-b-install.iso']
    assert _names(m.get_iso_list('xcp1', 'iso library'), 'name') == ['virtio-win.iso']


def test_a_host_is_found_by_its_name_label_too():
    m = _pool()
    assert _names(m.get_storages('second host')) == ['nfs-vms', 'xcp2 local']


def test_a_name_no_host_has_lists_nothing():
    m = _pool()
    assert m.get_storages('xcp9') == []
    assert m.get_iso_list('xcp9') == []


def test_a_host_whose_pbds_cannot_be_read_lists_nothing():
    m = _pool(host_fail=RuntimeError('HOST_OFFLINE'))
    assert m.get_storages('xcp1') == []
    assert m.get_iso_list('xcp1') == []
    # without a node the host is never asked, so the pool list is whole
    assert len(m.get_storages()) == 3


def test_the_lvm_storages_of_a_host_are_its_own():
    m = _pool()
    assert _names(m.get_node_lvm('xcp2')) == ['xcp2 local']
    assert m.get_node_lvm('xcp1') == []
