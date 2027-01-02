"""A guest migrated from a standalone ESXi host counts its disks for the tenant quota.

guest_size() asked every manager get_vm_config(node, vmid, kind), and the adapter of a
standalone ESXi host takes the id alone: the TypeError was swallowed, the adapter's live-view
rows carry no disk size, and every ESXi source of POST /api/xhm/migrate weighed 0 GB of disk.
A tenant with a 100 GB disk quota in block mode landed a 500 GB guest, and the hold kept for
the running copy was as small. remove_source made it free on top: no ESXi leg removes its
source. The disks come from the read the ESXi legs size their volumes from now, and a guest
from ESXi always counts where it lands. MK Jan 2027
"""
import types

import pytest

import pegaprox.api.helpers as helpers
from pegaprox.core.esxi_cluster import ESXiClusterManager
from pegaprox.utils.rbac import landing_adds
from test_tenant_quota_beyond_create import CL, GB, _mgr, _tenant, _users

ESXI = 'esxi1'


class _Host:
    """The manager of the ESXi host behind the adapter: one powered-off guest of `disk_gb`."""
    name = 'esx-a'
    host = '10.0.0.9'
    username, password, ssl_verify = 'root', 'pw', False
    connected = True
    api_version = '8.0'

    def __init__(self, disk_gb=500, error=None):
        self.disk_gb, self.error = disk_gb, error

    def get_vms(self):
        return {'data': [{'vm': '42', 'name': 'web', 'power_state': 'POWERED_OFF', 'memory_size_MiB': 4096,
                          'cpu_count': 2}]}

    def get_vm_disks_for_export(self, vmid):
        if self.error:
            return {'error': self.error}
        return {'data': {'name': 'web', 'guest_os': 'ubuntu64Guest', 'memory_mb': 4096, 'cpu_count': 2,
                         # two disks, each half of it: every one counts, not the first
                         'disks': [{'vmdk_file': '[ds1] web/web.vmdk', 'capacity_bytes': self.disk_gb * GB // 2},
                                   {'vmdk_file': '[ds1] web/web_1.vmdk',
                                    'capacity_bytes': self.disk_gb * GB // 2}]}}


def test_guest_size_of_an_esxi_guest_has_every_disk():
    got = helpers.guest_size(ESXiClusterManager(ESXI, _Host()), 'esx-a', 'qemu', 42)
    assert got == {'cores': 2, 'memory_gb': 4.0, 'disk_gb': 500.0}


def test_an_error_answer_of_esxi_stays_unread():
    assert helpers.guest_size(ESXiClusterManager(ESXI, _Host(error='VM not found')), '', 'qemu', 42) == {}


def test_a_guest_from_esxi_counts_where_it_lands_even_with_remove_source(monkeypatch):
    import pegaprox.globals as g
    import pegaprox.utils.rbac as rbac
    monkeypatch.setattr(rbac, 'tenant_counts_cluster', lambda tid, cid: True)
    monkeypatch.setitem(g.cluster_managers, ESXI, ESXiClusterManager(ESXI, _Host()))
    monkeypatch.setitem(g.cluster_managers, 'xcp1', types.SimpleNamespace(cluster_type='xcpng'))
    fp = {'disk_gb': 500.0}
    assert landing_adds('acme', CL, fp, source_cluster=ESXI, source_removed=True) == dict(fp, vms=1)
    # counterproof: a cluster the tenant counts whose source goes is still a move
    assert landing_adds('acme', CL, fp, source_cluster='xcp1', source_removed=True) is None


@pytest.fixture
def esxi_source(api, seed, monkeypatch):
    def _set(disk_gb):
        from pegaprox.api import xhm
        us = _users(seed)
        _tenant(seed.db, clusters=(CL, ESXI), quota_max_vms=10, quota_max_cores=64, quota_max_memory_gb=64,
                quota_max_disk_gb=100)
        _mgr(api).nodes = {'pve1': {'node': 'pve1', 'status': 'online'}}
        host = _Host(disk_gb)
        api.set_manager(ESXI, ESXiClusterManager(ESXI, host))
        # the server behind the adapter, as a start registers both
        import pegaprox.globals as g
        monkeypatch.setitem(g.vmware_managers, ESXI, host)
        monkeypatch.setattr(xhm.threading, 'Thread', lambda *a, **k: types.SimpleNamespace(start=lambda: None))
        return api.as_user(us['tenant'])
    return _set


@pytest.mark.parametrize('remove_source', [False, True])
def test_an_esxi_guest_past_the_disk_quota_is_refused(esxi_source, remove_source):
    client = esxi_source(500)
    r = client.post('/api/xhm/migrate', json={
        'source_cluster': ESXI, 'source_vmid': 42, 'target_cluster': CL, 'target_node': 'pve1',
        'target_storage': 'local-lvm', 'remove_source': remove_source})
    assert r.status_code == 403, r.get_data(as_text=True)
    assert r.get_json()['quota']['violations'] == ['disk']


def test_an_esxi_guest_that_fits_still_migrates(esxi_source):
    client = esxi_source(60)    # 20 GB are counted already: 80 of 100
    r = client.post('/api/xhm/migrate', json={
        'source_cluster': ESXI, 'source_vmid': 42, 'target_cluster': CL, 'target_node': 'pve1',
        'target_storage': 'local-lvm'})
    assert r.status_code == 202, r.get_data(as_text=True)
