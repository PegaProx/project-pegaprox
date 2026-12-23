"""A tenant's quota counts its guests and nothing else of the guest list.

check_tenant_quota summed every row a manager handed back. The templates a hoster keeps
for the portal used up the VM, core, memory and disk quota of every tenant on that
cluster, and the XCP-ng and ESXi managers add their hosts to the same list, so a host
counted as one VM with all of its cores and memory. MK Dec 2026
"""
import pytest

import pegaprox.utils.rbac as rbac

CL = 'cluster_1'
GB = 1024 ** 3

GUESTS = [{'vmid': 100, 'node': 'node1', 'type': 'qemu', 'maxcpu': 2, 'maxmem': 2 * GB, 'maxdisk': 10 * GB},
          {'vmid': 101, 'node': 'node1', 'type': 'lxc', 'maxcpu': 1, 'maxmem': 1 * GB, 'maxdisk': 8 * GB}]
TEMPLATE = {'vmid': 9000, 'node': 'node1', 'type': 'qemu', 'template': 1,
            'maxcpu': 2, 'maxmem': 4 * GB, 'maxdisk': 3 * GB}
HOST = {'id': 'node/host1', 'node': 'host1', 'type': 'node', 'status': 'online',
        'maxcpu': 32, 'maxmem': 256 * GB, 'maxdisk': 1024 * GB}


def _tenant(db, **quota):
    q = {'quota_max_vms': 3, 'quota_max_cores': 0, 'quota_max_memory_gb': 0, 'quota_max_disk_gb': 0}
    q.update(quota)
    db.save_tenant('acme', {'id': 'acme', 'name': 'Acme', 'clusters': [CL],
                            'quota_enforcement': 'block', **q})
    rbac.invalidate_tenants_cache()


def _mgr(api, rows, cluster_type='proxmox'):
    m = api.make_fake_manager(CL, cluster_type=cluster_type)
    m.is_connected = True
    m.config.name = CL
    m.get_vm_resources = lambda max_age=0: list(rows)
    return api.set_manager(CL, m)


@pytest.fixture(autouse=True)
def _no_storage_reads(monkeypatch):
    # maxdisk is enough here; the storage content lists have their own tests
    monkeypatch.setattr(rbac, 'guest_disk_allocations', lambda cid, mgr, *a, **k: None)


@pytest.mark.parametrize('cluster_type,extra', [('proxmox', [TEMPLATE]), ('xcpng', [HOST]), ('esxi', [HOST]),
                                                ('proxmox', [TEMPLATE, HOST])])
def test_templates_and_hosts_are_not_counted(api, seed, cluster_type, extra):
    seed.tenant('default', [])
    _tenant(seed.db)
    _mgr(api, GUESTS + extra, cluster_type)
    usage = rbac.check_tenant_quota('acme', add_vms=0, force=True)['usage']
    assert usage == {'vms': 2, 'cores': 3, 'memory_gb': 3.0, 'disk_gb': 18.0}


def test_a_template_does_not_take_the_last_free_place(api, seed):
    seed.tenant('default', [])
    _tenant(seed.db, quota_max_vms=3)
    _mgr(api, GUESTS + [TEMPLATE])
    verdict = rbac.check_tenant_quota('acme', add_vms=1)
    assert verdict['ok'] and verdict['violations'] == []
    # the fourth guest is still refused
    _mgr(api, GUESTS + [dict(GUESTS[0], vmid=102), TEMPLATE])
    assert rbac.check_tenant_quota('acme', add_vms=1)['violations'] == ['vms']


@pytest.mark.parametrize('row,counted', [
    ({'type': 'qemu'}, True), ({'type': 'lxc'}, True), ({'type': 'qemu', 'template': 0}, True),
    ({'type': 'qemu', 'template': ''}, True), ({'type': 'qemu', 'template': 1}, False),
    ({'type': 'lxc', 'template': '1'}, False), ({'type': 'node'}, False), ({'type': 'storage'}, False),
    ({'vmid': 100}, True), (None, False), ('qemu', False)])
def test_what_counts_as_a_guest(row, counted):
    assert rbac.counts_as_guest(row) is counted
