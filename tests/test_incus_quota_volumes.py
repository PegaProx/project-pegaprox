"""The volumes of the Incus guests in the tenant quota (phase 3b, B2): what a guest has on the
pools is its root volume and every custom volume it uses or owns (user.pegaprox.owner),
counted from one volume list per pool and never one call per guest
(IncusProjectsMixin.disk_allocations, reached through utils/rbac.guest_disk_allocations as
the storage contents of a Proxmox VE cluster are). A list that does not answer is no whole
read. A Proxmox VE and an XCP-ng cluster are counted as before.

Against the protocol fake (tests/_incus_fake.py). MK Dec 2026 (#542)
"""
import pytest

import pegaprox.globals as ppglobals
from _incus_projects_env import CID, connect, lab, vmid  # noqa: F401
from pegaprox.core import incus_policy as pol
from pegaprox.utils import rbac

ROOT = {'root': {'path': '/', 'pool': 'local', 'type': 'disk', 'size': '8GiB'}}


@pytest.fixture
def mgr(db, lab):
    lab.add_instance('db1', location='incus-1', devices=dict(ROOT, data={
        'type': 'disk', 'pool': 'local', 'source': 'vol1', 'path': '/data'}))
    lab.add_volume('local', 'vol1', location='incus-1', config={'size': '5GiB'})
    m = connect(db, lab)
    ppglobals.cluster_managers[CID] = m
    yield m
    ppglobals.cluster_managers.pop(CID, None)
    m.stop()


def test_a_custom_volume_a_guest_uses_counts_with_it(mgr, lab):
    got = mgr.disk_allocations()
    assert got[vmid(mgr, 'db1')] == pytest.approx(13.0)
    # through the quota's reader, kept as the storage contents of PVE are
    assert rbac.guest_disk_allocations(CID, mgr) == got
    row = next(r for r in mgr.get_vm_resources() if r['vmid'] == vmid(mgr, 'db1'))
    assert rbac.guest_footprint(row, got)['disk_gb'] == pytest.approx(13.0)


def test_a_volume_a_guest_owns_counts_with_it_detached_too(mgr, lab):
    uuid = lab.instance('db1')['config']['volatile.uuid']
    lab.add_volume('local', 'vol2', location='incus-1', config={'size': '3GiB', pol.OWNER_KEY: uuid.upper()})
    # an ISO is read only and shared, nobody's disk, even one tagged as a guest's; a volume of
    # nobody is no guest's
    lab.add_volume('local', 'boot.iso', location='incus-1', content_type='iso',
                   config={'size': '1GiB', pol.OWNER_KEY: uuid})
    lab.add_volume('local', 'spare', location='incus-2', config={'size': '7GiB'})
    got = mgr.disk_allocations()
    assert got[vmid(mgr, 'db1')] == pytest.approx(16.0)
    assert sum(got.values()) == pytest.approx(16.0), got


def test_the_volume_of_a_tenant_guest_counts_with_that_guest(mgr, lab):
    """tenant-a has no volumes of its own (the lab's): its guest's volume is in default, and
    counts with the tenant-a guest that uses it, not with the web1 of default."""
    lab.add_instance('db1', project='tenant-a', location='incus-2', devices=dict(ROOT, data={
        'type': 'disk', 'pool': 'local', 'source': 'tvol', 'path': '/data'}))
    lab.add_volume('local', 'tvol', location='incus-2', config={'size': '2GiB'})
    assert mgr.refresh_cache(force=True)
    got = mgr.disk_allocations()
    assert got[vmid(mgr, 'db1', 'tenant-a')] == pytest.approx(10.0)
    assert got[vmid(mgr, 'db1')] == pytest.approx(13.0)


def test_one_list_per_pool_and_not_one_call_per_guest(mgr, lab):
    lab.add_pool('fast', driver='zfs')
    for i in range(30):
        lab.add_instance(f'g{i}', location='incus-2', devices=dict(ROOT))
    assert mgr.refresh_cache(force=True)
    lab.clear_calls()
    got = mgr.disk_allocations()
    assert len(got) >= 31
    paths = sorted(c.path for c in lab.calls)
    assert paths == ['/1.0/storage-pools/fast/volumes', '/1.0/storage-pools/local/volumes'], paths
    assert all(c.query.get('all-projects') == 'true' for c in lab.calls)


def test_a_restricted_certificate_lists_its_projects_one_by_one(db, lab):
    lab.add_instance('db1', project='tenant-a', location='incus-2', devices=dict(ROOT))
    m = connect(db, lab, restricted=True, projects=('tenant-a',))
    try:
        lab.clear_calls()
        got = m.disk_allocations()
        assert got == {vmid(m, 'db1', 'tenant-a'): pytest.approx(8.0)}
        assert {c.query.get('project') for c in lab.calls} == {'tenant-a'}
    finally:
        m.stop()


def test_a_list_that_does_not_answer_is_no_whole_read(mgr, lab):
    lab.add_pool('fast', driver='zfs')
    assert mgr.refresh_cache(force=True)
    lab.fail('/1.0/storage-pools/fast/volumes', status=500, times=None)
    lower = {}
    assert mgr.disk_allocations(lower) is None
    # what the lists that answered hold is a lower bound
    assert lower[vmid(mgr, 'db1')] == pytest.approx(13.0)
    got = rbac.guest_disk_allocations(CID, mgr)
    assert isinstance(got, rbac._PartialAllocations) and got[vmid(mgr, 'db1')] == pytest.approx(13.0)


@pytest.mark.parametrize('restricted', [False, True])
def test_a_volume_list_answered_with_no_list_is_no_whole_read(db, lab, monkeypatch, restricted):
    """A sync answer whose metadata is {} is no pool without volumes: counted as one, the
    custom volume of db1 dropped out of its quota until the cache aged."""
    lab.add_instance('db1', project='tenant-a' if restricted else 'default', location='incus-1',
                     devices=dict(ROOT, data={'type': 'disk', 'pool': 'local', 'source': 'vol1', 'path': '/data'}))
    lab.add_volume('local', 'vol1', location='incus-1', config={'size': '5GiB'},
                   **({'project': 'tenant-a'} if restricted else {}))
    m = connect(db, lab, **({'restricted': True, 'projects': ('tenant-a',)} if restricted else {}))
    try:
        real = m._client.get

        def no_list(path, *a, **kw):
            if path.endswith('/volumes'):
                return {}
            return real(path, *a, **kw)
        monkeypatch.setattr(m._client, 'get', no_list)
        assert m.disk_allocations() is None
    finally:
        m.stop()


def test_nothing_is_counted_from_a_guest_list_not_read(mgr, lab):
    mgr._step_ok.pop('instances')
    lab.clear_calls()
    assert mgr.disk_allocations() is None and lab.calls == []


def test_the_tenant_quota_counts_the_volume(mgr, lab, seed):
    seed.db.save_tenant('t-disk', {'name': 't-disk', 'clusters': [CID], 'quota_max_disk_gb': 12})
    rbac.invalidate_tenants_cache()
    chk = rbac.check_tenant_quota('t-disk', add_disk_gb=0, add_vms=0)
    assert chk['ok'] is False and 'disk' in chk['violations'], chk
    assert chk['usage']['disk_gb'] >= 13.0, chk


# -- Proxmox VE and XCP-ng are counted as before ------------------------------------------------

def test_proxmox_ve_reads_its_storage_contents_as_before(monkeypatch):
    from unittest.mock import MagicMock
    pve = MagicMock(cluster_type='proxmox')
    monkeypatch.setattr(rbac, '_read_disk_allocations', lambda m, lower=None: {100: 4.0} if m is pve else None)
    assert rbac.guest_disk_allocations('pve0b2q', pve) == {100: 4.0}
    pve.disk_allocations.assert_not_called()
    xcp = MagicMock(cluster_type='xcpng')
    assert rbac.guest_disk_allocations('xcp0b2q', xcp) is None
    xcp.disk_allocations.assert_not_called()
