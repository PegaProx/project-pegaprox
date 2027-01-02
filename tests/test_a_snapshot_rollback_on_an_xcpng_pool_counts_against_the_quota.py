"""A snapshot rollback on an XCP-ng pool is counted against the tenant quota, as on Proxmox VE.

VM.revert gives a guest the vCPUs, memory and disks of its snapshot's own XAPI record again,
and the rollback route asked the quota only when the cluster was no pool: snapshot a big
guest, shrink it, spend the freed room on a second one, roll the first back, and the tenant
was past a blocking quota that the config route had just held it to. The rollback of the
client portal asked no quota on any cluster type.

The real route, the real XcpngManager.get_snapshot_size over a stand-in XAPI, the real quota.
"""
import json
from unittest.mock import MagicMock

import pytest

from test_trustfix_attack_quota import GB, ROWS, _mgr, _tenant, _tina

POOL = 'xcp1'
ROLLBACK = f'/api/clusters/{POOL}/vms/xh1/qemu/100/snapshots/big/rollback'


def _pool_with_snapshots(api, *snaps, rows=ROWS):
    """A pool on which guest 100 (2 vCPUs, 2 GB, one 10 GB disk) has one snapshot named 'big'
    per entry of `snaps`: (vCPUs, GB of memory), or None for a record XAPI refuses to hand out"""
    from pegaprox.core.xcpng import XcpngManager
    m = _mgr(api, POOL, rows=rows, cluster_type='xcpng')
    m.get_vm_config.side_effect = None
    m.get_vm_config.return_value = {'success': True, 'config': {
        'vcpus': 2, 'memory': 2 * GB, 'disks': [{'id': '0', 'size': 10 * GB}]}}

    def record(ref):
        snap = snaps[int(ref.rsplit(':', 1)[1])]
        if snap is None:
            raise Exception('HANDLE_INVALID')
        # 64-bit integers come from XAPI as strings
        return {'VCPUs_max': str(snap[0]), 'VCPUs_at_startup': str(snap[0]),
                'memory_static_max': str(snap[1] * GB), 'memory_dynamic_max': str(snap[1] * GB),
                'VBDs': ['OpaqueRef:cd', 'OpaqueRef:disk']}
    xapi = MagicMock()
    xapi.VM.get_snapshots.return_value = [f'OpaqueRef:{i}' for i in range(len(snaps))]
    xapi.VM.get_name_label.return_value = 'big'
    xapi.VM.get_record.side_effect = record
    xapi.VBD.get_record.side_effect = lambda ref: {'type': 'CD' if ref == 'OpaqueRef:cd' else 'Disk',
                                                   'VDI': 'OpaqueRef:vdi'}
    xapi.VDI.get_virtual_size.return_value = str(10 * GB)
    pool = MagicMock()
    pool._api.return_value = xapi
    m.get_snapshot_size.side_effect = lambda *a: XcpngManager.get_snapshot_size(pool, *a)
    m.rollback_snapshot.return_value = {'success': True}
    return m


@pytest.mark.parametrize('snaps,status', [
    ([(8, 2)], 403),                # more vCPUs than the guest has now
    ([(2, 2)], 200),                # as big as the guest is: the rollback adds nothing
    ([None], 403),                  # there, and its size cannot be read
    ([(2, 2), (8, 2)], 403),        # two of one name, which XAPI allows: the bigger counts
], ids=['bigger', 'same', 'unreadable', 'two_of_one_name'])
def test_a_rollback_to_a_bigger_snapshot_is_refused_in_block_mode(api, seed, snaps, status):
    u = _tina(seed)
    _tenant(seed.db, clusters=(POOL,))                 # cores 4 of 4 used
    m = _pool_with_snapshots(api, *snaps)
    r = api.as_user(u).post(ROLLBACK)
    assert r.status_code == status, r.get_data(as_text=True)
    assert m.rollback_snapshot.called == (status == 200)


def test_memory_is_counted_as_the_inventory_counts_it(api, seed):
    # lowering a running guest's memory moves its dynamic range only: the inventory, which the
    # quota counts, lists 1 GB, the config still its memory_static_max of 2 GB
    u = _tina(seed)
    _tenant(seed.db, clusters=(POOL,), quota_max_memory_gb=3)      # memory 3 of 3 used
    m = _pool_with_snapshots(api, (2, 2), rows=[dict(ROWS[0], maxmem=1 * GB), ROWS[1]])
    r = api.as_user(u).post(ROLLBACK)
    assert r.status_code == 403 and r.get_json()['quota']['violations'] == ['memory'], r.get_data(as_text=True)
    m.rollback_snapshot.assert_not_called()


def test_in_warn_mode_it_goes_through_with_the_warning(api, seed):
    u = _tina(seed)
    _tenant(seed.db, enforce='warn', clusters=(POOL,))
    m = _pool_with_snapshots(api, (8, 2))
    r = api.as_user(u).post(ROLLBACK)
    assert r.status_code == 200 and r.get_json()['quota_warning']['violations'] == ['cores']
    m.rollback_snapshot.assert_called_once()


def test_a_snapshot_that_is_not_there_is_left_to_the_pool(api, seed):
    u = _tina(seed)
    _tenant(seed.db, clusters=(POOL,))
    m = _pool_with_snapshots(api, (8, 2))
    api.as_user(u).post(f'/api/clusters/{POOL}/vms/xh1/qemu/100/snapshots/other/rollback')
    m.rollback_snapshot.assert_called_once()


def test_the_inventory_is_read_again_after_a_rollback():
    # the pool's inventory, which the quota counts, is kept for a while: a revert drops it
    from pegaprox.core.xcpng import XcpngManager
    pool = MagicMock()
    pool._cached_vms = [{'vmid': 100}]
    xapi = pool._api.return_value
    xapi.VM.get_snapshots.return_value = ['OpaqueRef:0']
    xapi.VM.get_name_label.return_value = 'big'
    assert XcpngManager.rollback_snapshot(pool, 'xh1', 100, 'qemu', 'big') == {'success': True}
    xapi.VM.revert.assert_called_once_with('OpaqueRef:0')
    assert pool._cached_vms is None


# ---- the client portal's rollback ------------------------------------------------------------

@pytest.fixture
def portal(api, seed, monkeypatch):
    """The plugin loaded for this test only, with snapshots allowed; cust of tenant acme owns guest 100"""
    import pegaprox.api.plugins as plugins
    monkeypatch.setattr(plugins, '_loaded_plugins', dict(plugins._loaded_plugins))
    monkeypatch.setattr(plugins, '_plugin_routes', dict(plugins._plugin_routes))
    ok, err = plugins.load_plugin(api.app, 'client_portal')
    assert ok, err
    mod = plugins._loaded_plugins['client_portal']
    monkeypatch.setattr(mod, '_load_config', lambda: json.loads(json.dumps({'allow_snapshots': True})))
    seed.tenant('default', [])
    user = seed.user('cust', role='user', tenant_id='acme')
    return api.as_user(user)


@pytest.mark.parametrize('pool', [True, False], ids=['xcpng', 'proxmox'])
def test_the_portal_rollback_is_counted_the_same(api, seed, portal, pool):
    if pool:
        _tenant(seed.db, clusters=(POOL,))
        m = _pool_with_snapshots(api, (8, 2))
        cid = POOL
    else:
        _tenant(seed.db)
        m = _mgr(api, backup_cfg={'cores': 8, 'sockets': 1, 'memory': 2048,
                                  'scsi0': 'local-lvm:vm-100-disk-0,size=10G'})
        m.rollback_snapshot.return_value = {'success': True}
        cid = 'cluster_1'
    seed.vm_acl(cid, 100, ['cust'])
    from pegaprox.utils import rbac
    rbac.invalidate_vm_acls_cache()
    r = portal.post('/api/plugins/client_portal/api/vm/snapshot-rollback',
                    json={'cluster_id': cid, 'vmid': 100, 'snapname': 'big'})
    assert r.status_code == 403 and r.get_json()['quota']['violations'] == ['cores'], r.get_data(as_text=True)
    m.rollback_snapshot.assert_not_called()


def test_the_portal_rollback_to_a_snapshot_of_the_same_size_goes(api, seed, portal):
    from pegaprox.utils import rbac
    _tenant(seed.db, clusters=(POOL,))
    m = _pool_with_snapshots(api, (2, 2))
    seed.vm_acl(POOL, 100, ['cust'])
    rbac.invalidate_vm_acls_cache()
    r = portal.post('/api/plugins/client_portal/api/vm/snapshot-rollback',
                    json={'cluster_id': POOL, 'vmid': 100, 'snapname': 'big'})
    assert r.status_code == 200 and r.get_json().get('success') is True, r.get_data(as_text=True)
    m.rollback_snapshot.assert_called_once()
