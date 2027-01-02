"""The clones of a site recovery test are new guests of the tenant that started the test.

A test failover clones the replica of every guest of the plan on the target, starts the
clones and leaves them until the cleanup. Nothing asked the tenant quota about them, so a
tenant at its limit gained a running copy of each plan guest with every test, and nothing
asked its VMID range: the clones went to replica + 90000, whoever that number belongs to.
The route that clones a guest refuses both. A test is now weighed as those clones, held
while the worker makes them, and a tenant with a range gets them inside it, on no VMID a
guest of the plan, its replica or the source holds.

MK Jan 2027
"""
import pytest

import pegaprox.api.site_recovery as srapi
import pegaprox.background.site_recovery as srw
import pegaprox.utils.rbac as rbac

GB = 1024 ** 3
SRC, TGT = 'src', 'tgt'


def _row(vmid, node):
    return {'vmid': vmid, 'node': node, 'type': 'qemu', 'maxcpu': 2, 'maxmem': 2 * GB, 'maxdisk': 10 * GB}


def _mgr(api, cid, rows):
    m = api.make_fake_manager(cluster_id=cid)
    m.is_connected = True
    m.config.name = cid
    m.host, m.api_port = '192.0.2.10', 8006
    m.get_vm_resources = lambda max_age=0: list(rows)
    m.get_vm_config.return_value = {'success': True, 'config': {
        'hardware': {'cores': 2, 'sockets': 1, 'memory': 2048},
        'raw': {'cores': '2', 'memory': '2048', 'scsi0': 'local-lvm:vm-100-disk-0,size=10G'}}}
    m.get_node_status.return_value = {'d1': {'status': 'online'}}
    m.get_vms.return_value = [{'vmid': r['vmid']} for r in rows if r['node'] == 'd1']
    m.clone_vm.return_value = {'success': True}
    m.vm_action.return_value = {'success': True}
    return api.set_manager(cid, m)


class _Dr:
    def __init__(self, api, seed, db, monkeypatch):
        self.api, self.seed, self.db = api, seed, db
        self.src_rows = [_row(100, 'p1')]
        self.tgt_rows = [_row(100, 'd1')]
        _mgr(api, SRC, self.src_rows)
        self.tgt = _mgr(api, TGT, self.tgt_rows)
        db.execute("INSERT INTO site_recovery_plans (id, group_id, name, source_cluster, target_cluster, status) "
                   "VALUES ('p1', 'g1', 'plan', ?, ?, 'ready')", (SRC, TGT))
        db.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid, vm_name) VALUES ('v1', 'p1', 100, 'web')")
        self.tenant()
        self.alice = seed.user('alice', role='user', tenant_id='acme', permissions=['site_recovery.failover'])
        self.spawned = []
        monkeypatch.setattr(srapi, '_safe_spawn_failover',
                            lambda func, plan_id, *a: self.spawned.append((func, plan_id, a)))
        monkeypatch.setattr(srw, '_broadcast_progress', lambda *a, **kw: None)
        monkeypatch.setattr(srw.sr_boot_shots, 'pending', lambda guests: None)
        monkeypatch.setattr(rbac, '_quota_holds', {})

    def tenant(self, **kw):
        self.db.save_tenant('acme', {'id': 'acme', 'name': 'Acme', 'clusters': [SRC, TGT], **kw})
        rbac.invalidate_tenants_cache()

    def test(self, user=None):
        return self.api.as_user(user or self.alice).post('/api/site-recovery/plans/p1/test', json={})

    def run(self):
        (func, plan_id, args), = self.spawned
        func(plan_id, *args)
        return [(c.args[1], c.kwargs['newid']) for c in self.tgt.clone_vm.call_args_list]

    def status(self):
        return self.db.query_one("SELECT status FROM site_recovery_plans WHERE id = 'p1'")['status']

    def event(self):
        return self.db.query_one("SELECT status, details FROM site_recovery_events WHERE plan_id = 'p1'")


@pytest.fixture
def dr(api, seed, db, monkeypatch):
    return _Dr(api, seed, db, monkeypatch)


def test_a_tenant_at_its_quota_gets_no_test_clones(dr):
    dr.tenant(quota_max_vms=2, quota_enforcement='block')
    r = dr.test()
    assert r.status_code == 403, r.get_data(as_text=True)
    assert 'quota exceeded (vms)' in r.get_json()['error']
    assert dr.spawned == [] and dr.status() == 'ready'
    assert rbac._quota_holds == {}, 'a refused test keeps no hold'


def test_a_test_that_fits_is_held_while_its_worker_runs(dr, monkeypatch):
    dr.tenant(quota_max_vms=3, quota_enforcement='block')
    runs = [None]
    monkeypatch.setattr(srw, 'run_alive', lambda plan_id: runs[0])
    r = dr.test()
    assert r.status_code == 200 and 'quota_warning' not in r.get_json(), r.get_data(as_text=True)
    runs[0] = 'test'
    hold, = rbac._quota_holds.values()
    assert (hold['tenant'], hold['cluster'], hold['adds']['vms'], hold['adds']['cores']) == ('acme', TGT, 1, 2)
    # the clone still to come takes the last place
    assert rbac.quota_verdict('acme', add_vms=1) is not None
    # the worker is through: what it cloned the cluster lists by now
    runs[0] = None
    assert rbac.quota_verdict('acme', add_vms=1) is None


def test_a_quota_that_warns_lets_the_test_through_and_says_so(dr):
    dr.tenant(quota_max_vms=2, quota_enforcement='warn')
    r = dr.test()
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()['quota_warning']['violations'] == ['vms']
    assert len(dr.spawned) == 1


def test_the_clones_get_vmids_of_the_tenants_range(dr):
    dr.tenant(vmid_range_start=100, vmid_range_end=199)
    dr.db.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid, vm_name) VALUES ('v2', 'p1', 102, 'db')")
    dr.src_rows.append(_row(102, 'p1'))
    # 101 is a guest on a second node of the target, which the list of d1 does not name
    dr.tgt_rows[:] = [_row(100, 'd1'), _row(101, 'd2'), _row(102, 'd1')]
    dr.tgt.get_vms.return_value = [{'vmid': 100}, {'vmid': 102}]
    assert dr.test().status_code == 200
    assert dr.run() == [(100, 103), (102, 104)]


def test_a_clone_takes_no_vmid_of_a_plan_guest_not_replicated_yet(dr):
    """100 is replicated, 101 not yet. The lowest free VMID of the range on the target is
    101: there the clone of 100 would sit where the replica of 101 comes, and a later run
    would clone the clone for 101."""
    dr.tenant(vmid_range_start=100, vmid_range_end=999)
    dr.db.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid, vm_name) VALUES ('v2', 'p1', 101, 'db')")
    dr.src_rows.append(_row(101, 'p1'))
    # and 102 is a guest of the source that is in no plan
    dr.src_rows.append(_row(102, 'p1'))
    assert dr.test().status_code == 200
    assert dr.run() == [(100, 103)]
    ev = dr.event()
    assert ev['status'] == 'partial' and 'VM not found on target' in ev['details']


def test_a_full_range_clones_nothing(dr):
    dr.tenant(vmid_range_start=100, vmid_range_end=100)
    assert dr.test().status_code == 200
    assert dr.run() == []
    ev = dr.event()
    assert ev['status'] == 'failed' and "no free VMID left in the tenant's range (100-100)" in ev['details']


def test_a_tenant_without_a_range_and_an_admin_keep_the_numbering(dr):
    assert dr.test().status_code == 200
    assert dr.run() == [(100, 90100)]
    dr.tenant(vmid_range_start=100, vmid_range_end=199)
    dr.spawned.clear()
    dr.tgt.clone_vm.reset_mock()
    dr.db.execute("UPDATE site_recovery_plans SET status = 'ready' WHERE id = 'p1'")
    assert dr.test(dr.seed.user('root', role='admin')).status_code == 200
    assert dr.run() == [(100, 90100)]


def test_a_range_that_cannot_be_read_starts_no_test(dr, monkeypatch):
    def unread(tenant_id):
        raise rbac.TenantRangeUnknown(tenant_id)
    monkeypatch.setattr(rbac, 'tenant_vmid_range', unread)
    r = dr.test()
    assert r.status_code == 403 and 'Cannot verify the tenant VMID range' in r.get_json()['error']
    assert dr.spawned == [] and dr.status() == 'ready'


# ---- an external plan: the provider builds the test guests --------------------------------
# Its test guests were weighed as nothing and started on whatever VMID the provider chose.
# Now each counts as a guest the size of its source guest, and one outside the tenant's
# range is not started (its handle stays for the cleanup).

class _Provider:
    provider_id = 'pure'

    def __init__(self, test_vmid):
        self.test_vmid, self.ranges = test_vmid, []

    def test_prepare(self, ctx, ref):
        self.ranges.append(ctx.get('vmid_range'))
        return {'test_vmid': self.test_vmid, 'node': 'd1', 'vm_type': 'qemu',
                'name': f"SR-TEST-{ref['vm_name']}", 'vol': 'copy-of-web'}


@pytest.fixture
def external(dr, monkeypatch):
    from pegaprox.core import replication_providers as rp
    for name in ('_providers', '_plugin_providers', '_plugin_epoch', '_binding'):
        monkeypatch.setattr(rp, name, {})
    dr.db.execute("UPDATE site_recovery_plans SET replication_provider = 'external', provider_id = 'pure'")

    def provider(test_vmid):
        return rp.register_replication_provider(_Provider(test_vmid))
    return provider


def _started(dr):
    return [c.args[1] for c in dr.tgt.vm_action.call_args_list if c.args[3] == 'start']


def test_an_external_test_guest_counts_as_its_source_guest(dr, external, monkeypatch):
    external(150)
    dr.tenant(quota_max_vms=2, quota_enforcement='block')
    r = dr.test()
    assert r.status_code == 403, r.get_data(as_text=True)
    assert 'quota exceeded (vms)' in r.get_json()['error']
    assert dr.spawned == [] and dr.status() == 'ready'
    dr.tenant(quota_max_vms=3, quota_max_cores=6, quota_enforcement='block')
    runs = [None]
    monkeypatch.setattr(srw, 'run_alive', lambda plan_id: runs[0])
    assert dr.test().status_code == 200
    runs[0] = 'test'
    hold, = rbac._quota_holds.values()
    # the source guest's 2 cores, 2 GB and 10 GB
    assert (hold['cluster'], hold['adds']['vms'], hold['adds']['cores'], hold['adds']['memory_gb'],
            hold['adds']['disk_gb']) == (TGT, 1, 2, 2.0, 10.0)


def test_an_external_test_guest_outside_the_range_is_not_started(dr, external):
    provider = external(90100)
    dr.tenant(vmid_range_start=100, vmid_range_end=199)
    assert dr.test().status_code == 200
    dr.run()
    assert provider.ranges == [[100, 199]]
    assert 90100 not in _started(dr)
    ev = dr.event()
    assert ev['status'] == 'failed', ev
    assert "test guest 90100 is outside the tenant's VMID range (100-199), not started" in ev['details']
    # the cleanup still finds the guest and the provider's copy
    assert '"vol": "copy-of-web"' in ev['details'] and '"vmid": 90100' in ev['details']


def test_an_external_test_guest_inside_the_range_is_started(dr, external):
    provider = external(150)
    dr.tenant(vmid_range_start=100, vmid_range_end=199)
    assert dr.test().status_code == 200
    dr.run()
    assert provider.ranges == [[100, 199]] and _started(dr) == [150]


def test_an_admin_and_a_tenant_without_a_range_keep_what_the_provider_picks(dr, external):
    provider = external(90100)
    assert dr.test().status_code == 200
    dr.run()
    dr.spawned.clear()
    dr.db.execute("UPDATE site_recovery_plans SET status = 'ready' WHERE id = 'p1'")
    assert dr.test(dr.seed.user('root', role='admin')).status_code == 200
    dr.run()
    assert provider.ranges == [None, None] and _started(dr) == [90100, 90100]
