"""A failback lands guests on the plan's source, so a caller confined there may not start one.

dora's tenant owns the plan's target, and she reaches the source through a VM-ACL row on
guest 100 alone. The rule that she may not place a workload on a cluster she is confined on
held for the failover (the target) and for the cross-cluster migration, but a failback goes
the other way and asked only vm.start per guest. It moved whatever held the VMID on her own
cluster onto the provider's, on the bridge and storage the plan's mappings name, and those
she could rewrite herself. Now the failback refuses a caller confined on the source, and a
caller confined on either cluster may not change the mappings. An operator of both clusters
keeps both. MK Jan 2027
"""
import pytest

import pegaprox.api.site_recovery as sr
import pegaprox.background.site_recovery as srw

SRC, TGT = 'cluster_1', 'cluster_2'
ACL = ['vm.view', 'vm.start', 'vm.migrate', 'vm.delete']


@pytest.fixture
def spawned(monkeypatch):
    """What a run route hands the worker. The worker itself stays off."""
    runs = []
    monkeypatch.setattr(sr, '_safe_spawn_failover', lambda func, plan_id, *args: runs.append(args))
    monkeypatch.setattr(srw, 'run_alive', lambda plan_id: None)
    return runs


def _site(api, seed, moved=True):
    seed.tenant('acme', clusters=[TGT])
    for cid in (SRC, TGT):
        m = api.make_fake_manager(cid)
        m.is_connected = True
        api.set_manager(cid, m)
    seed.db.execute("INSERT INTO site_recovery_plans (id, group_id, name, source_cluster, target_cluster, status, "
                    "network_mappings, storage_mappings) VALUES ('p1', '', 'acme-web', ?, ?, 'ready', ?, ?)",
                    (SRC, TGT, '{"vmbr0": "vmbr0"}', '{"local-lvm": "local-lvm"}'))
    seed.db.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid, vm_name, vm_type, failed_over, "
                    "failed_over_at, failed_over_vmid, fence_state) VALUES ('v1', 'p1', 100, 'acme-web', 'qemu', "
                    "?, ?, ?, ?)", ('planned' if moved else '', '2026-12-30T08:00:00' if moved else '',
                                    100 if moved else None, 'gone' if moved else ''))
    seed.vm_acl(SRC, 100, ['dora'], inherit_role=False, permissions=ACL)
    dora = seed.user('dora', role='user', tenant_id='acme',
                     permissions=['site_recovery.failover', 'site_recovery.manage'])
    return api.as_user(dora)


def _row(db):
    return dict(db.query_one("SELECT failed_over, failed_over_vmid FROM site_recovery_vms WHERE id = 'v1'"))


def _plan(db):
    return dict(db.query_one("SELECT status, network_mappings, storage_mappings FROM site_recovery_plans "
                             "WHERE id = 'p1'"))


def _audit(db, action):
    return db.query('SELECT details FROM audit_log WHERE action = ?', (action,)) or []


def test_her_failover_to_her_own_cluster_is_accepted(api, seed, spawned):
    dora = _site(api, seed, moved=False)
    r = dora.post('/api/site-recovery/plans/p1/failover')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert spawned and spawned[0][0] == 'planned'


@pytest.mark.parametrize('body', [None, {'vmids': [100]}])
def test_her_failback_to_the_providers_cluster_is_refused(api, seed, spawned, body):
    dora = _site(api, seed)
    r = dora.post('/api/site-recovery/plans/p1/failback', **({} if body is None else {'json': body}))
    assert r.status_code == 403, r.get_data(as_text=True)
    assert 'source cluster' in r.get_json()['error']
    assert spawned == []
    assert _row(seed.db) == {'failed_over': 'planned', 'failed_over_vmid': 100}
    assert _plan(seed.db)['status'] == 'ready'
    assert _audit(seed.db, 'site_recovery.failback') == []


def test_an_admin_still_fails_the_plan_back(api, seed, spawned):
    _site(api, seed)
    admin = api.as_user(seed.user('root', role='admin'))
    r = admin.post('/api/site-recovery/plans/p1/failback')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert len(spawned) == 1 and spawned[0][0] == 'failback'


@pytest.mark.parametrize('body', [
    {'network_mappings': {'vmbr-globex': 'vmbr0'}},
    {'storage_mappings': {'ssd-globex': 'local-lvm'}},
    {'name': 'acme-web', 'network_mappings': '{"vmbr-globex": "vmbr0"}'},
])
def test_she_may_not_change_the_mappings(api, seed, body):
    dora = _site(api, seed)
    before = _plan(seed.db)
    r = dora.put('/api/site-recovery/plans/p1', json=body)
    assert r.status_code == 403, r.get_data(as_text=True)
    assert 'mappings' in r.get_json()['error']
    assert _plan(seed.db) == before


def test_she_still_renames_it_and_sends_the_mappings_back_unchanged(api, seed):
    dora = _site(api, seed)
    assert dora.put('/api/site-recovery/plans/p1', json={'name': 'acme-web-dr'}).status_code == 200
    r = dora.put('/api/site-recovery/plans/p1', json={'network_mappings': {'vmbr0': 'vmbr0'},
                                                      'storage_mappings': {'local-lvm': 'local-lvm'}})
    assert r.status_code == 200, r.get_data(as_text=True)


def test_she_may_not_create_a_plan_with_mappings_of_her_own(api, seed):
    dora = _site(api, seed)
    body = {'name': 'second', 'source_cluster': SRC, 'target_cluster': TGT}
    r = dora.post('/api/site-recovery/plans', json=dict(body, network_mappings={'vmbr-globex': 'vmbr0'}))
    assert r.status_code == 403, r.get_data(as_text=True)
    assert seed.db.query_one("SELECT COUNT(*) AS n FROM site_recovery_plans")['n'] == 1
    assert dora.post('/api/site-recovery/plans', json=body).status_code == 201


def test_an_operator_of_both_clusters_sets_them(api, seed):
    _site(api, seed)
    seed.tenant('provider', clusters=[SRC, TGT])
    op = api.as_user(seed.user('op', role='user', tenant_id='provider', permissions=['site_recovery.manage']))
    r = op.put('/api/site-recovery/plans/p1', json={'network_mappings': {'vmbr1': 'vmbr0'}})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _plan(seed.db)['network_mappings'] == '{"vmbr1": "vmbr0"}'
