"""The routes and loops outside /api/clusters/<cluster_id> that took an Incus cluster as a
Proxmox VE one, before phase 4 (#542).

The gate of core/incus_routes.py answers a route under /api/clusters/<id> of an Incus
cluster with NOT_ON_INCUS; these take their clusters from the query, the body or a stored
row, and the gate never saw them:

  G1  the hypervisor migration plan and start: an Incus source toward XCP-ng ran the leg of
      a Proxmox VE guest, remove_source included
  G2  cross-cluster replication: preflight, create, run, and the scheduler's stored jobs
  G3  the cross-cluster balancer scored an Incus cluster and picked it as source or target
  G4  site recovery plans: create, update, readiness, the failovers, and the heartbeat
  G5  drift: the scan read mgr.api_port, which an Incus cluster has none of (phase 4b: its own reads)
  G6  the affinity rules of /api/affinity-rules with an Incus cluster_id in the body

Each answers 400 NOT_ON_INCUS after its access checks, or leaves the cluster out and says
why. A Proxmox VE cluster keeps its answer, and so does an XCP-ng pool where it has a
path of its own.

MK Dec 2026
"""
import logging
import time
import types
from datetime import datetime

import pytest

import pegaprox.api.xhm as xhm_api
import pegaprox.core.xhm as xhm_core
import pegaprox.globals as ppglobals
from test_ha_api import _admin

INC, PVE, PVE2, XCP = 'inc0guard', 'pvelab1', 'pvelab2', 'xcp1'


def _mgr(api, cid, kind):
    m = api.make_fake_manager(cid, cluster_type=kind)
    m.config = types.SimpleNamespace(name=cid)
    m.is_connected = True
    return api.set_manager(cid, m)


@pytest.fixture
def clusters(api, seed):
    """An Incus cluster, two Proxmox VE clusters and an XCP-ng pool, and an admin."""
    ms = {cid: _mgr(api, cid, kind) for cid, kind in ((INC, 'incus'), (PVE, 'proxmox'), (PVE2, 'proxmox'),
                                                      (XCP, 'xcpng'))}
    return types.SimpleNamespace(api=api, admin=_admin(api, seed), m=ms)


def _asked(m):
    """The methods of a fake manager a route called (its truth tested is no call)."""
    return [c[0] for c in m.mock_calls if not c[0].startswith('__')]


def _not_on_incus(r):
    body = r.get_json() or {}
    return r.status_code == 400 and body.get('code') == 'NOT_ON_INCUS', (r.status_code, body)


# -- G1 the hypervisor migration ---------------------------------------------------------------

@pytest.fixture
def xhm(clusters, monkeypatch):
    """The plan functions and the runners recorded, a runner run in place."""
    reg, ran = {}, []
    monkeypatch.setattr(ppglobals, '_xhm_migrations', reg)
    monkeypatch.setattr(xhm_api, '_xhm_migrations', reg)
    for name in ('_run_xcpng_to_pve', '_run_pve_to_xcpng', '_run_esxi_to_pve', '_run_esxi_to_xcpng'):
        monkeypatch.setattr(xhm_api, name, lambda task, _n=name: ran.append(_n))
    for name, direction in (('plan_pve_to_xcpng', 'pve_to_xcpng'), ('plan_xcpng_to_pve', 'xcpng_to_pve')):
        monkeypatch.setattr(xhm_api, name, lambda *a, _n=name, _d=direction: ran.append(_n) or {'direction': _d})
    monkeypatch.setattr(xhm_api.threading, 'Thread',
                        lambda target=None, args=(), **k: types.SimpleNamespace(start=lambda: target(*args)))
    monkeypatch.setattr(xhm_api, 'log_audit', lambda *a, **k: None)
    return types.SimpleNamespace(c=clusters, reg=reg, ran=ran)


# phase 4a builds Proxmox VE and Incus both ways and Incus to Incus (test_xhm_incus_route_seams.py);
# XCP-ng with Incus stays refused
INCUS_PAIRS = [(INC, XCP), (XCP, INC)]


@pytest.mark.parametrize('src, tgt', INCUS_PAIRS)
def test_g1_a_hypervisor_migration_with_an_incus_side_is_not_on_incus(xhm, src, tgt):
    admin = xhm.c.admin
    r = admin.get(f'/api/xhm/plan?source_cluster={src}&source_vmid=100&target_cluster={tgt}&source_node=pve1')
    assert _not_on_incus(r)[0], _not_on_incus(r)
    r = admin.post('/api/xhm/migrate', json={'source_cluster': src, 'source_vmid': '100', 'source_node': 'pve1',
                                             'target_cluster': tgt, 'target_node': 'pve1',
                                             'target_storage': 'local-lvm', 'remove_source': True})
    assert _not_on_incus(r)[0], _not_on_incus(r)
    assert xhm.ran == [] and xhm.reg == {}
    assert _asked(xhm.c.m[INC]) == []


@pytest.mark.parametrize('src, tgt, plan, runner', [
    (PVE, XCP, 'plan_pve_to_xcpng', '_run_pve_to_xcpng'),
    (XCP, PVE, 'plan_xcpng_to_pve', '_run_xcpng_to_pve'),
])
def test_g1_proxmox_and_xcpng_keep_their_directions(xhm, src, tgt, plan, runner):
    admin = xhm.c.admin
    r = admin.get(f'/api/xhm/plan?source_cluster={src}&source_vmid=100&target_cluster={tgt}&source_node=pve1')
    assert r.status_code == 200 and xhm.ran == [plan], (r.status_code, r.get_json(), xhm.ran)
    r = admin.post('/api/xhm/migrate', json={'source_cluster': src, 'source_vmid': '100', 'source_node': 'pve1',
                                             'target_cluster': tgt, 'target_node': 'pve1',
                                             'target_storage': 'local-lvm'})
    assert r.status_code == 202, r.get_data(as_text=True)
    assert xhm.ran == [plan, runner] and len(xhm.reg) == 1


def test_g1_the_plan_of_a_proxmox_guest_takes_a_proxmox_source_only(monkeypatch):
    """plan_pve_to_xcpng turned away an XCP-ng source and took any other for Proxmox VE."""
    inc = types.SimpleNamespace(cluster_type='incus', is_connected=True,
                                get_vm_config=lambda *a: pytest.fail('the Incus cluster was read'))
    monkeypatch.setitem(xhm_core.cluster_managers, INC, inc)
    monkeypatch.setitem(xhm_core.cluster_managers, XCP, types.SimpleNamespace(cluster_type='xcpng', is_connected=True))
    assert xhm_core.plan_pve_to_xcpng(INC, 'incus1', '100', XCP) == {'error': 'Source must be a Proxmox cluster'}
    # a Proxmox VE manager has no cluster_type: past the check, to its config read
    pve = types.SimpleNamespace(is_connected=True, get_vm_config=lambda *a: {'success': False, 'error': 'read it'})
    monkeypatch.setitem(xhm_core.cluster_managers, PVE, pve)
    assert xhm_core.plan_pve_to_xcpng(PVE, 'pve1', '100', XCP) == {'error': 'read it'}


# -- G2 cross-cluster replication --------------------------------------------------------------

def _job(db, job_id, src, tgt, vmid=100):
    db.execute("INSERT INTO cross_cluster_replications (id, source_cluster, target_cluster, vmid, enabled, "
               "schedule, last_run, last_status, created_at) VALUES (?, ?, ?, ?, 1, '0 */6 * * *', '', 'ok', "
               "'2026-12-01')", (job_id, src, tgt, vmid))


def _jobs(db):
    return sorted(r['id'] for r in db.query('SELECT id FROM cross_cluster_replications'))


@pytest.mark.parametrize('src, tgt', [(INC, PVE), (PVE, INC), (INC, INC)])
def test_g2_replication_with_an_incus_side_is_not_on_incus(clusters, db, src, tgt):
    from pegaprox.background.cross_cluster_replication import is_job_inflight
    admin = clusters.admin
    body = {'source_cluster': src, 'target_cluster': tgt, 'vmid': 100, 'vm_type': 'qemu',
            'target_node': 'pve1', 'target_storage': 'local-lvm'}
    assert _not_on_incus(admin.post('/api/cross-cluster-replications/preflight', json=body))[0]
    r = admin.post('/api/cross-cluster-replications', json=body)
    assert _not_on_incus(r)[0], _not_on_incus(r)
    assert _jobs(db) == []
    _job(db, 'jinc', src, tgt)
    r = admin.post('/api/cross-cluster-replications/jinc/run', json={})
    assert _not_on_incus(r)[0], _not_on_incus(r)
    assert not is_job_inflight('jinc')
    assert _asked(clusters.m[INC]) == []


def test_g2_a_proxmox_job_is_made_and_runs(clusters, db, monkeypatch):
    import pegaprox.api.vms as vms
    ran = []
    monkeypatch.setattr(vms, '_execute_replication', lambda job, **kw: ran.append(job['id']))
    admin = clusters.admin
    body = {'source_cluster': PVE, 'target_cluster': PVE2, 'vmid': 100, 'vm_type': 'qemu'}
    r = admin.post('/api/cross-cluster-replications/preflight', json=body)
    assert r.status_code == 200 and r.get_json() == {'warnings': []}, r.get_data(as_text=True)
    r = admin.post('/api/cross-cluster-replications', json=body)
    assert r.status_code == 200, r.get_data(as_text=True)
    job_id = r.get_json()['id']
    assert _jobs(db) == [job_id]
    r = admin.post(f'/api/cross-cluster-replications/{job_id}/run', json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    deadline = time.time() + 5
    while not ran and time.time() < deadline:
        time.sleep(0.02)
    assert ran == [job_id]


def test_g2_the_scheduler_skips_a_stored_job_with_an_incus_side_and_says_why(clusters, db, monkeypatch, caplog):
    import pegaprox.background.cross_cluster_replication as xcr
    from test_replication_schedule_must_be_text import _tick
    monkeypatch.setattr(xcr, '_incus_logged', set())
    _job(db, 'jinc', INC, PVE)
    _job(db, 'jback', PVE, INC, vmid=101)
    _job(db, 'jpve', PVE, PVE2, vmid=102)
    caplog.set_level(logging.INFO, logger='pegaprox.xcrepl')
    assert _tick(monkeypatch) == ['jpve']
    assert _tick(monkeypatch) == ['jpve']   # (the stub runs nothing, so it is due again)
    said = [r.getMessage() for r in caplog.records if 'is an Incus cluster' in r.getMessage()]
    assert len(said) == 2 and all('skipped' in s for s in said), said
    rows = {r['id']: (r['last_status'], r['last_error']) for r in
            db.query('SELECT id, last_status, last_error FROM cross_cluster_replications')}
    assert rows['jinc'] == ('error', f'cluster {INC} is an Incus cluster: replication is not available there')
    assert rows['jback'][0] == 'error' and rows['jpve'] == ('ok', '')


# -- G3 the cross-cluster balancer -------------------------------------------------------------

@pytest.mark.parametrize('lo_kind, picked', [('incus', False), ('proxmox', True), ('xcpng', False),
                                             ('esxi', False)])
def test_g3_the_balancer_leaves_an_incus_cluster_out(monkeypatch, lo_kind, picked):
    import pegaprox.background.cross_cluster_lb as xclb
    from unittest.mock import MagicMock
    asked = []
    hi, lo = MagicMock(cluster_type='proxmox'), MagicMock(cluster_type=lo_kind)
    hi.find_migration_candidate = lambda *a, **kw: asked.append(kw.get('target_mgr')) and None
    lo.find_migration_candidate = lambda *a, **kw: asked.append('lo as the source')
    monkeypatch.setattr(xclb, 'cluster_managers', {'hi': hi, 'lo': lo})
    scored = []
    monkeypatch.setattr(xclb, 'compute_cluster_score', lambda m: scored.append(m) or (90.0 if m is hi else 10.0))
    monkeypatch.setattr(xclb, '_pick_node', lambda m, highest: 'n1')
    monkeypatch.setattr(xclb, 'get_db', lambda: types.SimpleNamespace(
        query=lambda *a, **kw: [{'id': 'hi'}, {'id': 'lo'}], execute=lambda *a, **kw: None))
    xclb.run_cross_cluster_balance_check({'id': 'g1', 'name': 'group', 'cross_cluster_threshold': 5,
                                          'cross_cluster_dry_run': 0, 'cross_cluster_include_containers': 0})
    assert (lo in scored) is picked
    assert asked == ([lo] if picked else [])


def test_g3_a_busy_xcpng_pool_is_left_out_not_asked_with_arguments_it_does_not_take(monkeypatch):
    """The busiest of the group is an XCP-ng pool: its candidate lookup takes no target_mgr or
    include_containers and its move needs a pool, so the balancer leaves it out instead of
    raising a TypeError on every pass."""
    import pegaprox.background.cross_cluster_lb as xclb
    from unittest.mock import MagicMock
    asked = []

    def xcp_candidate(source_node, target_node=None, exclude_vmids=None):
        asked.append(source_node)

    hi, lo, lo2 = (MagicMock(cluster_type='xcpng'), MagicMock(cluster_type='proxmox'),
                   MagicMock(cluster_type='proxmox'))
    hi.find_migration_candidate = xcp_candidate
    lo.find_migration_candidate = lo2.find_migration_candidate = lambda *a, **kw: None
    monkeypatch.setattr(xclb, 'cluster_managers', {'hi': hi, 'lo': lo, 'lo2': lo2})
    scored = []
    monkeypatch.setattr(xclb, 'compute_cluster_score',
                        lambda m: scored.append(m) or {id(hi): 95.0, id(lo): 40.0, id(lo2): 38.0}[id(m)])
    monkeypatch.setattr(xclb, '_pick_node', lambda m, highest: 'n1')
    monkeypatch.setattr(xclb, 'get_db', lambda: types.SimpleNamespace(
        query=lambda *a, **kw: [{'id': 'hi'}, {'id': 'lo'}, {'id': 'lo2'}], execute=lambda *a, **kw: None))
    xclb.run_cross_cluster_balance_check({'id': 'g1', 'name': 'group', 'cross_cluster_threshold': 50,
                                          'cross_cluster_dry_run': 0, 'cross_cluster_include_containers': 0})
    assert hi not in scored and asked == []


# -- G4 site recovery --------------------------------------------------------------------------

def _plan(db, plan_id, src, tgt, auto=0):
    db.execute("INSERT INTO site_recovery_plans (id, group_id, name, source_cluster, target_cluster, status, "
               "auto_failover, failover_timeout) VALUES (?, 'g1', ?, ?, ?, 'ready', ?, 0)",
               (plan_id, f'plan {plan_id}', src, tgt, auto))
    return plan_id


def _status(db, plan_id):
    return db.query_one('SELECT status, name FROM site_recovery_plans WHERE id = ?', (plan_id,))


SR_RUNS = [('PUT', '', {'name': 'renamed'}), ('POST', '/readiness', {}), ('POST', '/failover', {}),
           ('POST', '/emergency', {}), ('POST', '/test', {}), ('POST', '/failback', {})]


@pytest.mark.parametrize('src, tgt', [(INC, PVE), (PVE, INC)])
def test_g4_a_recovery_plan_with_an_incus_side_is_not_on_incus(clusters, db, monkeypatch, src, tgt):
    import pegaprox.api.site_recovery as sr_api
    spawned = []
    monkeypatch.setattr(sr_api, '_safe_spawn_failover', lambda *a, **kw: spawned.append(a))
    admin = clusters.admin
    r = admin.post('/api/site-recovery/plans', json={'name': 'dr', 'source_cluster': src, 'target_cluster': tgt})
    assert _not_on_incus(r)[0], _not_on_incus(r)
    assert db.query('SELECT id FROM site_recovery_plans') == []
    pid = _plan(db, 'pinc', src, tgt)
    for method, tail, body in SR_RUNS:
        call = admin.put if method == 'PUT' else admin.post
        r = call(f'/api/site-recovery/plans/{pid}{tail}', json=body)
        assert _not_on_incus(r)[0], (tail, _not_on_incus(r))
    assert dict(_status(db, pid)) == {'status': 'ready', 'name': 'plan pinc'} and spawned == []
    assert _asked(clusters.m[INC]) == []


def test_g4_a_proxmox_plan_keeps_its_answers(clusters, db):
    admin = clusters.admin
    r = admin.post('/api/site-recovery/plans', json={'name': 'dr', 'source_cluster': PVE, 'target_cluster': PVE2})
    assert r.status_code == 201, r.get_data(as_text=True)
    pid = r.get_json()['id']
    assert admin.put(f'/api/site-recovery/plans/{pid}', json={'name': 'renamed'}).status_code == 200
    r = admin.post(f'/api/site-recovery/plans/{pid}/readiness', json={})
    assert r.status_code == 200 and 'issues' in r.get_json(), r.get_data(as_text=True)
    # no guest in it: the failover answers for the plan, not for the cluster type
    r = admin.post(f'/api/site-recovery/plans/{pid}/failover', json={})
    assert r.status_code == 400 and r.get_json()['error'] == 'No VMs in plan', r.get_data(as_text=True)


@pytest.mark.parametrize('side', ['source', 'target'])
def test_g4_the_heartbeat_never_fails_a_plan_with_an_incus_side_over(db, monkeypatch, side):
    import pegaprox.api.site_recovery as sr_api
    import pegaprox.background.site_recovery as sr
    fired = []
    monkeypatch.setattr(sr_api, '_safe_spawn_failover', lambda fn, *a, **kw: fired.append(a))
    for tracker in (sr._last_fail_times, sr._cooldowns):
        tracker.clear()
    down = lambda kind: types.SimpleNamespace(cluster_type=kind, is_connected=False,  # noqa: E731
                                              config=types.SimpleNamespace(name=kind, paused=False))
    up = types.SimpleNamespace(is_connected=True, config=types.SimpleNamespace(name='dr', paused=False))
    monkeypatch.setattr(sr.sr_fence, 'answers', lambda mgr: False)
    monkeypatch.setitem(ppglobals.cluster_managers, 'prod', down('incus') if side == 'source' else down('proxmox'))
    monkeypatch.setitem(ppglobals.cluster_managers, 'dr', up if side == 'source' else
                        types.SimpleNamespace(cluster_type='incus', is_connected=True, config=up.config))
    pid = _plan(db, 'pauto', 'prod', 'dr', auto=1)
    try:
        sr._heartbeat_check()
        sr._heartbeat_check()
        assert fired == [] and pid not in sr._last_fail_times
        # counterproof: the same plan between two Proxmox VE clusters counts the outage
        ppglobals.cluster_managers['prod'] = down('proxmox')
        ppglobals.cluster_managers['dr'] = up
        sr._heartbeat_check()
        assert pid in sr._last_fail_times
    finally:
        for tracker in (sr._last_fail_times, sr._cooldowns):
            tracker.clear()


# -- G5 drift ----------------------------------------------------------------------------------

def test_g5_drift_scans_an_incus_cluster_with_its_own_reads_and_leaves_xcpng_out(db, monkeypatch, caplog):
    # MK Dec 2026 - phase 4b: an Incus cluster has a fetch of its own now (core/incus_drift.py,
    # tests/test_incus_drift.py), so it is scanned and never through the Proxmox VE reads
    import pegaprox.api.drift as drift
    from pegaprox.core.incus import IncusManager
    from test_ha_loop_gates import _drive
    assert not hasattr(IncusManager, 'api_port')      # what the Proxmox VE fetch reads first
    inc = types.SimpleNamespace(cluster_type='incus', is_connected=True, host='192.0.2.5')
    xcp = types.SimpleNamespace(cluster_type='xcpng', is_connected=True, host='192.0.2.6')
    pve = types.SimpleNamespace(is_connected=True, host='192.0.2.7', api_port=8006)
    monkeypatch.setattr(drift, 'cluster_managers', {INC: inc, XCP: xcp, PVE: pve})
    fetched = []
    real = drift._fetch_state

    def fetch(m, cid):
        fetched.append(cid)
        if getattr(m, 'cluster_type', None) == 'incus':
            return real(m, cid)
        return real(types.SimpleNamespace(host=m.host, api_port=m.api_port, _api_get=lambda *a, **kw: None), cid)
    monkeypatch.setattr(drift, '_fetch_state', fetch)
    # what the scans leave of themselves goes with the test, also when an assertion fails
    for cid in (INC, PVE):
        monkeypatch.setitem(drift._last_scan, cid, None)
        drift._last_scan.pop(cid)
    res = drift._scan_cluster(INC)
    assert res['ok'] is True and res['not_checked'] == sorted(res['kinds']) and 'incus_instance' in res['kinds']
    assert drift._scan_cluster(XCP)['error'] == 'drift detection is not available on an XCP-ng pool'
    assert fetched == [INC]
    # the scheduled pass: the Proxmox VE and the Incus cluster are scanned, the XCP-ng pool is said and left out
    monkeypatch.setattr(drift, '_scanner_running', True)
    monkeypatch.setattr(drift, '_collapse_repeats', lambda: None)
    monkeypatch.setattr(drift, '_prune_events', lambda: 0)
    caplog.set_level(logging.DEBUG)
    _drive(monkeypatch, drift, drift._scanner_loop)
    assert fetched == [INC, INC, PVE]
    said = [r.getMessage() for r in caplog.records if r.getMessage().startswith('[drift] scheduled scan of')]
    assert said == [f'[drift] scheduled scan of {XCP} skipped: drift detection is not available on an XCP-ng pool']
    assert not [r for r in caplog.records if 'AttributeError' in r.getMessage() or 'api_port' in r.getMessage()]


def test_g5_a_baseline_reset_of_an_incus_cluster_is_refused(clusters, monkeypatch):
    import pegaprox.api.drift as drift
    monkeypatch.setattr(drift, '_fetch_state', lambda *a: pytest.fail('the cluster was read'))
    r = clusters.admin.post(f'/api/clusters/{XCP}/drift/baseline', json={})
    assert r.status_code == 400 and r.get_json()['error'] == 'drift detection is not available on an XCP-ng pool'


# -- G6 the affinity rules ---------------------------------------------------------------------

def _rule(db, rule_id, cid):
    db.save_affinity_rule(rule_id, cid, {'id': rule_id, 'name': 'keep', 'cluster_id': cid, 'type': 'together',
                                         'vms': ['100', '101'], 'vm_ids': ['100', '101'], 'enabled': True,
                                         'enforce': False, 'created': datetime.now().isoformat()})


def _rules(db):
    return {cid: sorted(r['id'] for r in rows) for cid, rows in db.get_affinity_rules().items()}


def test_g6_an_affinity_rule_of_an_incus_cluster_is_not_on_incus(clusters, db):
    admin = clusters.admin
    r = admin.post('/api/affinity-rules', json={'name': 'keep', 'cluster_id': INC, 'vm_ids': ['100', '101']})
    assert _not_on_incus(r)[0], _not_on_incus(r)
    assert _rules(db) == {}
    _rule(db, 'rpve', PVE)
    r = admin.put('/api/affinity-rules/rpve', json={'cluster_id': INC})
    assert _not_on_incus(r)[0], _not_on_incus(r)
    # a rule stored with an Incus cluster before: kept as it is, and it can still be removed
    _rule(db, 'rinc', INC)
    r = admin.put('/api/affinity-rules/rinc', json={'name': 'renamed'})
    assert _not_on_incus(r)[0], _not_on_incus(r)
    assert _rules(db) == {PVE: ['rpve'], INC: ['rinc']}
    assert admin.delete('/api/affinity-rules/rinc').status_code == 200
    assert _rules(db) == {PVE: ['rpve']}


@pytest.mark.parametrize('cid', [PVE, XCP])
def test_g6_a_proxmox_or_xcpng_rule_is_made_and_changed(clusters, db, cid):
    admin = clusters.admin
    r = admin.post('/api/affinity-rules', json={'name': 'keep', 'cluster_id': cid, 'vm_ids': ['100', '101']})
    assert r.status_code == 201, r.get_data(as_text=True)
    rule_id = r.get_json()['id']
    r = admin.put(f'/api/affinity-rules/{rule_id}', json={'name': 'renamed', 'cluster_id': cid})
    assert r.status_code == 200 and r.get_json()['name'] == 'renamed', r.get_data(as_text=True)
    assert _rules(db) == {cid: [rule_id]}
