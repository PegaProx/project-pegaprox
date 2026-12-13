"""Cross-cluster replication never replaces or writes into the copy that counts (#806).

  R2  a job against the plan's direction (target -> source) of a failed-over guest is held too
  R3  deleting a held job with its replica refused; a replica that runs is never torn down
  R4  the copy a failover made authoritative carries no replica tag, so a lost mark still
      leaves it alone (the full path and the incremental path both ask for the tag)
  R5  the job's incremental base is moved off the job at the failover
  R6  replicas are made with onboot 0 on every path, the source's onboot and HA kept on the job
  R7  a test failover passes over guests that are failed over
MK Dec 2026
"""
import json
import types

import pytest

import pegaprox.api.vms as vms_api
import pegaprox.background.site_recovery as srw
import pegaprox.background.sr_fence as sr_fence
from pegaprox.background import cross_cluster_replication as xcr  # noqa: F401

from _sr_two_sites import done, job, pair, plan, row
from test_sr_per_guest_failover import SRC, TGT, _job, _mgr, _plan, _tick
from test_replication_removes_its_clone import run  # noqa: F401 (a fixture)


# --- R2 -------------------------------------------------------------------------------------

def test_a_job_against_the_plans_direction_is_held_while_the_guest_is_failed_over(db, monkeypatch):
    _plan(db, moved=(100,))
    db.execute("UPDATE site_recovery_vms SET failed_over_vmid = 9100 WHERE vmid = 100")
    _job(db, 'back9100', 9100, src=TGT, tgt=SRC)       # the DR copy home: held
    _job(db, 'back100', 100, src=TGT, tgt=SRC)         # another guest 100 on the DR site
    _job(db, 'fwd101', 101)
    assert _tick(monkeypatch) == ['back100', 'fwd101']
    held = dict(db.query_one("SELECT * FROM cross_cluster_replications WHERE id = 'back9100'"))
    assert srw.replication_held_by(held) == 'Plan p1'
    other = dict(db.query_one("SELECT * FROM cross_cluster_replications WHERE id = 'back100'"))
    assert srw.replication_held_by(other) is None
    # a mark from before failed_over_vmid went by the guest's own VMID on both sides
    db.execute("UPDATE site_recovery_vms SET failed_over_vmid = NULL WHERE vmid = 100")
    db.execute("UPDATE cross_cluster_replications SET last_run = ''")
    assert _tick(monkeypatch) == ['back9100', 'fwd101']
    assert srw.replication_held_by(other) == 'Plan p1'


# --- R3 -------------------------------------------------------------------------------------

def test_a_held_job_is_not_deleted_with_its_replica(api, seed):
    seed.tenant('tenant_a', clusters=[SRC, TGT])
    _plan(seed.db, moved=(100,))
    _job(seed.db, 'j100', 100)
    api.set_manager(SRC, _mgr(SRC))
    api.set_manager(TGT, _mgr(TGT))
    c = api.as_user(seed.user('root', role='admin'))
    r = c.delete('/api/cross-cluster-replications/j100?delete_target=1')
    assert r.status_code == 409 and r.get_json()['code'] == 'SR_FAILED_OVER', r.get_json()
    assert seed.db.query_one("SELECT id FROM cross_cluster_replications WHERE id = 'j100'")
    # the job row alone may go, the guest on the target stays
    r = c.delete('/api/cross-cluster-replications/j100?delete_target=0')
    assert r.status_code == 200 and r.get_json()['target_deleted'] is False


def test_a_replica_that_runs_is_never_torn_down(db, monkeypatch):
    a, b, clock = pair(monkeypatch)
    rep = b.add(9100, status='running', tags='pegaprox-replica;xcrepl-job-j100')
    ok, detail = vms_api._delete_replica_target({'id': 'j100', 'vmid': 100, 'target_vmid': 9100,
                                                 'source_cluster': 'site_a', 'target_cluster': 'site_b'})
    assert ok is False and 'is running' in detail
    assert 9100 in b.guests and rep.status == 'running' and b.writes == []


# --- R4 / R5 --------------------------------------------------------------------------------

def test_a_lost_mark_still_leaves_the_authoritative_copy_alone(db, monkeypatch):
    a, b, clock = pair(monkeypatch)
    a.add(100, status='stopped')
    plan(db, [(100, 'qemu', 'j100')])
    job(db, 'j100', 100, target_vmid=9100, last_snapshot='xcincr-j100-3', mode='incremental')
    b.replica_of(a, 100, 'j100', at=9100)
    srw.execute_failover('p1', 'emergency')
    assert done(db, 'emergency')['status'] == 'completed'
    # R5: the base the next delta would start from is off the job
    assert db.query_one("SELECT last_snapshot FROM cross_cluster_replications WHERE id = 'j100'")[0] == ''
    # the mark is lost (a database from before the failover put back)
    db.execute("UPDATE site_recovery_vms SET failed_over = '', fence_state = ''")
    assert vms_api._is_replica_of_job(b, 'n1', 9100, 'qemu', 'j100') is False
    node, why = vms_api._xcincr_replica_node(b, 9100, 'qemu', 'j100')
    assert node is None and 'is running' in why
    b.guests[9100].status = 'stopped'
    node, why = vms_api._xcincr_replica_node(b, 9100, 'qemu', 'j100')
    assert node is None and 'not tagged' in why


# --- R6 -------------------------------------------------------------------------------------

def test_the_incremental_path_makes_its_replica_with_onboot_off(monkeypatch):
    posted = []
    tgt = types.SimpleNamespace(host='t', api_port=8006,
                                _api_post=lambda url, data=None, **kw: posted.append(data) or
                                types.SimpleNamespace(status_code=200, json=lambda: {'data': None}))
    vms_api._build_incremental_replica_vm(tgt, 't1', 9100, {'name': 'web', 'onboot': 1, 'memory': 2048},
                                          [], 'rbd', {'id': 'j100'})
    assert posted[0]['onboot'] == 0 and posted[0]['memory'] == 2048


def test_the_full_path_pins_onboot_off_and_keeps_the_sources_onboot_and_ha(run, db, monkeypatch):
    seen = []
    monkeypatch.setattr(vms_api, '_restore_vm_identity', lambda *a, **kw: seen.append(kw))
    db.execute("INSERT INTO cross_cluster_replications (id, source_cluster, target_cluster, vmid) "
               "VALUES ('j1', 'src', 'tgt', 100)")
    run.pve.guests[100]['onboot'] = 1
    real_get = run.pve.get

    def get(url, params=None, **kw):
        if url.endswith('/cluster/ha/resources'):
            from test_replication_removes_its_clone import _R
            return _R(200, [{'sid': 'vm:100', 'state': 'started', 'group': 'prod', 'type': 'vm'}])
        return real_get(url, params=params, **kw)
    import pegaprox.globals as ppglobals
    monkeypatch.setattr(ppglobals.cluster_managers['src']._create_session(), 'get', get)
    run.pve.migrate = ('task', (5, 'OK', True))
    assert run.go()[-1] == ('ok', '')
    assert seen and seen[-1].get('force_onboot_off') is True
    j = db.query_one("SELECT source_onboot, source_ha FROM cross_cluster_replications WHERE id = 'j1'")
    assert j['source_onboot'] == 1
    assert json.loads(j['source_ha']) == {'sid': 'vm:100', 'state': 'started', 'group': 'prod'}


# --- R7 -------------------------------------------------------------------------------------

def test_a_test_failover_passes_over_a_failed_over_guest(db, monkeypatch):
    a, b, clock = pair(monkeypatch)
    a.add(100)
    a.add(101)
    plan(db, [(100, 'qemu', 'j100'), (101, 'qemu', 'j101')])
    job(db, 'j100', 100, target_vmid=9100)
    job(db, 'j101', 101, target_vmid=9101)
    b.add(9100, status='running', tags=sr_fence.TAG_ACTIVE)
    b.replica_of(a, 101, 'j101', at=9101)
    db.execute("UPDATE site_recovery_vms SET failed_over = 'emergency', failed_over_vmid = 9100, "
               "fence_state = 'fenced' WHERE vmid = 100")
    cloned = []
    monkeypatch.setattr(b, 'clone_vm', lambda node, vmid, vtype, newid, name, snapname=None:
                        cloned.append(vmid) or b.add(newid) and {'success': True}, raising=False)
    monkeypatch.setattr(srw.sr_boot_shots, 'pending', lambda booted: None)
    said = []
    monkeypatch.setattr(srw, 'log_audit', lambda who, action, text, **k: said.append((action, text)))
    srw.execute_test_failover('p1')
    ev = done(db, 'test')
    res = ev['details']['results']
    assert res['100']['skipped'] is True and 'twin' in res['100']['reason']
    assert cloned == [9101]
    assert ev['details']['counts'] == {'ok': 1, 'failed': 0, 'total': 1}
    # the audit counts as the event does: one of one cloned, the failed-over guest passed over
    text = [x for a, x in said if a == 'site_recovery.test_complete'][0]
    assert '1/1 VMs cloned, 1 passed over' in text, text


def test_a_test_of_a_plan_whose_every_guest_is_failed_over_is_refused(api, seed):
    seed.tenant('tenant_a', clusters=[SRC, TGT])
    _plan(seed.db, moved=(100, 101, 102))
    api.set_manager(SRC, _mgr(SRC))
    api.set_manager(TGT, _mgr(TGT))
    r = api.as_user(seed.user('root', role='admin')).post('/api/site-recovery/plans/p1/test')
    assert r.status_code == 409 and r.get_json()['code'] == 'SR_FAILED_OVER'
