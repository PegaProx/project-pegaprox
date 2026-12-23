"""#806 from the outage to the way back, through the real routes, workers and loops.

Two in-memory PVE sites (tests/_sr_two_sites.py). A plan protects three guests: 101 a PVE HA
resource, 102 a container, 103 kept as replica 9103. The home site goes dark: 101 and 102
go down with it, 103 keeps running behind a partition. Auto-failover starts the replicas.
Replication holds every job. The site comes back, first without quorum, then with it, and
PVE starts what it starts at quorum before PegaProx can act; the next pass cuts the stale
copies off, stops them, and calls 103 diverged. A start through PegaProx is refused, one in
PVE is undone. 101 and 102 fail back, with PegaProx restarted in the middle of the move; 103
is discarded and kept detached.
MK Dec 2026
"""
import json

import pytest

import pegaprox.background.site_recovery as srw
import pegaprox.background.sr_fence as sr_fence

from _sr_two_sites import audit, done, job, pair, plan, row
from test_sr_per_guest_failover import _tick


class _Died(BaseException):
    """The process ends here."""


@pytest.fixture
def world(api, seed, monkeypatch):
    seed.tenant('tenant_a', clusters=['site_a', 'site_b'])
    a, b, clock = pair(monkeypatch)
    db = seed.db
    g101 = a.add(101, status='running', tags='web')
    a.add_ha(101, group='prod')
    g102 = a.add(102, kind='lxc', status='running')
    g103 = a.add(103, status='running', node='n2')
    plan(db, [(101, 'qemu', 'j101'), (102, 'lxc', 'j102'), (103, 'qemu', 'j103')],
         auto_failover=1, failover_timeout=0)
    ha_rec = json.dumps({'sid': 'vm:101', 'state': 'started', 'group': 'prod'})
    job(db, 'j101', 101, onboot=1, ha=ha_rec)
    job(db, 'j102', 102, kind='lxc', onboot=1)
    job(db, 'j103', 103, target_vmid=9103, onboot=0, last_snapshot='xcincr-j103-1', mode='incremental')
    reps = {101: b.replica_of(a, 101, 'j101'), 102: b.replica_of(a, 102, 'j102', kind='lxc'),
            103: b.replica_of(a, 103, 'j103', at=9103)}
    monkeypatch.setattr(srw, '_last_fail_times', {})
    monkeypatch.setattr(srw, '_cooldowns', {})
    admin = api.as_user(seed.user('root', role='admin'))
    return db, a, b, clock, admin, {101: g101, 102: g102, 103: g103}, reps


def test_806_from_the_outage_to_the_way_back(world, monkeypatch):
    db, a, b, clock, admin, home, reps = world

    # 1-2. the site goes dark: 101 and 102 with it, 103 behind a partition; auto-failover
    home[101].status = home[102].status = 'stopped'
    a.go_dark()
    clock.pause(30)
    srw._heartbeat_check()
    srw._heartbeat_check()
    ev = done(db, 'emergency')
    assert ev['status'] == 'completed', ev
    assert all(rep.status == 'running' for rep in reps.values())
    for vmid in (101, 102, 103):
        r = row(db, vmid)
        assert (r['failed_over'], r['fence_state']) == ('emergency', 'owed'), (vmid, r)
    assert row(db, 103)['failed_over_vmid'] == 9103
    assert reps[101].tags == [sr_fence.TAG_ACTIVE] and reps[101].config['onboot'] == 1
    assert reps[103].config['onboot'] == 0          # the source had it off
    assert row(db, 103)['failback_base'] == 'xcincr-j103-1'
    assert audit(db, 'site_recovery.auto_failover')

    # 3. replication holds every job; by hand too, and the replica is not deleted with a job
    assert _tick(monkeypatch) == []
    assert admin.post('/api/cross-cluster-replications/j101/run', json={}).get_json()['code'] == 'SR_FAILED_OVER'
    assert admin.delete('/api/cross-cluster-replications/j102?delete_target=1').get_json()['code'] == 'SR_FAILED_OVER'

    # 4. back without quorum: nothing is written. Then quorum: PVE starts what it starts
    a.come_back(quorate=False)
    a.lose_quorum()
    assert sr_fence.tick() == sr_fence.TICK_QUORUM_WAIT and a.writes == []
    a.set_quorum(True)
    assert home[101].status == home[102].status == home[103].status == 'running'
    sr_fence.tick()
    first = a.writes[:3]
    assert all(m == 'PUT' and p.endswith('/config') and d.get('onboot') == 0 for m, p, d in first)
    assert all(g.status == 'stopped' for g in home.values())
    assert home[101].link_up() == [] and home[103].link_up() == [] and a.ha['vm:101']['state'] == 'disabled'
    assert all(sr_fence.TAG_FENCED in g.tags for g in home.values())
    # each of them ran in service beside its copy on the DR site: 103 through the partition,
    # 101 and 102 since PVE started them at quorum, their network up until the cut. How long
    # clients wrote to them PegaProx cannot tell, so the way back asks for the acknowledgment
    states = {v: (row(db, v)['fence_state'], row(db, v)['source_diverged']) for v in (101, 102, 103)}
    assert states == {101: ('fenced', 1), 102: ('fenced', 1), 103: ('fenced', 1)}
    assert 'started after the failover' in row(db, 101)['fence_note']
    assert 'ran through the failover' in row(db, 103)['fence_note']

    # 5. a start through PegaProx is refused; one in PVE is undone at the next look
    r = admin.post('/api/clusters/site_a/vms/n1/qemu/101/start', json={})
    assert r.status_code == 409 and r.get_json()['code'] == 'SR_NOT_AUTHORITATIVE'
    a.pve_start(101)
    clock.pause(sr_fence.VERIFY_EVERY)
    sr_fence.tick()
    assert home[101].status == 'stopped' and a.ha['vm:101']['state'] == 'disabled'
    assert audit(db, 'site_recovery.source_refenced')

    # 6. failback of 101 and 102; PegaProx goes away while the first move runs
    real = srw._migrate_vm_cross_cluster
    started = []

    def dies(src, tgt, vmid, vm_type, smap, nmap, target_vmid=None, on_task=None, online=True):
        t, err = src.migrate_to(vmid, tgt, target_vmid, online=online)
        on_task(t.upid, t.node)
        started.append(t)
        raise _Died()
    monkeypatch.setattr(srw, '_migrate_vm_cross_cluster', dies)
    # both ran in service at the site's return: the failback deletes them only acknowledged
    r = admin.post('/api/site-recovery/plans/p1/failback', json={'vmids': [101, 102], 'confirm': 'DR plan'})
    assert r.status_code == 400 and r.get_json()['code'] == 'SR_DIVERGED'
    # a yes given for 101 alone, as a dialog opened before 102 diverged sends it
    r = admin.post('/api/site-recovery/plans/p1/failback', json={'vmids': [101, 102], 'confirm': 'DR plan',
                                                                  'accept_diverged': True,
                                                                  'accept_diverged_vmids': [101]})
    assert (r.status_code, r.get_json()['code'], r.get_json()['vmids']) == (400, 'SR_DIVERGED', [102])
    r = admin.post('/api/site-recovery/plans/p1/failback', json={'vmids': [101, 102], 'confirm': 'DR plan',
                                                                  'accept_diverged': True,
                                                                  'accept_diverged_vmids': [101, 102]})
    assert r.status_code == 200, r.get_json()
    for _ in range(200):
        if started and not srw.run_alive('p1'):
            break
        import gevent
        gevent.sleep(0.02)
    assert started and srw.run_alive('p1') is None
    r101 = row(db, 101)
    assert (r101['failed_over'], r101['sr_phase'], r101['fence_state']) == ('emergency', 'failing_back', 'gone')
    assert 101 not in a.guests                    # the stale copy went first
    # the restart: the plan and its run are reset, the rows carry the step
    monkeypatch.setattr(srw, '_migrate_vm_cross_cluster', real)
    srw.recover_orphan_runs()
    sr_fence.tick()                                # the move still runs: nothing decided
    assert row(db, 101)['sr_phase'] == 'failing_back'
    sr_fence.tick()
    r101 = row(db, 101)
    assert (r101['failed_over'], r101['sr_phase'], r101['fence_state']) == ('', '', '')
    assert a.guests[101].status == 'running'
    assert {k: a.ha['vm:101'].get(k) for k in ('sid', 'state', 'group', 'max_restart', 'max_relocate')} == \
        {'sid': 'vm:101', 'state': 'started', 'group': 'prod', 'max_restart': 1, 'max_relocate': 1}
    assert sr_fence.TAG_ACTIVE not in a.guests[101].tags
    # 102 is still failed over and fenced; its failback runs once the plan is re-armed
    assert row(db, 102)['failed_over'] == 'emergency'
    assert admin.post('/api/site-recovery/plans/p1/rearm').status_code == 200
    r = admin.post('/api/site-recovery/plans/p1/failback', json={'vmids': [102], 'confirm': 'DR plan',
                                                                  'accept_diverged': True,
                                                                  'accept_diverged_vmids': [102]})
    assert r.status_code == 200, r.get_json()
    assert done(db, 'failback', n=2)['status'] == 'completed'
    assert row(db, 102)['failed_over'] == '' and a.guests[102].status == 'running'
    # the forward jobs run again and seed afresh
    held = [j['id'] for j in db.query('SELECT * FROM cross_cluster_replications')
            if srw.replication_held_by(dict(j))]
    assert held == ['j103']

    # 7. 103 stays on the DR site: both copies took writes, so that is said apart
    body = {'vmids': [103], 'mode': 'keep', 'confirm': 'DR plan'}
    assert admin.post('/api/site-recovery/plans/p1/discard', json=body).get_json()['code'] == 'SR_DIVERGED'
    r = admin.post('/api/site-recovery/plans/p1/discard', json=dict(body, accept_diverged=True,
                                                                      accept_diverged_vmids=[103]))
    assert r.status_code == 200, r.get_json()
    assert done(db, 'discard')['status'] == 'completed'
    assert row(db, 103) is None
    assert sr_fence.TAG_DETACHED in home[103].tags and home[103].status == 'stopped'
    assert db.query_one("SELECT enabled FROM cross_cluster_replications WHERE id = 'j103'")['enabled'] == 0
    assert sr_fence.TAG_ACTIVE not in reps[103].tags and reps[103].status == 'running'
    r = admin.post('/api/clusters/site_a/vms/n2/qemu/103/start', json={})
    assert r.status_code == 409 and r.get_json()['code'] == 'SR_DETACHED_CONFIRM'


def test_a_new_active_finishes_the_fence_from_the_rows_alone(world, monkeypatch):
    """The active fences one copy and is gone; the next one starts with nothing in memory
    but the rows and fences the rest. Nothing it does undoes what the first one did."""
    db, a, b, clock, admin, home, reps = world
    for g in home.values():
        g.status = 'stopped'
    a.go_dark()
    srw._heartbeat_check()
    srw._heartbeat_check()
    assert done(db, 'emergency')['status'] == 'completed'
    a.come_back()
    # the first active: one copy, then the process ends
    real_sweep = sr_fence.sweep
    monkeypatch.setattr(sr_fence, 'sweep', lambda site, rows, worker=False: real_sweep(site, rows[:1], worker))
    sr_fence.tick()
    done_first = [v for v in (101, 102, 103) if row(db, v)['fence_state'] == 'fenced']
    assert len(done_first) == 1
    before = dict(home[done_first[0]].config)
    # the next one: what was in memory is gone
    monkeypatch.setattr(sr_fence, 'sweep', real_sweep)
    monkeypatch.setattr(sr_fence, '_busy', set())
    monkeypatch.setattr(sr_fence, '_last_verify', {})
    monkeypatch.setattr(sr_fence, '_onboot_at', {})
    sr_fence.tick()
    assert {row(db, v)['fence_state'] for v in (101, 102, 103)} == {'fenced'}
    assert home[done_first[0]].config == before
    # the record each copy got before its first write is the one taken before any fence
    for v in (101, 102, 103):
        prior = json.loads(row(db, v)['source_restore'])
        assert prior['onboot'] == 1 and not prior.get('from_job'), (v, prior)
