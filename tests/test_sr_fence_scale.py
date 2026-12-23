"""The fence at the scale PegaProx is built for: 200 nodes, 10,000 guests (#806).

A site comes back after an emergency failover of 50 plans with 200 guests each; half of the
copies were started by PVE at quorum. One pass reads the cluster's lists once (guests, HA
resources, quorum) plus one config per copy, keeps to 32 writes in flight per cluster and 4
per node, and cuts the network of every running copy before it spends a write on a stopped
one. The plan list asks one aggregate per plan whatever the number of guests.
MK Dec 2026
"""
import time

import pytest

import pegaprox.background.sr_fence as sr_fence

from _sr_two_sites import Clock, Site, install, row

NODES = 200
PLANS = 50
PER_PLAN = 200


@pytest.fixture
def big(db, monkeypatch):
    import pegaprox.globals as ppglobals
    clock = Clock()
    a = Site('site_a', clock, nodes=tuple(f'n{i}' for i in range(NODES)))
    b = Site('site_b', clock, nodes=('m1',))
    monkeypatch.setitem(ppglobals.cluster_managers, 'site_a', a)
    monkeypatch.setitem(ppglobals.cluster_managers, 'site_b', b)
    install(monkeypatch, clock)
    at = sr_fence._stamp()
    vmid = 1000
    plans, guests = [], []
    for p in range(PLANS):
        plans.append((f'p{p}', f'g', f'Plan {p}', 'site_a', 'site_b', 'completed'))
        for _ in range(PER_PLAN):
            node = f'n{vmid % NODES}'
            running = vmid % 2 == 0
            a.add(vmid, node=node, status='running' if running else 'stopped')
            if vmid % 5 == 0:
                a.add_ha(vmid)
            guests.append((f'p{p}-{vmid}', f'p{p}', vmid, 'emergency', at, vmid + 100000, 'owed'))
            vmid += 1
    db.conn.executemany("INSERT INTO site_recovery_plans (id, group_id, name, source_cluster, target_cluster, "
                        "status) VALUES (?, ?, ?, ?, ?, ?)", plans)
    db.conn.executemany("INSERT INTO site_recovery_vms (id, plan_id, vmid, failed_over, failed_over_at, "
                        "failed_over_vmid, fence_state) VALUES (?, ?, ?, ?, ?, ?, ?)", guests)
    db.conn.commit()
    a.yield_writes = True
    return db, a, clock


def test_ten_thousand_copies_are_fenced_in_one_pass_within_the_limits(big):
    db, a, clock = big
    t0 = time.monotonic()
    sr_fence.tick()
    took = time.monotonic() - t0
    states = {r['fence_state']: r['n'] for r in db.query(
        'SELECT fence_state, COUNT(*) AS n FROM site_recovery_vms GROUP BY fence_state')}
    assert states == {'fenced': PLANS * PER_PLAN}, states
    assert all(g.status == 'stopped' and g.config['onboot'] == 0 for g in a.guests.values())
    # the lists once per pass (the guest list again per poll of the stop wait), a config per copy
    reads = {}
    for m, p in a.calls:
        if m == 'GET':
            key = 'config' if p.endswith('/config') else p
            reads[key] = reads.get(key, 0) + 1
    assert reads['/cluster/status'] == 1 and reads['/cluster/ha/resources'] == 1
    assert reads['/cluster/resources'] <= 3, reads
    assert reads['config'] == PLANS * PER_PLAN
    # 32 in flight per cluster, 4 per node
    assert a.inflight_max <= sr_fence.PER_CLUSTER and a.inflight_node_max <= sr_fence.PER_NODE
    assert a.inflight_max > 4, 'the writes did not overlap at all'
    # every running copy's network is down before the first write that is not that; the HA
    # resources among the stopped ones were started by the CRM at quorum, they run too
    running = {g.vmid for g in a.guests.values() if g.vmid % 2 == 0 or g.vmid % 5 == 0}
    writes = [(m, p, d) for m, p, d in a.writes]
    cut = [i for i, (m, p, d) in enumerate(writes) if m == 'PUT' and p.endswith('/config') and 'onboot' in d
           and int(p.split('/')[4]) in running]
    first_other = next(i for i, (m, p, d) in enumerate(writes)
                       if not (m == 'PUT' and p.endswith('/config') and 'onboot' in d and int(p.split('/')[4]) in running))
    assert len(cut) == len(running) and max(cut) < first_other
    # a pass on a site this size stays within minutes here; on PVE each write is ~0.3 s at 32 in flight
    assert took < 300, took
    # one audit line per plan, not per guest
    n = db.query_one("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'site_recovery.source_fenced'")['n']
    assert n == PLANS


def test_a_verification_pass_reads_lists_and_a_bounded_batch_of_configs(big):
    db, a, clock = big
    sr_fence.tick()
    a.calls.clear()
    a.writes.clear()
    clock.pause(sr_fence.VERIFY_EVERY + sr_fence.ONBOOT_EVERY)
    sr_fence.tick()
    configs = sum(1 for m, p in a.calls if m == 'GET' and p.endswith('/config'))
    assert configs <= sr_fence.ONBOOT_BATCH and a.writes == []


def test_the_loop_query_rides_on_its_partial_index(db):
    plan = db.query(f"EXPLAIN QUERY PLAN {sr_fence.ROW_SQL} WHERE {sr_fence.DUE_WHERE}")
    text = ' '.join(str(tuple(r)) for r in plan)
    assert 'idx_sr_vms_fence' in text, text


def test_the_plan_list_asks_once_per_plan_whatever_the_guests(api, seed, monkeypatch):
    seed.tenant('t', clusters=['site_a', 'site_b'])
    from _sr_two_sites import pair, plan
    a, b, clock = pair(monkeypatch)
    admin = api.as_user(seed.user('root', role='admin'))
    db = seed.db
    counted = []
    real_one, real_q = db.query_one, db.query
    monkeypatch.setattr(db, 'query_one', lambda *x, **k: counted.append(1) or real_one(*x, **k))
    monkeypatch.setattr(db, 'query', lambda *x, **k: counted.append(1) or real_q(*x, **k))

    def asks(per_plan):
        for p in range(5):
            plan(db, [(10000 * (per_plan + 1) + p * 1000 + i, 'qemu', '') for i in range(per_plan)],
                 plan_id=f'x{per_plan}-{p}', name=f'P{p}')
            db.execute("UPDATE site_recovery_vms SET failed_over = 'emergency', fence_state = 'owed' "
                       "WHERE plan_id = ?", (f'x{per_plan}-{p}',))
        counted.clear()
        r = admin.get('/api/site-recovery/plans')
        assert r.status_code == 200
        n = len(counted)
        for p in range(5):
            db.execute('DELETE FROM site_recovery_vms WHERE plan_id = ?', (f'x{per_plan}-{p}',))
            db.execute('DELETE FROM site_recovery_plans WHERE id = ?', (f'x{per_plan}-{p}',))
        return n, r.get_json()
    few, _ = asks(2)
    many, listed = asks(300)
    assert few == many
    assert listed[0]['authority']['fence_counts']['owed'] == 300
