"""200 nodes in 25 OCFS2 domains: one status cycle ends well inside its interval, logs in
to every node once, never more than FANOUT at a time per cluster, and the looks of one
cluster never overlap - neither each other nor those of the next cycle.

Time runs a hundred times faster here: the interval is 3 s instead of 300, the step between
two starts at most 0.1 s instead of 10, and a node takes 10 ms to log in and 30 ms to answer
the probe instead of about 1 s and 3 s. The probes are real answers, parsed and evaluated:
that CPU time does not run faster, so a span is judged as it would take at real scale.

MK Nov 2026
"""
import threading
import time

import pytest

import _ocfs2_node as N
from _ocfs2_pve import Logins, Pve
from pegaprox.background import ocfs2_health as H
from pegaprox.core import nodejobs, ocfs2_state
from pegaprox.globals import cluster_managers

SCALE = 100
DOMAINS, PER_DOMAIN = 25, 8


def _name(k):
    return 'pp' + f'{k:02d}'.rjust(10, 'x')


def _hb(k):
    return f'36001405{k:025x}'


@pytest.fixture
def fleet(db, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_domain_clusters', [None])
    monkeypatch.setattr(H, '_discovered', {})
    monkeypatch.setattr(H, '_inflight', set())
    monkeypatch.setattr(H, '_cycle', dict(H._cycle))
    monkeypatch.setattr(H, '_stop', threading.Event())
    monkeypatch.setattr(H, 'INTERVAL', 300 / SCALE)
    monkeypatch.setattr(H, 'STEP_MAX', 10 / SCALE)
    made = []

    def build(clusters):
        answer = N.frame(N.bodies(1), full=False)
        answers = {}
        per_cluster = DOMAINS // clusters
        for k in range(DOMAINS):
            c = k // per_cluster
            cid = f'cl{c}'
            name = _name(k)
            rows = [{'node': f'c{c}d{k:02d}n{j}', 'number': j + 1, 'ip': f'10.{c}.{k}.{j + 1}'}
                    for j in range(PER_DOMAIN)]
            ocfs2_state.insert_domain(cid, name, threshold=61, nodes=rows,
                                      luns=[{'wwid': _hb(k), 'uuid': f'{k:032X}', 'role': 'heartbeat'}])
            for r in rows:
                answers[r['node']] = answer
        for c in range(clusters):
            nodes = sorted(n for n in answers if n.startswith(f'c{c}d'))
            cluster_managers[f'cl{c}'] = Pve(nodes=nodes, storages=[], cluster_nodes=[]).manager(f'cl{c}')
            made.append(f'cl{c}')
        logins = Logins(answers, latency=3 / SCALE, login_latency=1 / SCALE)
        monkeypatch.setattr(H, '_opener', logins)
        return logins
    yield build
    for cid in made:
        cluster_managers.pop(cid, None)


@pytest.fixture
def looks(monkeypatch):
    """(cluster, domain, start, end) of every look."""
    seen, lock = [], threading.Lock()
    real = H._look

    def timed(t, s):
        a = time.monotonic()
        try:
            return real(t, s)
        finally:
            with lock:
                seen.append((t['cluster_id'], t['name'], a, time.monotonic()))
    monkeypatch.setattr(H, '_look', timed)
    return seen


def _real(took, cpu):
    """A span of this run at real scale: its waits SCALE times as long, its CPU time as it is.
    Judged by wall time alone, a slow runner failed the one-cluster cycle, whose 25 looks
    follow each other, on the parsing and evaluating it does at the speed of the real one."""
    return max(0.0, took - cpu) * SCALE + cpu


def _within(took, cpu, share):
    return _real(took, cpu) < share * H.INTERVAL * SCALE


def _no_overlap(spans):
    spans = sorted(spans)
    return all(b[0] >= a[1] for a, b in zip(spans, spans[1:]))


@pytest.mark.parametrize('clusters', [5, 1], ids=['five-clusters', 'one-cluster'])
def test_one_cycle_of_200_nodes_in_25_domains_stays_well_inside_the_interval(fleet, looks, clusters):
    logins = fleet(clusters)
    t0, c0 = time.monotonic(), time.process_time()
    assert H.run_cycle() is True
    took, cpu = time.monotonic() - t0, time.process_time() - c0
    # the starts spread over half of the interval; the cycle ends shortly after the last one
    assert _within(took, cpu, 0.7), (took, cpu)
    assert H._cycle['domains'] == DOMAINS
    assert len(logins.count) == DOMAINS * PER_DOMAIN and set(logins.count.values()) == {1}
    assert max(logins.most.values()) <= nodejobs.FANOUT
    assert sorted(name for _c, name, _a, _b in looks) == sorted(_name(k) for k in range(DOMAINS))
    for cid in {c for c, *_r in looks}:
        assert _no_overlap([(a, b) for c, _n, a, b in looks if c == cid]), cid
    # staggered: the starts are spread, not all at once
    starts = sorted(a for *_r, a, _b in looks)
    assert starts[-1] - starts[0] >= 0.4 * H.INTERVAL * H.STAGGER
    for k in range(DOMAINS):
        e = H._cache[(f'cl{k // (DOMAINS // clusters)}', _name(k))]
        assert e['checked_at'] and e['state'] in ('critical', 'warning', 'unknown', 'ok')
        assert e['deadline_s'] == H.look_deadline(PER_DOMAIN)


def test_the_next_cycle_starts_after_the_last_one_ended(fleet, looks):
    """Two cycles an interval apart, as the loop runs them: the second one's looks begin
    after the first one's ended, and each node was logged in to once per cycle."""
    logins = fleet(5)
    t0, c0 = time.monotonic(), time.process_time()
    H.run_cycle()
    first_end = max(b for *_r, b in looks)
    assert _within(first_end - t0, time.process_time() - c0, 1.0)
    time.sleep(max(0.0, t0 + H.INTERVAL - time.monotonic()))
    H.run_cycle()
    second = [x for x in looks if x[2] >= t0 + H.INTERVAL]
    assert len(second) == DOMAINS and min(a for *_r, a, _b in second) >= first_end
    assert set(logins.count.values()) == {2}


def test_a_domain_whose_nodes_hang_holds_up_no_other_cluster(fleet, looks, monkeypatch):
    """The nodes of one domain take ten times as long; the clusters around it finish as
    before, and its own cluster still inside the interval."""
    logins = fleet(5)
    slow = {n for n in logins.answers if n.startswith('c0d00')}
    real_call = logins.__call__

    def opener(mgr, node):
        s = real_call(mgr, node)
        if node in slow:
            run = s.run

            def slowed(script, data=None, timeout=None, limit=None):
                time.sleep(30 / SCALE)
                return run(script, data, timeout, limit)
            s.run = slowed
        return s
    monkeypatch.setattr(H, '_opener', opener)
    t0, c0 = time.monotonic(), time.process_time()
    H.run_cycle()
    took, cpu = time.monotonic() - t0, time.process_time() - c0
    assert _within(took, cpu, 1.0), (took, cpu)
    others = [b for c, _n, _a, b in looks if c != 'cl0']
    assert _within(max(others) - t0, cpu, 0.7), (max(others) - t0, cpu)



def test_nodes_with_a_thousand_maps_and_every_later_part_still_fit_the_interval(fleet, looks):
    """Every node answers with all later parts filled: the multipath tables of a thousand
    maps on four paths, lock waits, MTU, kernels, the heartbeat watch - half a megabyte each.
    The waits of a cycle do not grow with the answers (the test above holds them to the
    interval); what grows is the CPU to read them, which runs at real speed here. It stays a
    small share of the interval, and the cycle still looks at every domain once."""
    logins = fleet(5)
    heavy = N.frame(N.bodies(1, mp_extra=1000, waiters=[(N.lock_name('M', 0x2c41 + k), 2_000_000 * k, 3, 5)
                                                        for k in range(10)]), full=False)
    assert len(heavy) > 500_000
    logins.answers = {n: heavy for n in logins.answers}
    c0 = time.process_time()
    assert H.run_cycle() is True
    cpu = time.process_time() - c0
    assert cpu < 0.3 * H.INTERVAL * SCALE, cpu
    assert len(logins.count) == DOMAINS * PER_DOMAIN and set(logins.count.values()) == {1}
    assert sorted(name for _c, name, _a, _b in looks) == sorted(_name(k) for k in range(DOMAINS))
    for k in range(DOMAINS):
        e = H._cache[(f'cl{k // (DOMAINS // 5)}', _name(k))]
        assert e['checked_at'] and e['state'] in ('critical', 'warning', 'unknown', 'ok')
