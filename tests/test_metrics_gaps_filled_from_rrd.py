"""Snapshots PegaProx missed, filled from the RRD of Proxmox VE (background/metrics_gaps.py).

PegaProx stopped, a cluster it could not reach, a node that was offline: the 5-minute history
has no snapshot of them there. When the cluster (or the node) is in a snapshot again, what it
missed of the last 35 minutes is filled from the RRD PVE keeps itself, a point a minute for the
last hour: a row every 5 minutes where PegaProx took none, the cluster into a row it is missing
from, the node into a row of its cluster. Each value is the average of the minutes within 2.5
minutes of the row's time; where the RRD has none the gap stays. A snapshot a poll stored is
never changed, nothing older than 35 minutes is filled, a cluster or node new to PegaProx gets
nothing. The RRD reads are bounded: a node once, 8 at a time; the guests one by one only up to
2000 of them, 4 at a time, all or none, once every 30 minutes per cluster.

The rows go through the real writer into the test's own database (the db fixture and
metrics_history_fixture), and the fill writes there through the store's own write path. The
module's clock is pinned to a whole minute a little before the real time (the readers' windows
read the real clock), the zone to UTC (the stored timestamps are naive local time), and every
test runs in an empty folder.
MK Dec 2026
"""
import json
import os
import time
import types
from datetime import datetime

import gevent
import pytest
from gevent.event import Event

import metrics_history_fixture as mhf
from pegaprox import constants
from pegaprox.background import metrics, metrics_gaps as gaps, metrics_store as ms
from pegaprox.core import dbcrypto

GIB = 1024 ** 3
CID = 'cluster_1'
OTHER = 'cluster_2'
GUESTS = {'100': {'t': 'qemu', 'r': True, 'cpu': 50.0, 'mem': 25.0, 'maxmem': 4 * GIB, 'maxcpu': 2, 'n': 'pve1'},
          '101': {'t': 'qemu', 'r': False, 'cpu': None, 'mem': None, 'maxmem': 2 * GIB, 'maxcpu': 1, 'n': 'pve2'},
          '200': {'t': 'lxc', 'r': True, 'cpu': 10.0, 'mem': 50.0, 'maxmem': GIB, 'maxcpu': 1, 'n': 'pve2'}}


@pytest.fixture(autouse=True)
def utc_zone():
    before = os.environ.get('TZ')
    os.environ['TZ'] = 'UTC'
    time.tzset()
    try:
        yield
    finally:
        if before is None:
            os.environ.pop('TZ', None)
        else:
            os.environ['TZ'] = before
        time.tzset()


@pytest.fixture
def now(db, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv('PEGAPROX_METRICS_GAP_FILL', raising=False)
    t = float(int(time.time()) // 60 * 60 - 600)
    monkeypatch.setattr(gaps, '_clock', lambda: t)
    for kept in (gaps._seen, gaps._waiting, gaps._guests_read):
        kept.clear()
    yield t
    for kept in (gaps._seen, gaps._waiting, gaps._guests_read):
        kept.clear()


# --- the cluster as the collector stores it, and as PVE's RRD has it ---------------------------

def _cluster(nodes=('pve1', 'pve2'), guests=None, cpu=5.0, name='Testi'):
    guests = GUESTS if guests is None else guests
    vms = {vid: dict(g) for vid, g in guests.items()}
    totals = {k: sum(1 for g in vms.values() if g['t'] == t and g['r'] is r)
              for k, t, r in (('vms_running', 'qemu', True), ('vms_stopped', 'qemu', False),
                              ('cts_running', 'lxc', True), ('cts_stopped', 'lxc', False))}
    totals.update({'cpu_used': 0.8, 'cpu_total': 8 * len(nodes), 'mem_used': GIB, 'mem_total': 64 * GIB * len(nodes)})
    return {'name': name, 'nodes': {n: {'cpu': cpu, 'mem_percent': 40.0, 'maxcpu': 8, 'maxmem': 64 * GIB} for n in nodes},
            'totals': totals, 'vms': vms, 'storage': {'local': {'used': 1, 'total': 2, 'pct': 50.0}}}


def _iso(sec):
    return datetime.fromtimestamp(sec).isoformat()


def _write(rows, legacy=False):
    """[(unix seconds, {cluster id: cluster})] through the real writer; the ids."""
    return mhf.History().write([(_iso(at), {'clusters': clusters}) for at, clusters in rows], legacy=legacy)


def node_cpu(t):
    return 0.10 + 0.01 * ((int(t) // 60) % 10)


def node_used(t):
    return 16 * GIB + ((int(t) // 60) % 4) * GIB


def _minutes(now):
    """The minutes of the hour timeframe: 70 of them up to now, the newest two still empty."""
    return [now - 60 * (69 - i) for i in range(70)]


class PVE:
    """The cluster's API as far as the RRD goes: an hour of points per node and guest, the
    paths asked for, and how many of each kind ran at once."""

    def __init__(self, now, nodes=('pve1', 'pve2'), guests=None, hole=None, guest_hole=None, fail=(),
                 delay=0.0, on_call=None, cluster_type='proxmox'):
        self.now, self.cluster_type = now, cluster_type
        self.host, self.api_port = '10.0.0.1', 8006
        self.nodes = set(nodes)
        self.guests = GUESTS if guests is None else guests
        self.hole, self.guest_hole = hole, guest_hole
        self.fail, self.delay, self.on_call = set(fail), delay, on_call
        self.calls = []
        self.running = {'node': 0, 'guest': 0}
        self.most = {'node': 0, 'guest': 0}

    def _points(self, path):
        parts = path.strip('/').split('/')
        empty = lambda t, hole: t >= self.now - 120 or (hole and hole[0] <= t < hole[1])  # noqa: E731
        if len(parts) == 3:
            return [{'time': t} if empty(t, self.hole) else
                    {'time': t, 'cpu': node_cpu(t), 'maxcpu': 8, 'memused': node_used(t), 'memtotal': 64 * GIB,
                     'loadavg': 0.5, 'netin': 100.0}
                    for t in _minutes(self.now)]
        g = self.guests[parts[3]]
        out = []
        for t in _minutes(self.now):
            if empty(t, self.guest_hole):
                out.append({'time': t})
            elif g['r']:
                out.append({'time': t, 'cpu': 0.5, 'mem': GIB, 'maxmem': g['maxmem'], 'maxcpu': g['maxcpu'],
                            'netin': 10.0})
            else:
                out.append({'time': t, 'maxmem': g['maxmem'], 'maxcpu': g['maxcpu'], 'disk': 0})
        return out

    def _api_get(self, url, params=None, timeout=None):
        assert params == {'timeframe': 'hour', 'cf': 'AVERAGE'} and timeout == gaps.READ_TIMEOUT
        path = url.split('/api2/json', 1)[1]
        kind = 'node' if path.count('/') == 3 else 'guest'
        self.calls.append(path)
        self.running[kind] += 1
        self.most[kind] = max(self.most[kind], self.running[kind])
        try:
            gevent.sleep(self.delay)
            if self.on_call:
                self.on_call(path)
            if path in self.fail:
                return types.SimpleNamespace(status_code=500, json=lambda: {'data': None})
            return types.SimpleNamespace(status_code=200, json=lambda: {'data': self._points(path)})
        finally:
            self.running[kind] -= 1

    def node_calls(self):
        return [c for c in self.calls if c.count('/') == 3]

    def guest_calls(self):
        return [c for c in self.calls if c.count('/') != 3]


def _expect_node(at):
    """What a filled node holds at `at`, worked out on its own: the minutes from at - 150 up
    to at + 150, averaged."""
    ts = [t for t in range(int(at) - 150, int(at) + 150) if t % 60 == 0]
    cpu = sum(node_cpu(t) for t in ts) / len(ts)
    used = sum(node_used(t) for t in ts) / len(ts)
    return {'cpu': round(cpu * 100, 1), 'mem_percent': round(used / (64 * GIB) * 100, 1), 'maxcpu': 8,
            'maxmem': 64 * GIB, 'filled': 'rrd'}


def _filled_at(stored, now):
    return sorted(at - now for at, c in stored.items() if (c.get(CID) or {}).get('filled'))


def _stored(now, back=7200):
    """{unix seconds: clusters} of every stored snapshot, read the way the charts read them."""
    rows = metrics.load_metrics_range(now - back, now + 3600, lambda c: c)
    return {datetime.fromisoformat(ts).timestamp(): clusters for ts, clusters in rows}


def _raw(ids=None):
    """The stored rows and parts byte for byte, of the ids given (all without)."""
    conn = dbcrypto.connect(constants.DATABASE_FILE)
    try:
        where = f"WHERE id IN ({','.join(str(i) for i in ids)})" if ids is not None else ''
        rows = [tuple(r) for r in conn.execute(f'SELECT id, timestamp, data, fmt FROM metrics_history {where} '
                                               'ORDER BY id').fetchall()]
        pw = where.replace('id IN', 'snap_id IN')
        parts = [tuple(r) for r in conn.execute(f'SELECT snap_id, cluster_id, part, ord, roster, body FROM metrics_part '
                                                f'{pw} ORDER BY snap_id, cluster_id, part').fetchall()]
        return rows, parts
    finally:
        conn.close()


def _run(now, pve, cd=None, anchor=None):
    job = gaps.Job(CID, pve, now if anchor is None else anchor, _cluster() if cd is None else cd)
    return gaps.fill(job)


def _down(now, until=1500, nodes=('pve1', 'pve2'), guests=None, other=False):
    """Snapshots every 5 minutes for 35 minutes up to `until` seconds before now, then none
    until the one PegaProx takes when it is back (now). other: a second cluster in each."""
    cd = _cluster(nodes, guests)
    rows = []
    for at in range(int(now) - until - 2100, int(now) - until + 1, 300):
        clusters = {CID: cd}
        if other:
            clusters[OTHER] = _cluster(('ox1',), {}, name='Other')
        rows.append((at, clusters))
    rows.append((now, {CID: cd}))
    return _write(rows)


# --- where the slots are (plan) ---------------------------------------------------------------

def _row(i, at, has=True, nodes=('pve1', 'pve2'), fmt=ms.FMT_PARTS):
    return gaps.Row(i, at, fmt, has, set(nodes) if has and fmt == ms.FMT_PARTS else None, has and fmt == ms.FMT_PARTS)


def _slots(rows, now, nodes=('pve1', 'pve2')):
    return [(s[0], s[1], s[2] - now) + tuple(s[3:]) for s in gaps.plan(rows, list(nodes), now, now)]


def test_a_stretch_without_snapshots_gets_one_every_five_minutes_back_from_the_row_after_it():
    now = 1.8e9
    rows = [_row(i, now - 3000 + 300 * i) for i in range(6)]          # the last one 1500 s ago
    assert _slots(rows, now) == [('new', None, -1200), ('new', None, -900), ('new', None, -600), ('new', None, -300)]


@pytest.mark.parametrize('step,missed', [(300, 0), (450, 0), (599, 0), (600, 1), (899, 1), (900, 2)])
def test_a_slow_poll_is_no_gap_and_a_missed_one_is(step, missed):
    now = 1.8e9
    rows = [_row(0, now - 2 * step), _row(1, now - step)]
    got = _slots(rows, now)
    assert [s[0] for s in got] == ['new'] * (missed * 2)
    # 5 minutes apart, back from the row after them, 5 minutes after the row before them at least
    stamps = [-2 * step, -step, 0]
    for s in got:
        before = max(x for x in stamps if x < s[2])
        after = min(x for x in stamps if x > s[2])
        assert s[2] - before >= 300 and (after - s[2]) % 300 == 0


def test_nothing_is_filled_before_35_minutes_ago():
    now = 1.8e9
    rows = [_row(0, now - 3 * 3600)]
    got = _slots(rows, now)
    assert [s[2] for s in got] == [-2100, -1800, -1500, -1200, -900, -600, -300]


def test_a_snapshot_without_the_cluster_gets_it_but_not_one_an_older_pegaprox_wrote():
    now = 1.8e9
    rows = [_row(0, now - 2700), _row(1, now - 2400, has=False),             # older than 35 minutes
            _row(6, now - 2100), _row(7, now - 1800), _row(8, now - 1500),
            _row(2, now - 1200, has=False), _row(3, now - 900, has=False, fmt=ms.FMT_LEGACY),
            _row(4, now - 600, has=False, fmt=ms.FMT_JSON), _row(5, now - 300, has=False)]
    assert _slots(rows, now) == [('cluster', 2, -1200), ('cluster', 5, -300)]


def test_a_snapshot_of_the_cluster_without_a_node_gets_the_node_a_node_new_to_it_gets_nothing():
    now = 1.8e9
    rows = [_row(1, now - 1500), _row(2, now - 1200, nodes=('pve1',)), _row(3, now - 900, nodes=('pve1',)),
            _row(4, now - 600), _row(5, now - 300, nodes=('pve2',))]
    assert _slots(rows, now, ('pve1', 'pve2', 'pve3')) == [
        ('nodes', 2, -1200, ['pve2']), ('nodes', 3, -900, ['pve2']), ('nodes', 5, -300, ['pve1'])]


def test_a_cluster_new_to_pegaprox_has_missed_nothing():
    now = 1.8e9
    rows = [_row(i, now - 3000 + 300 * i, has=False) for i in range(6)]
    assert _slots(rows, now) == []
    # a stretch before it was first seen is no gap of it either
    rows = [_row(1, now - 2000, has=False), _row(2, now - 1200)]
    assert _slots(rows, now) == [('new', None, -900), ('new', None, -600), ('new', None, -300)]


# --- a slot is the average of the minutes around it -------------------------------------------

def test_a_node_slot_is_the_average_of_the_minutes_within_two_and_a_half_minutes():
    at = 1.8e9
    pts = [(at - 151, 0.9, 8.0, 9.0, 10.0),                 # out
           (at - 150, 0.1, 8.0, 2.0, 10.0), (at, 0.2, 8.0, 4.0, 10.0), (at + 149, 0.6, 16.0, 6.0, 20.0),
           (at + 150, 0.9, 8.0, 9.0, 10.0)]                 # out
    entry, cores, used = gaps.node_entry(pts, at)
    assert entry == {'cpu': 30.0, 'mem_percent': 20.0, 'maxcpu': 16, 'maxmem': 20, 'filled': 'rrd'}
    assert cores == pytest.approx(0.3 * 16) and used == pytest.approx(4.0)
    assert gaps.node_entry(pts, at + 1000) is None and gaps.node_entry(None, at) is None


def test_a_guest_runs_in_a_slot_where_a_minute_has_cpu():
    at = 1.8e9
    pts = [(at - 120, None, None, 4.0, 2.0), (at - 60, 0.4, 2.0, 4.0, 2.0), (at, 0.2, 1.0, 4.0, 2.0),
           (at + 60, None, None, 8.0, 4.0)]
    assert gaps.guest_entry(pts, at, 'qemu') == {'t': 'qemu', 'r': True, 'cpu': 30.0, 'mem': 37.5,
                                                  'maxmem': 8, 'maxcpu': 4, 'n': ''}
    stopped = [(at - 60, None, None, 4.0, 2.0), (at, None, None, 4.0, 2.0)]
    assert gaps.guest_entry(stopped, at, 'lxc') == {'t': 'lxc', 'r': False, 'cpu': None, 'mem': None,
                                                     'maxmem': 4, 'maxcpu': 2, 'n': ''}
    assert gaps.guest_entry(pts, at + 1000, 'qemu') is None


def test_the_rrd_points_kept_are_the_ones_with_a_value():
    data = [{'time': 100}, {'time': 160, 'cpu': 0.5, 'maxcpu': 4, 'memused': 1, 'memtotal': 2},
            {'time': 220, 'cpu': 0.5, 'maxcpu': 4, 'memused': 1}, {'time': 280, 'cpu': float('nan'), 'maxcpu': 4,
                                                                    'memused': 1, 'memtotal': 2},
            {'time': 340, 'cpu': True, 'maxcpu': 4, 'memused': 1, 'memtotal': 2}, 'x']
    assert gaps.node_points(data, 0, 1000) == [(160.0, 0.5, 4.0, 1.0, 2.0)]
    assert gaps.node_points(data, 200, 1000) == []
    guest = [{'time': 100}, {'time': 160, 'maxmem': 4}, {'time': 220, 'cpu': 0.1, 'mem': 1, 'maxmem': 4, 'maxcpu': 1}]
    assert gaps.guest_points(guest, 0, 1000) == [(160.0, None, None, 4.0, None), (220.0, 0.1, 1.0, 4.0, 1.0)]


# --- filled into the database -----------------------------------------------------------------

def test_pegaprox_down_the_snapshots_it_missed_come_from_the_rrd(now):
    _down(now)
    # the collector's next snapshot, the cluster gone again: after the check's, not filled
    after = _write([(now + 300, {OTHER: _cluster(('ox1',), {}, name='Other')})])
    pve = PVE(now + 600)
    assert _run(now, pve) == {'new': 4, 'cluster': 0, 'nodes': 0}
    assert sorted(pve.node_calls()) == ['/nodes/pve1/rrddata', '/nodes/pve2/rrddata']
    assert sorted(pve.guest_calls()) == ['/nodes/pve1/qemu/100/rrddata', '/nodes/pve2/lxc/200/rrddata',
                                         '/nodes/pve2/qemu/101/rrddata']
    stored = _stored(now)
    assert _filled_at(stored, now) == [-1200, -900, -600, -300]
    for at in (now - 1200, now - 900, now - 600, now - 300):
        cd = stored[at][CID]
        want = _expect_node(at)
        assert cd['nodes'] == {'pve1': want, 'pve2': want}
        assert cd['name'] == 'Testi' and cd['filled'] == 'rrd' and 'storage' not in cd
        t = cd['totals']
        assert (t['vms_running'], t['vms_stopped'], t['cts_running'], t['cts_stopped']) == (1, 1, 1, 0)
        assert t['cpu_total'] == 16 and t['mem_total'] == 128 * GIB
        assert t['cpu_used'] == pytest.approx(2 * 8 * want['cpu'] / 100, abs=0.01)
        assert cd['vms'] == {
            '100': {'t': 'qemu', 'r': True, 'cpu': 50.0, 'mem': 25.0, 'maxmem': 4 * GIB, 'maxcpu': 2, 'n': ''},
            '101': {'t': 'qemu', 'r': False, 'cpu': None, 'mem': None, 'maxmem': 2 * GIB, 'maxcpu': 1, 'n': ''},
            '200': {'t': 'lxc', 'r': True, 'cpu': 50.0, 'mem': 100.0, 'maxmem': GIB, 'maxcpu': 1, 'n': ''}}
    assert list(stored[now + 300]) == [OTHER] and after


def test_a_snapshot_a_poll_stored_is_never_changed_and_a_second_check_writes_nothing(now):
    ids = _down(now)
    before = _raw(ids)
    _run(now, PVE(now))
    assert _raw(ids) == before
    pve = PVE(now)
    assert _run(now, pve) == {'new': 0, 'cluster': 0, 'nodes': 0}
    assert pve.calls == []
    assert len(_raw()[0]) == len(ids) + 4


def test_a_slot_without_any_rrd_point_stays_a_gap(now):
    _down(now)
    # PVE has nothing from 12 to 8 minutes ago (the nodes were down too)
    _run(now, PVE(now, hole=(now - 720, now - 420)))
    assert _filled_at(_stored(now), now) == [-1200, -900, -300]


def test_guests_without_a_point_in_a_slot_are_not_known_there_not_stopped(now):
    _down(now)
    _run(now, PVE(now, guest_hole=(now - 720, now - 420)))
    cd = _stored(now)[now - 600][CID]
    assert cd['vms'] == {} and 'vms_running' not in cd['totals'] and 'cts_stopped' not in cd['totals']
    assert set(_stored(now)[now - 300][CID]['vms']) == {'100', '101', '200'}


def test_a_slot_only_some_guests_have_a_point_in_keeps_them_and_leaves_the_counts_out(now):
    """Every guest's RRD answered, one without a point in the slot (it was made later, or
    its host was down): the guests with a point are there, the four counts are not. They
    would count one running and one stopped VM as if that were all of them."""
    pve = PVE(now)
    job = gaps.Job(CID, pve, now, _cluster())
    lo, hi = now - 3600, now
    nodes = {n: gaps.node_points(pve._points(f'/nodes/{n}/rrddata'), lo, hi) for n in job.nodes}
    guests = {vid: gaps.guest_points(pve._points(f'/nodes/{g["n"]}/{g["t"]}/{vid}/rrddata'), lo, hi)
              for vid, g in GUESTS.items()}
    whole = gaps.cluster_at(job, now - 600, nodes, guests)
    assert (whole['totals']['vms_running'], whole['totals']['vms_stopped'], whole['totals']['cts_running']) == (1, 1, 1)
    guests['200'] = []
    part = gaps.cluster_at(job, now - 600, nodes, guests)
    assert set(part['vms']) == {'100', '101'} and part['vms']['100'] == whole['vms']['100']
    for key in ('vms_running', 'vms_stopped', 'cts_running', 'cts_stopped'):
        assert key not in part['totals'], key
    assert part['totals']['cpu_total'] == whole['totals']['cpu_total']


def test_nothing_older_than_35_minutes_is_filled(now):
    _down(now, until=2 * 3600)                                # down for two hours
    _run(now, PVE(now))
    assert _filled_at(_stored(now, back=4 * 3600), now) == [-2100, -1800, -1500, -1200, -900, -600, -300]


def test_the_cluster_goes_into_the_snapshots_it_was_missing_from(now):
    # the other cluster kept being polled, 17 s past the minute; this one was not reachable
    rows = [(now - 1800 + 17, {CID: _cluster(), OTHER: _cluster(('ox1',), {}, name='Other')})]
    rows += [(now - 1500 + 17 + 300 * i, {OTHER: _cluster(('ox1',), {}, name='Other')}) for i in range(5)]
    rows.append((now, {CID: _cluster(), OTHER: _cluster(('ox1',), {}, name='Other')}))
    ids = _write(rows)
    other_before = [p for p in _raw(ids)[1] if p[1] == OTHER]
    assert _run(now, PVE(now)) == {'new': 0, 'cluster': 5, 'nodes': 0}
    stored = _stored(now)
    assert len(stored) == 7
    for i in range(5):
        at = now - 1500 + 17 + 300 * i
        cd = stored[at][CID]
        assert cd['filled'] == 'rrd' and cd['nodes']['pve1'] == _expect_node(at)
        assert list(stored[at]) == [OTHER, CID]
    assert [p for p in _raw(ids)[1] if p[1] == OTHER] == other_before
    ords = _raw(ids[1:2])[1]
    assert {(p[1], p[3]) for p in ords} == {(OTHER, 0), (CID, 1)}


def test_an_offline_node_goes_into_the_snapshots_of_its_cluster_and_nothing_else_there(now):
    rows = [(now - 1800, {CID: _cluster()})]
    rows += [(now - 1500 + 300 * i, {CID: _cluster(('pve1',), {'100': GUESTS['100']})}) for i in range(5)]
    rows.append((now, {CID: _cluster()}))
    ids = _write(rows)
    before = _raw(ids)
    pve = PVE(now)
    assert _run(now, pve) == {'new': 0, 'cluster': 0, 'nodes': 5}
    # only the node that was missing is read, no guest
    assert pve.calls == ['/nodes/pve2/rrddata']
    after = _raw(ids)
    assert after[0] == before[0]
    changed = [(a, b) for a, b in zip(before[1], after[1]) if a != b]
    assert len(changed) == 5 and all(a[2] == ms.P_NODES and a[:5] == b[:5] for a, b in changed)
    stored = _stored(now)
    for i in range(5):
        at = now - 1500 + 300 * i
        nodes = stored[at][CID]['nodes']
        assert list(nodes) == ['pve1', 'pve2'] and nodes['pve2'] == _expect_node(at)
        assert nodes['pve1'] == {'cpu': 5.0, 'mem_percent': 40.0, 'maxcpu': 8, 'maxmem': 64 * GIB}
        assert 'filled' not in stored[at][CID]


def test_a_node_a_running_guest_is_recorded_on_stays_out_of_that_snapshot(now):
    on_pve2 = {'200': GUESTS['200']}
    rows = [(now - 1800, {CID: _cluster()}),
            (now - 1500, {CID: _cluster(('pve1',), on_pve2)}),          # the guest ran on pve2 meanwhile
            (now - 1200, {CID: _cluster(('pve1',), {'101': GUESTS['101']})}),
            (now - 900, {CID: _cluster()}), (now - 600, {CID: _cluster()}), (now - 300, {CID: _cluster()}),
            (now, {CID: _cluster()})]
    _write(rows)
    assert _run(now, PVE(now)) == {'new': 0, 'cluster': 0, 'nodes': 1}
    stored = _stored(now)
    assert list(stored[now - 1500][CID]['nodes']) == ['pve1']
    assert list(stored[now - 1200][CID]['nodes']) == ['pve1', 'pve2']


def test_a_row_an_older_pegaprox_wrote_is_left_as_it_is(now):
    ids = _write([(now - 1800, {CID: _cluster()})])
    legacy = _write([(now - 1500 + 300 * i, {OTHER: _cluster(('ox1',), {})}) for i in range(5)], legacy=True)
    ids += _write([(now, {CID: _cluster()})])
    before = _raw(ids + legacy)
    assert _run(now, PVE(now)) == {'new': 0, 'cluster': 0, 'nodes': 0}
    assert _raw() == before


def test_the_write_takes_a_snapshot_stored_meanwhile_as_it_is(now):
    _down(now)
    inserted = []

    def collector(path):
        # a snapshot of the cluster stored while the RRD is read (a forced one)
        if not inserted:
            inserted.extend(_write([(now - 700, {CID: _cluster(cpu=77.0)})]))
    _run(now, PVE(now, on_call=collector))
    stored = _stored(now)
    assert stored[now - 700][CID]['nodes']['pve1']['cpu'] == 77.0
    assert _filled_at(stored, now) == [-1000, -300]


def test_a_check_for_a_node_puts_no_part_of_the_cluster_into_a_row_it_is_missing_from(now):
    rows = [(now - 1800, {CID: _cluster()})]
    rows += [(now - 1500 + 300 * i, {CID: _cluster(('pve1',))}) for i in range(5)]
    rows.append((now, {CID: _cluster()}))
    _write(rows)
    stored_meanwhile = []

    def other(path):
        if not stored_meanwhile:
            stored_meanwhile.extend(_write([(now - 1650, {OTHER: _cluster(('ox1',), {}, name='Other')})]))
    _run(now, PVE(now, on_call=other))
    assert list(_stored(now)[now - 1650]) == [OTHER]


def test_an_existing_database_an_older_pegaprox_left_is_migrated_and_filled(now, db):
    conn = db.conn
    conn.execute('DROP TABLE metrics_part')
    conn.execute('DROP TABLE metrics_roster')
    conn.execute('DROP INDEX IF EXISTS idx_metrics_roster_digest')
    conn.execute('ALTER TABLE metrics_history DROP COLUMN fmt')
    conn.commit()
    # what it stored: one JSON of the fleet per row, the newest an hour before it stopped
    for at in range(int(now) - 6 * 3600, int(now) - 3600 + 1, 300):
        conn.execute('INSERT INTO metrics_history (timestamp, data) VALUES (?, ?)',
                     (_iso(at), json.dumps({'clusters': {CID: _cluster(), OTHER: _cluster(('ox1',), {})}})))
    conn.commit()
    db._init_db()
    assert 'fmt' in {r[1] for r in conn.execute('PRAGMA table_info(metrics_history)').fetchall()}
    old = _raw()
    _write([(now, {CID: _cluster()})])
    assert _run(now, PVE(now)) == {'new': 7, 'cluster': 0, 'nodes': 0}
    rows, parts = _raw()
    assert [r[:3] for r in rows[:len(old[0])]] == [r[:3] for r in old[0]]
    assert {r[3] for r in rows[:len(old[0])]} == {ms.FMT_LEGACY}
    filled = [r for r in rows[len(old[0]) + 1:]]
    assert len(filled) == 7 and {r[3] for r in filled} == {ms.FMT_PARTS}
    assert sorted(datetime.fromisoformat(r[1]).timestamp() - now for r in filled) == [
        -2100, -1800, -1500, -1200, -900, -600, -300]


# --- how much is read ---------------------------------------------------------------------------

def _fleet(nodes, guests):
    names = [f'pve{i}' for i in range(nodes)]
    vms = {str(1000 + i): {'t': 'lxc' if i % 4 == 0 else 'qemu', 'r': i % 3 != 0,
                           'cpu': 5.0 if i % 3 else None, 'mem': 20.0 if i % 3 else None,
                           'maxmem': 2 * GIB, 'maxcpu': 2, 'n': names[i % nodes]} for i in range(guests)}
    return names, vms


@pytest.mark.parametrize('guests', [10000, gaps.GUEST_MAX + 1])
def test_at_scale_each_node_is_read_once_eight_at_a_time_and_no_guest_past_the_cap(now, guests):
    names, vms = _fleet(200, guests)
    cd = _cluster(names, vms)
    _write([(now - 1500, {CID: cd}), (now, {CID: cd})])
    pve = PVE(now, nodes=names, guests=vms, delay=0.002)
    assert _run(now, pve, cd) == {'new': 4, 'cluster': 0, 'nodes': 0}
    assert sorted(pve.node_calls()) == sorted(f'/nodes/{n}/rrddata' for n in names)
    assert pve.guest_calls() == [] and pve.most['node'] == gaps.NODE_PARALLEL
    cd = _stored(now)[now - 300][CID]
    assert len(cd['nodes']) == 200 and cd['vms'] == {} and 'vms_running' not in cd['totals']


def test_up_to_the_cap_every_guest_is_read_once_four_at_a_time(now):
    names, vms = _fleet(20, gaps.GUEST_MAX)
    cd = _cluster(names, vms)
    _write([(now - 900, {CID: cd}), (now, {CID: cd})])
    pve = PVE(now, nodes=names, guests=vms, delay=0.001)
    assert _run(now, pve, cd) == {'new': 2, 'cluster': 0, 'nodes': 0}
    calls = pve.guest_calls()
    assert len(calls) == len(set(calls)) == gaps.GUEST_MAX
    assert pve.most['guest'] == gaps.GUEST_PARALLEL
    filled = _stored(now)[now - 300][CID]
    assert len(filled['vms']) == gaps.GUEST_MAX
    assert filled['totals']['vms_running'] + filled['totals']['cts_running'] == sum(1 for v in vms.values() if v['r'])


def test_one_guest_that_does_not_answer_leaves_every_guest_out(now):
    _down(now)
    _run(now, PVE(now, fail={'/nodes/pve2/lxc/200/rrddata'}))
    cd = _stored(now)[now - 300][CID]
    assert cd['vms'] == {} and 'vms_running' not in cd['totals'] and set(cd['nodes']) == {'pve1', 'pve2'}


def test_the_guests_of_a_cluster_are_read_at_most_every_30_minutes(now, monkeypatch):
    job = gaps.Job(CID, PVE(now), now, _cluster())
    assert gaps._read_guests(job, now, now - 3600, now) is not None and len(job.mgr.calls) == 3
    assert gaps._read_guests(job, now + gaps.GUEST_EVERY - 1, now - 3600, now) is None and len(job.mgr.calls) == 3
    assert gaps._read_guests(job, now + gaps.GUEST_EVERY, now - 3600, now) is not None and len(job.mgr.calls) == 6
    # a failed read counts as a read
    job.mgr.fail = {'/nodes/pve1/qemu/100/rrddata'}
    assert gaps._read_guests(gaps.Job(OTHER, job.mgr, now, _cluster()), now, now - 3600, now) is None
    assert gaps._read_guests(gaps.Job(OTHER, job.mgr, now, _cluster()), now + 60, now - 3600, now) is None
    assert len(job.mgr.calls) == 9


def test_no_guest_is_read_where_the_poll_did_not_read_the_guest_list_or_one_has_no_node(now):
    _down(now)
    unread = _cluster()
    for k in ('vms_running', 'vms_stopped', 'cts_running', 'cts_stopped'):
        unread['totals'].pop(k)
    unread['vms'] = {}
    pve = PVE(now)
    _run(now, pve, unread)
    assert pve.guest_calls() == [] and len(pve.node_calls()) == 2
    no_node = _cluster(guests=dict(GUESTS, **{'102': dict(GUESTS['101'], n='')}))
    job = gaps.Job(CID, PVE(now), now, no_node)
    assert gaps._read_guests(job, now, now - 3600, now) is None and job.mgr.calls == []


# --- when a check starts --------------------------------------------------------------------

@pytest.fixture
def started(now, monkeypatch):
    jobs = []
    monkeypatch.setattr(gaps, '_start', lambda job: jobs.append((job.cid, job.anchor, tuple(job.nodes))) or job.cid)
    return jobs


def _snapshot(at, **clusters):
    return {'timestamp': _iso(at), 'clusters': clusters}


def test_a_check_starts_for_a_cluster_or_a_node_that_is_back(now, started):
    managers = {CID: PVE(now), OTHER: PVE(now), 'xcp': PVE(now, cluster_type='xcpng')}
    a, b = _cluster(), _cluster(('ox1',), {})
    gaps.after_snapshot(_snapshot(now - 600, **{CID: a, OTHER: b, 'xcp': b, 'gone': b}), managers)
    assert started == [(CID, now - 600, ('pve1', 'pve2')), (OTHER, now - 600, ('ox1',))]
    started.clear()
    gaps.after_snapshot(_snapshot(now - 300, **{CID: _cluster(('pve1',)), OTHER: b}), managers)
    assert started == []
    gaps.after_snapshot(_snapshot(now, **{CID: a}), managers)
    assert started == [(CID, now, ('pve1', 'pve2'))]
    started.clear()
    gaps.after_snapshot(_snapshot(now + 300, **{CID: a, OTHER: b}), managers)
    assert started == [(OTHER, now + 300, ('ox1',))]


def test_switched_off_no_check_starts(now, started, monkeypatch):
    monkeypatch.setenv('PEGAPROX_METRICS_GAP_FILL', 'off')
    gaps.after_snapshot(_snapshot(now, **{CID: _cluster()}), {CID: PVE(now)})
    assert started == []
    monkeypatch.setenv('PEGAPROX_METRICS_GAP_FILL', '1')
    gaps.after_snapshot(_snapshot(now + 300, **{CID: _cluster()}), {CID: PVE(now)})
    assert started == []          # the cluster was seen: it is not back
    gaps._seen.clear()
    gaps.after_snapshot(_snapshot(now + 600, **{CID: _cluster()}), {CID: PVE(now)})
    assert len(started) == 1


def test_one_check_per_cluster_at_a_time_and_the_newest_asked_for_after_it(now, monkeypatch):
    ran, gate = [], Event()

    def fill(job):
        ran.append(job.anchor)
        gate.wait(5)
    monkeypatch.setattr(gaps, 'fill', fill)
    mgr = PVE(now)
    first = gaps._start(gaps.Job(CID, mgr, now, _cluster()))
    gevent.sleep(0.01)
    assert gaps._start(gaps.Job(CID, mgr, now + 300, _cluster())) is None
    assert gaps._start(gaps.Job(CID, mgr, now + 600, _cluster())) is None
    other = gaps._start(gaps.Job(OTHER, mgr, now, _cluster()))
    gevent.sleep(0.01)
    assert ran == [now]           # one fill at a time in the process, the other cluster waits
    gate.set()
    first.join(5)
    other.join(5)
    assert sorted(ran) == [now, now, now + 600] and gaps._waiting == {}


def test_a_check_whose_thread_does_not_start_leaves_its_place_free_and_is_asked_again(now, monkeypatch, caplog):
    """The thread of a check could not be started once: the cluster's place is not kept for
    a worker that is not there, and the next snapshot starts the check."""
    import threading
    real, fail, ran = threading.Thread, [True], []

    class Thread:
        def __init__(self, *a, **kw):
            self._t = real(*a, **kw)

        def start(self):
            if fail and fail.pop():
                raise RuntimeError("can't start new thread")
            self._t.start()

        def join(self, timeout=None):
            self._t.join(timeout)
    monkeypatch.setattr(gaps, 'threading', types.SimpleNamespace(Thread=Thread, Lock=threading.Lock))
    monkeypatch.setattr(gaps, 'fill', lambda job: ran.append(job.anchor))
    managers = {CID: PVE(now)}
    assert gaps.after_snapshot(_snapshot(now - 300, **{CID: _cluster()}), managers) == []
    assert gaps._waiting == {} and CID not in gaps._seen
    assert 'did not start' in caplog.text
    first, = gaps.after_snapshot(_snapshot(now, **{CID: _cluster()}), managers)
    first.join(5)
    assert ran == [now] and gaps._waiting == {}


def test_the_collector_hands_each_saved_snapshot_to_the_check():
    import inspect
    src = inspect.getsource(metrics)
    loop = src[src.index('def metrics_collector_loop'):src.index('def start_metrics_collector')]
    assert loop.index('save_metrics_snapshot(snapshot)') < loop.index('metrics_gaps.after_snapshot(snapshot)')


def test_a_snapshot_that_was_not_stored_is_not_the_one_a_cluster_came_back_in(now, started, monkeypatch):
    """The first poll after an outage could not be written: the cluster still counts as
    missing, and the next snapshot that is stored starts the check, while the hour of the
    RRD still holds what was missed. The loop of the collector as the module has it: the
    test session replaces it with nothing (conftest)."""
    import inspect
    src = inspect.getsource(metrics)
    here = {}
    exec(compile(src[src.index('def metrics_collector_loop'):src.index('def start_metrics_collector')],
                 metrics.__file__, 'exec'), metrics.__dict__, here)
    loop = here['metrics_collector_loop']
    snaps, store_fails = [], []
    managers = {CID: PVE(now)}
    real_after = gaps.after_snapshot
    monkeypatch.setattr(gaps, 'after_snapshot', lambda snap: real_after(snap, managers))
    monkeypatch.setattr(metrics, 'collect_metrics_snapshot', lambda: snaps.pop(0))

    def save(snapshot, timestamp, cutoff):
        metrics._metrics_collector_running = False      # one round of the loop
        if store_fails.pop(0):
            raise RuntimeError('database is locked')
    monkeypatch.setattr(metrics.metrics_store, 'save', save)

    def poll(snapshot, fails):
        snaps.append(snapshot)
        store_fails.append(fails)
        monkeypatch.setattr(metrics, '_metrics_collector_running', True, raising=False)
        loop()

    poll(_snapshot(now - 900), fails=False)                       # the cluster is away
    poll(_snapshot(now - 600, **{CID: _cluster()}), fails=True)   # back, and not stored
    assert started == []
    poll(_snapshot(now - 300, **{CID: _cluster()}), fails=False)
    assert started == [(CID, now - 300, ('pve1', 'pve2'))]


# --- the readers ------------------------------------------------------------------------------

@pytest.fixture
def filled(now, api, seed):
    """PegaProx was down for 25 minutes: four snapshots filled from the RRD, guests included."""
    _down(now)
    _run(now, PVE(now))
    m = api.make_fake_manager(cluster_id=CID)
    m.is_connected = False
    m.config.name = 'Testi'
    api.set_manager(CID, m)
    return types.SimpleNamespace(now=now, c=api.as_user(seed.user('root', role='admin')),
                                 at=[int(now) - 1200, int(now) - 900, int(now) - 600, int(now) - 300])


def _range(f, back=1800):
    return f'from={int(f.now) - back}&to={int(f.now)}'


def test_the_node_chart_lists_the_filled_points(filled):
    d = filled.c.get(f'/api/clusters/{CID}/nodes/pve1/metrics-history?{_range(filled)}').get_json()
    assert d['filled'] == filled.at
    for at in filled.at:
        i = d['timestamps'].index(at)
        assert d['metrics']['cpu'][i] == _expect_node(at)['cpu']
        assert d['metrics']['memory'][i] == _expect_node(at)['mem_percent']
    # three taken (30 and 25 minutes ago, now), four filled
    assert len(d['timestamps']) == 7


def test_the_guest_chart_lists_the_filled_points(filled):
    d = filled.c.get(f'/api/clusters/{CID}/vms/100/metrics-history?{_range(filled)}').get_json()
    assert d['filled'] == filled.at
    assert [d['metrics']['cpu'][d['timestamps'].index(at)] for at in filled.at] == [50.0] * 4
    # a window without one answers as before: no such key
    d = filled.c.get(f'/api/clusters/{CID}/vms/100/metrics-history?from={int(filled.now) - 3600}'
                     f'&to={int(filled.now) - 1300}').get_json()
    assert 'filled' not in d and d['timestamps']


@pytest.mark.parametrize('query', ['period=hour', 'from={f}&to={t}'])
def test_the_report_summary_counts_the_filled_snapshots(filled, query):
    q = query.format(f=int(filled.now) - 3000, t=int(filled.now) + 1)
    d = filled.c.get(f'/api/clusters/{CID}/reports/summary?{q}').get_json()
    assert d['filled'] == 4 and d['data_points'] >= 5
    assert len(d['cpu']['samples']) == len(d['timestamps'])


def test_a_report_without_filled_snapshots_has_no_count(now, api, seed):
    _down(now)
    m = api.make_fake_manager(cluster_id=CID)
    m.is_connected = False
    m.config.name = 'Testi'
    api.set_manager(CID, m)
    d = api.as_user(seed.user('root', role='admin')).get(f'/api/clusters/{CID}/reports/summary?period=hour')
    assert 'filled' not in d.get_json()


def test_insights_history_marks_the_filled_samples_and_buckets(filled):
    d = filled.c.get(f'/api/clusters/{CID}/insights/history?days=1').get_json()
    marked = [s['ts'] for s in d['samples'] if s.get('filled')]
    assert marked == filled.at
    for s in d['samples']:
        assert all(n.get('filled') is (True if s.get('filled') else None) for n in s['nodes'].values())
    d = filled.c.get(f'/api/clusters/{CID}/insights/history?days=1&step=600').get_json()
    buckets = {s['ts']: s for s in d['samples']}
    for at in filled.at:
        b = buckets[at - at % 600]
        assert b['filled'] is True and b['nodes']['pve1']['filled'] is True
    assert not any(s.get('filled') for t, s in buckets.items() if t + 600 <= filled.at[0])


def _as_json(window):
    return [(ts, json.loads(json.dumps(cd))) for ts, cd in window.dicts()]


def test_costs_right_sizing_and_power_read_the_filled_snapshots_as_the_dicts_do(filled):
    from pegaprox.api import costs, insights, power
    from pegaprox.api.helpers import load_metrics_window
    rates = {'node_idle_w': 80.0, 'node_max_w': 300.0, 'mem_w_per_gb': 0.3, 'pue': 1.5, 'kwh_price': 0.3,
             'kg_co2_per_kwh': 0.4, 'currency': 'EUR'}
    live = [{'vmid': 100, 'name': 'web', 'node': 'pve1'}, {'vmid': 101, 'name': 'db', 'node': 'pve2'},
            {'vmid': 200, 'name': 'ct', 'node': 'pve2'}]
    window = load_metrics_window(1, CID)
    assert ms.guest_columns(window) is not None
    as_json = _as_json(load_metrics_window(1, CID))
    assert costs._cost_stats(window) == costs._cost_stats(as_json)
    assert insights._sizing_stats(load_metrics_window(1, CID)) == insights._sizing_stats(as_json)
    # a filled guest has no host: power places it where it runs now and says so
    assert ms.guest_columns(load_metrics_window(1, CID), hosts=True) is None
    got = power._compute_power(load_metrics_window(1, CID), live, rates, {}, 300)
    assert got == power._compute_power(as_json, live, rates, {}, 300)
    assert next(r for r in got['rows'] if r['vmid'] == '100')['node_estimated'] is True
    # the hosts drew power while PegaProx was down: 9 snapshots taken and 4 filled, 5 minutes each
    assert got['covered_h'] == pytest.approx(13 * 300 / 3600)
    assert costs._cost_stats(window)['100']['total'] == 13


def test_a_filled_snapshot_does_not_push_the_newest_out_of_a_thinned_window(now):
    # a day of snapshots, then none for 30 minutes: the five filled afterwards have the highest
    # ids. A 3-day window keeps every third row, a range of 287 rows every second, and both
    # keep the newest row by its time.
    cd = _cluster(guests={})
    _write([(at, {CID: cd}) for at in range(int(now) - 86000, int(now) - 1800 + 1, 300)] + [(now, {CID: cd})])
    assert _run(now, PVE(now, guests={}), cd)['new'] == 5
    newest = _iso(now)
    rows = metrics.load_metrics_history(days=3, totals_only=True)['snapshots']
    assert rows[-1]['timestamp'] == newest
    assert [bool(r['clusters'][CID].get('filled')) for r in rows].count(True) >= 1
    got = metrics.load_metrics_range(now - 86000, now + 1, lambda c: c.get(CID, {}).get('totals'))
    assert len(got) <= 200 and got[-1][0] == newest
