"""Counters to rates and the ring buffers of the RRD charts of an Incus cluster
(core/incus_metrics.py): a rate needs two samples and a counter that did not go back, a
slot is the mean of what went into it and a gap stays a gap, the rings are array('f') of
a fixed size and their number is capped. get_vm_rrd and get_node_rrddata answer the shape
of the PVE manager, the week and longer from the stored 5-minute snapshots.

MK Dec 2026 (#542)
"""
import math
from datetime import datetime

import pytest

from pegaprox.core import incus_metrics as im


def _sample(cpu_s=0.0, rx=0.0, rd=0.0):
    s = im.Sample('container')
    s.v[im.CPU_S], s.v[im.RX], s.v[im.RD] = cpu_s, rx, rd
    s.v[im.TX] = s.v[im.WR] = 0.0
    return s


def test_a_rate_needs_two_samples_and_a_counter_going_up():
    r = im.Rates()
    key = ('default', 'web1')
    r.update({key: _sample(10, 1000)}, now=100.0)
    assert r.get(key, 60, 100.0) == {}
    r.update({key: _sample(25, 4000)}, now=115.0)
    got = r.get(key, 60, 115.0)
    assert got[im.CPU_S] == pytest.approx(1.0) and got[im.RX] == pytest.approx(200.0)
    # Incus caches the text for 8 s: the same one again within a second keeps the rate
    r.update({key: _sample(25, 4000)}, now=115.5)
    assert r.get(key, 60, 115.5)[im.CPU_S] == pytest.approx(1.0)
    # the instance restarted: no rate for that sample, the next one has one again
    r.update({key: _sample(1, 100)}, now=130.0)
    assert r.get(key, 60, 130.0)[im.CPU_S] is None
    r.update({key: _sample(4, 400)}, now=145.0)
    assert r.get(key, 60, 145.0)[im.CPU_S] == pytest.approx(0.2)
    # old rates are not handed out, old keys forgotten
    assert r.get(key, 10, 200.0) == {}
    r.update({}, now=145.0 + im.Rates.FORGET + 1)
    assert key not in r.rates and key not in r._prev


def test_a_slot_is_the_mean_and_a_gap_stays_a_gap():
    ring = im.Ring(60, 5, 2)
    t0 = 6000.0
    ring.add(t0, (1.0, 10.0))
    ring.add(t0 + 20, (3.0, None))
    ring.add(t0 + 40, (5.0, 30.0))
    ring.add(t0 + 120, (7.0, 70.0))           # the slot at t0 + 60 gets nothing
    ts, cols = ring.read(t0 + 130)
    assert ts == [6000, 6120]
    assert cols[0] == [pytest.approx(3.0), pytest.approx(7.0)]
    # MK Dec 2026 - the mean of the values the series got (10 and 30), the feed without one
    # does not count for it
    assert cols[1][1] == pytest.approx(70.0) and cols[1][0] == pytest.approx(20.0)
    # five slots on, the old ones are gone, a slot that came round again starts afresh
    ring.add(t0 + 300, (9.0, 90.0))
    ts, cols = ring.read(t0 + 300)
    assert ts == [6120, 6300] and cols[0][1] == pytest.approx(9.0)
    ts, cols = ring.read(t0 + 1000)
    assert ts == [] and cols == [[], []]


def test_the_rings_are_small_and_their_number_capped():
    ring = im.Ring(*im.HOUR, im.GUEST_SERIES)
    size = (ring.vals.itemsize * len(ring.vals) + ring.epoch.itemsize * len(ring.epoch)
            + ring.count.itemsize * len(ring.count) + ring.seen.itemsize * len(ring.seen))
    assert ring.vals.typecode == 'f' and size < 3000
    h = im.History(im.GUEST_SERIES, limit=3)
    for k in 'abcd':
        h.add(k, 100.0, (0.1,) * im.GUEST_SERIES)
    assert len(h) == 3 and 'd' not in h
    h.keep({'a'})
    assert len(h) == 1 and 'a' in h
    # a guest and a member, the hour and the day: about 5 KB each at most
    day = im.Ring(*im.DAY, im.GUEST_SERIES)
    total = size + day.vals.itemsize * len(day.vals) + 6 * len(day.epoch)
    assert total < 6000


def test_values_that_are_no_number_are_left_out():
    ring = im.Ring(60, 4, 1)
    ring.add(120.0, (math.nan,))
    ring.add(130.0, (2.0,))
    ts, cols = ring.read(130.0)
    assert cols == [[2.0]]


class _Mgr(im.IncusMetricsMixin):
    """The metrics mixin with what it reads of IncusManager."""

    def __init__(self, members=('incus1',)):
        self.id = 'inc0ring'
        self._guest_history = im.History(im.GUEST_SERIES)
        self._node_history = im.History(im.NODE_SERIES)
        self._last_feed = 0.0
        self._cache = {'members': [{'name': m, 'api': m} for m in members]}
        self._vm_resources_cache = (0, [{'vmid': 100, 'node': 'incus1'}])
        self.t = 1_800_000_000.0
        self._mono = self._wall = lambda: self.t

    def resolve_guest(self, vmid, vm_type=None):
        if vmid != 100:
            return None, ('VM not found', 404)
        if vm_type not in (None, 'lxc'):
            return None, ('VM 100 is no qemu guest', 400)
        return {'vmid': 100, 'uuid': 'u', 'project': 'default', 'name': 'web1', 'itype': 'container'}, None


def test_the_guest_and_node_charts_from_the_rings(db):
    m = _Mgr()
    status = {'incus1': {'cpu_percent': 25.0, 'mem_used': 2 << 30, 'mem_total': 8 << 30, 'swap_used': 0,
                         'swap_total': 0, 'loadavg': [0.5, 0.4, 0.3], 'netin': 2048.0, 'netout': 1024.0}}
    for i in range(5):
        m._feed_history({100: (0.5, 512 << 20, 1 << 30, 1000.0, 2000.0, 10.0, 20.0)}, status)
        m.t += 60
    got = m.get_vm_rrd('incus1', 100, 'lxc', 'hour')
    assert got['success']
    data = got['data']
    assert set(data) == {'timeframe', 'vmid', 'node', 'type', 'metrics', 'timestamps'}
    assert len(data['timestamps']) == 5 and data['node'] == 'incus1' and data['type'] == 'lxc'
    mt = data['metrics']
    assert set(mt) == {'cpu', 'memory', 'disk_read', 'disk_write', 'net_in', 'net_out'}
    assert mt['cpu'][0] == 50.0 and mt['memory'][0] == 50.0 and mt['net_in'][0] == 1000.0
    assert all(len(v) == 5 for v in mt.values())

    node = m.get_node_rrddata('incus1', 'hour')
    assert set(node) == {'timeframe', 'node', 'metrics', 'timestamps'}
    assert set(node['metrics']) == {'cpu', 'memory', 'swap', 'iowait', 'loadavg', 'net_in', 'net_out', 'rootfs'}
    assert node['metrics']['cpu'][0] == 25.0 and node['metrics']['memory'][0] == 25.0
    assert node['metrics']['net_in'][0] == 2.0, 'KB/s as the PVE node charts'
    assert node['metrics']['swap'][0] == 0 and node['metrics']['iowait'][0] is None
    assert all(len(v) == len(node['timestamps']) for v in node['metrics'].values())

    # a feed within FEED_EVERY is not taken
    m._feed_history({100: (1.0, 0, 1, 0, 0, 0, 0)}, {})
    m._feed_history({100: (1.0, 0, 1, 0, 0, 0, 0)}, {})
    assert m.get_vm_rrd('incus1', 100, 'lxc', 'hour')['data']['metrics']['cpu'][-1] == 100.0

    assert m.get_vm_rrd('incus1', 100, 'qemu', 'hour')['http_status'] == 400
    assert m.get_vm_rrd('incus1', 101, 'lxc', 'hour')['http_status'] == 404
    assert m.get_vm_rrd('incus1', 100, 'lxc', 'decade')['http_status'] == 400
    assert 'error' in m.get_node_rrddata('nosuch', 'hour')
    assert 'error' in m.get_node_rrddata('incus1', 'decade')


def test_the_week_comes_from_the_stored_snapshots(db):
    from pegaprox.background import metrics as bm
    m = _Mgr()
    m.t = datetime.now().timestamp()
    for hours_ago in (30, 20, 10):
        ts = datetime.fromtimestamp(m.t - hours_ago * 3600).isoformat()
        bm.save_metrics_snapshot({'timestamp': ts, 'clusters': {m.id: {
            'name': 'lab', 'totals': {}, 'nodes': {'incus1': {'cpu': 12.5, 'mem_percent': 40.0, 'maxcpu': 4,
                                                             'maxmem': 1}},
            'vms': {'100': {'t': 'lxc', 'r': True, 'cpu': 5.0, 'mem': 20.0, 'maxmem': 1, 'maxcpu': 1, 'n': 'incus1'}},
        }}})
    week = m.get_vm_rrd('incus1', 100, 'lxc', 'week')['data']
    assert week['metrics']['cpu'] == [5.0, 5.0, 5.0] and week['metrics']['memory'] == [20.0, 20.0, 20.0]
    assert week['metrics']['net_in'] == [None, None, None]
    node = m.get_node_rrddata('incus1', 'week')
    assert node['metrics']['cpu'] == [12.5] * 3 and node['metrics']['memory'] == [40.0] * 3
    assert node['metrics']['loadavg'] == [None] * 3 and len(node['timestamps']) == 3

    # the day after a restart: what the rings do not have yet, from the snapshots before
    m._feed_history({100: (0.5, 1, 2, 0, 0, 0, 0)}, {})
    day = m.get_vm_rrd('incus1', 100, 'lxc', 'day')['data']
    assert day['metrics']['cpu'] == [5.0, 5.0, 50.0] and len(day['timestamps']) == 3
    assert day['timestamps'] == sorted(day['timestamps'])
