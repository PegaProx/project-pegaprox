"""The I/O latency of the domain's maps (core/ocfs2_watch.py, from /sys/block/dm-N/stat).

  * the mean time an I/O took is the change of the time counter over the change of the I/O
    counter between two looks of the same boot; a reboot, a counter that went back or a map
    that is another dm device now gives no number
  * a datastore whose writes or reads took long is a note and nothing more: no threshold is
    measured yet, and nothing alerts on it
  * a section not read leaves the view empty for that node, not unknown, and keeps what the
    node had for the next look

MK Dec 2026
"""
import _ocfs2_node as N
from _ocfs2_fake_watch import look, of, watch
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_watch as W

COUNTERS = '18233 12 1203342 9310 40211 77 3102230 61022 0 52310 70332 0 0 0 0 811 402'


def _dmstat(i, *, up='4711.25', boot=N.BOOT_ID, writes=40211, write_ms=61022, dm=None):
    rows = []
    for w in N.LUNS:
        vals = COUNTERS.split()
        if w == N.DATA:
            vals[4], vals[7] = str(writes), str(write_ms)
        rows.append(f"stat {dm if dm and w == N.DATA else N.dm_of(i, w)} {w} {' '.join(vals)}")
    return [f'up {up}', f'boot {boot}'] + rows + ['done']


def _second(**kw):
    first = watch(look())[3]
    probes = N.domain(full=False, per_node={1: {'override': {'dmstat': _dmstat(1, up='5011.25', **kw)}}})
    return watch(look(probes, carry={W.KEY: first}))


def test_slow_writes_of_a_datastore_since_the_last_look_are_a_note():
    # 300 more writes that took 30 s together: 100 ms each
    its, unknown, view, _c = _second(writes=40511, write_ms=91022)
    got = of(its, 'datastore_latency_high')
    assert [(i['node'], i['storage'], i['severity']) for i in got] == [('node1', 'ocfsdata', 'info')]
    assert 'writes took 100 ms on average (300 writes)' in got[0]['message'] and 'over the last 300 s' in \
        got[0]['message']
    assert unknown == []
    row = view['latency']['node1'][N.DATA]
    assert (row['storeid'], row['writes'], row['write_ms'], row['reads'], row['read_ms']) == \
        ('ocfsdata', 300, 100.0, 0, None)
    # the heartbeat LUNs are in the view, without a datastore and without a note
    assert view['latency']['node1'][N.HB[0]]['storeid'] is None
    assert W.public(view)['latency'] == {'ocfsdata': {'node1': {'read_ms': None, 'write_ms': 100.0},
                                                      'node2': {'read_ms': None, 'write_ms': None},
                                                      'node3': {'read_ms': None, 'write_ms': None}}}


def test_a_note_and_never_more():
    assert 'datastore_latency_high' in W.INFO_TITLES and 'datastore_latency_high' not in H.ALERT_CODES


def test_few_or_fast_writes_say_nothing():
    assert not of(_second(writes=40261, write_ms=66022)[0], 'datastore_latency_high')
    assert not of(_second(writes=40511, write_ms=64022)[0], 'datastore_latency_high')


def test_a_reboot_a_counter_that_went_back_or_another_map_give_no_number():
    for kw in ({'boot': '1c7a4e2b-6d1f-4a3e-9b8c-5f2e1d0a9c34', 'writes': 40511, 'write_ms': 91022},
               {'writes': 10, 'write_ms': 91022}, {'dm': 'dm-99', 'writes': 40511, 'write_ms': 91022}):
        its, _u, view, _c = _second(**kw)
        assert not of(its, 'datastore_latency_high'), kw
        assert view['latency']['node1'][N.DATA]['write_ms'] is None, kw
    # the uptime did not move on: the same answer twice
    first = watch(look())[3]
    its, _u, view, _c = watch(look(carry={W.KEY: first}))
    assert view['latency']['node1'][N.DATA]['interval_s'] is None


def test_counters_not_read_leave_the_view_empty_and_are_kept():
    first = watch(look())[3]
    probes = N.domain(full=False)
    probes['node2']['dmstat'] = dict(probes['node2']['dmstat'], state='unknown', error='cut short')
    _i, unknown, view, carry = watch(look(probes, carry={W.KEY: first}))
    assert view['latency']['node2'] is None and unknown == []
    assert carry['dmstat']['node2'] == first['dmstat']['node2']
