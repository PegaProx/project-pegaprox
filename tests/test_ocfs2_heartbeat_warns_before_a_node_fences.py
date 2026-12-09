"""Heartbeat timing (core/ocfs2_watch.py): how long the write of a region has been pending,
against the dead time of the node itself.

  * 25 % of the node's dead time warns, 50 % is critical; the threshold of each node counts,
    not the one of the domain (31 and 61 rate the same milliseconds differently)
  * the heartbeat watch tells a stall between two looks from the time it saw it; without a
    fresh watch the point sample of the look has to do, and the view says which it was
  * a region that is not live is left out, however long it has not written
  * a region past the dead time that the kernel has not failed is critical
  * a node fences itself once half or more of its quorum regions failed: slow regions that
    could make up the rest are critical, margin = tolerance(Q) + 1 - F
  * a region slow on every node points at the LUN, on one node at that node's paths
  * a managed node whose scripts bring the watch and where it does not run is a warning

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
from _ocfs2_fake_watch import MANAGED, NOW, REGIONS, SINCE, codes, look, o2hb, of, watch
from pegaprox.core import ocfs2_eval as E
from pegaprox.core import ocfs2_watch as W


def _hb(per_node, **kw):
    return look(per_node=per_node, hbwatch=False, **kw)


@pytest.mark.parametrize('threshold,elapsed,code', [
    (61, 20000, None), (31, 20000, 'heartbeat_write_slow'),
    (61, 35000, 'heartbeat_write_slow'), (31, 35000, 'heartbeat_write_hung'),
    (61, 59999, 'heartbeat_write_slow'), (61, 60000, 'heartbeat_write_hung'),
])
def test_the_dead_time_of_the_node_itself_decides(threshold, elapsed, code):
    # the domain row says 61 for all; node2 runs what configfs says
    its, unknown, view, _c = watch(_hb({2: {'threshold': threshold,
                                            'override': {'o2hb': o2hb((1004, elapsed, 1004))}}}))
    assert unknown == []
    got = [i for i in its if i['code'].startswith('heartbeat_write_') and i['code'] != 'heartbeat_write_lag']
    assert [i['code'] for i in got] == ([code] if code else [])
    if code:
        it = got[0]
        assert it['node'] == 'node2' and it['region'] == REGIONS[1]
        assert f'of the dead time of {(threshold - 1) * 2} s' in it['message'] and 'only on node2' in it['message']
        assert it['severity'] == ('critical' if code.endswith('hung') else 'warning')
    assert view['heartbeat']['nodes']['node2']['dead_ms'] == (threshold - 1) * 2000
    assert view['heartbeat']['nodes']['node2']['source'] == 'sample'


def test_a_lag_below_a_quarter_of_the_dead_time_is_a_note():
    its, _u, _v, _c = watch(_hb({1: {'override': {'o2hb': o2hb((7000, 1004, 1004))}}}))
    lag = of(its, 'heartbeat_write_lag')
    assert [(i['severity'], i['node']) for i in lag] == [('info', 'node1')] and '7.0 s' in lag[0]['message']
    assert codes(its, 'warning') == codes(its, 'critical') == set()


def test_the_watch_tells_a_stall_the_point_sample_missed():
    stalled = {'regions': {REGIONS[1]: {'p1h': 41000, 'p24h': 41000, 't25': NOW - 120, 'n25': 1}}}
    its, _u, view, _c = watch(look(per_node={2: {'hbwatch': stalled}}))
    slow = of(its, 'heartbeat_write_slow')
    assert [(i['node'], i['region']) for i in slow] == [('node2', REGIONS[1])]
    assert '41 s (34 % of the dead time of 120 s)' in slow[0]['message']
    node2 = view['heartbeat']['nodes']['node2']
    assert node2['source'] == 'watch' and node2['worst_pct'] == 34
    row = next(r for r in node2['regions'] if r['uuid'] == REGIONS[1])
    assert (row['peak_1h_ms'], row['last_slow_at'], row['wwid'], row['position']) == (41000, NOW - 120, N.HB[1], 2)
    # half the dead time within the window and still pending: the negotiation starts
    hung = dict(stalled['regions'][REGIONS[1]], p1h=65000, t50=NOW - 60, cur=65000)
    its, _u, _v, _c = watch(look(per_node={2: {'hbwatch': {'regions': {REGIONS[1]: hung}}}}))
    assert [(i['code'], i['severity']) for i in of(its, 'heartbeat_write_hung')] == [('heartbeat_write_hung',
                                                                                     'critical')]
    assert 'timeout negotiation' in of(its, 'heartbeat_write_hung')[0]['message']


def test_a_stall_that_is_over_by_the_look_is_a_warning_and_no_fence_risk():
    # the region hung 445 s within the window and writes in 1.3 s again now
    back = {'p1h': 445000, 'p24h': 445000, 't25': NOW - 60, 't50': NOW - 60, 'n25': 1, 'n50': 1, 'cur': 1300}
    its, _u, view, _c = watch(look(per_node={n: {'hbwatch': {'regions': {REGIONS[1]: back}}} for n in (1, 2, 3)}))
    (hung,) = of(its, 'heartbeat_write_hung')
    assert hung['severity'] == 'warning' and hung['nodes'] == ['node1', 'node2', 'node3']
    assert 'were pending up to 445 s' in hung['message'] and 'writes in time again (1.3 s now)' in hung['message']
    assert not of(its, 'heartbeat_fence_risk')
    # still pending on one node: that one stays critical
    its, _u, _v, _c = watch(look(per_node={1: {'hbwatch': {'regions': {REGIONS[1]: dict(back, cur=70000)}}},
                                           2: {'hbwatch': {'regions': {REGIONS[1]: back}}},
                                           3: {'hbwatch': {'regions': {REGIONS[1]: back}}}}))
    assert ('heartbeat_write_hung', 'critical') in {(i['code'], i['severity']) for i in its}


def test_a_region_pending_less_now_than_its_peak_says_both():
    # the lab: a second stall of 21 s five minutes after one of 35 s read "up to 35 s" alone
    again = {'p1h': 65000, 'p24h': 65000, 't25': NOW - 20, 't50': NOW - 200, 'n25': 2, 'n50': 1, 'cur': 40000}
    its, _u, _v, _c = watch(look(per_node={2: {'hbwatch': {'regions': {REGIONS[1]: again}}}}))
    (hung,) = of(its, 'heartbeat_write_hung')
    assert hung['severity'] == 'critical' and 'pending up to 65 s' in hung['message']
    assert 'Pending 40 s now; the peak is of the last hour.' in hung['message']
    # at its peak now: nothing more to say
    its, _u, _v, _c = watch(look(per_node={2: {'hbwatch': {'regions': {REGIONS[1]: dict(again, cur=65000)}}}}))
    assert 'now; the peak' not in of(its, 'heartbeat_write_hung')[0]['message']


def test_a_stall_before_the_last_look_is_a_note_of_the_day():
    old = {'regions': {REGIONS[0]: {'p24h': 50000, 't25': SINCE - 3600, 'n25': 3}}}
    its, _u, _v, _c = watch(look(per_node={3: {'hbwatch': old}}))
    assert not codes(its, 'warning') and not codes(its, 'critical')
    day = of(its, 'heartbeat_peak_24h')
    assert [(i['node'], i['severity']) for i in day] == [('node3', 'info')] and '50 s' in day[0]['message']
    # the window reaches 30 s back before the last look: a look that took its time sees it
    edge = {'regions': {REGIONS[0]: {'p1h': 50000, 't25': SINCE - 20, 'n25': 3}}}
    its, _u, _v, _c = watch(look(per_node={3: {'hbwatch': edge}}))
    assert of(its, 'heartbeat_write_slow')


def test_a_watch_that_stopped_writing_leaves_the_point_sample():
    # the file says 41 s, but it is four minutes old by the node's clock
    stale = {'now': NOW - 240, 'regions': {REGIONS[1]: {'p1h': 41000, 't25': NOW - 250, 'cur': 41000}}}
    its, _u, view, _c = watch(look(per_node={2: {'hbwatch': stale}}))
    assert view['heartbeat']['nodes']['node2']['source'] == 'sample'
    assert not of(its, 'heartbeat_write_slow')


def test_a_region_that_is_not_live_is_left_out_however_long_it_waits():
    # not armed yet: elapsed counts from nothing
    probes = {2: {'override': {'o2hb': o2hb((1004, 1004, 4000000), live=[0, 1], quorum=[0, 1])}}}
    its, _u, view, _c = watch(_hb(probes))
    assert not [i for i in its if i['code'].startswith('heartbeat_')]
    assert [r['uuid'] for r in view['heartbeat']['nodes']['node2']['regions']] == REGIONS[:2]


@pytest.mark.parametrize('quorum,said', [([0, 1, 2], 'the kernel fails it any moment'),
                                         ([0, 1], 'not yet a quorum device')])
def test_a_region_past_the_dead_time_the_kernel_has_not_failed_is_critical(quorum, said):
    probes = {2: {'override': {'o2hb': o2hb((1004, 1004, 130000), quorum=quorum)}}}
    its, _u, _v, _c = watch(_hb(probes))
    hung = of(its, 'heartbeat_write_hung')
    assert [(i['severity'], i['node']) for i in hung] == [('critical', 'node2')] and said in hung[0]['message']
    # once failed it is the failed region's item, not a hung write
    probes = {2: {'override': {'o2hb': o2hb((1004, 1004, 130000), failed=[2])}}}
    its, _u, view, _c = watch(_hb(probes))
    assert not of(its, 'heartbeat_write_hung') and view['heartbeat']['nodes']['node2']['failed'] == [2]


@pytest.mark.parametrize('q,f,s,risk', [
    (1, 0, 1, True), (2, 0, 1, True), (3, 0, 1, False), (3, 0, 2, True), (4, 0, 1, False), (4, 0, 2, True),
    (4, 1, 1, True), (5, 0, 2, False), (5, 0, 3, True), (5, 1, 2, True), (5, 2, 1, True), (3, 1, 0, False),
])
def test_slow_regions_that_could_fence_the_node_are_critical(q, f, s, risk):
    # regions 0..q-1, the last f of them failed, the first s slow (40 s of 120)
    elapsed = [40000 if k < s else 1004 for k in range(q)]
    failed = list(range(q - f, q))
    probes = {1: {'override': {'o2hb': o2hb(elapsed, failed=failed)}}}
    its, _u, view, _c = watch(_hb(probes))
    margin = E.tolerance(q) + 1 - f
    assert view['heartbeat']['nodes']['node1']['margin'] == margin == -(-q // 2) - f
    risky = of(its, 'heartbeat_fence_risk')
    assert bool(risky) is risk, (q, f, s, [i['message'] for i in its])
    if risk:
        assert risky[0]['severity'] == 'critical' and risky[0]['node'] == 'node1'
        assert f'if {margin} more of its {q} quorum regions fail' in risky[0]['message']


def test_a_region_slow_on_every_node_points_at_the_lun():
    slow = {'override': {'o2hb': o2hb((1004, 40000, 1004))}}
    its, _u, _v, _c = watch(_hb({1: slow, 2: slow, 3: slow}))
    got = of(its, 'heartbeat_write_slow')
    assert len(got) == 1 and got[0]['nodes'] == ['node1', 'node2', 'node3'] and got[0]['node'] is None
    assert 'on every node: look at the LUN and its array' in got[0]['message'] and N.HB[1] in got[0]['message']
    # two of three: the paths of each
    its, _u, _v, _c = watch(_hb({1: slow, 3: slow}))
    got = of(its, 'heartbeat_write_slow')
    assert [i['node'] for i in got] == ['node1', 'node3']
    assert all(f"only on {i['node']}: look at its paths" in i['message'] for i in got)


def _managed(**kw):
    return look(domain=MANAGED, **kw)


def test_a_managed_node_without_its_running_watch_says_so():
    its, unknown, _v, _c = watch(_managed())
    assert not of(its, 'hbwatch_not_running') and unknown == []
    for kw, why in [({'hbwatch': False}, 'it left no state file'),
                    ({'hbwatch': {'now': NOW - 61}}, 'its state file is 61 s old')]:
        its, _u, _v, _c = watch(_managed(per_node={2: kw}))
        got = of(its, 'hbwatch_not_running')
        assert [(i['node'], i['severity']) for i in got] == [('node2', 'warning')] and why in got[0]['message']
    probes = N.domain(full=False)
    probes['node2']['units']['units']['pegaprox-ocfs2-hbwatch.service']['active'] = 'failed'
    its, _u, _v, _c = watch(look(probes, MANAGED))
    assert 'its unit is failed' in of(its, 'hbwatch_not_running')[0]['message']


def test_only_scripts_that_bring_the_watch_are_asked_for_it():
    # older node scripts, or a domain PegaProx does not manage, fall back without a word
    older = {'conf_extra': {'bundle.conf': {'VERSION': '1'}}, 'hbwatch': False}
    its, unknown, view, _c = watch(_managed(per_node={2: older}))
    assert not of(its, 'hbwatch_not_running') and unknown == []
    assert view['heartbeat']['nodes']['node2']['source'] == 'sample'
    its, unknown, _v, _c = watch(look(per_node={2: {'hbwatch': False}}))
    assert not of(its, 'hbwatch_not_running') and unknown == []


def test_an_unread_watch_of_a_node_that_has_one_is_unknown():
    probes = N.domain(full=False)
    probes['node3']['hbwatch'] = dict(probes['node3']['hbwatch'], state='unknown',
                                      error='the probe had no time left for this part')
    its, unknown, view, _c = watch(look(probes, MANAGED))
    assert {'node': 'node3', 'what': 'heartbeat watch', 'why': 'the probe had no time left for this part'} in unknown
    assert view['heartbeat']['nodes']['node3']['source'] == 'sample' and not of(its, 'hbwatch_not_running')


def test_the_public_view_keeps_the_numbers_and_drops_the_luns():
    probes = {1: {'override': {'o2hb': o2hb((1004, 40000, 1004), failed=[2])}}}
    _i, _u, view, _c = watch(_hb(probes))
    pub = W.public(view)['heartbeat']['nodes']
    assert pub['node1'] == {'worst_pct': 33, 'margin': 1, 'failed': 1}
    assert N.HB[1] not in str(pub) and REGIONS[1] not in str(pub)
