"""The rules the plans and the looks share (core/ocfs2_eval.py, core/ocfs2_flows.py):

  * a node runs the node scripts PegaProx needs only when its stamp is exactly the shipped
    one, version and sha256; a higher version or another sha of the same version is not
    current either, and a node that did not tell is unknown, never current
  * domain.conf and <storeid>.conf go out in format 2 only while every node is current
  * how many regions a node may lose: ceil(R / 2) - 1
  * preallocation: falloc and full never with volume chains, falloc only with unwritten
    extents, and nothing outside the four modes
  * HA may restart a guest of a dead node before its locks are recovered from threshold 46 on

MK Dec 2026
"""
import pytest

from pegaprox.core import ocfs2_eval as E, ocfs2_flows as FL

SHA = 'c' * 64
SHIPPED = (2, SHA)


def _probe(files=None, state='ok', readable=True):
    return {'readable': readable, 'pp_conf': {'state': state, 'files': files or {}, 'results': {}}}


@pytest.mark.parametrize('files,want', [
    ({'bundle.conf': {'VERSION': '2', 'SHA256': SHA}}, True),
    ({'bundle.conf': {'VERSION': '1', 'SHA256': SHA}}, False),
    ({'bundle.conf': {'VERSION': '3', 'SHA256': SHA}}, False),
    ({'bundle.conf': {'VERSION': '2', 'SHA256': 'd' * 64}}, False),
    ({}, False),
    ({'bundle.conf': {'VERSION': 'two', 'SHA256': SHA}}, None),
])
def test_only_the_exact_shipped_stamp_is_current(files, want):
    assert E.scripts_current(_probe(files), SHIPPED) is want
    assert E.scripts_current(_probe(files), {'version': 2, 'sha256': SHA}) is want


def test_a_node_that_did_not_tell_is_unknown_never_current():
    stamp = {'bundle.conf': {'VERSION': '2', 'SHA256': SHA}}
    assert E.scripts_current(_probe(stamp, state='unknown'), SHIPPED) is None
    assert E.scripts_current(_probe(stamp, readable=False), SHIPPED) is None
    assert E.scripts_current(None, SHIPPED) is None
    # without a shipped bundle nothing is current
    assert E.scripts_current(_probe(stamp), None) is None


def test_a_change_that_needs_the_shipped_scripts_refuses_each_node_without_them():
    p = FL.Plan('x', 'cluster-a', {})
    p.ctx['bundle'] = {'version': 2, 'sha256': SHA}
    current = _probe({'bundle.conf': {'VERSION': '2', 'SHA256': SHA}})
    probes = {'node1': current, 'node2': _probe({'bundle.conf': {'VERSION': '2', 'SHA256': 'd' * 64}}),
              'node3': _probe(state='unknown')}
    FL.scripts_refusals(p, probes, ['node1', 'node2', 'node3'], 'a region change')
    assert [(i['code'], i['node']) for i in p.refusals] == [('scripts_outdated', 'node2'), ('node_unreadable', 'node3')]
    assert 'a region change' in p.refusals[0]['message']
    q = FL.Plan('x', 'cluster-a', {})
    q.ctx['bundle'] = None
    FL.scripts_refusals(q, {'node1': current}, ['node1'], 'it')
    assert [i['code'] for i in q.refusals] == ['node_unreadable']


def test_format_two_goes_out_only_while_every_node_reads_it():
    current = {'version': 2, 'sha256': SHA}
    assert FL.conf_format([current, current, (2, SHA)], SHIPPED) == 2
    assert FL.conf_format([current, current, None], SHIPPED) == 1
    assert FL.conf_format([current, {'version': 2, 'sha256': 'e' * 64}], SHIPPED) == 1
    assert FL.conf_format([current, {'version': 3, 'sha256': SHA}], SHIPPED) == 1
    assert FL.conf_format([], SHIPPED) == 1
    assert FL.conf_format([current], None) == 1


@pytest.mark.parametrize('count,left', [(0, -1), (1, 0), (2, 0), (3, 1), (4, 1), (5, 2), (6, 2), (32, 15)])
def test_a_node_keeps_running_while_fewer_than_half_its_regions_fail(count, left):
    assert E.tolerance(count) == left


@pytest.mark.parametrize('bad', [-1, 1.5, '3', None, True])
def test_a_region_count_is_a_whole_number(bad):
    with pytest.raises(ValueError):
        E.tolerance(bad)


def _codes(items):
    return sorted(i['code'] for i in items)


@pytest.mark.parametrize('mode', ['falloc', 'full'])
def test_a_preallocated_datastore_never_keeps_snapshots_as_volume_chains(mode):
    assert 'falloc_with_chain' in _codes(E.prealloc_refusals(mode, 'volume-chain', 'unwritten refcount'))
    assert E.prealloc_refusals(mode, 'internal', 'unwritten refcount') == []
    assert all(i['severity'] == 'refusal' for i in E.prealloc_refusals(mode, 'volume-chain', {'unwritten'}))


def test_falloc_needs_unwritten_extents_and_says_when_they_cannot_be_read():
    assert _codes(E.prealloc_refusals('falloc', 'internal', 'sparse refcount')) == ['falloc_needs_unwritten']
    got = E.prealloc_refusals('falloc', 'internal', None)
    assert _codes(got) == ['falloc_needs_unwritten'] and 'could not be read' in got[0]['message']
    # full writes zeros and needs no fallocate
    assert E.prealloc_refusals('full', 'internal', None) == []
    assert E.prealloc_refusals('off', 'volume-chain', None) == []
    assert E.prealloc_refusals('metadata', 'volume-chain', '') == []


@pytest.mark.parametrize('mode', ['thick', '', None, 'FULL'])
def test_a_mode_outside_the_four_is_refused(mode):
    assert _codes(E.prealloc_refusals(mode, 'internal', 'unwritten')) == ['preallocation_bad']


def test_ha_may_start_a_guest_before_its_locks_are_free_from_threshold_46_on():
    # dead time 90 s plus 30 s recovery reaches the 120 s HA takes
    got = E.ha_timing_items(46)
    assert _codes(got) == ['ha_timing_invariant'] and got[0]['severity'] == 'warning'
    assert got[0]['dead_time_s'] == 90
    assert E.ha_timing_items(45) == []
    assert E.ha_timing_items(31) == []
    assert E.ha_timing_items(None) == []
