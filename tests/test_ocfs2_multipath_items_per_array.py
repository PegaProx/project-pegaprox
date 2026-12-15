"""How dm-multipath runs the domain's LUNs, per array, against what the kernel runs
(ocfs2_datapath.multipath_items).

From the kernel tables, the ALUA states in sysfs and the path priorities: a path group that
mixes optimized and non-optimized paths, one path per group where several could carry I/O,
priorities that do not follow ALUA, path groups that keep switching between two looks (a
counter that went back is a restarted multipathd, not a switch), different path counts on
the nodes - warnings. Manual failback, what differs from the array's device entry (matched by
vendor and product, later entries winning key by key) and no device entry at all - info. An
entry whose pattern does not compile is unknown and matches nothing. One item per array and
code, naming every node and LUN.

MK Dec 2026
"""
import pytest

from pegaprox.core import ocfs2_datapath as D
from _ocfs2_node import DATA, DOMAIN, HB, cluster_fw, domain

GOOD = {'pve': '9.3.1', 'fw': cluster_fw()}
ARRAY = 'EXAMPLE iSCSI Disk'
A, B = '8:32', '8:192'          # the two paths of DATA


@pytest.fixture
def probes():
    return domain(**GOOD)


def set_alua(probes, states, nodes=('node1',)):
    for n in nodes:
        for s in probes[n]['blockdev']['maps'][DATA]['slaves']:
            s['dh_state'], s['access_state'] = ('alua', states[s['dev_t']]) if states else (None, None)


def set_groups(probes, groups, nodes=('node1',)):
    for n in nodes:
        probes[n]['mp_policy']['maps'][DATA]['groups'] = [{'selector': 'service-time', 'selector_args': ['0'],
                                                           'paths': g} for g in groups]


def found(probes, previous=None):
    items, unknown, switches, summary = D.multipath_items(DOMAIN, probes, previous)
    return {i['code']: i for i in items}, unknown, switches, summary


def test_a_symmetric_array_in_one_group_is_fine_and_summed_up(probes):
    got, unknown, switches, summary = found(probes)
    assert got == {} and unknown == []
    assert summary[DATA]['node1'] == {'grouping': 'multibus', 'selector': 'service-time', 'paths': 2, 'optimized': 2,
                                      'alua': True, 'queue_s': 30, 'failback': 'immediate'}
    assert switches['node2'][DATA] == 0


def test_optimized_and_non_optimized_in_one_group_is_a_warning(probes):
    set_alua(probes, {A: 'active/optimized', B: 'active/non-optimized'}, nodes=('node1', 'node3'))
    got, *_ = found(probes)
    it = got['mp_alua_mixed_group']
    assert it['severity'] == 'warning' and it['array'] == ARRAY and it['nodes'] == ['node1', 'node3']
    assert it['wwids'] == [DATA] and it['message'].startswith(ARRAY)


@pytest.mark.parametrize('alua,warn', [
    (None, True),                                                  # two paths, one group each, no ALUA
    ({A: 'active/optimized', B: 'active/optimized'}, True),        # two that could both carry I/O
    ({A: 'active/optimized', B: 'active/non-optimized'}, False),   # failover is right here
])
def test_one_path_per_group_where_more_could_carry_is_a_warning(probes, alua, warn):
    set_alua(probes, alua)
    set_groups(probes, [[A], [B]])
    probes['node1']['mp_policy']['paths'][B]['prio'] = 10
    got, *_ = found(probes)
    assert ('mp_one_path_per_group' in got) is warn


def test_flat_priorities_under_alua_are_a_warning(probes):
    set_alua(probes, {A: 'active/optimized', B: 'standby'})
    set_groups(probes, [[A], [B]])
    got, *_ = found(probes)
    assert 'mp_prio_flat' in got
    probes['node1']['mp_policy']['paths'][B]['prio'] = 1
    got, *_ = found(probes)
    assert 'mp_prio_flat' not in got


def test_group_switches_are_counted_between_two_looks(probes):
    probes['node2']['mp_policy']['maps'][DATA]['switch_grp'] = 7
    got, _u, switches, _s = found(probes, previous={'node2': {DATA: 4}})
    assert got['mp_group_switching']['nodes'] == ['node2'] and '3 time(s)' in got['mp_group_switching']['message']
    assert switches['node2'][DATA] == 7
    for before in (5, 9, None):
        got, *_ = found(probes, previous={'node2': {DATA: before}})
        assert 'mp_group_switching' not in got, before


def test_different_path_counts_on_the_nodes_are_a_warning():
    probes = domain(per_node={3: {'paths': 1}}, **GOOD)
    got, *_ = found(probes)
    it = got['paths_differ_between_nodes']
    assert it['severity'] == 'warning' and it['wwid'] in HB + [DATA]
    assert it['paths'] == {'node1': 2, 'node2': 2, 'node3': 1}


def test_manual_failback_and_what_differs_from_the_device_entry_are_noted(probes):
    set_alua(probes, {A: 'active/optimized', B: 'active/non-optimized'})
    set_groups(probes, [[A], [B]])
    probes['node1']['mp_policy']['paths'][B]['prio'] = 10
    m = probes['node1']['mp_policy']['maps'][DATA]
    m['failback'] = 'manual'
    probes['node1']['mp_policy']['devices'] = [
        {'vendor': 'EXAMPLE', 'product': '.*', 'path_selector': 'queue-length 0', 'failback': 'manual'},
        {'vendor': 'EXA', 'product': 'iSCSI', 'failback': 'immediate', 'no_path_retry': '6'}]
    got, *_ = found(probes)
    assert got['mp_failback_manual']['severity'] == 'info'
    it = got['mp_differs_from_array']
    # the later entry wins failback; queueing that is finite is what the APD check wants
    assert it['severity'] == 'info' and 'failback' in it['message'] and 'path_selector' in it['message']
    assert 'no_path_retry' not in it['message']


def test_queueing_forever_against_the_entry_is_named(probes):
    probes['node1']['mp_extra']['queueing'][DATA] = {'kind': 'queue', 'checks': None}
    got, _u, _sw, summary = found(probes)
    assert 'no_path_retry' in got['mp_differs_from_array']['message']
    assert summary[DATA]['node1']['queue_s'] is None


def test_no_matching_entry_and_a_broken_pattern(probes):
    probes['node1']['mp_policy']['devices'] = []
    probes['node2']['mp_policy']['devices'] = [{'vendor': '(', 'product': 'x'}]
    got, unknown, *_ = found(probes)
    assert got['mp_no_device_entry']['nodes'] == ['node1', 'node2']
    assert unknown == [{'node': None, 'what': f'device entry of {ARRAY}', 'why': 'a pattern of it does not compile'}]


def test_a_policy_section_that_could_not_be_read_is_unknown(probes):
    probes['node3']['mp_policy'] = {'state': 'skipped', 'error': 'no time left'}
    got, unknown, _sw, summary = found(probes)
    assert unknown == [{'node': 'node3', 'what': 'multipath policy', 'why': 'no time left'}]
    assert 'node3' not in summary[DATA]
