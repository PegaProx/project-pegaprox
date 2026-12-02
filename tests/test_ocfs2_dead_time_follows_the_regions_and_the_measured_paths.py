"""The dead time of a domain: standard never goes below o2cb's 31 (60 s), fast goes down to
what the paths need, never below 11 (20 s), and only where it is safe.

Fast ends with the path budget, so it rests on a budget every node told in full: a budget
that assumed anything is not measured, and allows fast nowhere, since a failover on one node
stalls every region there however they are spread. On such a budget fast needs no word of the
admin where losing any one array leaves more than half of the heartbeat regions running
(o2hb fences a node once half or more of them stall), and the typed acknowledgement elsewhere.

MK Dec 2026
"""
import pytest

from pegaprox.core import ocfs2_eval as E
from _ocfs2_node import DATA, HB, domain

NODES = ['node1', 'node2', 'node3']
WWIDS = {DATA} | set(HB)


def budget(probes=None):
    return E.effective_budget(probes if probes is not None else domain(), WWIDS)


def test_the_floors_of_both_modes():
    assert (E.threshold_for(40), E.threshold_for(40, 'fast')) == (31, 21)
    assert (E.threshold_for(10), E.threshold_for(10, 'fast')) == (31, 11)
    assert (E.threshold_for(80), E.threshold_for(80, 'fast')) == (41, 41)
    assert E.dead_time(E.THRESHOLD_FAST_FLOOR) == 20
    with pytest.raises(ValueError):
        E.threshold_for(40, 'quick')


@pytest.mark.parametrize('counts,total,ok', [
    ({'a': 1, 'b': 1, 'c': 1}, 3, True),
    ({'a': 1, 'b': 1, 'c': 1, 'd': 1}, 4, True),
    ({'a': 2, 'b': 2, 'c': 1}, 5, True),
    # an array with half or more fences every node when it stalls
    ({'a': 2, 'b': 1}, 3, False),
    ({'a': 2, 'b': 1, 'c': 1}, 4, False),
    ({'a': 3, 'b': 1, 'c': 1}, 5, False),
    ({'a': 3}, 3, False),
    # a region whose array nobody can tell might sit with any other
    ({'a': 1, 'b': 1, '?': 1}, 3, False),
    ({'a': 1, 'b': 1, '': 1}, 3, False),
    # one region tolerates nothing, and counts that miss a region tell nothing
    ({'a': 1}, 1, False),
    ({'a': 1, 'b': 1}, 3, False),
])
def test_an_array_may_carry_no_more_than_the_regions_tolerate(counts, total, ok):
    assert E.array_loss_tolerated(counts, total) is ok


def test_a_budget_the_nodes_told_in_full_is_complete():
    b = budget()
    assert b['known'] and b['complete'] and b['loose'] == []


def test_a_polling_interval_multipathd_did_not_tell_is_assumed_and_not_measured():
    probes = domain()
    del probes['node2']['mp_extra']['config']['defaults']['polling_interval']
    b = budget(probes)
    assert b['known'] and b['budget_s'] == 40
    assert not b['complete'] and b['loose'] == ['node2: multipathd did not tell its polling_interval, 5 s assumed']


def test_a_path_without_a_transport_timeout_is_not_measured():
    probes = domain()
    sess = probes['node3']['iscsi_sys']['sessions']
    path = probes['node3']['blockdev']['maps'][DATA]['slaves'][1]['name']
    for s in sess.values():
        if path in s['devices']:
            s['devices'] = [d for d in s['devices'] if d != path]
    b = budget(probes)
    assert b['known'] and not b['complete']
    assert any(path in t and DATA in t for t in b['loose'])


def fast(b=None, counts=None, total=4, nodes=NODES, probes=None):
    probes = probes if probes is not None else domain()
    return E.fast_dead_time(b or budget(probes), counts=counts if counts is not None else {'a': 4}, total=total,
                            nodes=nodes, probes=probes)


def test_spread_regions_allow_fast_without_a_word_of_the_admin():
    got = fast(counts={'a': 1, 'b': 1, 'c': 1, 'd': 1})
    assert (got['allowed'], got['why'], got['ack']) == (True, 'spread', False)
    assert (got['threshold'], got['seconds'], got['standard_threshold'], got['standard_seconds']) == (21, 40, 31, 60)


def _untimed_path(probes):
    sess = probes['node3']['iscsi_sys']['sessions']
    path = probes['node3']['blockdev']['maps'][DATA]['slaves'][1]['name']
    for s in sess.values():
        if path in s['devices']:
            s['devices'] = [d for d in s['devices'] if d != path]
    return probes


@pytest.mark.parametrize('spoil', ['untimed_path', 'no_polling_interval', 'unread_node'])
def test_spread_regions_allow_fast_only_on_a_measured_budget(spoil):
    probes = domain()
    if spoil == 'untimed_path':
        _untimed_path(probes)
    elif spoil == 'no_polling_interval':
        del probes['node2']['mp_extra']['config']['defaults']['polling_interval']
    b = budget(probes)
    if spoil == 'unread_node':
        # the budget of the nodes that were read, for a domain of three
        probes = {n: probes[n] for n in ('node1', 'node2')}
        b = E.effective_budget(probes, WWIDS)
    assert b['known']
    got = E.fast_dead_time(b, counts={'a': 1, 'b': 1, 'c': 1, 'd': 1}, total=4, nodes=NODES, probes=probes)
    assert (got['allowed'], got['why'], got['ack']) == (False, 'budget_assumed', False)
    assert (got['threshold'], got['standard_threshold']) == (21, 31)
    no = E.fast_refusal(got)
    assert no['why'] == 'budget_assumed' and 'polling_interval' in no['message'] and 'spread the' not in no['message']


def test_regions_on_one_array_allow_fast_only_on_a_measured_budget_and_the_admins_word():
    got = fast()
    assert (got['allowed'], got['why'], got['ack']) == (True, 'measured', True)
    probes = domain()
    del probes['node1']['mp_extra']['config']['defaults']['polling_interval']
    got = fast(probes=probes)
    assert (got['allowed'], got['why']) == (False, 'not_spread')


def test_a_node_the_budget_did_not_read_is_no_measured_node():
    probes = domain()
    b = E.effective_budget({n: probes[n] for n in ('node1', 'node2')}, WWIDS)
    got = E.fast_dead_time(b, counts={'a': 4}, total=4, nodes=NODES, probes={n: probes[n] for n in ('node1', 'node2')})
    assert (got['allowed'], got['why']) == (False, 'not_spread')


def test_fast_is_refused_where_it_gives_nothing_or_nothing_is_known():
    probes = domain(per_node={n: {'recovery_tmo': 30} for n in (1, 2, 3)})
    b = budget(probes)
    assert b['budget_s'] == 30 + 5 + 30
    got = E.fast_dead_time(b, counts={'a': 1, 'b': 1, 'c': 1}, total=3, nodes=NODES, probes=probes)
    assert (got['allowed'], got['why'], got['threshold'], got['standard_threshold']) == (False, 'no_gain', 34, 34)
    got = E.fast_dead_time({'known': False}, counts={'a': 1, 'b': 1, 'c': 1}, total=3, nodes=NODES, probes=probes)
    assert (got['allowed'], got['why'], got['threshold']) == (False, 'budget_unknown', None)


def test_the_view_and_the_texts_say_what_fast_gives():
    got = fast(counts={'a': 1, 'b': 1, 'c': 1}, total=3)
    view = E.dead_time_view('standard', 31, budget(), got)
    assert view == {'mode': 'standard', 'threshold': 31, 'seconds': 60, 'fast_allowed': True, 'fast_why': 'spread',
                    'fast_ack': False, 'budget_s': 40, 'fast_threshold': 21, 'fast_seconds': 40,
                    'standard_threshold': 31, 'standard_seconds': 60}
    no = E.fast_refusal(fast(probes=None, counts={'a': 2, 'b': 1}, total=3, nodes=NODES + ['node4']))
    assert no['code'] == 'dead_time_fast_refused' and no['severity'] == 'refusal' and no['why'] == 'not_spread'
    assert '40 s instead of 60 s' in no['message']
    planned = E.fast_planned(budget(), got)
    assert planned['code'] == 'threshold_planned' and planned['threshold'] == 21 and planned['mode'] == 'fast'
    assert E.FAST_ACK.format(seconds=40) == 'dead time 40 s'
