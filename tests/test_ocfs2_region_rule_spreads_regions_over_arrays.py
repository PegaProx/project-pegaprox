"""Which LUNs carry the heartbeat regions (ocfs2_regions.region_plan).

The count: the domain's target (3, 4 or 5) once that many LUNs can carry a region, else 4 or
3 when there are that many, else 1 - never 2, which fences on one failure like 1 with twice
the boot dependencies. Heartbeat LUNs always carry one. A domain with a mount and 3 regions
never plans below 3 (o2cb pins them); what it cannot reach is short, with the spares it
needs. The pick goes fewest first over the arrays, the primary array first among equals,
a current region before a new one, a preferred LUN before the others, an excluded one never.
With target 4, three regions on three arrays beat four with half on one. On two arrays an
even count puts half on each, and the outage of either fences: one region more (at most one
past the target) or else one fewer leaves only one of them at half. The verdict says whether
one array carries half or more, and names the key an acknowledgement has to match; an even
split that stays names both arrays.

MK Dec 2026
"""
import pytest

from pegaprox.core import ocfs2_regions as R


def lun(w, array='A', role='datastore', pref='auto', eligible=True, position=None, rank=None):
    return {'wwid': w, 'uuid': w.upper().ljust(32, '0')[:32], 'role': role, 'array': array, 'pref': pref,
            'eligible': eligible, 'position': position, 'rank': rank if rank is not None else (position or 50)}


def stores(*arrays):
    return [lun(f'w{k}', a, rank=k) for k, a in enumerate(arrays)]


@pytest.mark.parametrize('n, target, want', [
    (1, 4, 1), (2, 4, 1), (3, 4, 3), (4, 4, 4), (5, 4, 4), (6, 5, 5), (5, 3, 3), (4, 5, 4), (3, 5, 3),
])
def test_the_count_is_the_target_or_4_or_3_or_1_and_never_2(n, target, want):
    rp = R.region_plan(stores(*('A', 'B', 'C', 'D', 'E', 'F')[:n]), [], target=target, mode='best', mounted=False)
    assert rp['count'] == want and rp['want'] == want
    assert rp['tolerance'] == {1: 0, 3: 1, 4: 1, 5: 2}[want]


def test_heartbeat_luns_always_carry_a_region():
    luns = [lun('h1', 'A', 'heartbeat'), lun('h2', 'B', 'heartbeat')] + stores('A', 'B', 'C')
    rp = R.region_plan(luns, [], target=3, mode='best', mounted=False)
    assert {'h1', 'h2'} <= set(rp['chosen']) and rp['count'] == 3
    # forced ones count even where the rule would give fewer: a heartbeat LUN always heartbeats
    rp = R.region_plan([lun('h1', 'A', 'heartbeat'), lun('h2', 'B', 'heartbeat')], [], target=4, mode='best',
                       mounted=False)
    assert rp['chosen'] == ['h1', 'h2']


def test_fewest_first_spreads_over_three_arrays():
    rp = R.region_plan(stores('A', 'A', 'A', 'B', 'C'), [], target=3, mode='best', mounted=False)
    assert sorted(rp['per_array'].values()) == [1, 1, 1] and rp['verdict'] == 'spread'


def test_the_primary_array_goes_first_among_equals():
    rp = R.region_plan([lun('a1', 'A', rank=1), lun('a2', 'A', rank=2), lun('b1', 'B', rank=3),
                        lun('b2', 'B', rank=4)], [], target=3, primary='B', mode='best', mounted=False)
    # 2 of 3 on the primary: the array whose loss the admin accepted carries the extra one
    assert rp['per_array'] == {'B': 2, 'A': 1} and rp['half_on'] == 'B'


def test_a_current_region_stays_before_a_new_one_and_prefer_and_exclude_count():
    luns = [lun('old', 'A', rank=9, position=1), lun('new', 'A', rank=1), lun('b', 'B', rank=2),
            lun('c', 'C', rank=3)]
    rp = R.region_plan(luns, ['old'], target=3, mode='best', mounted=True)
    assert 'old' in rp['chosen'] and 'new' not in rp['chosen']
    luns = [lun('p', 'A', rank=5, pref='prefer'), lun('q', 'A', rank=1), lun('b', 'B'), lun('c', 'C')]
    assert 'p' in R.region_plan(luns, [], target=3, mode='best', mounted=False)['chosen']
    luns = [lun('x', 'A', pref='exclude'), lun('y', 'B'), lun('z', 'C'), lun('v', 'D')]
    rp = R.region_plan(luns, [], target=3, mode='best', mounted=False)
    assert 'x' not in rp['chosen'] and rp['count'] == 3


def test_fill_keeps_every_current_region_and_only_adds():
    luns = [lun('a', 'A', position=1), lun('b', 'B', position=2), lun('c', 'C', position=3), lun('d', 'A'),
            lun('e', 'B')]
    rp = R.region_plan(luns, ['a', 'b', 'c'], target=4, mode='fill', mounted=True)
    assert rp['remove'] == [] and len(rp['add']) == 1 and rp['chosen'][:3] == ['a', 'b', 'c']


def test_a_mounted_domain_at_three_never_plans_below_three():
    luns = [lun('a', position=1), lun('b', position=2), lun('c', position=3)]
    rp = R.region_plan(luns, ['a', 'b', 'c'], target=4, mode='fill', leaving=['c'], mounted=True)
    # two LUNs are left: the rule alone says 1, the pin keeps both and the plan is short of one
    assert rp['chosen'] == ['a', 'b'] and rp['short'] and rp['spares_needed'] == 1
    rp = R.region_plan(luns, ['a', 'b', 'c'], target=4, mode='fill', leaving=['c'], mounted=False)
    assert not rp['short'] and rp['spares_needed'] == 0
    # picked anew (a dead region leaves): still both, never 3 to 1
    rp = R.region_plan(luns, ['a', 'b', 'c'], target=4, mode='best', leaving=['c'], mounted=True)
    assert rp['chosen'] == ['a', 'b'] and rp['remove'] == ['c'] and rp['short']
    rp = R.region_plan(luns, ['a', 'b', 'c'], target=4, mode='best', leaving=['c'], mounted=False)
    assert rp['count'] == 1


@pytest.mark.parametrize('arrays, verdict, half', [
    (('A',), 'single', ''), (('A', 'A', 'A'), 'one_array', 'A'), (('A', 'B', 'C'), 'spread', ''),
    (('A', 'A', 'B'), 'half_on', 'A'), (('A', 'A', 'B', 'B'), 'half_on', 'A'),
])
def test_the_verdict_names_an_array_that_carries_half(arrays, verdict, half):
    counts = {}
    for a in arrays:
        counts[a] = counts.get(a, 0) + 1
    assert R.placement_verdict(counts, len(arrays)) == (verdict, half)
    assert R.placement_verdict({'A': 2, 'B': 2}, 4, primary='B') == ('half_on', 'B')


def test_the_acknowledgement_key_names_the_array():
    rp = R.region_plan([lun('a1', 'A', rank=1), lun('a2', 'A', rank=2), lun('b', 'B', rank=3)], [], target=3,
                       mode='best', mounted=False)
    assert rp['verdict'] == 'half_on' and rp['ack_key'] == 'half_on:A'


def test_three_on_three_arrays_beat_four_with_half_on_one():
    rp = R.region_plan(stores('A', 'A', 'B', 'C'), [], target=4, mode='best', mounted=False)
    assert rp['count'] == 3 and rp['verdict'] == 'spread' and rp['three_for_spread']
    # with a fourth array there is no trade: 4 spread
    rp = R.region_plan(stores('A', 'B', 'C', 'D'), [], target=4, mode='best', mounted=False)
    assert rp['count'] == 4 and not rp['three_for_spread']


def test_an_ineligible_lun_is_no_candidate_but_a_current_region_stays_in_best():
    luns = [lun('a', position=1, eligible=False), lun('b', 'B'), lun('c', 'C'), lun('d', 'D', eligible=False)]
    rp = R.region_plan(luns, ['a'], target=3, mode='best', mounted=True)
    assert 'a' in rp['chosen'] and 'd' not in rp['chosen']


def test_two_arrays_get_an_odd_count_so_only_one_of_them_fences():
    # four LUNs on two arrays: 2 and 2 would fence on either outage, 3 leaves B below half
    rp = R.region_plan(stores('A', 'A', 'B', 'B'), [], target=4, mode='best', mounted=False)
    assert rp['count'] == 3 and rp['per_array'] == {'A': 2, 'B': 1}
    assert (rp['verdict'], rp['half_on'], rp['halves'], rp['ack_key']) == ('half_on', 'A', ['A'], 'half_on:A')
    assert rp['odd_for_two'] == {'count': 4, 'arrays': ['A', 'B']}
    # with a fifth LUN one more beats one fewer
    rp = R.region_plan(stores('A', 'A', 'A', 'B', 'B'), [], target=4, mode='best', mounted=False)
    assert rp['count'] == 5 and rp['per_array'] == {'A': 3, 'B': 2} and rp['halves'] == ['A']
    # the extra one goes to the primary array
    rp = R.region_plan(stores('A', 'A', 'B', 'B'), [], target=4, primary='B', mode='best', mounted=False)
    assert rp['per_array'] == {'A': 1, 'B': 2} and rp['half_on'] == 'B'
    # target 5 with four LUNs, and a running domain at 2 and 2 that rebalances
    assert R.region_plan(stores('A', 'A', 'B', 'B'), [], target=5, mode='best', mounted=False)['count'] == 3
    luns = [lun('a1', 'A', position=1), lun('b1', 'B', position=2), lun('a2', 'A', position=3),
            lun('b2', 'B', position=4)]
    rp = R.region_plan(luns, ['a1', 'b1', 'a2', 'b2'], target=4, mode='best', mounted=True)
    assert rp['remove'] == ['b2'] and rp['per_array'] == {'A': 2, 'B': 1}
    # an odd count from the rule stays as it is
    rp = R.region_plan(stores('A', 'A', 'B', 'B', 'B'), [], target=5, mode='best', mounted=False)
    assert rp['count'] == 5 and rp['odd_for_two'] is None


def test_a_new_lun_on_two_arrays_comes_in_only_where_the_count_stays_odd():
    luns = [lun('a1', 'A', position=1), lun('b1', 'B', position=2), lun('a2', 'A', position=3), lun('b2', 'B')]
    # 2 and 1 now: a fourth region would put half on each
    rp = R.region_plan(luns, ['a1', 'b1', 'a2'], target=4, mode='fill', mounted=True)
    assert rp['add'] == [] and rp['per_array'] == {'A': 2, 'B': 1}
    # 2 and 2 now: a fifth region on either array ends the even split
    luns = [lun('a1', 'A', position=1), lun('b1', 'B', position=2), lun('a2', 'A', position=3),
            lun('b2', 'B', position=4), lun('a3', 'A')]
    rp = R.region_plan(luns, ['a1', 'b1', 'a2', 'b2'], target=4, mode='fill', mounted=True)
    assert rp['add'] == ['a3'] and rp['per_array'] == {'A': 3, 'B': 2} and rp['halves'] == ['A']


def test_an_even_split_that_stays_names_both_arrays():
    # fill only adds and no LUN is left: either outage fences, and the key names both
    luns = [lun('a1', 'A', position=1), lun('b1', 'B', position=2), lun('a2', 'A', position=3),
            lun('b2', 'B', position=4)]
    rp = R.region_plan(luns, ['a1', 'b1', 'a2', 'b2'], target=4, mode='fill', mounted=True)
    assert rp['count'] == 4 and rp['odd_for_two'] is None
    assert (rp['verdict'], rp['halves'], rp['ack_key']) == ('half_on', ['A', 'B'], 'half_on:A,B')
    # one more would be two past target 3
    rp = R.region_plan(luns + [lun('a3', 'A')], ['a1', 'b1', 'a2', 'b2'], target=3, mode='fill', mounted=True)
    assert rp['count'] == 4 and rp['halves'] == ['A', 'B']
    # two heartbeat LUNs always carry a region: 1 and 1
    rp = R.region_plan([lun('h1', 'A', 'heartbeat'), lun('h2', 'B', 'heartbeat')], [], target=4, mode='best',
                       mounted=False)
    assert rp['halves'] == ['A', 'B'] and rp['ack_key'] == 'half_on:A,B'
    # the primary one comes first, the key stays the same
    assert R.halves({'A': 2, 'B': 2}, 4, primary='B') == ['B', 'A']
    assert R.ack_key(['B', 'A']) == R.ack_key(['A', 'B']) != R.ack_key('A')
    assert R.halves({'A': 2, 'B': 1, 'C': 1}, 4) == ['A'] and R.halves({'A': 3}, 3) == []
