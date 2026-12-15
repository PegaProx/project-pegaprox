"""A fast dead time that the spread of the heartbeat regions allowed, without the admin's
typed word on the measured paths, holds only while no array carries half of the regions
(core/ocfs2_regions.py, every plan that moves regions).

A change that ends the spread is refused: afterwards a routine controller failover of the
array that carries half of them, longer than the short dead time, fences every node. A repair
cannot wait, and a change on regions that lost the spread already makes nothing worse: both
say it as a warning. A domain whose fast dead time rests on the measured paths, and one with
the standard dead time, hear nothing of it. The status warns as well (the dead time tests).

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import CID, WITH_DATASTORE, make_env, plan
from pegaprox.core import ocfs2_flows as FL, ocfs2_regions as R, ocfs2_state

ARRAYS = {N.HB[0]: 'array-a', N.HB[1]: 'array-b', N.DATA: 'array-c'}


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, storages=WITH_DATASTORE)
    FR.online_regions()
    FR.seed(e.c, regions=[N.HB[0], N.HB[1], N.DATA], heartbeat=N.HB[:2], stores=(N.DATA,), arrays=ARRAYS)
    return e


def _add_on_array_a(env):
    # a fourth region on array-a: it then carries 2 of 4, half of them
    return plan(env, 'heartbeat-add', {'wwid': N.HB[2], 'array': 'array-a', 'placement_ack': True})


def _codes(p, severity):
    return {i['code'] for i in p.items if i['severity'] == severity}


def test_a_change_that_ends_the_spread_of_a_fast_dead_time_is_refused(env):
    ocfs2_state.set_dead_time(N.CLUSTER, CID, threshold=21, mode='fast', expect_threshold=61, basis='spread')
    p = _add_on_array_a(env)
    assert 'dead_time_fast_spread_lost' in _codes(p, 'refusal')
    item = next(i for i in p.refusals if i['code'] == 'dead_time_fast_spread_lost')
    assert '(40 s)' in item['message'] and 'standard dead time first' in item['message']
    # a row that does not say what allowed its fast dead time counts as resting on the spread
    ocfs2_state.set_dead_time(N.CLUSTER, CID, threshold=21, mode='fast', expect_threshold=21)
    assert 'dead_time_fast_spread_lost' in _codes(_add_on_array_a(env), 'refusal')


@pytest.mark.parametrize('mode,basis', [('fast', 'measured'), ('standard', '')])
def test_a_dead_time_that_does_not_rest_on_the_spread_hears_nothing_of_it(env, mode, basis):
    ocfs2_state.set_dead_time(N.CLUSTER, CID, threshold=21 if mode == 'fast' else 31, mode=mode,
                              expect_threshold=61, basis=basis)
    p = _add_on_array_a(env)
    assert not any(i['code'] == 'dead_time_fast_spread_lost' for i in p.items)
    assert p.ok, p.public()['refusals']


def _items(d, after, before, repair):
    p = FL.Plan('regions-apply', CID, {})
    rp = {'per_array': after, 'count': sum(after.values())}
    R._fast_items(p, d, rp, before, sum(before.values()), repair=repair)
    return [(i['code'], i['severity']) for i in p.items]


FAST = {'dead_time': 'fast', 'dead_time_basis': 'spread', 'threshold': 21}


def test_a_repair_or_regions_that_lost_the_spread_before_say_it_as_a_warning():
    spread, lost = {'a': 1, 'b': 1, 'c': 1}, {'a': 2, 'b': 1}
    assert _items(FAST, lost, spread, repair=False) == [('dead_time_fast_spread_lost', 'refusal')]
    assert _items(FAST, lost, spread, repair=True) == [('dead_time_fast_spread_lost', 'warning')]
    assert _items(FAST, lost, {'a': 2, 'b': 1}, repair=False) == [('dead_time_fast_spread_lost', 'warning')]
    # an array no one can tell is no spread
    assert _items(FAST, {'a': 1, 'b': 1, '?': 1}, spread, repair=False) == [('dead_time_fast_spread_lost', 'refusal')]
    assert _items(FAST, spread, lost, repair=False) == []
    assert _items(dict(FAST, dead_time_basis='measured'), lost, spread, repair=False) == []
    assert _items({'dead_time': 'standard', 'threshold': 31}, lost, spread, repair=False) == []
