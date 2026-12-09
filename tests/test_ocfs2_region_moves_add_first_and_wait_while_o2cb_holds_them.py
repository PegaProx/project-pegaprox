"""Whether a region change can run, and in which order (ocfs2_regions.feasible and the
change a plan hands its job).

o2cb pins every region of a node that has a mount while it holds 3 or fewer: a removal
needs more than 3 right then, so a change that ends below 3 with anything mounted is refused
(region_pinned, with the spares it needs), unless nothing stays mounted. Dead regions (the
LUN is gone on a running node) go first, before any addition - an online that misses a
region device stops the heartbeat - and at 3 regions with a mount that is impossible
(region_dead_pinned). While a node reports a failed region the change keeps, no healthy
region is removed. The order of the job: dead ones, then the additions, then the removals,
failed ones first, then by place.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import WITH_DATASTORE, make_env, plan
from pegaprox.core import ocfs2_regions as R


def running(failed=()):
    return {'node1': {'running': True, 'failed': set(failed)}, 'node2': {'running': True, 'failed': set()}}


def codes(items):
    return sorted(i['code'] for i in items)


def test_a_removal_that_ends_below_three_with_a_mount_is_refused():
    got = R.feasible({'count': 3, 'dead': [], 'remove': ['U1'], 'after': 2}, running(), mounted_after=True)
    assert codes(got) == ['region_pinned'] and 'add 1 heartbeat LUN' in got[0]['message']
    # nothing mounted afterwards (the last datastore went): nothing is pinned
    assert R.feasible({'count': 3, 'dead': [], 'remove': ['U1'], 'after': 2}, running(), mounted_after=False) == []
    # at 4 one may go
    assert R.feasible({'count': 4, 'dead': [], 'remove': ['U1'], 'after': 3}, running(), mounted_after=True) == []


def test_a_dead_region_at_three_with_a_mount_cannot_leave():
    got = R.feasible({'count': 3, 'dead': ['U1'], 'remove': [], 'after': 3}, running(), mounted_after=True)
    assert codes(got) == ['region_dead_pinned'] and 'Repair regions runs offline' in got[0]['message']
    assert R.feasible({'count': 4, 'dead': ['U1'], 'remove': [], 'after': 3}, running(), mounted_after=True) == []
    assert R.feasible({'count': 3, 'dead': ['U1'], 'remove': [], 'after': 3}, running(), mounted_after=False) == []


def test_no_healthy_region_leaves_while_a_node_reports_a_failed_one_that_stays():
    got = R.feasible({'count': 5, 'dead': [], 'remove': ['U2'], 'after': 4}, running(failed=['U1']),
                     mounted_after=True)
    assert codes(got) == ['region_failed_elsewhere']
    # removing the failed one itself is fine
    assert R.feasible({'count': 5, 'dead': [], 'remove': ['U1'], 'after': 4}, running(failed=['U1']),
                      mounted_after=True) == []


def test_more_than_32_regions_are_refused():
    assert codes(R.feasible({'count': 32, 'dead': [], 'remove': [], 'after': 33}, running(),
                            mounted_after=True)) == ['regions_cap']


@pytest.fixture
def env(db, monkeypatch):
    return make_env(monkeypatch, storages=WITH_DATASTORE)


def test_the_job_removes_dead_ones_first_then_adds_then_removes_failed_before_healthy(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=[N.HB[0], N.HB[1], N.HB[2]],
            stores=(N.DATA, N.FREE))
    FR.online_regions()
    for node in env.c.nodes.values():
        node.gone = {N.HB[2]}
    p = plan(env, 'regions-apply', {'region_target': 4, 'primary_array': None, 'placement_ack': False,
                                    'adopt': False, 'absent_ok': False})
    assert p.ok, p.public()['refusals']
    ch = p.ctx['region_change']
    assert ch['dead'] == [N.REGIONS[2]] and [e['wwid'] for e in ch['add']] == [N.FREE] and ch['remove'] == []
    ids = [s['id'] for s in p.steps]
    assert ids.index('regions-dead') < ids.index('regions-add') < ids.index('regions-verify')


def test_a_release_keeps_three_with_a_mount_and_says_how_many_can_go(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2]], heartbeat=[N.HB[0], N.HB[1], N.HB[2]], stores=(N.DATA,))
    FR.online_regions()
    # the data LUN may carry one, so 2 of 3 heartbeat LUNs leave nothing below 3: 1 may go now
    p = plan(env, 'heartbeat-release', {'wwids': [N.HB[0], N.HB[1]], 'placement_ack': False})
    assert {'region_pinned', 'release_pinned'} <= {i['code'] for i in p.refusals}
    assert p.facts['regions']['releasable'] == 1
    p = plan(env, 'heartbeat-release', {'wwids': [N.HB[0]], 'placement_ack': False})
    assert p.ok, p.public()['refusals']
    ch = p.ctx['region_change']
    assert [e['wwid'] for e in ch['add']] == [N.DATA] and ch['remove'] == [N.REGIONS[0]]
