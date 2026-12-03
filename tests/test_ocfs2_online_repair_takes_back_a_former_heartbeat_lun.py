"""Repair regions while the domain runs, with a failed region and a free LUN that carries a
region this domain had (ocfs2_regions _online_take_back, run_regions_apply).

The lab at 4 regions: data1, data2 and two heartbeat LUNs, one of them unmapped on the array
(its map stays without a path) and failed, and the heartbeat LUN Release gave back mapped and
free. The repair online:

  * takes the free former region back in the same job, as the repair with the domain down
    does: no mkfs, no typed WWID, the checks of Add heartbeat LUN, and its region read on
    every node before anything moves; the failed region leaves first and the new one takes
    its number, so no node keeps the failed bit and the domain keeps its 4 regions
  * reads the nodes fully once where a region is dead or failed, and the advice of a refusal
    takes that read instead of one of its own
  * takes nothing back at 3 regions with a mount: o2cb keeps the failed region until the
    addition, and no heartbeat LUN is added while it keeps one; the refusal and its two
    regions warning name the ways that work, and none may stall is the least it says

MK Dec 2026
"""
import pytest

import _ocfs2_flows as FLW
import _ocfs2_node as N
import _ocfs2_fake_kernel as FK
import _ocfs2_fake_regions as FR
from _ocfs2_fake_kernel import fail
from _ocfs2_flows import CID, NODES, plan, run_job
from pegaprox.core import ocfs2_flows as FL, ocfs2_state
from test_ocfs2_a_failed_region_at_three_regions_names_the_ways_that_work import pathless

APPLY = {'region_target': None, 'primary_array': None, 'placement_ack': False, 'adopt': False, 'absent_ok': False}


def _former(env, wwid, k):
    env.c.formatted[wwid] = {'uuid': N.REGIONS[k], 'label': f'{N.CLUSTER}-hb{k + 1}', 'cluster': N.CLUSTER,
                             'kind': 'heartbeat', 'slots': 0, 'features': FLW.MKFS_FEATURES}


def _lab(monkeypatch, heartbeat):
    e = FK.env(monkeypatch)
    FR.seed(e.c, regions=[N.DATA, N.FREE] + heartbeat, heartbeat=heartbeat, stores=(N.DATA, N.FREE))
    _former(e, N.HB[0], 0)
    fail(e, N.HB[2])
    pathless(monkeypatch, N.HB[2])
    return e


@pytest.fixture
def env(db, monkeypatch):
    """data1 (DATA), data2 (FREE), hb2 (HB[1]) and hb3 (HB[2]), both datastores mounted; hb3
    unmapped on the array and failed, hb1 (HB[0]) free with the region it had."""
    return _lab(monkeypatch, [N.HB[1], N.HB[2]])


@pytest.fixture
def env3(db, monkeypatch):
    """The same at 3 regions: data1, data2 and the failed hb3."""
    return _lab(monkeypatch, [N.HB[2]])


def _regions():
    return [r['uuid'] for r in ocfs2_state.list_domains(CID)[0]['regions']]


def _codes(p):
    return {i['code'] for i in p.items}


def test_the_failed_region_leaves_and_the_former_one_takes_its_number_in_one_job(env):
    bit = env.k.nums['node1'][FR.UUIDS[N.HB[2]]]
    assert env.k.failed['node1'] == {bit}
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok, p.public()['refusals']
    r = p.facts['regions']
    assert r['remove'] == [N.HB[2]] and r['add'] == [N.HB[0]] and r['take_back'] == [N.HB[0]]
    assert (r['count_before'], r['count_after'], r['tolerance_after']) == (4, 4, 1)
    assert p.public()['confirm']['type_text'] == []
    (back,) = [i for i in p.items if i['code'] == 'heartbeat_lun_former_region']
    assert 'nothing is formatted' in back['message']
    assert 'failed_bit_cleared' in _codes(p) and 'failed_bit_stays' not in _codes(p)
    steps = [s['id'] for s in p.public()['steps']]
    assert steps[:2] == ['recheck', 'superblock']
    assert steps.index('regions-failed') < steps.index('regions-add')
    row = run_job(env, 'regions-apply', APPLY)
    assert row['state'] == 'done', row
    done = [s['step'] for s in row['steps'] if s['state'] == 'ok']
    assert done.index('recheck') < done.index('superblock') < done.index('regions-failed') < done.index('regions-add')
    assert _regions() == [N.DATA_UUID, FR.UUIDS[N.FREE], FR.UUIDS[N.HB[1]], N.REGIONS[0]]
    assert env.c.called('mkfs') == []
    # its region read on every node before the first region moved
    sbs = [k for k, c in enumerate(env.c.calls) if c[1] == 'superblock' and c[2] == N.HB[0]]
    first = min(k for k, c in enumerate(env.c.calls) if c[1] == 'region')
    assert {env.c.calls[k][0] for k in sbs} == set(NODES) and max(sbs) < first
    for n in NODES:
        assert env.k.nums[n][N.REGIONS[0]] == bit and env.k.failed[n] == set(), n
        assert FR.node_regions(env.c, n) == _regions(), n
    d = ocfs2_state.list_domains(CID)[0]
    assert {lun['wwid']: lun['role'] for lun in d['luns'] if lun['position'] is not None}[N.HB[0]] == 'heartbeat'
    # hb2 carries -hb1 as well and held its number first: it keeps it, one number per region
    assert {k['wwid']: k['n'] for k in d['known_regions'] if k['wwid'] in (N.HB[0], N.HB[1])} == \
        {N.HB[1]: 1, N.HB[0]: None}


def test_a_former_lun_that_reads_otherwise_in_the_job_stops_it_before_anything_moves(env):
    def moved(_p):
        # another region lands on the LUN between the plan and the job
        env.c.formatted[N.HB[0]] = dict(env.c.formatted[N.HB[0]], uuid='C0000000000000000000000000000009')
    row = run_job(env, 'regions-apply', APPLY, before=moved)
    assert row['state'] == 'failed' and row['error'].startswith(f'The region on {N.HB[0]} reads otherwise'), row
    assert [c for c in env.c.calls if c[1] == 'region'] == []
    assert _regions() == [N.DATA_UUID, FR.UUIDS[N.FREE], FR.UUIDS[N.HB[1]], FR.UUIDS[N.HB[2]]]


def test_only_a_repair_with_a_dead_or_failed_region_reads_the_nodes_fully_and_only_once(env, monkeypatch):
    reads = []
    real = FL._probe

    def probe(mgr, nodes, online, full):
        reads.append(full)
        return real(mgr, nodes, online, full)
    monkeypatch.setattr(FL, '_probe', probe)
    plan(env, 'regions-apply', APPLY)
    assert reads == [False, True]


def test_nothing_is_taken_back_at_three_regions_and_the_two_regions_warning_names_what_works(env3, monkeypatch):
    env = env3
    reads = []
    real = FL._probe

    def probe(mgr, nodes, online, full):
        reads.append(full)
        return real(mgr, nodes, online, full)
    monkeypatch.setattr(FL, '_probe', probe)
    p = plan(env, 'regions-apply', APPLY)
    assert not p.ok
    (pin,) = [i for i in p.refusals if i['code'] == 'region_pinned']
    assert 'With the domain down, Repair regions keeps 2 region(s) whose LUN is there, takes back' in pin['message']
    # the advice of the refusal comes from the plan's own full read
    assert reads.count(True) == 1
    assert 'take_back' in p.facts['regions'] and p.facts['regions']['take_back'] == []
    (two,) = [i for i in p.items if i['code'] == 'regions_two']
    assert 'bring the LUN of the failed or gone region back, or run Repair regions with Take the domain down' \
        in two['message']
    assert 'Add heartbeat LUN' not in two['message']
    assert p.facts['regions']['tolerance_after'] == 0


def test_the_steps_of_the_repair_with_the_domain_down_count_what_they_name(env3):
    p = plan(env3, 'regions-apply', dict(APPLY, offline=True, region_target=3))
    assert p.ok, p.public()['refusals']
    assert p.facts['regions']['take_back'] == [N.HB[0]]
    steps = {s['id']: s['text'] for s in p.public()['steps']}
    assert steps['superblock'] == f'Read the region on {N.HB[0]} on every node'
    assert steps['mount'].startswith('Mount ocfsdata, ocfsfree where they were mounted')
