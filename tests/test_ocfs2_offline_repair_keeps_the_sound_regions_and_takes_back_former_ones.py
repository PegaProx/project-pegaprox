"""Repair regions with the domain down, at 3 regions with a failed one (ocfs2_regions
_plan_offline, _run_offline; the advice of region_pinned).

The domain of the lab: the regions data1, data2 and a heartbeat LUN, the heartbeat LUN unmapped
on the array (its map stays, without a path), and two free LUNs that carry regions this domain
had before. The repair with the domain down:

  * removes the failed region and keeps both sound ones; the plan's facts name the removal
  * takes back the former regions as they are, without mkfs and without a typed WWID, up to
    the region target, and the job reads each region on every node before the domain goes
    down
  * keeps two sound regions as two where no LUN is free, says so (regions_two) and what to map
  * takes a former region before an empty LUN, and formats an empty one only with its WWID
    typed; a large free LUN is not formatted on its own
  * the refusal of the online repair says what the repair with the domain down would leave,
    a single region as such

MK Dec 2026
"""
import pytest

import _ocfs2_flows as FLW
import _ocfs2_node as N
import _ocfs2_fake_kernel as FK
import _ocfs2_fake_regions as FR
from _ocfs2_fake_kernel import fail
from _ocfs2_flows import CID, NODES, plan, run_job
from pegaprox.core import ocfs2_flows as FL, ocfs2_jobs, ocfs2_state
from test_ocfs2_a_failed_region_at_three_regions_names_the_ways_that_work import pathless

APPLY = {'region_target': None, 'primary_array': None, 'placement_ack': False, 'adopt': False, 'absent_ok': False}
OFFLINE = dict(APPLY, offline=True)
HB2 = FR.UUIDS[N.HB[1]]
FREE_UUID = FR.UUIDS[N.FREE]


def _former(env, wwid, k):
    env.c.formatted[wwid] = {'uuid': N.REGIONS[k], 'label': f'{N.CLUSTER}-hb{k + 1}', 'cluster': N.CLUSTER,
                             'kind': 'heartbeat', 'slots': 0, 'features': FLW.MKFS_FEATURES}


def _other_cluster(env, wwid):
    env.c.formatted[wwid] = {'uuid': 'C000000000000000000000000000000' + wwid[-1], 'label': 'ppzzzzzzzzzz-hb1',
                             'cluster': 'ppzzzzzzzzzz', 'kind': 'heartbeat', 'slots': 0}


@pytest.fixture
def env(db, monkeypatch):
    """The lab at 3 regions: data1 (DATA), data2 (FREE) and hb2 (HB[1]) in that order, both
    datastores mounted everywhere, hb2 unmapped and failed; hb1 (HB[0]) and hb3 (HB[2]) free with
    the regions they carried for this domain."""
    e = FK.env(monkeypatch)
    FR.seed(e.c, regions=[N.DATA, N.FREE, N.HB[1]], heartbeat=[N.HB[1]], stores=(N.DATA, N.FREE))
    e.c.formatted[N.HB[1]]['label'] = f'{N.CLUSTER}-hb2'
    _former(e, N.HB[0], 0)
    _former(e, N.HB[2], 2)
    fail(e, N.HB[1])
    pathless(monkeypatch, N.HB[1])
    return e


def _regions():
    return [r['uuid'] for r in ocfs2_state.list_domains(CID)[0]['regions']]


def _codes(p):
    return {i['code'] for i in p.items}


def test_the_failed_region_goes_the_sound_ones_stay_and_the_former_ones_come_back(env):
    p = plan(env, 'regions-apply', OFFLINE)
    assert p.ok, p.public()['refusals']
    r = p.facts['regions']
    assert [x['wwid'] for x in r['before']] == [N.DATA, N.FREE, N.HB[1]]
    assert [x['wwid'] for x in r['after']] == [N.DATA, N.FREE, N.HB[0], N.HB[2]]
    assert r['remove'] == [N.HB[1]] and r['add'] == [N.HB[0], N.HB[2]]
    assert (r['count_before'], r['count_after'], r['tolerance_after']) == (3, 4, 1)
    assert r['take_back'] == [N.HB[0], N.HB[2]] and r['formats'] == []
    assert p.public()['confirm']['type_text'] == []
    assert not {'regions_single', 'regions_two', 'heartbeat_lun_planned'} & _codes(p)
    back = [i['message'] for i in p.items if i['code'] == 'heartbeat_lun_former_region']
    assert len(back) == 2 and all('nothing is formatted' in m for m in back)
    # the bit hb2 left (number 2) is cleared by the region that takes number 2 when o2cb starts again
    (cleared,) = [i for i in p.items if i['code'] == 'failed_bit_cleared']
    assert cleared['message'].startswith('o2cb numbers the regions from 0 when the job starts it again')
    assert [s['id'] for s in p.public()['steps']] == ['recheck', 'superblock', 'hold', 'unmount', 'o2cb-stop',
                                                      'regions-offline', 'database', 'o2cb-start', 'release', 'mount']
    row = run_job(env, 'regions-apply', OFFLINE)
    assert row['state'] == 'done', row
    assert _regions() == [N.DATA_UUID, FREE_UUID, N.REGIONS[0], N.REGIONS[2]]
    assert env.c.called('mkfs') == []
    sbs = env.c.called('superblock')
    assert {(n, w) for n, _k, w in sbs} >= {(n, w) for n in NODES for w in (N.HB[0], N.HB[2])}
    # every region read before the domain went down
    first_hold = min(k for k, c in enumerate(env.c.calls) if c[1].startswith('units:') and 'leave-hold' in c[1])
    assert max(k for k, c in enumerate(env.c.calls) if c[1] == 'superblock') < first_hold
    for n, node in env.c.nodes.items():
        assert FR.node_regions(env.c, n) == _regions(), n
        assert node.online and node.maint_marker is None, n
        assert node.mounts == {'ocfsdata': N.DATA, 'ocfsfree': N.FREE}, n
        assert env.k.failed[n] == set(), n
    d = ocfs2_state.list_domains(CID)[0]
    assert {lun['wwid']: lun['role'] for lun in d['luns']} == \
        {N.DATA: 'datastore', N.FREE: 'datastore', N.HB[0]: 'heartbeat', N.HB[2]: 'heartbeat'}


def test_the_online_repair_names_what_the_repair_with_the_domain_down_leaves(env):
    p = plan(env, 'regions-apply', APPLY)
    (pin,) = [i for i in p.refusals if i['code'] == 'region_pinned']
    assert pin['message'].endswith(
        f'With the domain down, Repair regions keeps 2 region(s) whose LUN is there, takes back {N.HB[0]}, '
        f'{N.HB[2]}, which carry a former region of this domain (nothing is formatted) and ends with 4 region(s).')


def test_without_a_free_lun_two_sound_regions_stay_two_and_the_plan_says_what_to_map(env):
    _other_cluster(env, N.HB[0])
    _other_cluster(env, N.HB[2])
    p = plan(env, 'regions-apply', OFFLINE)
    assert p.ok, p.public()['refusals']
    r = p.facts['regions']
    assert [x['wwid'] for x in r['after']] == [N.DATA, N.FREE] and r['remove'] == [N.HB[1]]
    assert (r['count_after'], r['verdict_after']) == (2, 'one_array')
    # hb2 ran as number 2: two regions, numbered 0 and 1 when o2cb starts again, leave its bit
    (stay,) = [i for i in p.items if i['code'] == 'failed_bit_stays']
    assert 'with 2 regions they may lose 0 more before they fence either way' in stay['message']
    (two,) = [i for i in p.items if i['code'] == 'regions_two']
    assert two['severity'] == 'warning'
    assert 'no LUN is free to take one in this job: map a LUN of 32 MiB or more to every node' in two['message']
    assert 'regions_single' not in _codes(p)
    (pin,) = [i for i in plan(env, 'regions-apply', APPLY).refusals if i['code'] == 'region_pinned']
    assert pin['message'].endswith('keeps 2 region(s) whose LUN is there and ends with 2 region(s). Two regions '
                                   'tolerate no failure either: add a heartbeat LUN once the domain is back.')
    row = run_job(env, 'regions-apply', OFFLINE)
    assert row['state'] == 'done', row
    assert _regions() == [N.DATA_UUID, FREE_UUID]


def test_a_former_region_comes_before_an_empty_lun(env):
    # hb1 empty now, hb3 still the former region: one more region gives the target of 3
    del env.c.formatted[N.HB[0]]
    p = plan(env, 'regions-apply', dict(OFFLINE, region_target=3))
    assert p.ok, p.public()['refusals']
    r = p.facts['regions']
    assert r['add'] == [N.HB[2]] and r['take_back'] == [N.HB[2]] and r['formats'] == []
    assert p.public()['confirm']['type_text'] == []


def test_an_empty_lun_is_formatted_only_with_its_wwid_typed(env):
    del env.c.formatted[N.HB[0]]
    _other_cluster(env, N.HB[2])
    p = plan(env, 'regions-apply', OFFLINE)
    assert p.ok, p.public()['refusals']
    r = p.facts['regions']
    assert r['add'] == [N.HB[0]] and r['formats'] == [N.HB[0]] and r['take_back'] == []
    assert p.public()['confirm']['type_text'] == [N.HB[0][-8:]]
    (fmt,) = [i for i in p.items if i['code'] == 'heartbeat_lun_planned']
    assert f'{N.HB[0]} is formatted as {N.CLUSTER}-hb1' in fmt['message']
    assert [s['id'] for s in p.public()['steps']][:3] == ['recheck', 'mkfs_heartbeat', 'superblock']
    with pytest.raises(ocfs2_jobs.Refused) as e:
        FL.start('regions-apply', CID, env.mgr, OFFLINE, p.digest(), user='root', typed=[])
    assert e.value.code == 'typed'
    row = run_job(env, 'regions-apply', OFFLINE)
    assert row['state'] == 'done', row
    (mk,) = env.c.called('mkfs')
    assert mk[2]['WWID'] == N.HB[0] and mk[2]['LABEL'] == f'{N.CLUSTER}-hb1'
    assert _regions() == [N.DATA_UUID, FREE_UUID, env.c.formatted[N.HB[0]]['uuid']]


def test_a_large_free_lun_is_not_formatted_on_its_own(db, monkeypatch):
    # the regions of the older lab: hb1, hb2 and the datastore, hb2 without a path; FREE is
    # empty and free, but 100 GiB
    e = FK.env(monkeypatch)
    FR.seed(e.c, regions=[N.HB[0], N.HB[1], N.DATA], heartbeat=[N.HB[0], N.HB[1]], stores=(N.DATA,))
    _other_cluster(e, N.HB[2])
    fail(e, N.HB[1])
    pathless(monkeypatch, N.HB[1])
    p = plan(e, 'regions-apply', OFFLINE)
    assert p.ok, p.public()['refusals']
    assert [x['wwid'] for x in p.facts['regions']['after']] == [N.HB[0], N.DATA]
    assert p.facts['regions']['formats'] == [] and 'regions_two' in _codes(p)


def test_the_advice_says_when_the_repair_with_the_domain_down_leaves_a_single_region(env, monkeypatch):
    _other_cluster(env, N.HB[0])
    _other_cluster(env, N.HB[2])
    fail(env, N.FREE)
    pathless(monkeypatch, N.FREE)
    p = plan(env, 'regions-apply', APPLY)
    (pin,) = [i for i in p.refusals if i['code'] == 'region_pinned']
    assert 'keeps 1 region(s) whose LUN is there and ends with 1 region(s). That is a single region' in pin['message']
    assert 'Map a LUN of 32 MiB or more to every node first' in pin['message']
    p = plan(env, 'regions-apply', OFFLINE)
    assert p.facts['regions']['remove'] == [N.FREE, N.HB[1]]
    assert 'regions_single' in _codes(p)


def test_the_iscsi_targets_of_a_lun_it_takes_go_to_the_nodes_and_the_database(env):
    # the domain knew one portal; the LUNs it takes back answer on both
    ocfs2_state.update_domain(N.CLUSTER, CID, targets=FR.TARGETS[:1])
    p = plan(env, 'regions-apply', OFFLINE)
    assert p.ok, p.public()['refusals']
    assert p.ctx['offline']['targets'] == sorted(FR.TARGETS)
    (step,) = [s for s in p.public()['steps'] if s['id'] == 'regions-offline']
    assert step['text'].endswith('with the iSCSI targets of the LUNs it takes')
    row = run_job(env, 'regions-apply', OFFLINE)
    assert row['state'] == 'done', row
    assert sorted(ocfs2_state.list_domains(CID)[0]['targets']) == sorted(FR.TARGETS)
    for n, node in env.c.nodes.items():
        conf = node.files[FLW.F.DOMAIN_CONF]
        assert all(t in conf for t in FR.TARGETS), n
