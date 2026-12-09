"""Heartbeat LUNs on their own (ocfs2_regions heartbeat-add, heartbeat-release).

Adding one formats a small LUN every node sees as <cluster>-hbN, the smallest N free, after
the same checks a datastore LUN gets, and makes it a region on every node; it always carries
one, and may take the place of a data region where the rule says so. Releasing heartbeat
LUNs takes them off every node, other LUNs coming first where the domain needs them; a
release that would leave fewer than 3 regions with a mount is refused and says how many can
go now. That is also how a domain of three dedicated heartbeat LUNs moves its heartbeat to
the datastores. Both need online heartbeat changes switched on. A release that leaves half the
regions on each of two arrays names both: the outage of either one fences.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import CID, WITH_DATASTORE, make_env, plan, run_job
from pegaprox.core import ocfs2_state

FREE_STORAGE = {'storage': 'ocfsfree', 'type': 'dir', 'path': '/mnt/pve/ocfsfree', 'content': 'images', 'shared': 1,
                'is_mountpoint': 'yes'}


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, storages=WITH_DATASTORE)
    FR.online_regions()
    return e


def regions():
    return [(r['wwid'], r['role']) for r in ocfs2_state.list_domains(CID)[0]['regions']]


def test_a_heartbeat_lun_is_formatted_with_the_first_free_label_and_carries_a_region(env):
    FR.seed(env.c, regions=[N.HB[0], N.DATA], heartbeat=[N.HB[0]], stores=(N.DATA,))
    params = {'wwid': N.HB[1], 'array': '', 'placement_ack': False}
    p = plan(env, 'heartbeat-add', params)
    assert p.ok, p.public()['refusals']
    assert p.type_text == [N.HB[1][-8:]] and p.facts['label'] == f'{N.CLUSTER}-hb2'
    row = run_job(env, 'heartbeat-add', params)
    assert row['state'] == 'done', row
    assert regions() == [(N.HB[0], 'heartbeat'), (N.DATA, 'datastore'), (N.HB[1], 'heartbeat')]
    # the job logs each step the plan listed, the formatting with the label it gave
    logged = [s['step'] for s in row['steps'] if s['state'] == 'ok']
    assert {s['id'] for s in p.public()['steps']} - set(logged) == set(), logged
    assert logged.index('recheck') < logged.index('mkfs_heartbeat') < logged.index('superblock')
    assert any(s['step'] == 'mkfs_heartbeat' and f'formatted as {N.CLUSTER}-hb2' in s['message'] for s in row['steps'])
    mkfs = [c for c in env.c.calls if c[1] == 'mkfs']
    assert len(mkfs) == 1 and mkfs[0][2]['LABEL'] == f'{N.CLUSTER}-hb2' and mkfs[0][2]['KIND'] == 'heartbeat'
    lun = next(x for x in ocfs2_state.list_domains(CID)[0]['luns'] if x['wwid'] == N.HB[1])
    assert (lun['origin'], lun['uuid']) == ('formatted', env.c.formatted[N.HB[1]]['uuid'])


def test_a_lun_in_use_is_refused_for_a_heartbeat(env):
    FR.seed(env.c, regions=[N.HB[0], N.DATA], heartbeat=[N.HB[0]], stores=(N.DATA,))
    p = plan(env, 'heartbeat-add', {'wwid': N.THICK, 'array': '', 'placement_ack': False})
    assert not p.ok and {'lun_is_lvm_pv'} <= {i['code'] for i in p.refusals}


def test_both_need_online_heartbeat_changes(env):
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA,))
    FR.online_regions(False)
    assert 'switched_off_regions' in {i['code'] for i in plan(env, 'heartbeat-release', {
        'wwids': [N.HB[0]], 'placement_ack': False}).refusals}
    assert 'switched_off_regions' in {i['code'] for i in plan(env, 'heartbeat-add', {
        'wwid': N.FREE, 'array': '', 'placement_ack': False}).refusals}


def test_three_dedicated_heartbeat_luns_move_to_the_datastores(env):
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    env.pve.data['/storage'].append(dict(FREE_STORAGE))
    params = {'wwids': list(N.HB), 'placement_ack': False}
    p = plan(env, 'heartbeat-release', params)
    # two datastores can take two of them: the third would leave 2 with a mount
    assert 'release_pinned' in {i['code'] for i in p.refusals} and p.facts['regions']['releasable'] == 2
    row = run_job(env, 'heartbeat-release', {'wwids': N.HB[:2], 'placement_ack': False})
    assert row['state'] == 'done', row
    assert regions() == [(N.HB[2], 'heartbeat'), (N.DATA, 'datastore'), (N.FREE, 'datastore')]
    assert N.HB[0] not in ocfs2_state.wwids_in_use() and N.HB[1] not in ocfs2_state.wwids_in_use()
    for n in env.c.nodes:
        assert FR.node_regions(env.c, n) == [N.REGIONS[2], N.DATA_UUID, FR.UUIDS[N.FREE]]


def test_only_heartbeat_luns_are_released(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.DATA], heartbeat=N.HB[:2], stores=(N.DATA,))
    p = plan(env, 'heartbeat-release', {'wwids': [N.DATA], 'placement_ack': False})
    assert [i['code'] for i in p.refusals] == ['release_not_heartbeat']


def test_a_release_that_leaves_half_on_each_of_two_arrays_names_both(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA, N.FREE], heartbeat=list(N.HB), stores=(N.DATA, N.FREE),
            arrays={N.HB[0]: 'east', N.HB[1]: 'west', N.HB[2]: 'north', N.DATA: 'east', N.FREE: 'west'})
    env.pve.data['/storage'].append(dict(FREE_STORAGE))
    # north goes, nothing can take its place: 2 and 2, and the outage of either array fences
    p = plan(env, 'heartbeat-release', {'wwids': [N.HB[2]], 'placement_ack': False})
    (it,) = [i for i in p.refusals if i['code'] == 'placement_needs_ack']
    assert it['message'].startswith('East and west would each carry 2 of 4 regions: the outage of either one fences '
                                    'every node.')
    assert p.facts['regions']['half_on_arrays'] == ['east', 'west']
    p = plan(env, 'heartbeat-release', {'wwids': [N.HB[2]], 'placement_ack': True})
    assert p.ok, p.public()['refusals']
    (it,) = [i for i in p.items if i['code'] == 'placement_primary_array']
    assert it['message'] == 'East and west each carry half of the regions: the outage of either one fences every node.'
