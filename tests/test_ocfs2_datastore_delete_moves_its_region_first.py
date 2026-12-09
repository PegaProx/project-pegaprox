"""Removing a datastore whose LUN carries a heartbeat region (ocfs2_flows datastore-delete
with ocfs2_regions).

The plan says what happens to the region: none (the LUN carries none), moved (another LUN
takes its place first), removed (none has to), kept (it stays a heartbeat LUN, on request).
A move that would leave fewer than 3 regions while something stays mounted is refused, as is
removing the only region, unless the LUN is kept as a heartbeat LUN; with the last datastore
gone nothing is mounted and nothing is pinned. A move that puts half the regions on one array
needs the admin's word. The region change runs after the unmount and before the storage is
dropped, so a failure there takes everything back.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import CID, WITH_DATASTORE, make_env, plan, run_job
from pegaprox.core import ocfs2_files as F, ocfs2_state

FREE_STORAGE = {'storage': 'ocfsfree', 'type': 'dir', 'path': '/mnt/pve/ocfsfree', 'content': 'images', 'shared': 1,
                'is_mountpoint': 'yes'}


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, storages=WITH_DATASTORE)
    e.pve.data['/storage'].append(dict(FREE_STORAGE))
    for n in ('node1', 'node2', 'node3'):
        e.pve.data[f'/nodes/{n}/storage/ocfsfree/content'] = []
    FR.online_regions()
    return e


def regions():
    return [r['wwid'] for r in ocfs2_state.list_domains(CID)[0]['regions']]


def test_a_datastore_that_carries_no_region_goes_as_before(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2]], heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    p = plan(env, 'datastore-delete', {'storeid': 'ocfsfree'})
    assert p.ok and p.facts['region_outcome'] == 'none' and not p.ctx.get('region_change')
    assert 'regions-check' not in [s['id'] for s in p.steps]


def test_a_region_moves_to_another_lun_before_the_storage_goes(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.DATA], heartbeat=[N.HB[0], N.HB[1]], stores=(N.DATA, N.FREE))
    p = plan(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert p.ok, p.public()['refusals']
    assert p.facts['region_outcome'] == 'moved' and p.facts['regions']['add'] == [N.FREE]
    ids = [s['id'] for s in p.steps]
    assert ids.index('files') < ids.index('regions-add') < ids.index('regions-remove') < ids.index('storage')
    row = run_job(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert row['state'] == 'done', row
    assert regions() == [N.HB[0], N.HB[1], N.FREE]
    assert ocfs2_state.wwids_in_use().get(N.DATA) is None
    for n in env.c.nodes:
        assert FR.node_regions(env.c, n) == [N.REGIONS[0], N.REGIONS[1], FR.UUIDS[N.FREE]]


def test_at_three_without_a_spare_the_move_is_refused_unless_the_lun_stays(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.DATA], heartbeat=[N.HB[0], N.HB[1]], stores=(N.DATA, N.FREE))
    ocfs2_state.set_lun(CID, N.FREE, region_pref='exclude')
    p = plan(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert 'region_pinned' in {i['code'] for i in p.refusals}
    p = plan(env, 'datastore-delete', {'storeid': 'ocfsdata', 'keep_as_heartbeat': True})
    assert p.ok and p.facts['region_outcome'] == 'kept' and not p.ctx.get('region_change')
    assert 'lun_stays_heartbeat' in {i['code'] for i in p.items}
    row = run_job(env, 'datastore-delete', {'storeid': 'ocfsdata', 'keep_as_heartbeat': True})
    assert row['state'] == 'done', row
    lun = next(x for x in ocfs2_state.list_domains(CID)[0]['luns'] if x['wwid'] == N.DATA)
    assert (lun['role'], lun['origin'], lun['former_storeid'], lun['position']) == ('heartbeat', 'kept', 'ocfsdata', 3)
    assert regions() == [N.HB[0], N.HB[1], N.DATA]


def test_the_only_region_does_not_go_without_keeping_its_lun(env):
    FR.seed(env.c, regions=[N.DATA], stores=(N.DATA,))
    p = plan(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert 'last_region' in {i['code'] for i in p.refusals}
    assert plan(env, 'datastore-delete', {'storeid': 'ocfsdata', 'keep_as_heartbeat': True}).ok


def test_with_the_last_datastore_gone_nothing_is_pinned(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.DATA], heartbeat=[N.HB[0], N.HB[1]], stores=(N.DATA,))
    p = plan(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert p.ok, p.public()['refusals']
    assert p.facts['region_outcome'] == 'removed' and p.facts['regions']['count_after'] == 2
    row = run_job(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert row['state'] == 'done', row
    assert regions() == [N.HB[0], N.HB[1]]


def test_a_move_that_puts_half_on_one_array_needs_the_admins_word(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA, N.FREE),
            arrays={N.HB[0]: 'east', N.HB[1]: 'west', N.HB[2]: 'north', N.DATA: 'south', N.FREE: 'east'})
    # the region on south moves to the only LUN left, on east: east then carries 2 of 4
    p = plan(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert 'placement_needs_ack' in {i['code'] for i in p.refusals}
    p = plan(env, 'datastore-delete', {'storeid': 'ocfsdata', 'placement_ack': True})
    assert p.ok, p.public()['refusals']
    assert p.facts['region_outcome'] == 'moved' and p.facts['regions']['acked']
    assert p.facts['regions']['half_on_array'] == 'east'


def test_a_failing_region_change_takes_the_whole_delete_back(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.DATA], heartbeat=[N.HB[0], N.HB[1]], stores=(N.DATA, N.FREE))
    env.c.region_kept = {('node2', N.DATA_UUID)}
    row = run_job(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert row['state'] == 'failed' and 'kernel kept it' in row['error']
    # the datastore is back: mounted, its storage enabled, its row and its region where they were
    assert regions() == [N.HB[0], N.HB[1], N.DATA]
    assert all(n.mounts.get('ocfsdata') == N.DATA for n in env.c.nodes.values())
    assert next(e for e in env.pve.data['/storage'] if e['storage'] == 'ocfsdata').get('disable') in (None, 0, '0')
    assert [s['storeid'] for s in ocfs2_state.list_domains(CID)[0]['datastores']] == ['ocfsdata', 'ocfsfree']


def test_a_datastore_held_offline_is_not_removed(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2]], heartbeat=list(N.HB), stores=(N.DATA, N.FREE), mounted=False)
    hold = {'reason': 'fsck', 'id': '0123456789abcdef', 'since': FR.FL.EPOCH, 'mode': 'check', 'node': 'node1',
            'remount': True, 'reenable': []}
    conf, _line = F.datastore_files(N.CLUSTER, {'storeid': 'ocfsfree', 'wwid': N.FREE, 'fs_uuid': FR.UUIDS[N.FREE],
                                                 'size_bytes': N.SIZES[N.FREE], 'localalloc_mb': 4096}, offline=hold)
    for node in env.c.nodes.values():
        node.install(F.manifest(conf)[0])
    p = plan(env, 'datastore-delete', {'storeid': 'ocfsfree'})
    assert 'datastore_offline' in {i['code'] for i in p.refusals}
    assert not p.ctx.get('region_change')
