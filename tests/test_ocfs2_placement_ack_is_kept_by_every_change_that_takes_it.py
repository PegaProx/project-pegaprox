"""The acknowledgement of a placement where one array, or each of two, carries half of the
heartbeat regions is kept with the domain by every change that takes it: Rebalance and a
heartbeat LUN added did so already, a release and the region change of a datastore created or
removed do too. The next look then reads it as acknowledged instead of warning again. A new
datastore whose LUN would split the regions evenly over two arrays stays out of them, and its
plan says why.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import CID, WITH_DATASTORE, make_env, plan, run_job
from pegaprox.core import ocfs2_state

FREE_STORAGE = {'storage': 'ocfsfree', 'type': 'dir', 'path': '/mnt/pve/ocfsfree', 'content': 'images', 'shared': 1,
                'is_mountpoint': 'yes'}
NEW = {'wwid': N.FREE, 'storeid': 'ocfsnew', 'slots': 0, 'snapshot_mode': 'internal'}


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, storages=WITH_DATASTORE)
    e.pve.data['/storage'].append(dict(FREE_STORAGE))
    for n in ('node1', 'node2', 'node3'):
        e.pve.data[f'/nodes/{n}/storage/ocfsfree/content'] = []
    FR.online_regions()
    return e


def kept():
    return ocfs2_state.list_domains(CID)[0]['placement_ack']


def test_a_release_keeps_the_acknowledgement_of_an_even_split(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA, N.FREE], heartbeat=list(N.HB), stores=(N.DATA, N.FREE),
            arrays={N.HB[0]: 'east', N.HB[1]: 'west', N.HB[2]: 'north', N.DATA: 'east', N.FREE: 'west'})
    row = run_job(env, 'heartbeat-release', {'wwids': [N.HB[2]], 'placement_ack': True})
    assert row['state'] == 'done', row
    assert kept() == 'half_on:east,west'


def test_a_release_without_the_word_keeps_nothing(env):
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA,))
    row = run_job(env, 'heartbeat-release', {'wwids': [N.HB[0]], 'placement_ack': False})
    assert row['state'] == 'done', row
    assert kept() == ''


def test_a_new_datastore_whose_region_puts_half_on_one_array_keeps_the_acknowledgement(env):
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA,),
            arrays={N.HB[0]: 'east', N.HB[1]: 'west', N.HB[2]: 'north', N.DATA: 'south'})
    ocfs2_state.set_lun(CID, N.DATA, region_pref='exclude')
    row = run_job(env, 'datastore-create', dict(NEW, array='east', placement_ack=True))
    assert row['state'] == 'done', row
    assert N.FREE in [r['wwid'] for r in ocfs2_state.list_domains(CID)[0]['regions']]
    assert kept() == 'half_on:east'


def test_a_removed_datastore_whose_region_moves_onto_half_keeps_the_acknowledgement(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA, N.FREE),
            arrays={N.HB[0]: 'east', N.HB[1]: 'west', N.HB[2]: 'north', N.DATA: 'south', N.FREE: 'east'})
    row = run_job(env, 'datastore-delete', {'storeid': 'ocfsdata', 'placement_ack': True})
    assert row['state'] == 'done', row
    assert kept() == 'half_on:east'


def test_a_new_datastore_that_would_split_two_arrays_evenly_carries_no_region(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.DATA], heartbeat=N.HB[:2], stores=(N.DATA,),
            arrays={N.HB[0]: 'east', N.HB[1]: 'west', N.DATA: 'east'})
    p = plan(env, 'datastore-create', dict(NEW, array='west'))
    assert p.ok, p.public()['refusals']
    assert p.ctx['region_change'] is None and p.facts['regions']['per_array_after'] == {'east': 2, 'west': 1}
    (it,) = [i for i in p.items if i['code'] == 'regions_odd_for_two_arrays']
    assert it['message'].startswith('3 regions rather than 4: with 4, east and west would each carry half')
