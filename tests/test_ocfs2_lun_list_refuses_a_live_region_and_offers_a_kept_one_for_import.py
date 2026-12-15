"""A LUN a heartbeat region runs on is no free LUN (ocfs2_eval.lun_candidates, the mkfs step),
and a kept heartbeat LUN becomes a datastore again in its place (datastore-import).

Whatever its signatures say - a data LUN that heartbeats carries an OCFS2 anyway - a map or
a path of it that configfs names as the device of a region of any cluster is refused, and
the LUN list says on which node and in which cluster. The mkfs step looks once more right
before it formats. Importing the OCFS2 on a heartbeat LUN this domain kept from a deleted
datastore takes it back as a datastore where its region stands, without a node change; any
other region volume is refused as known.

MK Dec 2026
"""
import os

import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import CID, WITH_DATASTORE, make_env, plan, run_job
from _ocfs2_scripts import ScriptNode
from pegaprox.core import ocfs2_eval as E, ocfs2_state, ocfs2_steps as T


def test_a_map_that_carries_a_region_is_refused_with_its_cluster():
    probes = N.domain()
    luns = {x['wwid']: x for x in E.lun_candidates(['node1', 'node2', 'node3'], probes)}
    hb = luns[N.HB[0]]
    assert 'lun_is_region' in {i['code'] for i in hb['refusals']}
    assert hb['region'] == {n: {'cluster': N.CLUSTER, 'uuid': N.REGIONS[0]} for n in ('node1', 'node2', 'node3')}
    assert hb['array']['source'] == 'probe' and hb['array']['key'].startswith('iqn:')
    assert 'lun_is_region' not in {i['code'] for i in luns[N.FREE]['refusals']}
    assert luns[N.FREE]['region'] == {}


def test_an_admin_name_reaches_the_lun_list():
    probes = N.domain()
    luns = {x['wwid']: x for x in E.lun_candidates(['node1'], probes, labels={N.FREE: 'rack-b'})}
    assert luns[N.FREE]['array'] == {'key': 'rack-b', 'label': 'rack-b', 'evidence': luns[N.FREE]['array']['evidence'],
                                     'source': 'admin'}


def test_mkfs_finds_the_region_on_the_map_in_its_last_look(tmp_path):
    node = ScriptNode(os.path.realpath(tmp_path))
    node.set_sb(N.FREE)
    cfg = f'sys/kernel/config/cluster/{N.CLUSTER}/heartbeat/{N.REGIONS[0]}/dev'
    node.f(cfg, N.dm_of(1, N.FREE) + '\n')
    call = T.mkfs_data(N.FREE, N.CLUSTER, 'ocfsnew', 8, N.SIZES[N.FREE])
    out = node.run_text(T.script('mkfs'), data=call.data, timeout=120)
    res = T.parse(call, out.returncode, out.stdout, out.stderr)
    assert res['status'] == 'refused' and f'region {N.CLUSTER}' in res['hits']
    assert node.called('mkfs.ocfs2') == []


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, storages=WITH_DATASTORE)
    FR.online_regions()
    return e


def test_a_kept_heartbeat_lun_is_taken_back_as_a_datastore_in_its_place(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.FREE], heartbeat=[N.HB[0], N.HB[1], N.FREE], stores=(N.DATA,),
            kept={N.FREE: 'ocfsfree'})
    gen = ocfs2_state.list_domains(CID)[0]['generation']
    params = {'wwid': N.FREE, 'storeid': 'ocfsfree', 'snapshot_mode': 'internal', 'preallocation': None,
              'guest_trim': False, 'space_reclaim': 'daily'}
    p = plan(env, 'datastore-import', params)
    assert p.ok, p.public()['refusals']
    assert p.facts['region_outcome'] == 'kept_place' and not p.ctx.get('region_change')
    row = run_job(env, 'datastore-import', params)
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    lun = next(x for x in d['luns'] if x['wwid'] == N.FREE)
    assert (lun['role'], lun['origin'], lun['position'], lun['storeid']) == ('datastore', 'datastore', 3, 'ocfsfree')
    assert d['generation'] == gen
    assert [c for c in env.c.calls if c[1] == 'region'] == []


def test_the_volume_of_a_heartbeat_lun_is_known_to_any_other_import(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.FREE], heartbeat=[N.HB[0], N.HB[1], N.FREE], stores=(N.DATA,))
    params = {'wwid': N.FREE, 'storeid': 'ocfsfree', 'snapshot_mode': 'internal', 'preallocation': None,
              'guest_trim': False, 'space_reclaim': 'daily'}
    p = plan(env, 'datastore-import', params)
    assert {'import_uuid_known'} <= {i['code'] for i in p.refusals}
