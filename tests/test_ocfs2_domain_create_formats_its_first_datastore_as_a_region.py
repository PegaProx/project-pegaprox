"""Preparing a domain (ocfs2_flows domain-create) formats its first datastore with it, and
that LUN may carry a heartbeat region like the optional heartbeat LUNs.

The admin types the last WWID characters of the datastore LUN, then of each heartbeat LUN.
The job formats them, adds the regions in the order the rule picked (heartbeat mode global,
o2cb offline), mounts the datastore and creates its storage after o2cb is up, and keeps the
domain, its nodes, its regions and the datastore in one transaction last. A failure after
the mount unmounts before o2cb stops.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import CID, make_env, plan, run_job
from pegaprox.core import ocfs2_files as F, ocfs2_state


@pytest.fixture
def env(db, monkeypatch):
    return make_env(monkeypatch)


def test_the_typed_text_is_the_datastore_lun_then_every_heartbeat_lun(env):
    p = plan(env, 'domain-create', FR.create_params(hb=N.HB[:2]))
    assert p.ok, p.public()['refusals']
    assert p.type_text == [N.DATA[-8:], N.HB[0][-8:], N.HB[1][-8:]]
    assert p.public()['confirm'] == {'password': True, 'type_text': p.type_text}
    regions = p.facts['regions']
    assert regions['count_after'] == 3 and regions['tolerance_after'] == 1
    assert p.facts['storeid'] == 'ocfsdata' and p.facts['wwid'] == N.DATA


def test_one_datastore_and_two_heartbeat_luns_give_three_regions_in_one_transaction(env):
    row = run_job(env, 'domain-create', FR.create_params(hb=N.HB[:2]))
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    assert [(r['wwid'], r['role']) for r in d['regions']] == [(N.HB[0], 'heartbeat'), (N.HB[1], 'heartbeat'),
                                                             (N.DATA, 'datastore')]
    assert [s['storeid'] for s in d['datastores']] == ['ocfsdata'] and d['region_target'] == 4
    ds = d['datastores'][0]
    assert ds['fs_uuid'] == next(r['uuid'] for r in d['regions'] if r['wwid'] == N.DATA)
    assert any(e['storage'] == 'ocfsdata' for e in env.pve.data['/storage'])
    for name, node in env.c.nodes.items():
        assert F.sha256(node.files[F.CLUSTER_CONF]) == d['generation'], name
        assert node.mounts == {'ocfsdata': N.DATA}
        assert 'FORMAT=2' in node.files[F.DOMAIN_CONF]
    # the regions step: once per node, the data LUN among them, heartbeat mode global, no online
    calls = [c for c in env.c.calls if c[1] == 'region']
    assert len(calls) == 3 and all(c[2] == f'add:{N.HB[0]},{N.HB[1]},{N.DATA}' for c in calls)


def test_a_single_region_domain_is_the_datastore_lun_alone(env):
    row = run_job(env, 'domain-create', FR.create_params(single_region_ack=True))
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    assert [(r['wwid'], r['role'], r['position']) for r in d['regions']] == [(N.DATA, 'datastore', 1)]
    assert [x['wwid'] for x in d['luns']] == [N.DATA]


def test_a_failure_after_the_mount_unmounts_before_o2cb_stops(env):
    env.pve.fail_writes.add(('POST', '/storage'))
    row = run_job(env, 'domain-create', FR.create_params(hb=N.HB[:2]))
    assert row['state'] == 'failed' and 'rolled back' in row['error']
    assert ocfs2_state.list_domains(CID) == []
    for node in env.c.nodes.values():
        assert not node.mounts and not node.online
    order = [c[1] for c in env.c.calls if c[0] == 'node1' and (c[1].startswith('unmount:') or c[1] == 'units:o2cb-stop')]
    assert order == ['unmount:ocfsdata', 'units:o2cb-stop']
    # the three LUNs keep the filesystems the job made, and the job says so
    assert all(w in row['error'] for w in (N.DATA, N.HB[0], N.HB[1]))


def test_the_datastore_part_is_checked_like_a_datastore_plan(env):
    p = plan(env, 'domain-create', FR.create_params(hb=N.HB[:2], storeid='local'))
    assert 'storeid_taken' in {i['code'] for i in p.refusals}
    p = plan(env, 'domain-create', FR.create_params(hb=[N.DATA, N.HB[0]]))
    assert [i['code'] for i in p.refusals] == ['lun_twice']
    p = plan(env, 'domain-create', FR.create_params(hb=list(N.HB) + [N.FREE, N.THICK, 'x' * 10]))
    assert 'hb_count' in {i['code'] for i in p.refusals}
