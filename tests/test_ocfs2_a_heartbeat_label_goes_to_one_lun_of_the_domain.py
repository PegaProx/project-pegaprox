"""The <cluster>-hbN label of a heartbeat LUN PegaProx formats (ocfs2_regions _hb_indexes,
ocfs2_state known_regions).

A LUN keeps its label when it leaves the domain: a region LUN that is gone, one a repair
removed, one a release gave back. Any of them may be mapped again. So the label a LUN gets
counts what the nodes read and every heartbeat region the domain has or had:

  * the database keeps each heartbeat region with its LUN and its label number, through a
    removal, a release, a backup and its restore; a job notes the labels it gives and the
    ones it reads on the domain's LUNs
  * the repair with the domain down, at 3 regions with one gone, gives the LUN it formats no
    label of a region that is gone or was given back (the lab's state: a new region labelled
    like the one it replaced)
  * Add heartbeat LUN does the same, and a label is free again once its LUN reads as
    something else on every node that has it
  * the take-back of a former region goes by its UUID: a label another region of the domain
    carries as well (the lab has one) changes nothing

MK Dec 2026
"""
import json

import pytest

import _ocfs2_node as N
import _ocfs2_fake_kernel as FK
import _ocfs2_fake_regions as FR
from _ocfs2_fake_kernel import fail
from _ocfs2_flows import CID, NODES, plan, run_job
from pegaprox.core import ocfs2_flows as FL, ocfs2_regions as R, ocfs2_state
from test_ocfs2_dead_region_leaves_before_a_new_one_comes import gone

APPLY = {'region_target': None, 'primary_array': None, 'placement_ack': False, 'adopt': False, 'absent_ok': False}
OFFLINE = dict(APPLY, offline=True)
ADD = {'array': '', 'placement_ack': False}
RELEASE = {'placement_ack': False}


@pytest.fixture
def env(db, monkeypatch):
    """The domain with data1 (DATA), data2 (FREE) and a heartbeat region on HB[2] labelled
    -hb1 (the first heartbeat LUN of the seed); HB[0] and HB[1] empty."""
    e = FK.env(monkeypatch)
    FR.seed(e.c, regions=[N.DATA, N.FREE, N.HB[2]], heartbeat=[N.HB[2]], stores=(N.DATA, N.FREE))
    return e


def _known():
    return {k['wwid']: k['n'] for k in ocfs2_state.list_domains(CID)[0]['known_regions']}


def _label(env, wwid):
    return env.c.formatted[wwid]['label']


def test_the_offline_repair_gives_no_label_a_gone_or_released_lun_carries(env, monkeypatch):
    # Add heartbeat LUN formats HB[0]: it reads -hb1 on HB[2], so HB[0] gets -hb2; both noted
    row = run_job(env, 'heartbeat-add', dict(ADD, wwid=N.HB[0]))
    assert row['state'] == 'done', row
    assert _label(env, N.HB[0]) == f'{N.CLUSTER}-hb2'
    assert _known() == {N.HB[2]: 1, N.HB[0]: 2}
    # given back: the LUN keeps -hb2, the database keeps it too
    row = run_job(env, 'heartbeat-release', dict(RELEASE, wwids=[N.HB[0]]))
    assert row['state'] == 'done', row
    assert _known() == {N.HB[2]: 1, N.HB[0]: 2}
    assert N.HB[0] not in {lun['wwid'] for lun in ocfs2_state.list_domains(CID)[0]['luns']}
    # as the lab had it: the released LUN unmapped, the last heartbeat region's LUN gone and
    # failed; only HB[1] is free, and empty
    for n in NODES:
        env.c.nodes[n].gone = {N.HB[0], N.HB[2]}
    fail(env, N.HB[2])
    p = plan(env, 'regions-apply', OFFLINE)
    assert p.ok, p.public()['refusals']
    assert p.facts['regions']['formats'] == [N.HB[1]] and p.facts['regions']['remove'] == [N.HB[2]]
    (fmt,) = [i for i in p.items if i['code'] == 'heartbeat_lun_planned']
    assert f'{N.HB[1]} is formatted as {N.CLUSTER}-hb3' in fmt['message']
    row = run_job(env, 'regions-apply', OFFLINE)
    assert row['state'] == 'done', row
    assert _label(env, N.HB[1]) == f'{N.CLUSTER}-hb3'
    # the removed region stays known with its label; the new one is noted with its own
    assert _known() == {N.HB[2]: 1, N.HB[0]: 2, N.HB[1]: 3}


def test_add_heartbeat_lun_skips_the_label_of_a_gone_region_until_its_lun_reads_otherwise(env):
    # what the seed noted: the region, without its label (an older domain)
    assert _known() == {N.HB[2]: None}
    # a job that reads the label notes it
    row = run_job(env, 'heartbeat-add', dict(ADD, wwid=N.HB[0]))
    assert row['state'] == 'done', row
    assert _known() == {N.HB[2]: 1, N.HB[0]: 2}
    row = run_job(env, 'heartbeat-release', dict(RELEASE, wwids=[N.HB[2]]))
    assert row['state'] == 'done', row
    for n in NODES:
        env.c.nodes[n].gone = {N.HB[2]}
    p = plan(env, 'heartbeat-add', dict(ADD, wwid=N.HB[1]))
    assert p.ok, p.public()['refusals']
    assert p.facts['label'] == f'{N.CLUSTER}-hb3'
    # mapped again and wiped: -hb1 is free once every node that has the LUN reads nothing on it
    for n in NODES:
        env.c.nodes[n].gone = set()
    del env.c.formatted[N.HB[2]]
    p = plan(env, 'heartbeat-add', dict(ADD, wwid=N.HB[1]))
    assert p.ok, p.public()['refusals']
    assert p.facts['label'] == f'{N.CLUSTER}-hb1'


def test_the_take_back_of_a_former_region_goes_by_its_uuid_when_another_lun_shares_its_label(env):
    # the lab's end state: the current region on HB[2] and the free former region on HB[0]
    # both labelled -hb1, HB[0] with a region this domain had
    env.c.formatted[N.HB[0]] = dict(env.c.formatted[N.HB[2]], uuid=N.REGIONS[0])
    assert _label(env, N.HB[0]) == _label(env, N.HB[2])
    p = plan(env, 'heartbeat-add', dict(ADD, wwid=N.HB[0]))
    assert p.ok, p.public()['refusals']
    assert p.facts['former_region'] == N.REGIONS[0] and p.facts['label'] == f'{N.CLUSTER}-hb1'
    row = run_job(env, 'heartbeat-add', dict(ADD, wwid=N.HB[0]))
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    assert [r['uuid'] for r in d['regions']] == [N.DATA_UUID, FR.UUIDS[N.FREE], FR.UUIDS[N.HB[2]], N.REGIONS[0]]
    assert env.c.called('mkfs') == []
    # one number per region: the newest holder of -hb1 keeps it, the other is still known
    assert _known() == {N.HB[2]: None, N.HB[0]: 1}


def test_the_database_keeps_the_known_regions_through_a_removal_a_backup_and_a_restore(db):
    ocfs2_state.insert_domain(CID, N.CLUSTER, threshold=61, nodes=FR.ROWS,
                              luns=[{'wwid': w, 'uuid': u, 'role': 'heartbeat'}
                                    for w, u in zip(N.HB, N.REGIONS)],
                              labels={N.HB[0]: f'{N.CLUSTER}-hb1', N.HB[1]: f'{N.CLUSTER}-hb7',
                                      N.HB[2]: 'ocfsdata'})
    want = [{'uuid': u, 'wwid': w, 'n': n} for w, u, n in zip(N.HB, N.REGIONS, (1, 7, None))]
    assert ocfs2_state.list_domains(CID)[0]['known_regions'] == want
    ocfs2_state.drop_regions(N.CLUSTER, CID, [N.REGIONS[1]])
    d = ocfs2_state.list_domains(CID)[0]
    assert N.HB[1] not in {lun['wwid'] for lun in d['luns']}
    assert {k['wwid']: k['n'] for k in d['known_regions']} == {N.HB[0]: 1, N.HB[1]: 7, N.HB[2]: None}
    # a domain from before the column: a removed region is noted as it goes
    conn = ocfs2_state.get_db().conn
    conn.execute("UPDATE ocfs2_domains SET known_regions = '[]'")
    conn.commit()
    ocfs2_state.drop_regions(N.CLUSTER, CID, [N.REGIONS[2]])
    assert ocfs2_state.list_domains(CID)[0]['known_regions'] == [{'uuid': N.REGIONS[2], 'wwid': N.HB[2], 'n': None}]
    conn.execute("UPDATE ocfs2_domains SET known_regions = ?", (json.dumps(d['known_regions']),))
    conn.commit()
    d = ocfs2_state.list_domains(CID)[0]
    backup = ocfs2_state.backup_rows()
    ocfs2_state.get_db().conn.execute('DELETE FROM ocfs2_luns')
    ocfs2_state.get_db().conn.execute('DELETE FROM ocfs2_domain_nodes')
    ocfs2_state.get_db().conn.execute('DELETE FROM ocfs2_domains')
    ocfs2_state.get_db().conn.commit()
    done, _kept, errors, _warn = ocfs2_state.restore_rows(backup, lambda cid: True)
    assert errors == [] and done['domains'] == 1
    assert ocfs2_state.list_domains(CID)[0]['known_regions'] == d['known_regions']
    # an older backup knows none
    old = dict(backup, domains=[{k: v for k, v in backup['domains'][0].items() if k != 'known_regions'}])
    done, _kept, errors, _warn = ocfs2_state.restore_rows(old, lambda cid: True, mode='overwrite')
    assert errors == [] and ocfs2_state.list_domains(CID)[0]['known_regions'] == []


@pytest.mark.parametrize('bad', [
    [{'uuid': N.REGIONS[0], 'wwid': N.HB[0], 'n': 1}, {'uuid': N.REGIONS[1], 'wwid': N.HB[1], 'n': 1}],
    [{'uuid': N.REGIONS[0], 'wwid': N.HB[0], 'n': 1}, {'uuid': N.REGIONS[1], 'wwid': N.HB[0], 'n': 2}],
    [{'uuid': N.REGIONS[0], 'wwid': N.HB[0], 'n': 0}],
    [{'uuid': 'nope', 'wwid': N.HB[0], 'n': None}],
    [{'uuid': N.REGIONS[0], 'wwid': N.HB[0]}],
])
def test_known_regions_take_one_lun_and_one_number_per_region(bad):
    with pytest.raises(ocfs2_state.Ocfs2StateError):
        ocfs2_state._known_regions(bad)


def test_a_label_number_is_only_what_pegaprox_gives():
    assert ocfs2_state.label_number(N.CLUSTER, f'{N.CLUSTER}-hb3') == 3
    for other in (f'{N.CLUSTER}-hb0', f'{N.CLUSTER}-hb03', f'{N.CLUSTER}-hb33', f'{N.CLUSTER}-hbx', 'ppzzzzzzzzzz-hb1',
                  'ocfsdata', None):
        assert ocfs2_state.label_number(N.CLUSTER, other) is None, other


def test_the_pick_counts_the_labels_the_nodes_read_as_before(env):
    probes = FL._probe(env.mgr, list(NODES), {n: True for n in NODES}, full=True)
    d = ocfs2_state.list_domains(CID)[0]
    # nothing known with a number: -hb1 is read on HB[2]
    assert R._hb_indexes(dict(d, known_regions=[]), probes, 2) == [2, 3]
    assert R._hb_index(d, probes) == 2
