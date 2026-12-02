"""Preparing a domain picks its dead time and formats its datastores for the nodes it is
planned to grow to (ocfs2_flows).

The dead time stays standard (threshold 31 at least, 60 s) unless the admin asks for fast.
Fast goes down to what the paths need, so the plan allows it only where every node told the
timeout of every path and its polling interval: without a word of the admin where no single
array carries half of the heartbeat regions, else with the acknowledgement the plan names,
typed after the LUN characters.

mkfs gives a datastore a journal slot for each node the domain is planned for and 8 more,
twice its nodes at least: growing then needs no offline slot change. A datastore made or
taken over later goes by what the domain row says, and raises it when planned for more.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, plan, run_job
from pegaprox.core import ocfs2_flows as FL, ocfs2_jobs as J, ocfs2_state


@pytest.fixture
def env(db, monkeypatch):
    return make_env(monkeypatch)


SPREAD = dict(hb=N.HB[:3], arrays=['array-a', 'array-b', 'array-c'], array='array-d')


def loose(monkeypatch, *nodes):
    """multipathd of these nodes tells no polling interval: their budget is assumed, not measured."""
    real = N.bodies

    def bodies(i, **kw):
        b = real(i, **kw)
        if f'node{i}' in nodes:
            b['mp_extra'] = [ln for ln in b['mp_extra'] if 'polling_interval' not in ln]
        return b
    monkeypatch.setattr(N, 'bodies', bodies)


def codes(p, severity=None):
    return {i['code'] for i in p.items if severity is None or i['severity'] == severity}


# --- the dead time -----------------------------------------------------------------------------

def test_the_standard_dead_time_is_the_default_and_names_a_fast_one_it_could_have(env):
    p = plan(env, 'domain-create', FR.create_params(hb=N.HB[:2]))
    assert p.ok, p.public()['refusals']
    dt = p.facts['dead_time']
    assert (p.facts['threshold'], dt['mode'], dt['threshold'], dt['seconds'], dt['budget_s']) == \
        (31, 'standard', 31, 60, 40)
    # one array, but every node told every path: fast is there with the admin's word
    assert (dt['fast_allowed'], dt['fast_why'], dt['fast_ack'], dt['fast_seconds']) == (True, 'measured', True, 40)
    assert 'dead_time_fast_possible' in codes(p, 'info')
    assert p.type_text == [N.DATA[-8:], N.HB[0][-8:], N.HB[1][-8:]]
    row = run_job(env, 'domain-create', FR.create_params(hb=N.HB[:2]))
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    assert (d['threshold'], d['dead_time'], d['dead_time_basis']) == (31, 'standard', '')
    assert all(node.threshold() == 31 for node in env.c.nodes.values())


def test_fast_on_spread_regions_needs_no_acknowledgement(env):
    p = plan(env, 'domain-create', FR.create_params(dead_time='fast', **SPREAD))
    assert p.ok, p.public()['refusals']
    dt = p.facts['dead_time']
    assert (p.facts['threshold'], dt['mode'], dt['seconds'], dt['fast_why'], dt['fast_ack']) == \
        (21, 'fast', 40, 'spread', False)
    assert p.facts['regions']['count_after'] == 4
    assert p.type_text == [w[-8:] for w in [N.DATA] + N.HB[:3]]
    planned = [i for i in p.items if i['code'] == 'threshold_planned']
    assert len(planned) == 1 and planned[0]['threshold'] == 21 and 'fast dead time' in planned[0]['message']
    row = run_job(env, 'domain-create', FR.create_params(dead_time='fast', **SPREAD))
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    # what allowed it stays with the row: the status warns once the spread is gone
    assert (d['threshold'], d['dead_time'], d['dead_time_basis']) == (21, 'fast', 'spread')
    for name, node in env.c.nodes.items():
        assert node.threshold() == 21 and 'O2CB_HEARTBEAT_THRESHOLD=21' in node.files['/etc/default/o2cb'], name


def test_fast_on_one_array_takes_the_typed_acknowledgement_of_the_measured_paths(env):
    params = FR.create_params(hb=N.HB[:2], dead_time='fast')
    p = plan(env, 'domain-create', params)
    assert p.ok, p.public()['refusals']
    assert p.facts['threshold'] == 21 and p.facts['dead_time']['fast_why'] == 'measured'
    assert p.type_text == [N.DATA[-8:], N.HB[0][-8:], N.HB[1][-8:], 'dead time 40 s']
    assert p.public()['confirm']['type_text'][-1] == 'dead time 40 s'
    # the LUN characters alone do not start it
    with pytest.raises(J.Refused) as e:
        FL.start('domain-create', CID, env.mgr, params, p.digest(), typed=p.type_text[:-1])
    assert e.value.code == 'typed'
    assert ocfs2_state.list_domains(CID) == []


def test_fast_is_refused_where_neither_the_regions_nor_the_paths_back_it(env, monkeypatch):
    loose(monkeypatch, 'node2')
    p = plan(env, 'domain-create', FR.create_params(hb=N.HB[:2], dead_time='fast'))
    refused = [i for i in p.refusals if i['code'] == 'dead_time_fast_refused']
    assert refused and refused[0]['why'] == 'not_spread'
    assert p.facts['dead_time']['fast_allowed'] is False and p.facts['threshold'] == 31
    # the standard one is what that domain gets, and fast is not offered
    p = plan(env, 'domain-create', FR.create_params(hb=N.HB[:2]))
    assert p.ok and 'dead_time_fast_possible' not in codes(p)


def test_spread_regions_allow_fast_only_on_paths_every_node_told(env, monkeypatch):
    # a failover on a node stalls every region there, spread or not: it has to end within
    # the dead time, which an assumed polling interval cannot tell
    loose(monkeypatch, 'node1', 'node3')
    p = plan(env, 'domain-create', FR.create_params(dead_time='fast', **SPREAD))
    refused = [i for i in p.refusals if i['code'] == 'dead_time_fast_refused']
    assert refused and refused[0]['why'] == 'budget_assumed', p.public()['refusals']
    assert 'polling_interval' in refused[0]['message']
    assert p.facts['dead_time']['fast_allowed'] is False and p.facts['threshold'] == 31
    p = plan(env, 'domain-create', FR.create_params(**SPREAD))
    assert p.ok and 'dead_time_fast_possible' not in codes(p)


def test_fast_and_standard_plan_apart(env):
    a = plan(env, 'domain-create', FR.create_params(hb=N.HB[:2]))
    b = plan(env, 'domain-create', FR.create_params(hb=N.HB[:2], dead_time='fast'))
    assert a.digest() != b.digest()


# --- slots for the planned nodes -----------------------------------------------------------------

def test_the_first_datastore_gets_a_slot_per_planned_node_and_eight_more(env):
    p = plan(env, 'domain-create', FR.create_params(hb=N.HB[:2]))
    assert (p.facts['plan_nodes'], p.facts['slots']) == (3, 11)
    p = plan(env, 'domain-create', FR.create_params(hb=N.HB[:2], plan_nodes=16))
    f = p.facts
    assert (f['plan_nodes'], f['slots'], f['journal_bytes']) == (16, 24, 24 * FL.JOURNAL_BYTES)
    assert f['min_size_bytes'] == FL.min_size(24) and p.ok
    assert 'slots_planned' in codes(p, 'info')
    # asking for more slots than the plan gives still gets them
    assert plan(env, 'domain-create', FR.create_params(hb=N.HB[:2], plan_nodes=4, slots=30)).facts['slots'] == 30
    row = run_job(env, 'domain-create', FR.create_params(hb=N.HB[:2], plan_nodes=16))
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    assert d['plan_nodes'] == 16 and d['datastores'][0]['slots'] == 24
    assert {c[2]['SLOTS'] for c in env.c.called('mkfs') if c[2]['KIND'] == 'data'} == {'24'}


def test_a_plan_below_the_nodes_or_beyond_the_lun_is_refused(env):
    p = plan(env, 'domain-create', FR.create_params(hb=N.HB[:2], plan_nodes=2))
    assert 'plan_nodes_below_nodes' in {i['code'] for i in p.refusals}
    # 32 planned nodes want 40 slots, 5 GiB of journal: 101 GiB at least, the LUN has 100
    p = plan(env, 'domain-create', FR.create_params(hb=N.HB[:2], plan_nodes=32))
    assert p.facts['slots'] == 40
    assert 'lun_too_small' in {i['code'] for i in p.refusals}


def test_the_slots_never_go_beyond_what_ocfs2_takes():
    assert FL.slots_for(3, 3) == 11 and FL.slots_for(8, 3) == 16 and FL.slots_for(3, 32) == 40
    assert FL.slots_for(3, 3, asked=300) == 255 and FL.slots_for(200, 32) == 255


@pytest.fixture
def dom(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    return e


NEW = {'wwid': N.FREE, 'storeid': 'ocfsnew', 'slots': 0, 'snapshot_mode': 'internal'}


def test_a_later_datastore_goes_by_the_plan_the_domain_row_keeps(dom):
    assert plan(dom, 'datastore-create', NEW).facts['slots'] == 11
    ocfs2_state.update_domain(N.CLUSTER, CID, plan_nodes=12)
    p = plan(dom, 'datastore-create', NEW)
    assert (p.facts['plan_nodes'], p.facts['slots']) == (12, 20)
    assert plan(dom, 'datastore-create', dict(NEW, plan_nodes=2)).refusals[0]['code'] == 'plan_nodes_below_nodes'


def test_a_datastore_planned_for_more_raises_the_row_and_never_lowers_it(dom):
    ocfs2_state.update_domain(N.CLUSTER, CID, plan_nodes=12)
    row = run_job(dom, 'datastore-create', dict(NEW, plan_nodes=20))
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    assert d['plan_nodes'] == 20 and next(s for s in d['datastores'] if s['storeid'] == 'ocfsnew')['slots'] == 28
    assert any('planned for 20 nodes' in s['message'] for s in row['steps'])


def test_a_smaller_plan_of_one_datastore_leaves_the_row_as_it_is(dom):
    ocfs2_state.update_domain(N.CLUSTER, CID, plan_nodes=12)
    row = run_job(dom, 'datastore-create', dict(NEW, plan_nodes=4))
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    assert d['plan_nodes'] == 12 and next(s for s in d['datastores'] if s['storeid'] == 'ocfsnew')['slots'] == 12


@pytest.fixture
def lost(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain(datastore=False)
    return e


IMPORT = {'wwid': N.DATA, 'storeid': 'ocfsdata', 'snapshot_mode': 'internal'}


def test_an_import_with_fewer_slots_than_the_plan_warns_and_is_taken_over(lost):
    p = plan(lost, 'datastore-import', dict(IMPORT, plan_nodes=16))
    assert p.ok, p.public()['refusals']
    short = [i for i in p.items if i['code'] == 'slots_short_of_plan']
    assert short and short[0]['severity'] == 'warning' and '8 journal slots' in short[0]['message']
    assert 'slots_short_of_plan' not in codes(plan(lost, 'datastore-import', IMPORT))
    row = run_job(lost, 'datastore-import', dict(IMPORT, plan_nodes=16))
    assert row['state'] == 'done', row
    assert ocfs2_state.list_domains(CID)[0]['plan_nodes'] == 16
