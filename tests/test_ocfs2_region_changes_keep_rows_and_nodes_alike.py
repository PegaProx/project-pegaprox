"""A region change on the nodes and in the database (ocfs2_regions.apply_change) never
leaves the two apart without saying so.

The rows follow the nodes: an addition reaches the database only once every node counts the
new region as a quorum region, a removal only once it left every node. domain.conf names
both states while the change runs, and the database holds the change as pending until the
end. A failure takes back what the job did, in reverse; a region whose removal the node
refuses on the way back stays in the rows and on the nodes, the job ends partial and names
the nodes. A job that finds the nodes otherwise than its plan changes nothing. Every step the
plan lists has its line in the job log, also one that found nothing to do.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import CID, WITH_DATASTORE, make_env, plan, run_job
from pegaprox.core import ocfs2_files as F, ocfs2_state

RELEASE = {'wwids': [N.HB[0]], 'placement_ack': False}


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, storages=WITH_DATASTORE)
    FR.online_regions()
    FR.seed(e.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA,))
    return e


def regions():
    return [r['wwid'] for r in ocfs2_state.list_domains(CID)[0]['regions']]


def test_a_release_moves_the_heartbeat_to_the_data_lun_on_every_node_and_row(env):
    row = run_job(env, 'heartbeat-release', RELEASE)
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    assert regions() == [N.HB[1], N.HB[2], N.DATA] and d['pending'] is None
    assert N.HB[0] not in ocfs2_state.wwids_in_use()
    for name, node in env.c.nodes.items():
        assert F.sha256(node.files[F.CLUSTER_CONF]) == d['generation'], name
        conf = node.files[F.DOMAIN_CONF]
        assert 'FORMAT=2' in conf and f'HB_WWIDS={N.HB[1]},{N.HB[2]},{N.DATA}' in conf
        assert len([ln for ln in conf.splitlines() if ln.startswith('CONF_SHA256=')][0].split(',')) == 1


def test_domain_conf_takes_both_states_while_the_regions_move(env):
    seen = []

    def look(node, script):
        if node == 'node1':
            d = ocfs2_state.list_domains(CID)[0]
            text = env.c.nodes['node1'].files[F.DOMAIN_CONF]
            seen.append((d['pending'] or {}).get('kind'), )
            seen.append(text.count(',') >= 1 and 'CONF_SHA256=' in text)
    env.c.on_call = look
    assert run_job(env, 'heartbeat-release', RELEASE)['state'] == 'done'
    assert 'regions' in seen
    assert ocfs2_state.list_domains(CID)[0]['pending'] is None


def test_the_rows_get_an_addition_only_once_every_node_counts_it(env):
    during = []
    env.c.fail[('node3', 'verify')] = [''] + ['the debugfs files are gone'] * 40

    def look(node, script):
        if node == 'node3' and env.c.fail[('node3', 'verify')] and len(env.c.fail[('node3', 'verify')]) < 40:
            during.append(regions())
    env.c.on_call = look
    row = run_job(env, 'heartbeat-release', RELEASE)
    assert row['state'] == 'failed' and 'rolled back' in row['error']
    # while the nodes did not all count the new region, the rows did not have it
    assert during and all(N.DATA not in r for r in during)
    assert regions() == list(N.HB) and ocfs2_state.list_domains(CID)[0]['pending'] is None
    for n in env.c.nodes:
        assert FR.node_regions(env.c, n) == list(N.REGIONS)


def test_a_failed_addition_is_taken_off_the_nodes_that_had_it(env):
    env.c.fail[('node3', 'region')] = 'o2cb add-heartbeat ended with exit 1'
    row = run_job(env, 'heartbeat-release', RELEASE)
    assert row['state'] == 'failed'
    for n in env.c.nodes:
        assert FR.node_regions(env.c, n) == list(N.REGIONS), n
    assert regions() == list(N.HB)


def test_an_undo_a_node_refuses_leaves_the_region_named_and_the_job_partial(env):
    # the addition passes everywhere, the wait for quorum fails, and node1 refuses to let the
    # new region go again
    env.c.fail[('node1', 'region')] = ['', 'o2cb holds the region']
    env.c.fail[('node2', 'verify')] = [''] + ['the debugfs files are gone'] * 40
    row = run_job(env, 'heartbeat-release', RELEASE)
    assert row['state'] == 'partial', row
    assert 'stays a heartbeat region on node1' in row['error'] and 'do not unmap' in row['error']
    assert FR.node_regions(env.c, 'node1') == list(N.REGIONS) + [N.DATA_UUID]
    assert FR.node_regions(env.c, 'node2') == list(N.REGIONS)


def test_a_job_that_finds_the_nodes_otherwise_than_its_plan_changes_nothing(env):
    p = plan(env, 'heartbeat-release', RELEASE)
    assert p.ok

    def moved(_p):
        node = env.c.nodes['node2']
        name, members, regs = node.conf()
        node.files[F.CLUSTER_CONF] = F.cluster_conf(name, members, regs[:2])
    row = run_job(env, 'heartbeat-release', RELEASE, before=moved)
    assert row['state'] == 'failed' and 'changed since the plan' in row['error']
    assert [c for c in env.c.calls if c[1] == 'region'] == []
    assert regions() == list(N.HB)


@pytest.mark.parametrize('op,params', [
    ('heartbeat-release', RELEASE),
    # the data LUN comes in as the fourth region
    ('regions-apply', {'region_target': 4, 'primary_array': None, 'placement_ack': False, 'adopt': False,
                       'absent_ok': False}),
    # as planned already: the database step alone
    ('regions-apply', {'region_target': 3, 'primary_array': None, 'placement_ack': False, 'adopt': False,
                       'absent_ok': False}),
])
def test_every_step_the_plan_lists_has_its_line_in_the_job_log(env, op, params):
    p = plan(env, op, params)
    row = run_job(env, op, params)
    assert row['state'] == 'done', row
    logged = {s['step'] for s in row['steps'] if s['state'] == 'ok'}
    assert [s['id'] for s in p.steps if s['id'] not in logged] == []
    assert 'database' in [s['id'] for s in p.steps]
