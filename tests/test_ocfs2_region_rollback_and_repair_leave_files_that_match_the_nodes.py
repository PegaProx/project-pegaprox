"""What a region change leaves on the nodes when it fails half way, and what Repair regions
does with a change that never ended (ocfs2_regions.apply_change, regions-apply).

ocfs2-mount compares cluster.conf with the hashes domain.conf names: after a rollback each
running node has a domain.conf of the one region set the database ends up with, and a
cluster.conf in its order, whatever the undo steps did on the way (a dead region never comes
back, a region put back by o2cb add-heartbeat lands last). A node where a removal failed
without a clean refusal gets the region back as well, and the answer is held against
cluster.conf. Repair regions takes over the pending change of a job that ended, removes a
dead region before it brings a node to the database's set, and rewrites files a change left
behind even when no region has to move.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import CID, WITH_DATASTORE, make_env, plan, run_job
from pegaprox.core import nodejobs, ocfs2_files as F, ocfs2_regions as R, ocfs2_state

APPLY = {'region_target': None, 'primary_array': None, 'placement_ack': False, 'adopt': False, 'absent_ok': False}
RELEASE = {'wwids': [N.HB[0]], 'placement_ack': False}
FREE_STORAGE = {'storage': 'ocfsfree', 'type': 'dir', 'path': '/mnt/pve/ocfsfree', 'content': 'images', 'shared': 1,
                'is_mountpoint': 'yes'}
OLD_JOB = 'a1b2c3d4e5f60718'


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, storages=WITH_DATASTORE)
    e.pve.data['/storage'].append(dict(FREE_STORAGE))
    FR.online_regions()
    return e


def kv(node):
    return dict(ln.split('=', 1) for ln in node.files[F.DOMAIN_CONF].splitlines() if '=' in ln)


def assert_files_agree(env):
    """Every node mounts again: domain.conf takes its cluster.conf, one state, the rows' LUNs."""
    d = ocfs2_state.list_domains(CID)[0]
    for name, node in env.c.nodes.items():
        conf = kv(node)
        assert conf['CONF_SHA256'] == F.sha256(node.files[F.CLUSTER_CONF]) == d['generation'], name
        assert conf['HB_WWIDS'] == ','.join(r['wwid'] for r in d['regions']), name
        assert FR.node_regions(env.c, name) == [r['uuid'] for r in d['regions']], name


def fail_at(monkeypatch, name, step):
    def boom(*_a, **_k):
        raise nodejobs.StepFailed(step, 'made to fail here')
    monkeypatch.setattr(R, name, boom)


def test_a_dead_region_gone_and_a_failed_addition_leave_files_of_the_regions_that_are_left(env, monkeypatch):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    for node in env.c.nodes.values():
        node.gone = {N.HB[2]}
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok, p.public()['refusals']
    assert p.ctx['region_change']['dead'] == [N.REGIONS[2]] and [e['wwid'] for e in p.ctx['region_change']['add']] \
        == [N.FREE]
    fail_at(monkeypatch, '_quorum', 'regions-add')
    row = run_job(env, 'regions-apply', APPLY)
    assert row['state'] == 'failed' and 'rolled back' in row['error'], row
    d = ocfs2_state.list_domains(CID)[0]
    # the dead one has no way back; the addition is taken back
    assert [r['wwid'] for r in d['regions']] == [N.HB[0], N.HB[1], N.DATA] and d['pending'] is None
    assert_files_agree(env)


def test_a_removal_taken_back_leaves_cluster_conf_and_domain_conf_in_one_order(env, monkeypatch):
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA,))
    fail_at(monkeypatch, '_settle_nodes', 'regions-final')
    row = run_job(env, 'heartbeat-release', RELEASE)
    assert row['state'] == 'failed' and 'rolled back' in row['error'], row
    d = ocfs2_state.list_domains(CID)[0]
    # o2cb add-heartbeat put the region back last, the rows likewise
    assert [r['wwid'] for r in d['regions']] == [N.HB[1], N.HB[2], N.HB[0]]
    assert_files_agree(env)


def test_a_removal_whose_answer_broke_off_is_taken_back_on_that_node_too(env):
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA,))

    def cut(lines):
        # node2 did the removal, the answer lost its last line on the way
        if env.c.calls[-1] == ('node2', 'region', f'remove:{N.REGIONS[0]}'):
            return [ln for ln in lines if not ln.startswith('conf ')]
        return lines
    env.c.region_edit = cut
    row = run_job(env, 'heartbeat-release', RELEASE)
    assert row['state'] == 'failed' and 'rolled back' in row['error'], row
    assert 'Taken back on node1, node2' in row['error']
    assert set(FR.node_regions(env.c, 'node2')) == set(N.REGIONS)
    assert_files_agree(env)


def test_a_region_put_back_is_held_against_cluster_conf(env):
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA,))
    shells = {'node1': env.c.opener(None, 'node1')}
    env.c.region_edit = lambda lines: [ln for ln in lines if ln != f'confregion {N.REGIONS[1]}']
    bad = R._readd(None, shells, ['node1'], N.CLUSTER, N.HB[0], list(N.REGIONS))
    assert bad and N.REGIONS[1] in bad[0]
    env.c.region_edit = None
    assert R._readd(None, shells, ['node1'], N.CLUSTER, N.HB[0], list(N.REGIONS)) == []


def test_repair_takes_over_the_change_of_a_job_that_ended_and_ends_it(env):
    d = FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    gen = d['generation']
    assert ocfs2_state.set_pending(N.CLUSTER, CID, {
        'kind': 'regions', 'job_id': OLD_JOB, 'old_generation': gen, 'new_generation': gen,
        'at': '2026-12-01T03:00:00+00:00', 'adds': [], 'removes': [{'wwid': N.HB[2], 'uuid': N.REGIONS[2]}]})
    assert 'domain_change_pending' in {i['code'] for i in plan(env, 'heartbeat-release', RELEASE).refusals}
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok, p.public()['refusals']
    assert p.ctx['takeover'] == OLD_JOB and 'regions_pending_taken' in {i['code'] for i in p.items}
    row = run_job(env, 'regions-apply', APPLY)
    assert row['state'] == 'done', row
    assert ocfs2_state.list_domains(CID)[0]['pending'] is None
    assert plan(env, 'heartbeat-release', RELEASE).ok


def test_repair_finishes_a_change_a_job_left_half_way_on_the_nodes(env):
    d = FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    # the job removed HB3 from node2 and stopped there: the rows and the others still have it
    node = env.c.nodes['node2']
    name, members, regions = node.conf()
    node.files[F.CLUSTER_CONF] = F.cluster_conf(name, members, [u for u in regions if u != N.REGIONS[2]])
    node.mounts = {}
    nxt = R.without_regions(d, [N.REGIONS[2]])
    assert ocfs2_state.set_pending(N.CLUSTER, CID, {
        'kind': 'regions', 'job_id': OLD_JOB, 'old_generation': d['generation'],
        'new_generation': F.generation(nxt), 'at': '2026-12-01T03:00:00+00:00', 'adds': [],
        'removes': [{'wwid': N.HB[2], 'uuid': N.REGIONS[2]}]})
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok, p.public()['refusals']
    assert p.ctx['region_change']['align'] == {'node2': {'remove': [], 'add': [N.HB[2]]}}
    row = run_job(env, 'regions-apply', APPLY)
    assert row['state'] == 'done', row
    assert ocfs2_state.list_domains(CID)[0]['pending'] is None
    assert_files_agree(env)


def test_a_pending_change_whose_job_still_runs_is_left_to_it(env):
    from pegaprox.core import ocfs2_jobs as J
    d = FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    run = J.Run(CID, 'heartbeat-release', domain=N.CLUSTER, user='root')
    run.start()
    assert ocfs2_state.set_pending(N.CLUSTER, CID, {
        'kind': 'regions', 'job_id': run.id, 'old_generation': d['generation'], 'new_generation': d['generation'],
        'at': '2026-12-01T03:00:00+00:00', 'adds': [], 'removes': []})
    p = plan(env, 'regions-apply', APPLY)
    assert 'domain_change_pending' in {i['code'] for i in p.refusals} and not p.ctx.get('takeover')


def test_the_dead_region_leaves_before_a_node_without_one_gets_it_back(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA, N.FREE], heartbeat=list(N.HB),
            stores=(N.DATA, N.FREE), target=5)
    for node in env.c.nodes.values():
        node.gone = {N.HB[2]}
    # node2 runs without FREE (an earlier change that failed there), its datastores mounted
    node = env.c.nodes['node2']
    name, members, regions = node.conf()
    node.files[F.CLUSTER_CONF] = F.cluster_conf(name, members, [u for u in regions if u != FR.UUIDS[N.FREE]])
    assert node.mounts
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok, p.public()['refusals']
    ch = p.ctx['region_change']
    assert ch['dead'] == [N.REGIONS[2]] and ch['align'] == {'node2': {'remove': [], 'add': [N.FREE]}}
    steps = [s['id'] for s in p.steps]
    assert steps.index('regions-dead') < steps.index('regions-align')
    row = run_job(env, 'regions-apply', APPLY)
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    assert [r['wwid'] for r in d['regions']] == [N.HB[0], N.HB[1], N.DATA, N.FREE]
    calls = [(c[0], c[2]) for c in env.c.calls if c[1] == 'region']
    assert calls.index(('node2', f'remove:{N.REGIONS[2]}')) < calls.index(('node2', f'add:{N.FREE}'))
    assert_files_agree(env)


def test_a_node_short_of_regions_holds_its_dead_one_with_a_mount():
    facts = {'node1': {'running': True, 'failed': set(), 'mounts': 1, 'devs': dict.fromkeys(['U1', 'U2', 'U3', 'U4'])},
             'node2': {'running': True, 'failed': set(), 'mounts': 1, 'devs': dict.fromkeys(['U1', 'U2', 'U3'])}}
    got = R.feasible({'count': 4, 'dead': ['U1'], 'remove': [], 'after': 3}, facts, mounted_after=True)
    assert [(i['code'], i['node']) for i in got] == [('region_dead_pinned', 'node2')]
    facts['node2']['mounts'] = 0
    assert R.feasible({'count': 4, 'dead': ['U1'], 'remove': [], 'after': 3}, facts, mounted_after=True) == []


def test_repair_writes_files_a_change_left_even_with_no_region_to_move(env):
    d = FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    node = env.c.nodes['node1']
    name, members, regions = node.conf()
    # o2cb's order on node1, and a domain.conf with both states of a change on node3
    node.files[F.CLUSTER_CONF] = F.cluster_conf(name, members, [regions[1], regions[0]] + regions[2:])
    wide = F.domain_files(d, FR.TARGETS, held=['ocfs2-tools'], fmt=2,
                          transition_to=R.without_regions(d, [N.REGIONS[2]]))[F.DOMAIN_CONF]
    env.c.nodes['node3'].files[F.DOMAIN_CONF] = wide
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok, p.public()['refusals']
    assert p.basis['regions']['resettle'] == ['node1', 'node3']
    assert 'region_files_rewritten' in {i['code'] for i in p.items}
    row = run_job(env, 'regions-apply', APPLY)
    assert row['state'] == 'done', row
    assert [c for c in env.c.calls if c[1] == 'region'] == []
    assert_files_agree(env)


def test_a_cluster_conf_with_other_nodes_is_no_region_file_to_rewrite(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    node = env.c.nodes['node1']
    name, members, regions = node.conf()
    node.files[F.CLUSTER_CONF] = F.cluster_conf(name, members[:2], [regions[1], regions[0]] + regions[2:])
    d = ocfs2_state.list_domains(CID)[0]
    f = R.facts_from_probe(N.CLUSTER, {'readable': True, 'cluster_conf': {
        'state': 'ok', 'present': True, 'sha256': F.sha256(node.files[F.CLUSTER_CONF]),
        'parsed': {'heartbeats': [{'cluster': N.CLUSTER, 'region': u} for u in [regions[1], regions[0]] + regions[2:]]}},
        'configfs': {'state': 'ok', 'clusters': {}}, 'blockdev': {'state': 'ok', 'maps': {}},
        'mounts': {'state': 'ok', 'mounts': []}})
    assert not R._files_off(d, f, {'cluster_conf': {'state': 'ok', 'present': True,
                                                    'sha256': F.sha256(node.files[F.CLUSTER_CONF])}})
