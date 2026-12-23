"""A region LUN that is gone (Repair regions, ocfs2_regions regions-apply).

o2cb.init online looks up every region of cluster.conf by its device and, when one is
missing, stops the heartbeat of the node while it still exits 0. So the region of a LUN that
is gone from a running node leaves first, one node at a time, before anything is added; no
region is added on a node while one of its regions has no device. At 3 regions with a mount
o2cb lets none go: the LUN has to come back, or Repair regions runs offline (offline=1): the
job takes the domain down on every node, rewrites the regions while o2cb is stopped and
brings the domain back.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import CID, WITH_DATASTORE, make_env, plan, run_job
from pegaprox.core import ocfs2_state

APPLY = {'region_target': None, 'primary_array': None, 'placement_ack': False, 'adopt': False, 'absent_ok': False}
FREE_STORAGE = {'storage': 'ocfsfree', 'type': 'dir', 'path': '/mnt/pve/ocfsfree', 'content': 'images', 'shared': 1,
                'is_mountpoint': 'yes'}


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, storages=WITH_DATASTORE)
    e.pve.data['/storage'].append(dict(FREE_STORAGE))
    FR.online_regions()
    return e


def gone(env, wwid, nodes=('node1', 'node2', 'node3')):
    for n in nodes:
        env.c.nodes[n].gone = {wwid}


def test_the_dead_region_leaves_first_and_its_replacement_comes_after(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    gone(env, N.HB[2])
    row = run_job(env, 'regions-apply', APPLY)
    assert row['state'] == 'done', row
    steps = [s['step'] for s in row['steps'] if s['state'] == 'ok']
    assert steps.index('regions-dead') < steps.index('regions-add')
    d = ocfs2_state.list_domains(CID)[0]
    assert [r['wwid'] for r in d['regions']] == [N.HB[0], N.HB[1], N.DATA, N.FREE]
    # one node after the other for the dead one, every node at once for the new one
    dead = [c[0] for c in env.c.calls if c[1] == 'region' and c[2] == f'remove:{N.REGIONS[2]}']
    assert dead == ['node1', 'node2', 'node3']
    added = [k for k, c in enumerate(env.c.calls) if c[1] == 'region' and c[2] == f'add:{N.FREE}']
    last_dead = max(k for k, c in enumerate(env.c.calls) if c[1] == 'region' and c[2].startswith('remove:'))
    assert added and min(added) > last_dead


def test_at_three_regions_with_a_mount_a_dead_one_cannot_leave(env):
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    gone(env, N.HB[1])
    p = plan(env, 'regions-apply', APPLY)
    assert 'region_dead_pinned' in {i['code'] for i in p.refusals}
    assert not p.ok


def test_offline_the_dead_one_leaves_with_the_domain_down_and_the_domain_comes_back(env):
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    gone(env, N.HB[1])
    env.c.retry_fires = True
    p = plan(env, 'regions-apply', dict(APPLY, offline=True))
    assert p.ok, p.public()['refusals']
    assert [s['id'] for s in p.public()['steps']] == ['hold', 'unmount', 'o2cb-stop', 'regions-offline', 'database',
                                                      'o2cb-start', 'release', 'mount']
    row = run_job(env, 'regions-apply', dict(APPLY, offline=True))
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    assert N.HB[1] not in [r['wwid'] for r in d['regions']] and len(d['regions']) >= 3
    for n, node in env.c.nodes.items():
        assert node.online and node.maint_marker is None, n
        assert node.mounts == {'ocfsdata': N.DATA, 'ocfsfree': N.FREE}, n
        assert FR.node_regions(env.c, n) == [r['uuid'] for r in d['regions']], n


def _offline_grows(env):
    """Three regions, the domain running with both datastores mounted; offline to five."""
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    before = ocfs2_state.list_domains(CID)[0]
    params = dict(APPLY, offline=True, region_target=5)
    assert plan(env, 'regions-apply', params).ok
    return before, params


def _old_set_everywhere(env, before):
    """Every node holds and runs the region set of `before` again, nothing else."""
    from pegaprox.core import ocfs2_files as F
    d = ocfs2_state.list_domains(CID)[0]
    assert [r['uuid'] for r in d['regions']] == [r['uuid'] for r in before['regions']]
    assert d['generation'] == before['generation'] and d['region_target'] == before['region_target']
    for n, node in env.c.nodes.items():
        assert F.sha256(node.files[F.CLUSTER_CONF]) == before['generation'], n
        assert node.online and FR.node_regions(env.c, n) == [r['uuid'] for r in before['regions']], n
        assert node.maint_marker is None and node.mounts == {'ocfsdata': N.DATA, 'ocfsfree': N.FREE}, n


def test_offline_files_that_reached_some_nodes_go_back_on_every_node_before_o2cb_starts(env):
    # node2 refuses the new files once; node1 and node3 have them already
    before, params = _offline_grows(env)
    env.c.fail[('node2', 'install')] = ['no space left']
    row = run_job(env, 'regions-apply', params)
    assert row['state'] == 'failed' and 'no space left' in row['error'] and 'rolled back' in row['error'], row
    _old_set_everywhere(env, before)


def test_offline_a_database_step_that_fails_keeps_none_of_it_and_the_old_files_go_back(env, monkeypatch):
    # the policy part of the step fails after the regions: the rows stay as they were
    before, params = _offline_grows(env)

    def refuse(*a, **kw):
        raise ocfs2_state.Ocfs2StateError('the database refused it')
    monkeypatch.setattr(ocfs2_state, '_update_in', refuse)
    row = run_job(env, 'regions-apply', params)
    assert row['state'] == 'failed' and 'the database refused it' in row['error'] and 'rolled back' in row['error']
    _old_set_everywhere(env, before)


def test_offline_the_rewrite_is_one_transaction(env):
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    d = ocfs2_state.list_domains(CID)[0]
    entry = {'wwid': N.DATA, 'uuid': N.DATA_UUID, 'role': 'datastore'}
    from pegaprox.core import ocfs2_files as F, ocfs2_regions as RG
    nxt = RG.with_regions(RG.without_regions(d, [N.REGIONS[1]]), [entry])
    with pytest.raises(ocfs2_state.Ocfs2StateError):
        # a generation the rows do not make: neither the drop nor the add stays
        ocfs2_state.rewrite_regions(N.CLUSTER, CID, drop=[N.REGIONS[1]], add=[entry], expect_generation='0' * 64)
    assert ocfs2_state.list_domains(CID)[0]['regions'] == d['regions']
    gen = ocfs2_state.rewrite_regions(N.CLUSTER, CID, drop=[N.REGIONS[1]], add=[entry],
                                      expect_generation=F.generation(nxt), region_target=4)
    after = ocfs2_state.list_domains(CID)[0]
    assert gen == after['generation'] == F.generation(nxt) and after['region_target'] == 4
    assert [r['uuid'] for r in after['regions']] == [N.REGIONS[0], N.REGIONS[2], N.DATA_UUID]


def test_offline_with_a_guest_running_on_the_datastores_is_refused(env):
    import _ocfs2_fake_offline as O
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    gone(env, N.HB[1])
    O.guests(env, {101: {'status': 'running'}})
    p = plan(env, 'regions-apply', dict(APPLY, offline=True))
    assert 'window_guests_running' in {i['code'] for i in p.refusals}


def test_no_region_is_added_on_a_node_whose_region_lacks_its_device(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.DATA], heartbeat=N.HB[:2], stores=(N.DATA, N.FREE))
    env.c.nodes['node2'].gone = {N.HB[1]}
    from pegaprox.core import ocfs2_flows as FL, ocfs2_steps as T
    shell = {'node2': env.c.opener(None, 'node2')}
    res = FL._on(shell, ['node2'], T.region_add(N.CLUSTER, [N.FREE], online=True))['node2']
    assert res['status'] == 'refused' and 'no device' in res['error']
    assert FR.node_regions(env.c, 'node2') == [N.REGIONS[0], N.REGIONS[1], N.DATA_UUID]


def test_a_lun_that_came_back_needs_no_change(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok and not p.ctx.get('region_change')
    assert 'regions_as_planned' in {i['code'] for i in p.items}
