"""Repair regions (ocfs2_regions regions-apply) for nodes that went their own way.

A node where o2cb is stopped and cluster.conf names the old regions gets the new files at the
end of a change (it would not rejoin otherwise: the DLM compares region sets), and once the
database keeps the change its retry run starts, as its timer would start it later; not where
the timer does not run or the node left its domain for maintenance, and a run that does not
start fails nothing. A running node
with nothing mounted and another region set is brought to the database's set on its own. A
node that is off is left out only with absent_ok and only while Proxmox VE has it offline.
With no node running o2cb the region list is rewritten on every node. Taking the nodes'
state writes the node list, the numbers and the regions every reachable node agrees on into
the database and changes nothing on a node.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import CID, WITH_DATASTORE, make_env, plan, run_job
from pegaprox.core import ocfs2_files as F, ocfs2_state

APPLY = {'region_target': None, 'primary_array': None, 'placement_ack': False, 'adopt': False, 'absent_ok': False}
FREE_STORAGE = {'storage': 'ocfsfree', 'type': 'dir', 'path': '/mnt/pve/ocfsfree', 'content': 'images', 'shared': 1,
                'is_mountpoint': 'yes'}


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, storages=WITH_DATASTORE)
    e.pve.data['/storage'].append(dict(FREE_STORAGE))
    FR.online_regions()
    return e


def stop(node):
    node.online = False
    node.mounts = {}
    node.units['o2cb.service'][1] = 'inactive'


def test_a_stopped_node_gets_the_new_region_list_before_it_mounts_again(env):
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    stop(env.c.nodes['node3'])
    row = run_job(env, 'regions-apply', dict(APPLY, region_target=5))
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    assert len(d['regions']) == 5 and d['region_target'] == 5
    node3 = env.c.nodes['node3']
    assert F.sha256(node3.files[F.CLUSTER_CONF]) == d['generation'] and not node3.online
    assert 'regions-offline' in [s['step'] for s in row['steps']]
    assert [c for c in env.c.calls if c[0] == 'node3' and c[1] == 'region'] == []
    # its retry run starts once the database keeps the change, on node3 alone
    done = [s['step'] for s in row['steps'] if s['state'] == 'ok']
    assert done.index('regions-offline') < done.index('database') < done.index('wake')
    assert [c[0] for c in env.c.calls if c[1] == f'units:{WAKE}'] == ['node3']
    assert node3.units['pegaprox-ocfs2-retry.service'][1] == 'activating'


WAKE = 'trigger:pegaprox-ocfs2-retry.service'


@pytest.mark.parametrize('why', ['maintenance', 'timer stopped', 'timer disabled'])
def test_no_retry_run_starts_where_its_timer_would_not_start_one(env, why):
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    node3 = env.c.nodes['node3']
    stop(node3)
    if why == 'maintenance':
        node3.maint_marker = 1764800000
    else:
        node3.units['pegaprox-ocfs2-retry.timer'][0 if why == 'timer disabled' else 1] = \
            'disabled' if why == 'timer disabled' else 'inactive'
    p = plan(env, 'regions-apply', dict(APPLY, region_target=5))
    assert p.ok, p.public()['refusals']
    assert 'wake' not in [s['id'] for s in p.steps]
    row = run_job(env, 'regions-apply', dict(APPLY, region_target=5))
    assert row['state'] == 'done', row
    assert [c for c in env.c.calls if c[1] == f'units:{WAKE}'] == []


def test_a_retry_run_that_does_not_start_leaves_the_job_done(env):
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    stop(env.c.nodes['node3'])
    p = plan(env, 'regions-apply', dict(APPLY, region_target=5))
    assert [s['id'] for s in p.steps][-1] == 'wake' and 'node3' in p.steps[-1]['text']
    env.c.fail[('node3', f'units:{WAKE}')] = 'systemd is busy'
    row = run_job(env, 'regions-apply', dict(APPLY, region_target=5))
    assert row['state'] == 'done', row
    (said,) = [s for s in row['steps'] if s['step'] == 'wake']
    assert said['state'] == 'warning' and 'node3' in said['message'] and 'its timer starts it' in said['message']
    assert len(ocfs2_state.list_domains(CID)[0]['regions']) == 5


def test_a_job_that_may_not_write_any_more_by_then_keeps_its_change(env, monkeypatch):
    from pegaprox.core import nodejobs, ocfs2_jobs
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    stop(env.c.nodes['node3'])
    real = ocfs2_jobs.Run.check

    def check(self, step):
        if step == 'wake':
            raise nodejobs.StepFailed(step, 'the lease of this instance ended')
        return real(self, step)
    monkeypatch.setattr(ocfs2_jobs.Run, 'check', check)
    row = run_job(env, 'regions-apply', dict(APPLY, region_target=5))
    assert row['state'] == 'done', row
    assert not any(s['step'] == 'rollback' for s in row['steps'])
    (said,) = [s for s in row['steps'] if s['step'] == 'wake']
    assert said['state'] == 'warning' and 'the lease of this instance ended' in said['message']
    assert [c for c in env.c.calls if c[1] == f'units:{WAKE}'] == []
    assert len(ocfs2_state.list_domains(CID)[0]['regions']) == 5


def test_a_running_node_without_a_mount_and_an_old_set_is_aligned_on_its_own(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    node = env.c.nodes['node2']
    name, members, regions = node.conf()
    node.files[F.CLUSTER_CONF] = F.cluster_conf(name, members, regions[:3])
    node.mounts = {}
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok, p.public()['refusals']
    assert p.ctx['region_change']['align'] == {'node2': {'remove': [], 'add': [N.DATA]}}
    row = run_job(env, 'regions-apply', APPLY)
    assert row['state'] == 'done', row
    assert FR.node_regions(env.c, 'node2') == [N.REGIONS[0], N.REGIONS[1], N.REGIONS[2], N.DATA_UUID]


def test_a_node_that_is_off_is_left_out_only_with_absent_ok(env, monkeypatch):
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    env.c.fail[('node3', 'login')] = 'no route to host'
    env.pve.data['/nodes'] = [dict(e, status='offline') if e.get('node') == 'node3' else e
                              for e in env.pve.data['/nodes']]
    p = plan(env, 'regions-apply', dict(APPLY, region_target=4))
    assert 'region_node_unreachable' in {i['code'] for i in p.refusals}
    p = plan(env, 'regions-apply', dict(APPLY, region_target=4, absent_ok=True))
    assert p.ok, p.public()['refusals']
    assert p.ctx['region_change']['absent'] == ['node3']
    assert 'region_node_absent' in {i['code'] for i in p.items}
    # a node Proxmox VE has online but that does not answer is no absent one
    env.c.fail[('node2', 'login')] = 'connection refused'
    p = plan(env, 'regions-apply', dict(APPLY, region_target=4, absent_ok=True))
    assert ('region_node_unreachable', 'node2') in {(i['code'], i['node']) for i in p.refusals}


def test_with_o2cb_stopped_everywhere_the_files_are_rewritten_on_every_node(env):
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    for node in env.c.nodes.values():
        stop(node)
        node.gone = {N.HB[1]}
    FR.online_regions(False)
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok, p.public()['refusals']
    assert p.ctx['offline']['drop'] == [N.REGIONS[1]]
    row = run_job(env, 'regions-apply', APPLY)
    assert row['state'] == 'done', row
    # both steps of the plan have their line
    assert {s['id'] for s in p.steps} <= {s['step'] for s in row['steps'] if s['state'] == 'ok'}
    d = ocfs2_state.list_domains(CID)[0]
    assert N.HB[1] not in [r['wwid'] for r in d['regions']] and len(d['regions']) == 4
    for node in env.c.nodes.values():
        assert F.sha256(node.files[F.CLUSTER_CONF]) == d['generation']
        assert f'HB_WWIDS={",".join(r["wwid"] for r in d["regions"])}' in node.files[F.DOMAIN_CONF]


def test_the_nodes_state_goes_into_the_database_without_touching_a_node(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.DATA], heartbeat=N.HB[:2], stores=(N.DATA,))
    # the nodes run another order and a region the rows do not have (a restore older than them)
    env.c.formatted[N.HB[2]] = {'uuid': N.REGIONS[2], 'label': f'{N.CLUSTER}-hb3', 'cluster': N.CLUSTER,
                                'kind': 'heartbeat', 'slots': 0}
    for node in env.c.nodes.values():
        name, members, _r = node.conf()
        node.files[F.CLUSTER_CONF] = F.cluster_conf(name, members, [N.DATA_UUID, N.REGIONS[2], N.REGIONS[0]])
    before = len(env.c.calls)
    p = plan(env, 'regions-apply', dict(APPLY, adopt=True))
    assert p.ok, p.public()['refusals']
    row = run_job(env, 'regions-apply', dict(APPLY, adopt=True))
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    assert [r['wwid'] for r in d['regions']] == [N.DATA, N.HB[2], N.HB[0]]
    assert d['generation'] == F.sha256(env.c.nodes['node1'].files[F.CLUSTER_CONF])
    assert [c for c in env.c.calls[before:] if c[1] not in ('probe-health', 'probe-full')] == []
    assert N.HB[1] not in ocfs2_state.wwids_in_use()


def test_nodes_that_disagree_are_not_taken_over(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.DATA], heartbeat=N.HB[:2], stores=(N.DATA,))
    node = env.c.nodes['node2']
    name, members, regions = node.conf()
    node.files[F.CLUSTER_CONF] = F.cluster_conf(name, members, list(reversed(regions)))
    p = plan(env, 'regions-apply', dict(APPLY, adopt=True))
    assert 'regions_nodes_disagree' in {i['code'] for i in p.refusals}


def test_a_mount_gives_a_stopped_node_with_an_old_region_list_the_domains_files_first(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    node = env.c.nodes['node3']
    stop(node)
    name, members, regions = node.conf()
    node.files[F.CLUSTER_CONF] = F.cluster_conf(name, members, regions[:3])
    p = plan(env, 'datastore-mount', {'storeid': 'ocfsdata'})
    assert p.ok, p.public()['refusals']
    assert p.facts['rewrite'] == ['node3'] and [s['id'] for s in p.steps][0] == 'conf'
    row = run_job(env, 'datastore-mount', {'storeid': 'ocfsdata'})
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    assert F.sha256(node.files[F.CLUSTER_CONF]) == d['generation'] and node.mounts == {'ocfsdata': N.DATA}
    # a running node with another set is no mount's to rewrite
    other = env.c.nodes['node2']
    other.files[F.CLUSTER_CONF] = F.cluster_conf(name, members, regions[:3])
    other.mounts = {}
    p = plan(env, 'datastore-mount', {'storeid': 'ocfsdata'})
    assert 'heartbeat_region_set_differs' in {i['code'] for i in p.refusals}


def test_with_o2cb_stopped_everywhere_half_on_each_of_two_arrays_names_both(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.DATA], heartbeat=N.HB[:2], stores=(N.DATA,),
            arrays={N.HB[0]: 'east', N.HB[1]: 'west', N.DATA: 'east'})
    for node in env.c.nodes.values():
        stop(node)
        node.gone = {N.DATA}
    FR.online_regions(False)
    # no LUN is free for a third region: the empty one carries another cluster now
    env.c.formatted[N.HB[2]] = {'uuid': 'C0000000000000000000000000000009', 'label': 'ppzzzzzzzzzz-hb1',
                                'cluster': 'ppzzzzzzzzzz', 'kind': 'heartbeat', 'slots': 0}
    # the data LUN is gone: the two heartbeat LUNs are left, one on each array
    p = plan(env, 'regions-apply', APPLY)
    (it,) = [i for i in p.refusals if i['code'] == 'placement_needs_ack']
    assert it['message'] == 'East and west would each carry half of the regions, and the outage of either one ' \
                            'fences every node: acknowledge that.'
    p = plan(env, 'regions-apply', dict(APPLY, placement_ack=True))
    assert p.ok, p.public()['refusals']
    (it,) = [i for i in p.items if i['code'] == 'placement_primary_array']
    assert 'either one' in it['message']


def test_with_o2cb_stopped_everywhere_an_empty_lun_on_a_third_array_spreads_the_regions(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.DATA], heartbeat=N.HB[:2], stores=(N.DATA,),
            arrays={N.HB[0]: 'east', N.HB[1]: 'west', N.DATA: 'east'})
    for node in env.c.nodes.values():
        stop(node)
        node.gone = {N.DATA}
    FR.online_regions(False)
    # HB[2] is empty and free: the repair formats it, its WWID typed, and no array carries half
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok, p.public()['refusals']
    r = p.facts['regions']
    assert r['formats'] == [N.HB[2]] and r['remove'] == [N.DATA] and r['verdict_after'] == 'spread'
    assert p.public()['confirm']['type_text'] == [N.HB[2][-8:]]
