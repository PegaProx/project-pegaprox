"""A node that crashed and heartbeats again inside the dead time is never evicted with global
heartbeat: the others drop it from one region at a time, never from all of them at once, so
the DLM of every datastore keeps it as a member with the locks it held, and the datastores
stand still on the others. The status names it (dlm_node_not_evicted, core/ocfs2_watch.py):

  * the DLM of a datastore on a node that has it mounted lists another node of the domain in
    its domain map, while that node answers, has the datastore not mounted and its own DLM of
    it not joined (none, or one still trying to join): critical, on that node, naming the
    nodes that still count it and the way out
  * a node that joined, or leaves on its own (an unmount moves its locks first), is no such
    node; nor is one that has the datastore mounted, one that does not answer (a node that is
    still down is evicted after the dead time) or one whose DLM cannot be read
  * it blocks every change of the domain, as the other soundness items do, the mount after a
    hold included
  * a node that crashed and is back up without its heartbeat (the node bundle holds it back
    for the dead time after a boot) is the ordinary wait for its eviction at the dead time: no
    item, and the lock waits on the others are a warning that says so. It is one that was not
    evicted only once it heartbeats again or has been up longer than the dead time and 30 s;
    with neither its heartbeat nor its uptime read, it is taken for one

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
from _ocfs2_fake_watch import look, of, watch
from pegaprox.core import ocfs2_flows as FL, ocfs2_probe

U = N.DATA_UUID


def _back_inside_the_dead_time(state=None, node=3):
    """the survivors' DLM keeps node `node`, which has the datastore not mounted; state: its own
    DLM of it (None: none at all)"""
    probes = N.domain(full=False, per_node={node: {'mounted': False}})
    if state is not None:
        lk = probes[f'node{node}']['locks']
        lk['dlm'][U] = dict(probes['node1']['locks']['dlm'][U], state=state, node=node)
    return probes


@pytest.mark.parametrize('state,said', [(None, 'has not joined its DLM domain'),
                                        ('NEW', 'is still trying to join its DLM domain')])
def test_a_node_the_dlm_keeps_without_its_mount_is_critical_and_named(state, said):
    its, unknown, _v, _c = watch(look(_back_inside_the_dead_time(state)))
    (it,) = of(its, 'dlm_node_not_evicted')
    assert (it['severity'], it['node'], it['storage'], it['nodes']) == ('critical', 'node3', 'ocfsdata',
                                                                        ['node1', 'node2'])
    assert it['message'].startswith(f'The DLM of ocfsdata on node1, node2 still counts node3 as a member, while node3 '
                                    f'has ocfsdata not mounted and {said}: node3 came back inside the dead time and '
                                    f'was never evicted')
    for words in ('mask o2cb and stop the retry timer, then o2cb.init offline', 'reboot node3 cleanly',
                  'Runbooks: A node came back inside the dead time'):
        assert words in it['message']
    assert unknown == []


@pytest.mark.parametrize('state', ['JOINED', 'LEAVING', 'SHUTDOWN'])
def test_a_node_that_joined_or_leaves_on_its_own_is_no_such_node(state):
    its, _u, _v, _c = watch(look(_back_inside_the_dead_time(state)))
    assert of(its, 'dlm_node_not_evicted') == []


def test_a_healthy_domain_a_node_that_is_down_and_one_not_read_say_nothing():
    assert of(watch(look())[0], 'dlm_node_not_evicted') == []
    # still down: not readable, the survivors evict it after the dead time
    probes = _back_inside_the_dead_time()
    probes['node3'] = ocfs2_probe.unreadable('no answer within 15 s', False, 'node3')
    assert of(watch(look(probes))[0], 'dlm_node_not_evicted') == []
    # its DLM cannot be read: nothing is claimed
    probes = _back_inside_the_dead_time()
    probes['node3']['locks'] = {'state': 'unknown', 'error': 'the probe did not answer this part'}
    assert of(watch(look(probes))[0], 'dlm_node_not_evicted') == []


def test_a_node_that_has_the_datastore_mounted_is_a_member_rightly():
    probes = N.domain(full=False)
    # its own DLM state could not be told, the mount says it is there
    probes['node3']['locks']['dlm'].pop(U)
    assert of(watch(look(probes))[0], 'dlm_node_not_evicted') == []


def test_only_the_nodes_whose_dlm_still_counts_it_are_named():
    probes = _back_inside_the_dead_time()
    probes['node2']['locks']['dlm'][U]['domain_map'] = [1, 2]
    (it,) = of(watch(look(probes))[0], 'dlm_node_not_evicted')
    assert it['nodes'] == ['node1'] and it['message'].startswith('The DLM of ocfsdata on node1 still counts node3')


def test_it_blocks_every_change_of_the_domain():
    assert 'dlm_node_not_evicted' in FL.domain_blockers()
    from pegaprox.background import ocfs2_health as H
    assert H.title('dlm_node_not_evicted') == 'a node came back without being evicted'


@pytest.fixture
def mount_env(db, monkeypatch):
    from _ocfs2_flows import WITH_DATASTORE, Cluster, db_domain, make_env
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    return e


def test_a_mount_waits_for_the_last_look_when_the_plan_cannot_read_the_others(mount_env, monkeypatch):
    # the lab: while the datastores hung, Proxmox VE showed the survivors unknown, the plan left
    # them out, and the mount of the node back inside the dead time was planned for it alone
    from _ocfs2_flows import CID, plan
    from pegaprox.background import ocfs2_health as H
    from pegaprox.core import ocfs2_state
    env = mount_env
    env.c.nodes['node3'].mounts.pop('ocfsdata', None)
    name = ocfs2_state.list_domains(CID)[0]['name']
    params = {'storeid': 'ocfsdata'}
    assert plan(env, 'datastore-mount', params).ok
    item = {'code': 'dlm_node_not_evicted', 'severity': 'critical', 'node': 'node3', 'storage': 'ocfsdata',
            'message': 'The DLM of ocfsdata on node1, node2 still counts node3 as a member.'}
    monkeypatch.setattr(H, '_cache', {(CID, name): {'items': [item], 'views': {}}})
    p = plan(env, 'datastore-mount', params)
    (r,) = [r for r in p.public()['refusals'] if r['code'] == 'dlm_node_not_evicted']
    assert 'last look' in r['message'] and 'would hang' in r['message']
    # a warning of the same code, or another code, is no reason
    monkeypatch.setattr(H, '_cache', {(CID, name): {'items': [dict(item, severity='warning'),
                                                              dict(item, code='datastore_read_only')], 'views': {}}})
    assert plan(env, 'datastore-mount', params).ok


# --- the ordinary wait for the eviction after a crash -----------------------------------------

INODE = N.lock_name('M', 0x1a2b)


def _back_without_heartbeat(up_s, available=True, waited_s=None):
    """node3 crashed and is up again for up_s seconds with its heartbeat held back (the node
    bundle waits the dead time after a boot); the survivors' DLM still counts it. waited_s: node1
    waits that long for a lock"""
    per = {3: {'mounted': False}}
    if waited_s is not None:
        per[1] = {'waiters': [(INODE, int(waited_s * 1e6), 3, 5)]}
    probes = N.domain(full=False, per_node=per)
    o2 = probes['node3']['o2hb']
    if available:
        o2.update(live_regions=[], quorum_regions=[], livenodes=[], regions={})
    else:
        o2.update(available=False, live_regions=None, quorum_regions=None, failed_regions=None, livenodes=None,
                  regions={})
    probes['node3']['dmstat']['uptime_ms'] = up_s * 1000
    return probes


@pytest.mark.parametrize('available', [True, False])
def test_a_node_back_without_its_heartbeat_inside_the_dead_time_is_the_ordinary_wait(available):
    # the lab: back 10 s after the crash, o2cb not running, evicted by the others at 64 s; the
    # look at 37 s named it critical with the way out by hand
    its, unknown, _v, _c = watch(look(_back_without_heartbeat(27, available)))
    assert of(its, 'dlm_node_not_evicted') == [] and unknown == []


def test_the_lock_waits_meanwhile_say_they_wait_for_its_eviction_as_a_warning():
    its, _u, _v, _c = watch(look(_back_without_heartbeat(27, waited_s=50)))
    (it,) = of(its, 'lock_wait_long')
    assert (it['node'], it['severity']) == ('node1', 'warning')
    assert 'It waits for the others to evict node3 (up again for 27 s), which crashed and runs no heartbeat yet' \
        in it['message']
    # with nobody to evict, a wait that long is critical as before
    its, _u, _v, _c = watch(look(N.domain(full=False, per_node={1: {'waiters': [(INODE, 50_000_000, 3, 5)]}})))
    assert [i['severity'] for i in of(its, 'lock_wait_long')] == ['critical']


def test_a_node_up_past_the_dead_time_and_the_margin_and_still_counted_was_not_evicted():
    # dead time 120 s here: up 150 s is the margin, one second more is not
    assert of(watch(look(_back_without_heartbeat(150)))[0], 'dlm_node_not_evicted') == []
    (it,) = of(watch(look(_back_without_heartbeat(151)))[0], 'dlm_node_not_evicted')
    assert it['severity'] == 'critical' and it['node'] == 'node3'


def test_a_node_whose_heartbeat_and_uptime_were_not_read_is_taken_for_one_not_evicted():
    probes = _back_without_heartbeat(27)
    probes['node3']['o2hb'] = {'state': 'unknown', 'error': 'the probe did not answer this part'}
    probes['node3']['dmstat'] = {'state': 'unknown', 'error': 'the probe did not answer this part'}
    assert [i['severity'] for i in of(watch(look(probes))[0], 'dlm_node_not_evicted')] == ['critical']
    # either one read is enough to tell the ordinary wait
    probes = _back_without_heartbeat(27)
    probes['node3']['o2hb'] = {'state': 'unknown', 'error': 'the probe did not answer this part'}
    assert of(watch(look(probes))[0], 'dlm_node_not_evicted') == []
