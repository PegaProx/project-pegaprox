"""A node that went down while a heartbeat region was failed (Repair regions, the status).

A failed region reads no slot any more, so the survivors keep every node that was live in it
live there, and o2hb keeps a node live while any region has it: the node that went down is
never reported gone, the DLM never evicts it, and o2net has no connection to it. Here the
live maps of a 3-node lab after node 3 shut down while region 1 of 4 was failed, node 1 and 2
alike: livenodes 1 2 3, failed 1, quorum 0 1 3 4, the failed region live 1 2 3, the others 1 2,
o2net connected to the other survivor only.

  * the status names such a node heartbeat_node_held (critical), not a network split; a node
    some region that writes still sees, or a region whose node list was not read, stays an
    o2net_not_connected split
  * Repair regions runs: it removes the failed region on the survivors, which lets o2hb drop
    the node, and writes the new region list where o2cb is stopped; a change that would keep
    the region is refused
  * Add heartbeat LUN stays refused, and says why: a new region becomes a quorum region only
    once it sees every node o2hb counts live
  * a real split still refuses Repair regions

MK Dec 2026
"""
import pytest

import _ocfs2_flows as FLW
import _ocfs2_node as N
import _ocfs2_fake_kernel as FK
import _ocfs2_fake_regions as FR
from _ocfs2_fake_kernel import fail
from _ocfs2_flows import CID, plan, run_job
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_eval as E, ocfs2_flows as FL, ocfs2_members as MB, ocfs2_regions as R, ocfs2_state

APPLY = {'region_target': None, 'primary_array': None, 'placement_ack': False, 'adopt': False, 'absent_ok': False}
ADD = {'array': '', 'placement_ack': False}
HB1, HB2 = FR.UUIDS[N.HB[0]], FR.UUIDS[N.HB[1]]
DATA1, DATA2 = FR.UUIDS[N.DATA], FR.UUIDS[N.FREE]


@pytest.fixture
def env(db, monkeypatch):
    e = FK.env(monkeypatch)
    # cluster.conf as in the lab: hb1, data1, data2, then the taken back hb2
    FR.seed(e.c, regions=[N.HB[0], N.DATA, N.FREE, N.HB[1]], heartbeat=[N.HB[0], N.HB[1]], stores=(N.DATA, N.FREE))
    for n in ('node1', 'node2', 'node3'):
        e.k.nums[n] = {HB1: 0, HB2: 1, DATA1: 3, DATA2: 4}
    return e


def lab(e):
    """hb2 failed, then node3 shut down cleanly and booted without hb2's LUN: o2cb stays down
    there, and the failed region keeps it live on node1 and node2."""
    fail(e, N.HB[1])
    three = e.c.nodes['node3']
    three.online = False
    three.units['o2cb.service'] = ['enabled', 'failed']
    three.mounts.clear()
    three.gone = {N.HB[1]}
    e.k.held = {3: {HB2}}


def probes(e):
    return FL._probe(e.mgr, list(FLW.NODES), {n: True for n in FLW.NODES}, full=False)


def look(e):
    d = ocfs2_state.list_domains(CID)[0]
    return E.health(H._managed_target(d)['domain'], probes(e), storages=None)


def of(res, code):
    return [i for i in res['items'] if i['code'] == code]


def test_the_lab_maps_name_a_node_held_by_the_failed_region_not_a_split(env):
    lab(env)
    pr = probes(env)
    for n, peer in (('node1', [2]), ('node2', [1])):
        hb = pr[n]['o2hb']
        assert (hb['livenodes'], hb['failed_regions'], hb['quorum_regions'], hb['connected']) == \
            ([1, 2, 3], [1], [0, 1, 3, 4], peer), n
        assert {u: (r['num'], r['livenodes']) for u, r in hb['regions'].items()} == \
            {HB2: (1, [1, 2, 3]), HB1: (0, [1, 2]), DATA1: (3, [1, 2]), DATA2: (4, [1, 2])}, n
    res = look(env)
    assert not of(res, 'o2net_not_connected')
    held = of(res, 'heartbeat_node_held')
    assert [(i['node'], i['severity'], i['numbers'], i['regions']) for i in held] == \
        [('node1', 'critical', [3], [HB2]), ('node2', 'critical', [3], [HB2])]
    text = held[0]['message']
    assert text.startswith(f'node1 counts node 3 (node3) as heartbeating only through the failed '
                           f'region {HB2[:8]} (heartbeat LUN {N.HB[1]}): o2net')
    for said in ('it is down', 'the DLM does not evict it', 'Repair regions removes the failed region',
                 'OCFS2 recovers its journal', 'Add heartbeat LUN does not help'):
        assert said in text, said
    assert 'heartbeat_node_held' in FL.domain_blockers()
    assert H.titles()['heartbeat_node_held'] and 'heartbeat_node_held' in H.ALERT_CODES


def test_at_three_regions_with_a_mount_it_names_the_ways_that_work(db, monkeypatch):
    # o2cb lets no region go there, so Repair regions refuses: the text must not send the admin to it
    e = FK.env(monkeypatch)
    FR.seed(e.c, regions=[N.HB[0], N.DATA, N.HB[1]], heartbeat=[N.HB[0], N.HB[1]], stores=(N.DATA,))
    for n in ('node1', 'node2', 'node3'):
        e.k.nums[n] = {HB1: 0, DATA1: 1, HB2: 2}
    lab(e)
    pr = probes(e)
    assert any(pr[n]['mounts']['mounts'] for n in ('node1', 'node2'))
    held = of(look(e), 'heartbeat_node_held')
    assert held, 'the node is held at three regions as well'
    text = held[0]['message']
    assert 'Repair regions removes the failed region' not in text
    assert 'Bring the LUN of the failed region back, or run Repair regions with Take the domain down for it' in text


def test_a_node_a_writing_region_still_sees_or_a_list_not_read_is_a_split():
    hb = {'failed_regions': [1], 'regions': {
        'A': {'num': 0, 'livenodes': [1, 2]}, 'B': {'num': 1, 'livenodes': [1, 2, 3]},
        'C': {'num': 3, 'livenodes': [1, 2]}}}
    assert MB.held_by_failed(hb, [3]) == {3: ['B']}
    # node 3 still writes to a region that works: the connection is what is missing
    seen = {'failed_regions': [1], 'regions': dict(hb['regions'], C={'num': 3, 'livenodes': [1, 2, 3]})}
    assert MB.held_by_failed(seen, [3]) == {}
    # a region that writes always lists the node itself; an empty list was not read
    unread = {'failed_regions': [1], 'regions': dict(hb['regions'], C={'num': 3, 'livenodes': []})}
    assert MB.held_by_failed(unread, [3]) == {}
    assert MB.held_by_failed(dict(hb, failed_regions=None), [3]) == {}
    assert MB.held_by_failed({'failed_regions': [], 'regions': hb['regions']}, [3]) == {}
    unnumbered = {'failed_regions': [1], 'regions': dict(hb['regions'], C={'num': None, 'livenodes': [1, 2]})}
    assert MB.held_by_failed(unnumbered, [3]) == {}
    # in the status: the same probe with node 3 heartbeating on a sound region is a split
    probes = N.domain(full=False, per_node={1: {'connected': '2'}})
    res = E.health(dict(N.DOMAIN, managed=True), probes, cluster_nodes=N.CLUSTER_NODES)
    assert [i['code'] for i in res['items'] if i['code'] in MB.TITLES] == ['o2net_not_connected']


def test_repair_removes_the_failed_region_and_lets_the_node_go(env):
    lab(env)
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok, p.public()['refusals']
    steps = [s['id'] for s in p.public()['steps']]
    assert 'regions-failed' in steps and 'regions-offline' in steps and 'regions-add' not in steps
    freed = [i for i in p.items if i['code'] == 'region_frees_held_node']
    assert [i['node'] for i in freed] == ['node1', 'node2']
    assert 'report node 3 down' in freed[0]['message']
    row = run_job(env, 'regions-apply', APPLY)
    assert row['state'] == 'done', row
    for n in ('node1', 'node2'):
        assert HB2 not in env.k.nums[n] and env.k.peers(n) == [1, 2], n
    assert HB2 not in FR.node_regions(env.c, 'node3')
    d = ocfs2_state.list_domains(CID)[0]
    assert HB2 not in [r['uuid'] for r in d['regions']]
    res = look(env)
    assert not of(res, 'heartbeat_node_held') and not of(res, 'o2net_not_connected')


def test_heartbeat_add_stays_refused_and_says_why(env):
    lab(env)
    p = plan(env, 'heartbeat-add', dict(ADD, wwid=N.HB[2]))
    assert not p.ok
    held = [i for i in p.refusals if i['code'] == 'heartbeat_node_held']
    assert [i['node'] for i in held] == ['node1', 'node2']
    assert 'a new region becomes a quorum region only once it sees every node o2hb counts live' in held[0]['message']


def test_a_repair_that_keeps_the_holding_region_is_refused():
    p = FL.Plan('regions-apply', CID, {})
    d = {'regions': [{'uuid': HB2, 'wwid': N.HB[1]}], 'datastores': []}
    it = {'code': 'heartbeat_node_held', 'node': 'node1', 'numbers': [3], 'regions': [HB2], 'message': 'held'}
    R._held_items(p, d, [it], {'dead': [], 'failed': [], 'remove': []})
    assert [(i['code'], i['severity']) for i in p.items] == [('heartbeat_node_held', 'refusal')]
    p = FL.Plan('regions-apply', CID, {})
    R._held_items(p, d, [it], None)
    assert [i['severity'] for i in p.items] == ['refusal']
    p = FL.Plan('regions-apply', CID, {})
    R._held_items(p, d, [it], {'dead': [], 'failed': [], 'remove': [HB2]})
    assert [(i['code'], i['severity']) for i in p.items] == [('region_frees_held_node', 'info')]


def test_a_split_still_refuses_repair(env):
    lab(env)
    real = env.k.peers
    # node 3 still writes to hb1, which works: it is up, only its connections are gone
    env.k.peers = lambda n, u=None: sorted(set(real(n, u)) | ({3} if u in (None, HB1) else set()))
    p = plan(env, 'regions-apply', APPLY)
    codes = {i['code'] for i in p.refusals}
    assert 'o2net_not_connected' in codes and 'heartbeat_node_held' not in codes
