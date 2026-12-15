"""The o2hb number each node gives a heartbeat region (the status, Repair regions, region plans).

o2hb numbers the regions of a node itself, the lowest free number first, and keys the messages
of its timeout negotiation by that number. A node that starts o2cb starts the regions in the
order of the heartbeat stanzas of its cluster.conf and so runs them as 0 to n-1 in that order;
a running node keeps the numbers its history gave it. Here the numbers of a 3-node lab after a
reboot of node 3 and two region changes: hb1 0, hb2 1, data1 3, data2 4 on node 1 and 2, and
hb1 0, data1 1, data2 2, hb2 3 on node 3, cluster.conf in the order data1, data2, hb2, hb1.

  * the status names every region whose number differs, with the numbers per node and what
    it costs (no timeout extension, a failure after one dead time); critical once those are
    half or more of the regions, a warning below
  * cluster.conf takes the order of the numbers the running nodes give the regions where
    they run them as 0 to n-1, so a node that starts o2cb gets the same numbers: Repair
    regions writes it while nothing else changes, every region change writes it at its end
  * with holes in the numbers of every node no order does that, and nothing is rewritten
  * a region plan says when regions run under different numbers afterwards

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_kernel as FK
import _ocfs2_fake_regions as FR
from _ocfs2_flows import CID, NODES, plan, run_job
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_eval as E, ocfs2_flows as FL, ocfs2_regions as R, ocfs2_state

APPLY = {'region_target': None, 'primary_array': None, 'placement_ack': False, 'adopt': False, 'absent_ok': False}
ADD = {'array': '', 'placement_ack': False}
HB1, HB2 = FR.UUIDS[N.HB[0]], FR.UUIDS[N.HB[1]]
DATA1, DATA2 = FR.UUIDS[N.DATA], FR.UUIDS[N.FREE]
OLD = {HB1: 0, HB2: 1, DATA1: 3, DATA2: 4}
FRESH = {HB1: 0, DATA1: 1, DATA2: 2, HB2: 3}


@pytest.fixture
def env(db, monkeypatch):
    e = FK.env(monkeypatch)
    FR.seed(e.c, regions=[N.DATA, N.FREE, N.HB[1], N.HB[0]], heartbeat=[N.HB[0], N.HB[1]], stores=(N.DATA, N.FREE))
    e.k.nums.update(node1=dict(OLD), node2=dict(OLD), node3=dict(FRESH))
    return e


def look(e):
    d = ocfs2_state.list_domains(CID)[0]
    probes = FL._probe(e.mgr, list(NODES), {n: True for n in NODES}, full=False)
    return E.health(H._managed_target(d)['domain'], probes, storages=None)


def of(res, code):
    return [i for i in res['items'] if i['code'] == code]


def order():
    return [r['uuid'] for r in ocfs2_state.list_domains(CID)[0]['regions']]


def test_the_order_a_fresh_start_needs_comes_from_nodes_that_number_from_zero():
    want = [DATA1, DATA2, HB2, HB1]
    nums = {'node1': dict(OLD), 'node2': dict(OLD), 'node3': dict(FRESH)}
    assert R.number_order(want, nums, want) == [HB1, DATA1, DATA2, HB2]
    assert R.numbers_apart(want, nums) == {DATA1: {'node1': 3, 'node2': 3, 'node3': 1},
                                           DATA2: {'node1': 4, 'node2': 4, 'node3': 2},
                                           HB2: {'node1': 1, 'node2': 1, 'node3': 3}}
    # holes everywhere, a number not read, another region set: no order gives those numbers
    assert R.number_order(want, {'node1': dict(OLD)}, want) is None
    assert R.number_order(want, {'node3': dict(FRESH, **{HB2: None})}, want) is None
    assert R.number_order(want, {'node3': {HB1: 0, DATA1: 1, DATA2: 2}}, want) is None
    # most nodes win; on a tie the order cluster.conf has already
    two = {HB1: 1, DATA1: 0, DATA2: 2, HB2: 3}
    assert R.number_order(want, {'a': dict(FRESH), 'b': dict(two), 'c': dict(two)}, want) == [DATA1, HB1, DATA2, HB2]
    tie = [DATA1, HB1, DATA2, HB2]
    assert R.number_order(want, {'a': dict(FRESH), 'b': dict(two)}, tie) == tie
    assert R.numbers_apart(want, {'a': dict(FRESH), 'b': dict(FRESH)}) == {}


def test_the_lab_numbers_are_named_and_critical(env):
    res = look(env)
    (it,) = of(res, 'heartbeat_region_numbers_differ')
    assert it['severity'] == 'critical' and it['repair'] is True
    assert [x['uuid'] for x in it['regions']] == sorted([HB2, DATA1, DATA2])
    assert {x['uuid']: x['numbers'] for x in it['regions']}[HB2] == {'node1': 1, 'node2': 1, 'node3': 3}
    text = it['message']
    assert text.startswith('The o2hb numbers of 3 of 4 heartbeat regions differ between the nodes: ')
    assert f'region {HB2[:8]} (heartbeat LUN {N.HB[1]}) runs as 1 on node1, node2 and as 3 on node3' in text
    for said in ('get no extension when their writes hang on every node at once', 'after one dead time',
                 'fence every node', 'Repair regions writes it in their order, then reboot node1, node2'):
        assert said in text, said
    view = res['views']['ocfs2_regions']
    by = {x['uuid']: x for x in view['list']}
    assert by[HB2]['nodes']['node3']['num'] == 3 and by[HB2]['nodes']['node1']['num'] == 1
    assert H.titles()['heartbeat_region_numbers_differ']
    assert 'heartbeat_region_numbers_differ' not in FL.domain_blockers()


def test_one_region_apart_of_four_is_a_warning(env):
    env.k.nums.update(node1=dict(FRESH), node2=dict(FRESH), node3={HB1: 0, DATA1: 1, DATA2: 4, HB2: 3})
    (it,) = of(look(env), 'heartbeat_region_numbers_differ')
    assert it['severity'] == 'warning' and 'fence every node' not in it['message']
    # cluster.conf does not give these numbers yet; the nodes that have them are named
    assert 'than node1, node2 number them' in it['message'] and 'reboot node3' in it['message']


def test_repair_writes_cluster_conf_in_their_order_and_a_node_that_boots_gets_them(env):
    assert order() == [DATA1, DATA2, HB2, HB1]
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok, p.public()['refusals']
    codes = {i['code'] for i in p.items}
    assert 'region_order_numbers' in codes and 'region_numbers_differ' in codes
    assert 'regions_as_planned' not in codes and 'region_files_rewritten' not in codes
    (said,) = [i for i in p.items if i['code'] == 'region_order_numbers']
    assert said['message'].startswith('cluster.conf lists the regions in another order than node3 number them')
    assert said['message'].endswith('No region moves.')
    assert 'regions-order' in [s['id'] for s in p.public()['steps']]
    # the regions after the change in the order cluster.conf will have
    assert [x['uuid'] for x in p.facts['regions']['after']] == [HB1, DATA1, DATA2, HB2]
    row = run_job(env, 'regions-apply', APPLY)
    assert row['state'] == 'done', row
    assert not env.c.called('region')
    assert order() == [HB1, DATA1, DATA2, HB2]
    for n in NODES:
        assert FR.node_regions(env.c, n) == [HB1, DATA1, DATA2, HB2], n
    logged = [s['message'] for s in row['steps'] if s['step'] == 'regions-order']
    assert any('take the order node3 number(s) them in' in m for m in logged), logged
    assert any(m.startswith('cluster.conf in the order PegaProx keeps the regions: ') for m in logged), logged
    assert not any('added' in m for m in logged), logged
    # node1 reboots: it starts the regions in cluster.conf order and gets node3's numbers
    assert env.k.boot('node1') == FRESH
    (it,) = of(look(env), 'heartbeat_region_numbers_differ')
    assert {x['uuid']: x['numbers'] for x in it['regions']}[HB2] == {'node1': 3, 'node2': 1, 'node3': 3}
    assert 'reboot node2' in it['message'] and it['repair'] is False
    env.k.boot('node2')
    assert not of(look(env), 'heartbeat_region_numbers_differ')
    # in line, the order stays as it is
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok and p.ctx['region_change'] is None
    assert {'region_order_numbers', 'region_numbers_differ'} & {i['code'] for i in p.items} == set()


def test_holes_on_every_node_leave_cluster_conf_as_it_is(env):
    env.k.nums['node3'] = dict(OLD, **{HB2: 2})
    (it,) = of(look(env), 'heartbeat_region_numbers_differ')
    assert 'No node runs them as 0 to 3' in it['message'] and it['repair'] is False
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok and p.ctx['region_change'] is None
    assert 'regions_as_planned' in {i['code'] for i in p.items}


def test_a_plan_says_which_regions_run_under_other_numbers_afterwards(env):
    p = plan(env, 'heartbeat-add', dict(ADD, wwid=N.HB[2]))
    assert p.ok, p.public()['refusals']
    (it,) = [i for i in p.items if i['code'] == 'region_numbers_differ']
    assert it['severity'] == 'warning'
    # the region target of 4 takes a datastore region out for the new one
    assert p.facts['regions']['count_after'] == 4
    assert it['message'].startswith('3 of 4 regions run under different o2hb numbers on the nodes after this '
                                    'change'), it['message']
    # node1 and node2 give the new region the free 2, node3 the free 4
    assert f'the new region on {N.HB[2]} runs as 2 on node1, node2 and as 4 on node3' in it['message'], it['message']
    # where every node numbers alike, the new region takes the same number everywhere
    env.k.nums.update(node1=dict(FRESH), node2=dict(FRESH))
    p = plan(env, 'heartbeat-add', dict(ADD, wwid=N.HB[2]))
    assert p.ok and 'region_numbers_differ' not in {i['code'] for i in p.items}


def test_the_kernel_line_texts_hold_one_and_a_half_dead_times_only_for_equal_numbers():
    from pegaprox.core import ocfs2_watch as W
    means = {code: text for _k, code, _g, _w, text in W.KMSG_WATCH}
    for code in ('kmsg_hb_write_timeout', 'kmsg_hb_io_error'):
        assert 'one and a half dead times when every node lost it and runs it under the same o2hb number' in \
            means[code], code
