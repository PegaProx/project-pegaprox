"""The membership part of the OCFS2 status (core/ocfs2_members.py as a part of ocfs2_eval.health,
and the watch of dead nodes in background/ocfs2_health._look):

  * node_left_cluster: a node of a managed domain the Proxmox VE cluster no longer lists
  * domain_below_three: a managed domain with fewer than three nodes
  * o2net_not_connected: a node that sees another one heartbeat without an o2net connection
  * heartbeat_region_on_path: a region that runs on a path device instead of its map
  * dead_node_back: a node taken out as dead that Proxmox VE lists online again and that runs
    the domain; the look probes it within its own deadline, and leaves it be while it is off

All of them are critical and alerted, their titles carry no WWID, path or address, and a
caller without cluster.admin sees the member names without their numbers. Two of them refuse
every plan on the domain.

MK Dec 2026
"""
import re

import pytest

import _ocfs2_fake_members as M
import _ocfs2_node as N
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_eval as E, ocfs2_flows as FL, ocfs2_members as MB

MANAGED = dict(N.DOMAIN, managed=True)


def _items(domain, probes=None, cluster_nodes=N.CLUSTER_NODES):
    res = E.health(domain, probes or N.domain(full=False), cluster_nodes=cluster_nodes)
    return [(i['code'], i['severity'], i.get('node')) for i in res['items'] if i['code'] in MB.TITLES], res


def test_a_sound_domain_shows_none_of_them():
    got, res = _items(MANAGED)
    assert got == []
    assert res['views']['ocfs2_members'] == {'members': [{'node': 'node1', 'number': 1}, {'node': 'node2', 'number': 2},
                                                         {'node': 'node3', 'number': 3}]}


def test_a_node_the_cluster_lost(db):
    got, _res = _items(MANAGED, cluster_nodes=[e for e in N.CLUSTER_NODES if e['node'] != 'node3'])
    assert got == [('node_left_cluster', 'critical', 'node3')]
    # a list that was not read, an empty one, a domain PegaProx does not manage: nothing said
    assert _items(MANAGED, cluster_nodes=None)[0] == []
    assert _items(MANAGED, cluster_nodes=[])[0] == []
    assert _items(N.DOMAIN, cluster_nodes=N.CLUSTER_NODES[:2])[0] == []


def test_a_domain_below_three_nodes():
    two = dict(MANAGED, nodes={n: v for n, v in MANAGED['nodes'].items() if n != 'node3'})
    probes = {n: p for n, p in N.domain(full=False).items() if n != 'node3'}
    got, _res = _items(two, probes)
    assert ('domain_below_three', 'critical', None) in got


def test_a_heartbeat_without_its_o2net_connection():
    probes = N.domain(full=False, per_node={1: {'connected': '2'}})
    got, res = _items(MANAGED, probes)
    assert got == [('o2net_not_connected', 'critical', 'node1')]
    split = next(i for i in res['items'] if i['code'] == 'o2net_not_connected')
    assert split['numbers'] == [3]
    # a crashed node looks the same until its eviction, and the text says so
    assert 'fences one side' in split['message'] and 'until the others evict it' in split['message']
    # a kernel that does not tell its peers is no lost connection
    probes = N.domain(full=False, per_node={1: {'connected': '?'}})
    assert _items(MANAGED, probes)[0] == []


def test_a_region_on_a_path_device():
    probes = N.domain(full=False)
    probes['node2']['configfs']['clusters'][N.CLUSTER]['regions'][N.REGIONS[1]]['dev'] = 'sdf'
    got, res = _items(MANAGED, probes)
    assert got == [('heartbeat_region_on_path', 'critical', 'node2')]
    assert 'sdf' in next(i for i in res['items'] if i['code'] == 'heartbeat_region_on_path')['message']


def test_they_are_alerted_and_two_of_them_block_every_plan():
    titles = H.titles()
    for code, text in MB.TITLES.items():
        assert titles[code] == text and code in H.ALERT_CODES
        assert not re.search(r'[0-9A-F]{16}|/dev/|[0-9]{1,3}(\.[0-9]{1,3}){3}', text), code
    assert {'o2net_not_connected', 'heartbeat_region_on_path', 'heartbeat_slot_collision'} <= FL.domain_blockers()
    assert MB.public({'members': [{'node': 'node1', 'number': 1}]}) == {'members': [{'node': 'node1'}]}


# --- a dead node that comes back ---------------------------------------------------------------

@pytest.fixture
def e(db, monkeypatch):
    e = M.env(monkeypatch)
    M.down(e, 'node3')
    row = M.run(e, 'node-dead', {'node': 'node3'})
    assert row['state'] == 'done', row
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_opener', e.c.opener)
    return e


def _look(e):
    t = H._managed_target(M.domain())
    H._look(t, H._Seen(M.CID, e.mgr))
    return H._cache[(M.CID, M.N.CLUSTER)]


def test_a_dead_node_that_runs_the_domain_again_is_critical(e):
    back = e.c.nodes['node3']
    back.online = True
    back.registered = back.files[M.F.CLUSTER_CONF]
    e.c.fail.pop(('node3', 'login'))
    e.pve.data['/nodes'] = [dict(x, status='online') for x in e.pve.data['/nodes']]
    entry = _look(e)
    back = [i for i in entry['items'] if i['code'] == 'dead_node_back']
    assert [(i['severity'], i['node']) for i in back] == [('critical', 'node3')]
    assert entry['state'] == 'critical' and entry['deadline_s'] == H.look_deadline(3)
    assert set(entry['nodes']) == {'node1', 'node2'} and entry['nodes']['node1']['online'] is True
    pub = H.public_view(H._view(entry, entry['checked_at']))
    assert 'dead_node_back' in [i['code'] for i in pub['items']]
    assert pub['views']['ocfs2_members'] == {'members': [{'node': 'node1'}, {'node': 'node2'}]}


def test_a_dead_node_that_stays_off_is_not_logged_in_to(e, monkeypatch):
    tried = []

    def opener(mgr, node):
        tried.append(node)
        return e.c.opener(mgr, node)
    monkeypatch.setattr(H, '_opener', opener)
    entry = _look(e)
    assert sorted(tried) == ['node1', 'node2']
    assert not [i for i in entry['items'] if i['code'] == 'dead_node_back']
    assert not [c for c in e.c.calls if c[0] == 'node3']
    assert MB.watch_nodes(H._managed_target(M.domain())) == ['node3']


def test_a_dead_node_that_is_up_without_the_domain_is_no_alarm(e):
    back = e.c.nodes['node3']
    back.online = False
    e.c.fail.pop(('node3', 'login'))
    e.pve.data['/nodes'] = [dict(x, status='online') for x in e.pve.data['/nodes']]
    entry = _look(e)
    assert not [i for i in entry['items'] if i['code'] == 'dead_node_back']
    assert [c[1] for c in e.c.calls if c[0] == 'node3'] == ['probe-health']


def test_remove_node_cleans_a_dead_node_that_came_back_once_nothing_is_mounted(e):
    from _ocfs2_flows import plan
    back = e.c.nodes['node3']
    back.online, back.registered = True, back.files[M.F.CLUSTER_CONF]
    back.mounts = {'ocfsdata': M.N.DATA}
    e.c.fail.pop(('node3', 'login'))
    e.pve.data['/nodes'] = [dict(x, status='online') for x in e.pve.data['/nodes']]
    pub = plan(e, 'node-remove', {'node': 'node3'}).public()
    assert [r['code'] for r in pub['refusals']] == ['ocfs2_mounted']
    back.mounts = {}
    back.trim_states = {'ocfsdata': {'RESULT': 'trimmed'}}
    pub = plan(e, 'node-remove', {'node': 'node3'}).public()
    assert pub['ok'] and pub['facts']['mode'] == 'cleanup', pub['refusals']
    assert [s['id'] for s in pub['steps']] == ['units', 'o2cb', 'teardown']
    row = M.run(e, 'node-remove', {'node': 'node3'})
    assert row['state'] == 'done', row
    assert not back.online and not M.FF.pegaprox_files(back) and back.fstab == {}
    # the trim state of its datastores too, which the lab found left over
    assert back.trim_states == {}
    # the members were not asked to change: the node was no member any more
    assert len(M.calls_of(e, 'member')) == 2
    entry = _look(e)
    assert not [i for i in entry['items'] if i['code'] == 'dead_node_back']


def test_a_node_that_never_was_one_is_no_cleanup(e):
    from _ocfs2_flows import plan
    pub = plan(e, 'node-remove', {'node': 'node4'}).public()
    assert [r['code'] for r in pub['refusals']] == ['node_not_member']
