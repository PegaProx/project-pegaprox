"""A dead node is taken out of its OCFS2 domain (op node-dead, core/ocfs2_members.py) only when
everything says it is gone:

  * Proxmox VE: the cluster is quorate, and the node is neither online in /nodes nor in the
    corosync membership of /cluster/status
  * every member, three looks five seconds apart: the node is in no heartbeat (the node's or
    any region's) and has no o2net connection; on the first member its slot on every region
    LUN does not move
  * its journals are recovered: no member recovers it on a datastore, and no slot map still
    lists it
  * any look that cannot be read refuses; the node name is typed, the password given

Only the members change. It is allowed down to one remaining node, with a warning. A node that
comes alive between the plan and the job stops it before any member changes.

MK Dec 2026
"""
import pytest

import _ocfs2_fake_members as M
import _ocfs2_node as N
from _ocfs2_flows import plan
from pegaprox.core import ocfs2_eval, ocfs2_files as F

SET = ocfs2_eval.ipset_name(N.CLUSTER)


@pytest.fixture
def e(db, monkeypatch):
    e = M.env(monkeypatch)
    e.pve.ipsets[SET] = {'comment': 'o2net', 'cidrs': ['192.0.2.11', '192.0.2.12', '192.0.2.13']}
    M.down(e, 'node3')
    return e


def _refused(e, node='node3'):
    pub = plan(e, 'node-dead', {'node': node}).public()
    return {r['code'] for r in pub['refusals']}, pub


def test_a_dead_node_is_planned_with_its_name_typed_and_two_nodes_left(e):
    refused, pub = _refused(e)
    assert not refused and pub['ok'], pub['refusals']
    assert pub['confirm'] == {'password': True, 'type_text': ['node3']}
    assert 'domain_two_nodes' in {w['code'] for w in pub['warnings']}
    f = pub['facts']
    assert (f['number'], f['nodes_after']) == (3, ['node1', 'node2'])
    assert set(f['heartbeat_looks']) == {'node1', 'node2'} and f['recovery'] == {'ocfsdata': 'done'}
    docs = [d for _n, d in M.calls_of(e, 'slotwatch')]
    assert sorted(d['DISK'] for d in docs) == ['0', '1'] and all(d['SAMPLES'] == '3' and d['EVERY'] == '5'
                                                                for d in docs)


def test_the_job_drops_the_node_on_the_members_only(e):
    row = M.run(e, 'node-dead', {'node': 'node3'})
    assert row['state'] == 'done', row
    assert [n for n, _d in M.calls_of(e, 'member')] == ['node1', 'node2']
    assert not [c for c in e.c.calls if c[0] == 'node3']
    for n in ('node1', 'node2'):
        assert M.configfs_nodes(e, n) == ['node1', 'node2']
    d = M.domain()
    assert [n['node'] for n in d['nodes']] == ['node1', 'node2'] and d['pending'] is None
    assert [(r['number'], r['node'], r['how']) for r in d['retired']] == [(3, 'node3', 'dead')]
    assert d['generation'] == F.generation(d)
    assert e.pve.ipsets[SET]['cidrs'] == ['192.0.2.11', '192.0.2.12']
    assert next(s for s in e.pve.data['/storage'] if s['storage'] == 'ocfsdata')['nodes'] == 'node1,node2'
    assert [s['step'] for s in row['steps'] if s['state'] == 'ok'][:4] == ['login', 'intent', 'dead-check', 'storage']


@pytest.mark.parametrize('how,code', [
    ('online', 'node_online_in_pve'),
    ('corosync', 'node_online_in_pve'),
    ('quorum', 'cluster_not_quorate'),
    ('status', 'pve_unreadable'),
])
def test_proxmox_ve_has_to_say_it_is_gone(e, how, code):
    if how == 'online':
        e.pve.data['/nodes'] = [dict(x, status='online') for x in e.pve.data['/nodes']]
    elif how == 'corosync':
        e.pve.data['/cluster/status'] = [x if x.get('name') != 'node3' else dict(x, online=1)
                                         for x in e.pve.data['/cluster/status']]
    elif how == 'quorum':
        e.pve.data['/cluster/status'][0]['quorate'] = 0
    else:
        e.pve.fail.add('/cluster/status')
    assert code in _refused(e)[0]


def test_a_node_gone_from_the_corosync_list_already_is_fine(e):
    e.pve.data['/cluster/config/nodes'] = M.cluster_nodes(['node1', 'node2', 'node4'])
    e.pve.data['/cluster/status'] = [x for x in e.pve.data['/cluster/status'] if x.get('name') != 'node3']
    e.pve.data['/nodes'] = [x for x in e.pve.data['/nodes'] if x['node'] != 'node3']
    refused, pub = _refused(e)
    assert not refused, pub['refusals']


def test_a_heartbeat_an_o2net_connection_or_a_moving_slot_refuses(e):
    e.c.ghosts = {3}
    refused, _pub = _refused(e)
    assert {'node_still_heartbeating', 'node_o2net_connected'} <= refused
    e.c.ghosts = set()
    e.c.slot_moves.add(3)
    refused, _pub = _refused(e)
    assert refused == {'node_slot_active'}


def test_a_look_that_cannot_be_read_refuses(e):
    e.c.fail[('node2', 'slotwatch')] = 'debugfs is not mounted'
    refused, pub = _refused(e)
    assert refused == {'dead_guard_unreadable'}
    e.c.fail.pop(('node2', 'slotwatch'))
    e.c.net_unknown.add('node1')
    refused, pub = _refused(e)
    assert 'o2net_state_unreadable' in refused and 'dead_guard_unreadable' in refused


def test_journals_still_recovering_or_listed_refuse(e):
    e.c.recovering['node1'] = [3]
    refused, _pub = _refused(e)
    assert refused == {'recovery_running'}
    e.c.recovering.clear()
    e.c.mounted_elsewhere[N.DATA] = ['node3']
    refused, pub = _refused(e)
    assert refused == {'slot_not_recovered'}
    assert 'journal of node3' in pub['refusals'][0]['message']


def test_a_datastore_nobody_mounts_replays_at_its_next_mount(e):
    for n in ('node1', 'node2'):
        e.c.nodes[n].mounts = {}
    refused, pub = _refused(e)
    assert not refused and 'journal_replayed_at_next_mount' in {i['code'] for i in pub['infos']}


def test_ha_and_guests_on_the_dead_node_are_named(e):
    e.pve.data['/cluster/ha/status/current'] = [{'type': 'service', 'sid': 'vm:301', 'node': 'node3'}]
    e.pve.data['/cluster/resources?type=vm'] = [{'vmid': 301, 'node': 'node3', 'type': 'qemu'}]
    e.pve.data['/nodes/node3/qemu/301/config'] = {'scsi0': 'ocfsdata:301/vm-301-disk-0.qcow2'}
    e.pve.data['/nodes/node3/qemu/301/snapshot'] = []
    refused, pub = _refused(e)
    assert not refused
    assert 'ha_resources_on_dead_node' in {w['code'] for w in pub['warnings']}
    assert 'guests_on_dead_node' in {i['code'] for i in pub['infos']}


def test_down_to_one_node_with_a_warning(db, monkeypatch):
    e = M.env(monkeypatch, members=('node1', 'node2'), outside=('node3',))
    M.down(e, 'node2')
    pub = plan(e, 'node-dead', {'node': 'node2'}).public()
    assert pub['ok'], pub['refusals']
    assert 'domain_one_node' in {w['code'] for w in pub['warnings']}
    row = M.run(e, 'node-dead', {'node': 'node2'})
    assert row['state'] == 'done' and [n['node'] for n in M.domain()['nodes']] == ['node1'], row


def test_the_last_node_is_not_taken_out(db, monkeypatch):
    e = M.env(monkeypatch, members=('node1',), outside=('node2', 'node3'))
    M.down(e, 'node1')
    pub = plan(e, 'node-dead', {'node': 'node1'}).public()
    assert 'domain_would_be_empty' in {r['code'] for r in pub['refusals']}


def test_a_node_that_comes_alive_after_the_plan_stops_the_job_before_any_member(e):
    row = M.run(e, 'node-dead', {'node': 'node3'}, before=lambda p: setattr(e.c, 'ghosts', {3}))
    assert row['state'] == 'failed' and 'does not look as in the plan' in row['error'], row
    assert not M.calls_of(e, 'member')
    d = M.domain()
    assert d['pending'] is None and len(d['nodes']) == 3


def test_a_node_that_is_up_is_no_dead_node(e):
    refused, _pub = _refused(e, 'node4')
    assert refused == {'node_not_member'}
