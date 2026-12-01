"""o2cb numbers stay the corosync node ids, and Proxmox VE hands the id of a deleted node to the
next one that joins. The domain remembers every number that left (core/ocfs2_members.py,
ocfs2_state.o2cb_number, retired):

  * a node removed or taken out as dead leaves its number in the row with how it left
  * a node that joins under a corosync id that was a member's before gets that number, with
    a warning that names who had it and how it left; while a host still writes the
    heartbeat slot of that number, the add is refused
  * a node whose corosync id o2cb cannot take gets the smallest number that never left

MK Dec 2026
"""
import pytest

import _ocfs2_fake_members as M
from _ocfs2_flows import plan


@pytest.fixture
def e(db, monkeypatch):
    e = M.env(monkeypatch)
    M.down(e, 'node3')
    row = M.run(e, 'node-dead', {'node': 'node3'})
    assert row['state'] == 'done', row
    return e


def _with_id(e, nodeid):
    e.pve.data['/cluster/config/nodes'] = [x if x['node'] != 'node4' else dict(x, nodeid=str(nodeid))
                                          for x in e.pve.data['/cluster/config/nodes']]


def test_the_number_of_a_dead_node_is_remembered(e):
    assert [(r['number'], r['node'], r['how']) for r in M.domain()['retired']] == [(3, 'node3', 'dead')]


def test_a_node_that_joins_under_a_reused_id_is_warned_who_had_it(e):
    _with_id(e, 3)
    pub = plan(e, 'node-add', {'node': 'node4', 'packages': False}).public()
    assert pub['ok'] and pub['facts']['number'] == 3, pub['refusals']
    w = next(x for x in pub['warnings'] if x['code'] == 'number_used_before')
    assert 'node3' in w['message'] and '(dead)' in w['message'] and 'never come back' in w['message']
    row = M.run(e, 'node-add', {'node': 'node4', 'packages': False})
    assert row['state'] == 'done', row
    assert {n['node']: n['number'] for n in M.domain()['nodes']} == {'node1': 1, 'node2': 2, 'node4': 3}


def test_while_someone_writes_the_slot_of_that_number_the_add_is_refused(e):
    _with_id(e, 3)
    e.c.slot_moves.add(3)
    pub = plan(e, 'node-add', {'node': 'node4', 'packages': False}).public()
    assert [r['code'] for r in pub['refusals']] == ['number_slot_in_use']


def test_an_id_o2cb_cannot_take_gets_a_number_that_never_left(e):
    _with_id(e, 300)
    pub = plan(e, 'node-add', {'node': 'node4', 'packages': False}).public()
    assert pub['ok'] and pub['facts']['number'] == 0, pub
    assert 'number_used_before' not in {w['code'] for w in pub['warnings']}
