"""o2cb numbers stay the corosync node ids, and Proxmox VE hands the id of a deleted node to the
next one that joins. The domain remembers every number that left (core/ocfs2_members.py,
ocfs2_state.o2cb_number, retired):

  * a node removed or taken out as dead leaves its number in the row with how it left
  * a node that joins under a corosync id that was a member's before gets the smallest number
    that never left instead, as does a node whose corosync id o2cb cannot take; while a host
    still writes the heartbeat slot of the number it gets, the add is refused
  * with no number left but retired ones the add is refused: a number that left is never
    handed out again

MK Dec 2026
"""
import json

import pytest

import _ocfs2_fake_members as M
import _ocfs2_node as N
from _ocfs2_flows import plan
from pegaprox.core import ocfs2_state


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


def test_a_node_that_joins_under_a_dead_nodes_id_gets_a_number_that_never_left(e):
    _with_id(e, 3)
    pub = plan(e, 'node-add', {'node': 'node4', 'packages': False}).public()
    assert pub['ok'] and pub['facts']['number'] == 0, pub['refusals']
    assert 'number_used_before' not in {w['code'] for w in pub['warnings']}
    row = M.run(e, 'node-add', {'node': 'node4', 'packages': False})
    assert row['state'] == 'done', row
    assert {n['node']: n['number'] for n in M.domain()['nodes']} == {'node1': 1, 'node2': 2, 'node4': 0}


def test_while_someone_writes_the_slot_of_the_number_handed_out_the_add_is_refused(e):
    _with_id(e, 3)
    e.c.slot_moves.add(0)
    pub = plan(e, 'node-add', {'node': 'node4', 'packages': False}).public()
    assert [r['code'] for r in pub['refusals']] == ['number_slot_in_use']


def test_with_only_retired_numbers_left_the_add_is_refused(e):
    _with_id(e, 3)
    d = M.domain()
    gone = d['retired'] + [{'number': n, 'node': f'old{n}', 'how': 'removed', 'at': d['updated_at']}
                           for n in range(ocfs2_state.NUMBER_MAX + 1) if n not in (1, 2, 3)]
    ocfs2_state.get_db().conn.execute('UPDATE ocfs2_domains SET retired = ? WHERE name = ?',
                                      (json.dumps(gone), N.CLUSTER))
    ocfs2_state.get_db().conn.commit()
    pub = plan(e, 'node-add', {'node': 'node4', 'packages': False}).public()
    r = next(x for x in pub['refusals'] if x['code'] == 'o2cb_numbers_retired')
    assert 'never handed out again' in r['message'] and pub['facts'].get('number') is None


def test_an_id_o2cb_cannot_take_gets_a_number_that_never_left(e):
    _with_id(e, 300)
    pub = plan(e, 'node-add', {'node': 'node4', 'packages': False}).public()
    assert pub['ok'] and pub['facts']['number'] == 0, pub
    assert 'number_used_before' not in {w['code'] for w in pub['warnings']}
