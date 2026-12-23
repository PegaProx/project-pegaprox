"""A node or region change in the database: noted before it touches a node, ended by the
job that noted it, and the o2cb numbers of nodes that left.

  a) set_pending writes only over what the caller read (none, or the same kind, node and
     new generation): a second change cannot slip in. Its shape is checked per kind, and
     clear_pending takes back the change of one job only when asked to.
  b) join_domain_node ends the add its job noted, for that node, number and address, in
     one transaction with the node row; leave_domain_node ends a remove, a dead node or an
     add taken back. Both refuse when the rows would make another cluster.conf than the
     one the members got, and leave nothing of the change behind then.
  c) A number that left is retired with its node and how and is never handed out again,
     not even as a node's own corosync id: with nothing else free the number is refused.
     number_history names the last time it left.

MK Dec 2026
"""
import json

import pytest

from pegaprox.core import ocfs2_files as F
from pegaprox.core import ocfs2_state as S

CID = 'c1'
NAME = 'ppmember0001'
NODES = [{'node': f'node{i}', 'number': i, 'ip': f'192.0.2.{10 + i}'} for i in (1, 2, 3)]
JOB, OTHER_JOB = '0123456789abcdef', 'fedcba9876543210'
REGION = {'wwid': '3600140500000000000000000000e0001', 'uuid': 'A' * 32, 'role': 'heartbeat'}
NODE4 = {'node': 'node4', 'number': 4, 'ip': '192.0.2.14'}


@pytest.fixture
def dom(db):
    S.insert_domain(CID, NAME, threshold=31, nodes=NODES, luns=[REGION])
    return S.get_domain(NAME, CID)


def gen_of(dom, nodes):
    return F.generation(F.with_nodes(dom, nodes))


def change(dom, kind, node=NODE4, **kw):
    nodes = dom['nodes'] + [node] if kind == 'add' else [n for n in dom['nodes'] if n['node'] != node['node']]
    return dict({'kind': kind, 'node': node['node'], 'number': node['number'], 'ip': node['ip'],
                 'old_generation': dom['generation'], 'new_generation': gen_of(dom, nodes), 'job_id': JOB,
                 'at': dom['updated_at']}, **kw)


# --- a) compare and set ---------------------------------------------------------------------

def test_a_change_is_written_only_over_what_the_caller_read(dom):
    first = change(dom, 'add')
    assert S.set_pending(NAME, CID, first) is True
    assert S.get_domain(NAME, CID)['pending'] == first
    # a second job that read "none" loses
    assert S.set_pending(NAME, CID, change(dom, 'remove', NODES[2], job_id=OTHER_JOB)) is False
    assert S.get_domain(NAME, CID)['pending'] == first
    # one that read the add takes it over, a remove taking it back
    back = change(dom, 'remove', NODE4, job_id=OTHER_JOB)
    assert S.set_pending(NAME, CID, back, expect=dict(first, job_id='ffffffffffffffff')) is True
    assert S.set_pending(NAME, CID, first, expect=first) is False
    assert S.get_domain(NAME, CID)['pending']['job_id'] == OTHER_JOB
    assert S.set_pending('ppnone000001', CID, first) is False


def test_a_change_of_the_regions_names_what_comes_and_goes(dom):
    p = {'kind': 'regions', 'adds': [{'wwid': '3600140500000000000000000000d0001', 'uuid': 'd' * 32}],
         'removes': [{'wwid': REGION['wwid'], 'uuid': REGION['uuid']}], 'old_generation': dom['generation'],
         'new_generation': 'e' * 64, 'job_id': JOB, 'at': dom['updated_at']}
    assert S.set_pending(NAME, CID, p) is True
    assert S.get_domain(NAME, CID)['pending']['adds'] == [{'wwid': '3600140500000000000000000000d0001',
                                                           'uuid': 'D' * 32}]


@pytest.mark.parametrize('edit', [
    {'kind': 'grow'}, {'kind': None}, {'job_id': 'nope'}, {'new_generation': 'E' * 64}, {'new_generation': ''},
    {'old_generation': 'x'}, {'at': 'yesterday'}, {'node': 'node4.example'}, {'number': 255}, {'number': '4'},
    {'ip': '::1'}, {'extra': 1}, {'adds': []},
])
def test_a_change_of_another_shape_is_refused(dom, edit):
    with pytest.raises(S.Ocfs2StateError):
        S.set_pending(NAME, CID, dict(change(dom, 'add'), **edit))
    with pytest.raises(S.Ocfs2StateError):
        S.set_pending(NAME, CID, None)
    assert S.get_domain(NAME, CID)['pending'] is None


def test_a_change_is_taken_back_by_its_own_job_when_asked(dom):
    S.set_pending(NAME, CID, change(dom, 'add'))
    assert S.clear_pending(NAME, CID, job_id=OTHER_JOB) is False
    assert S.get_domain(NAME, CID)['pending'] is not None
    assert S.clear_pending(NAME, CID, job_id=JOB) is True and S.clear_pending(NAME, CID) is False
    S.set_pending(NAME, CID, change(dom, 'add', job_id=OTHER_JOB))
    assert S.clear_pending(NAME, CID) is True and S.get_domain(NAME, CID)['pending'] is None


# --- b) the database step of a node change ------------------------------------------------------

def test_an_add_ends_with_the_node_row_and_the_generation_the_members_got(dom):
    p = change(dom, 'add')
    S.set_pending(NAME, CID, p)
    with pytest.raises(S.Ocfs2StateError, match='another cluster.conf'):
        S.join_domain_node(NAME, CID, job_id=JOB, expect_generation=dom['generation'], **NODE4)
    assert [n['node'] for n in S.get_domain(NAME, CID)['nodes']] == ['node1', 'node2', 'node3']
    assert S.join_domain_node(NAME, CID, job_id=JOB, expect_generation=p['new_generation'], **NODE4) == \
        p['new_generation']
    after = S.get_domain(NAME, CID)
    assert [n['node'] for n in after['nodes']] == ['node1', 'node2', 'node3', 'node4']
    assert after['generation'] == p['new_generation'] == F.generation(after) and after['pending'] is None


@pytest.mark.parametrize('pending, kw', [
    (None, {}),                                                          # nothing noted
    ({'kind': 'remove'}, {}), ({'job_id': OTHER_JOB}, {}), ({'node': 'node5'}, {}),
    ({}, {'number': 5}), ({}, {'ip': '192.0.2.15'}),
])
def test_an_add_another_job_noted_or_for_another_node_is_refused(dom, pending, kw):
    if pending is not None:
        S.set_pending(NAME, CID, dict(change(dom, 'add'), **pending))
    joining = dict(NODE4, **kw)
    # the cluster.conf of the node that joins: only the noted change can refuse it
    with pytest.raises(S.Ocfs2StateError, match='pending'):
        S.join_domain_node(NAME, CID, job_id=JOB, expect_generation=gen_of(dom, dom['nodes'] + [joining]),
                           **joining)
    assert len(S.get_domain(NAME, CID)['nodes']) == 3


def test_the_expected_generation_is_a_sha256(dom):
    S.set_pending(NAME, CID, change(dom, 'add'))
    for bad in (None, '', 'x' * 64):
        with pytest.raises(S.Ocfs2StateError):
            S.join_domain_node(NAME, CID, job_id=JOB, expect_generation=bad, **NODE4)
        with pytest.raises(S.Ocfs2StateError):
            S.leave_domain_node(NAME, CID, node='node4', how=None, job_id=JOB, expect_generation=bad)


@pytest.mark.parametrize('kind, how', [('remove', 'removed'), ('dead', 'dead')])
def test_a_node_that_leaves_retires_its_number(dom, kind, how):
    p = change(dom, kind, NODES[1])
    S.set_pending(NAME, CID, p)
    with pytest.raises(S.Ocfs2StateError):
        S.leave_domain_node(NAME, CID, node='node2', how='dead' if how == 'removed' else 'removed', job_id=JOB,
                            expect_generation=p['new_generation'])
    with pytest.raises(S.Ocfs2StateError, match='another cluster.conf'):
        S.leave_domain_node(NAME, CID, node='node2', how=how, job_id=JOB, expect_generation=dom['generation'])
    assert len(S.get_domain(NAME, CID)['nodes']) == 3 and S.get_domain(NAME, CID)['retired'] == []
    assert S.leave_domain_node(NAME, CID, node='node2', how=how, job_id=JOB,
                               expect_generation=p['new_generation']) == 2
    after = S.get_domain(NAME, CID)
    assert [n['node'] for n in after['nodes']] == ['node1', 'node3'] and after['pending'] is None
    assert after['generation'] == p['new_generation'] == F.generation(after)
    assert [(r['number'], r['node'], r['how']) for r in after['retired']] == [(2, 'node2', how)]
    assert S.number_history(after, 2)['how'] == how and S.number_history(after, 3) is None


def test_an_add_taken_back_retires_its_number_only_where_a_member_had_it(dom):
    add = change(dom, 'add')
    S.set_pending(NAME, CID, add)
    # the add never reached the database: the number was not registered on any member
    assert S.leave_domain_node(NAME, CID, node='node4', how=None, job_id=JOB,
                               expect_generation=dom['generation']) == 4
    after = S.get_domain(NAME, CID)
    assert after['retired'] == [] and after['pending'] is None and after['generation'] == dom['generation']
    S.set_pending(NAME, CID, add)
    assert S.leave_domain_node(NAME, CID, node='node4', how='removed', job_id=JOB,
                               expect_generation=dom['generation']) == 4
    assert [(r['number'], r['how']) for r in S.get_domain(NAME, CID)['retired']] == [(4, 'removed')]
    # a dead node is never an add taken back, and no change at all ends nothing
    S.set_pending(NAME, CID, add)
    with pytest.raises(S.Ocfs2StateError):
        S.leave_domain_node(NAME, CID, node='node4', how='dead', job_id=JOB, expect_generation=dom['generation'])
    S.clear_pending(NAME, CID)
    with pytest.raises(S.Ocfs2StateError):
        S.leave_domain_node(NAME, CID, node='node3', how='removed', job_id=JOB, expect_generation=dom['generation'])
    with pytest.raises(S.Ocfs2StateError):
        S.leave_domain_node(NAME, CID, node='node3', how='gone', job_id=JOB, expect_generation=dom['generation'])


def test_the_retired_list_keeps_the_newest(dom):
    many = [{'number': i % 200, 'node': f'old{i}', 'how': 'removed', 'at': dom['updated_at']}
            for i in range(S.RETIRED_MAX)]
    S.get_db().conn.execute('UPDATE ocfs2_domains SET retired = ? WHERE name = ?',
                            (json.dumps(many), NAME))
    S.get_db().conn.commit()
    p = change(S.get_domain(NAME, CID), 'dead', NODES[2])
    S.set_pending(NAME, CID, p)
    S.leave_domain_node(NAME, CID, node='node3', how='dead', job_id=JOB, expect_generation=p['new_generation'])
    retired = S.get_domain(NAME, CID)['retired']
    assert len(retired) == S.RETIRED_MAX and retired[0]['node'] == 'old1' and retired[-1]['node'] == 'node3'


# --- c) numbers ---------------------------------------------------------------------------------

def test_a_retired_number_is_never_handed_out_again():
    gone = [{'number': 0, 'node': 'a', 'how': 'removed', 'at': 't'}, 2, 4]
    assert S.o2cb_number(None, [1, 3], retired=gone) == 5
    assert S.o2cb_number(None, [1, 3]) == 0
    # not even as the node's own corosync id: Proxmox VE gives a deleted node's id to the next host
    assert S.o2cb_number(2, [1, 3], retired=gone) == 5
    assert S.o2cb_number(6, [1, 3], retired=gone) == 6
    rest = [n for n in range(255) if n not in (0, 2, 4)]
    with pytest.raises(S.Ocfs2StateError, match='never handed out again') as e:
        S.o2cb_number(2, rest, retired=gone)
    assert e.value.field == 'retired'
    with pytest.raises(S.Ocfs2StateError, match='never handed out again'):
        S.o2cb_number(None, rest + [0], retired=gone)
    with pytest.raises(S.Ocfs2StateError, match='All 255') as e:
        S.o2cb_number(None, range(255), retired=gone)
    assert e.value.field == 'number'
    with pytest.raises(S.Ocfs2StateError):
        S.o2cb_number(None, [1], retired=[300])
