"""A node add that fails at any step takes back what it did (core/ocfs2_members.py):

  * every member it switched gets the cluster.conf of the old node set back and registers it
    again, told that the new node is gone; members it did not reach stay untouched
  * the new node's o2cb stops before any member goes back, and the members wait until they no
    longer see it: a member that drops a node still heartbeating would cut its o2net
  * its datastores are unmounted, its node files, units, apt hold and IPSet entry go, its unit
    states come back as noted; the note of the change is gone and the row never had the node
  * what the SAN step added (an iSCSI record, a multipath WWID) stays, and the job says so

MK Dec 2026
"""
import pytest

import _ocfs2_fake_members as M
import _ocfs2_flows as FF
import _ocfs2_node as N
from pegaprox.core import ocfs2_eval, ocfs2_files as F, ocfs2_state

PARAMS = {'node': 'node4', 'packages': False}
IP4 = '192.0.2.14'


@pytest.fixture
def e(db, monkeypatch):
    return M.env(monkeypatch)


def _after_start(e, edit):
    """A verify answer of node2 changed once node4 runs o2cb."""
    def fn(lines):
        return edit(lines) if e.c.nodes['node4'].online else lines
    return fn


def _fail(e, monkeypatch, step):
    c, pve = e.c, e.pve
    if step == 'unit-states':
        c.fail[('node4', 'units:units-keep')] = 'no room'
    elif step == 'san':
        c.fail[('node4', 'san-setup:apply')] = 'multipath -a ended with exit 1'
    elif step == 'hold':
        c.fail[('node4', 'apt:hold')] = 'dpkg lock'
    elif step == 'files':
        c.fail[('node4', 'install')] = ['disk full']
    elif step == 'units':
        c.fail[('node4', 'units:sysctl')] = 'sysctl failed'
    elif step == 'firewall':
        pve.fail_writes.add(('POST', '/cluster/firewall/ipset/' + ocfs2_eval.ipset_name(N.CLUSTER)))
    elif step == 'reach':
        c.reach_fail['192.0.2.12'] = 'timeout'
    elif step == 'member-node1':
        c.fail[('node1', 'member')] = ['o2cb register-cluster ended with exit 1']
    elif step == 'member-node3':
        c.fail[('node3', 'member')] = ['o2cb register-cluster ended with exit 1']
    elif step == 'start':
        c.fail[('node4', 'units:enable-now:o2cb.service')] = 'a dependency failed'
    elif step == 'connect':
        c.verify_edit['node4'] = lambda lines: [ln if not ln.startswith('net ') else 'net 1' for ln in lines]
    elif step == 'verify':
        c.verify_edit['node2'] = _after_start(e, lambda lines: [ln.replace('o2cb active', 'o2cb failed') for ln in lines])
    elif step == 'datastore-ocfsdata':
        c.fail[('node4', 'mount:ocfsdata')] = 'mount.ocfs2: Transport endpoint is not connected'
    elif step == 'retry':
        c.fail[('node4', 'units:enable-now:pegaprox-ocfs2-retry.timer')] = 'timer refused'
    elif step == 'storage':
        pve.fail_writes.add(('PUT', '/storage/ocfsdata'))
    elif step == 'database':
        def boom(*a, **kw):
            raise ocfs2_state.Ocfs2StateError('The database refused it')
        monkeypatch.setattr(ocfs2_state, 'join_domain_node', boom)


STEPS = ['unit-states', 'san', 'hold', 'files', 'units', 'firewall', 'reach', 'member-node1', 'member-node3', 'start',
         'connect', 'verify', 'datastore-ocfsdata', 'retry', 'storage', 'database']


@pytest.mark.parametrize('step', STEPS)
def test_a_failure_at_any_step_leaves_the_members_and_the_node_as_they_were(e, monkeypatch, step):
    before = {n: dict(e.c.nodes[n].files) for n in ('node1', 'node2', 'node3')}
    gen = M.domain()['generation']
    row = M.run(e, 'node-add', PARAMS, before=lambda p: _fail(e, monkeypatch, step))
    assert row['state'] == 'failed', row
    # the unit states are the first thing it notes: failing there, nothing changed at all
    said = 'nothing changed' if step == 'unit-states' else 'rolled back'
    assert said in row['error'] and 'incomplete' not in row['error'], row['error']
    failed = [s['step'] for s in row['steps'] if s['state'] == 'failed' and s['step'] != 'rollback']
    assert failed and failed[0] in (step, 'mount', 'files'), (step, row['steps'])
    for n in ('node1', 'node2', 'node3'):
        node = e.c.nodes[n]
        assert node.files[F.CLUSTER_CONF] == before[n][F.CLUSTER_CONF], n
        assert M.configfs_nodes(e, n) == ['node1', 'node2', 'node3'], n
        assert node.online and node.mounts == {'ocfsdata': N.DATA}
    d = M.domain()
    assert d['pending'] is None and [x['node'] for x in d['nodes']] == ['node1', 'node2', 'node3']
    assert d['generation'] == gen
    fourth = e.c.nodes['node4']
    assert not fourth.online and fourth.mounts == {} and fourth.held == set()
    assert not FF.pegaprox_files(fourth), sorted(FF.pegaprox_files(fourth))
    assert fourth.units_kept is None and fourth.units['ocfs2.service'][0] != 'masked'
    assert fourth.kernel == {'panic_on_oops': 0, 'panic': 0}
    cidrs = (e.pve.ipsets.get(ocfs2_eval.ipset_name(N.CLUSTER)) or {}).get('cidrs') or []
    assert IP4 not in cidrs and f'{IP4}/32' not in cidrs
    storage = next(s for s in e.pve.data['/storage'] if s['storage'] == 'ocfsdata')
    assert storage['nodes'] == 'node1,node2,node3'


def test_the_new_node_stops_o2cb_before_any_member_goes_back(e, monkeypatch):
    row = M.run(e, 'node-add', PARAMS, before=lambda p: _fail(e, monkeypatch, 'connect'))
    assert row['state'] == 'failed', row
    calls = e.c.calls
    stop = next(i for i, c in enumerate(calls) if c[:2] == ('node4', 'units:o2cb-stop'))
    undo = [i for i, c in enumerate(calls) if c[1] == 'member' and i > stop]
    # the switch registered three members, the rollback three more, every one after the stop
    assert len([c for c in calls if c[1] == 'member']) == 6 and len(undo) == 3
    waits = [i for i, c in enumerate(calls) if c[1] == 'slotwatch' and stop < i < undo[0]]
    assert waits, 'the members are asked whether they still see node 4 before they go back'
    for _n, doc in M.calls_of(e, 'member')[3:]:
        assert doc['GONE'] == '4' and not doc['NODES'].endswith('node4:192.0.2.14')
    # connect waited its 40 s and not longer
    assert any(s['step'] == 'connect' and 'after 40 s' in s['message'] for s in row['steps'])


def test_only_members_this_job_switched_go_back(e, monkeypatch):
    row = M.run(e, 'node-add', PARAMS, before=lambda p: _fail(e, monkeypatch, 'member-node3'))
    assert row['state'] == 'failed', row
    # node3 refused before its register: it is written back, its step finds the old set
    regs = [n for n, _d in M.calls_of(e, 'member')]
    assert regs[:3] == ['node1', 'node2', 'node3'] and sorted(regs[3:]) == ['node1', 'node2', 'node3']
    assert not any(c[1] == 'units:o2cb-stop' for c in e.c.calls)


def test_a_member_that_cannot_go_back_keeps_the_change_noted(e, monkeypatch):
    def broken(p):
        _fail(e, monkeypatch, 'member-node3')
        e.c.on_call = lambda node, script: e.c.fail.__setitem__(('node1', 'member'), 'stuck') \
            if e.c.calls and e.c.calls[-1][:2] == ('node3', 'member') else None
    row = M.run(e, 'node-add', PARAMS, before=broken)
    assert row['state'] == 'failed' and 'rollback incomplete' in row['error'], row
    d = M.domain()
    assert d['pending'] and d['pending']['kind'] == 'add' and d['pending']['job_id'] == row['id']
    assert any('stays noted as unfinished' in s['message'] for s in row['steps'] if s['step'] == 'rollback')


def test_what_the_san_step_added_stays_and_is_named(e, monkeypatch):
    e.c.nodes['node4'].san['records'] = {M.TARGETS[0]}
    e.c.nodes['node4'].san['listed'] = set(N.LUNS) - {N.DATA}
    p_infos = []
    row = M.run(e, 'node-add', PARAMS, before=lambda p: (p_infos.extend(p.public()['infos']),
                                                         _fail(e, monkeypatch, 'start')))
    assert row['state'] == 'failed', row
    actions = next(i for i in p_infos if i['code'] == 'san_actions')['message']
    assert M.TARGETS[1] in actions and f'multipath -a {N.DATA}' in actions
    said = next(s['message'] for s in row['steps'] if s['step'] == 'san' and s['message'].startswith('Added'))
    assert f'record {M.TARGETS[1]}' in said and f'multipath WWID {N.DATA}' in said
    assert e.c.nodes['node4'].san['records'] == set(M.TARGETS) and N.DATA in e.c.nodes['node4'].san['listed']


def test_a_member_that_runs_neither_node_set_is_not_written(e):
    def drifted(p):
        # node2's o2cb took another node set behind PegaProx's back after the plan
        rows = [{'node': n, 'number': N.NODES[n][1], 'ip': N.NODES[n][0]} for n in ('node1', 'node2')]
        e.c.nodes['node2'].registered = F.cluster_conf(N.CLUSTER, rows, N.REGIONS)
    row = M.run(e, 'node-add', PARAMS, before=drifted)
    assert row['state'] == 'failed' and 'neither the node set before nor the one after' in row['error'], row
    assert not [c for c in e.c.calls if c[:2] == ('node2', 'install')]
    assert [n for n, _d in M.calls_of(e, 'member')] == ['node1', 'node1']
    assert M.configfs_nodes(e, 'node1') == ['node1', 'node2', 'node3']
