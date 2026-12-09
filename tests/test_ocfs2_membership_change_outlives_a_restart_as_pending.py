"""A node change cut off half way (PegaProx killed, the instance failed over) stays noted in the
domain row (core/ocfs2_members.py, ocfs2_state.set_pending):

  * the note is written before the first member changes, compare and set: another change
    noted meanwhile stops the job before it touches a member
  * after the cut the status shows one critical item for the unfinished change and none of
    the drift the members' two node sets would otherwise raise; every other plan on the
    domain is refused
  * the same op run again finishes it: members that run the new set already are written but
    not registered again; Remove node takes an unfinished add back, and retires the number
    only where a member had registered it
  * while the job that made the change still holds the claim of the domain (it runs, or a
    restart cut it off and its lease covers what it sent), every node plan refuses and says
    until when the claim runs; once its lease ran out the plan offers the change again

MK Dec 2026
"""
import time

import pytest

import _ocfs2_fake_members as M
import _ocfs2_node as N
from _ocfs2_flows import CID, plan
from pegaprox.core import ocfs2_eval, ocfs2_files as F, ocfs2_flows as FL, ocfs2_jobs, ocfs2_state, ocfs2_steps

PARAMS = {'node': 'node4', 'packages': False}


@pytest.fixture
def e(db, monkeypatch):
    return M.env(monkeypatch)


def _cut_after(e, node, kind):
    """The job loses its lease right after `node` answered `kind`: the next command it would
    send is held back, and nothing is taken back."""
    state = {'done': False}

    def watch(n, script):
        if state['done']:
            return
        last = e.c.calls[-1][:2] if e.c.calls else None
        if last == (node, kind):
            state['done'] = True
            for r in ocfs2_state.running_jobs(CID):
                ocfs2_state.finish_job(r['id'], 'interrupted', 'the instance went away')
    e.c.on_call = watch


def _health(e):
    d = M.domain()
    nodes = [n['node'] for n in d['nodes']]
    probes = FL._probe(e.mgr, nodes, {n: True for n in nodes}, full=False)
    return ocfs2_eval.health(FL._domain_target(d), probes, storages=e.pve.data['/storage'],
                             cluster_nodes=e.pve.data['/cluster/config/nodes'])


def test_a_cut_add_stays_noted_and_the_status_says_so_without_drift(e):
    _cut_after(e, 'node1', 'member')
    row = M.run(e, 'node-add', PARAMS)
    assert row['state'] == 'interrupted', row
    assert any('nothing taken back' in s['message'] for s in row['steps'] if s['step'] == 'rollback')
    assert M.configfs_nodes(e, 'node1') == ['node1', 'node2', 'node3', 'node4']
    assert M.configfs_nodes(e, 'node2') == ['node1', 'node2', 'node3']
    pend = M.domain()['pending']
    assert (pend['kind'], pend['node'], pend['number'], pend['job_id']) == ('add', 'node4', 4, row['id'])
    res = _health(e)
    codes = {(i['code'], i['severity']) for i in res['items']}
    assert ('domain_change_pending', 'critical') in codes
    assert not {c for c, _s in codes} & {'cluster_conf_differs', 'cluster_conf_drift', 'configfs_nodes_differ'}
    # nothing else changes the domain meanwhile
    for op, params in (('datastore-delete', {'storeid': 'ocfsdata'}), ('node-remove', {'node': 'node2'}),
                       ('node-dead', {'node': 'node2'})):
        assert [r['code'] for r in plan(e, op, params).public()['refusals']] == ['domain_change_pending'], op


def test_the_same_add_run_again_finishes_it(e):
    _cut_after(e, 'node1', 'member')
    M.run(e, 'node-add', PARAMS)
    e.c.on_call = None
    before = len(M.calls_of(e, 'member'))
    pub = plan(e, 'node-add', PARAMS).public()
    assert pub['ok'] and pub['facts']['mode'] == 'resume', pub['refusals']
    row = M.run(e, 'node-add', PARAMS)
    assert row['state'] == 'done', row
    assert [n for n, _d in M.calls_of(e, 'member')[before:]] == ['node2', 'node3']
    said = next(s['message'] for s in row['steps'] if s['step'] == 'member-node1')
    assert 'already' in said
    d = M.domain()
    assert d['pending'] is None and [n['node'] for n in d['nodes']][-1] == 'node4'
    for n in ('node1', 'node2', 'node3', 'node4'):
        assert M.configfs_nodes(e, n) == ['node1', 'node2', 'node3', 'node4']


def test_a_change_whose_job_still_holds_the_claim_is_not_offered_until_the_claim_runs_out(e):
    _cut_after(e, 'node1', 'member')
    M.run(e, 'node-add', PARAMS)
    e.c.on_call = None
    pend = M.domain()['pending']
    # the job of a process that is gone: its row runs on until its lease covered what it sent
    jid = ocfs2_state.start_job(CID, 'node-add', ocfs2_jobs.claim_of(CID, N.CLUSTER), 'elsewhere:1', 500,
                                domain=N.CLUSTER)
    assert ocfs2_state.set_pending(N.CLUSTER, CID, dict(pend, job_id=jid), expect=pend)
    pub = plan(e, 'node-add', PARAMS).public()
    assert not pub['ok'] and [r['code'] for r in pub['refusals']] == ['domain_job_running'], pub['refusals']
    said = pub['refusals'][0]['message']
    until = time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(ocfs2_state.get_job(jid, CID)['lease_until']))
    assert f'Adding node4 to the domain is still claimed by its job {jid}' in said and until in said
    # the start it would have offered is refused the same way, and so is any other node change
    with pytest.raises(ocfs2_jobs.Refused) as refused:
        ocfs2_jobs.Run(CID, 'node-add', domain=N.CLUSTER).start()
    assert refused.value.code == 'claim_held'
    pub = plan(e, 'node-remove', {'node': 'node4'}).public()
    assert [r['code'] for r in pub['refusals']] == ['domain_job_running'], pub['refusals']
    assert f'still claimed by its job {jid}' in pub['refusals'][0]['message']
    # read again under that job's own claim it is no refusal
    assert 'domain_job_running' not in {r['code'] for r in FL.make_plan('node-add', CID, e.mgr, PARAMS,
                                                                        job_id=jid).refusals}
    # the lease ran out and nothing swept it yet: the start sweeps it, so the plan offers it
    ocfs2_state.get_db().conn.execute('UPDATE ocfs2_jobs SET lease_until = ? WHERE id = ?',
                                      (int(time.time()) - 1, jid))
    pub = plan(e, 'node-add', PARAMS).public()
    assert pub['ok'] and pub['facts']['mode'] == 'resume', pub['refusals']
    row = M.run(e, 'node-add', PARAMS)
    assert row['state'] == 'done', row
    assert ocfs2_state.get_job(jid, CID)['state'] == 'interrupted' and M.domain()['pending'] is None


def test_any_job_on_the_claim_of_the_domain_holds_a_node_change_back(e):
    jid = ocfs2_state.start_job(CID, 'datastore-grow', ocfs2_jobs.claim_of(CID, N.CLUSTER), 'here:1', 300,
                                domain=N.CLUSTER)
    pub = plan(e, 'node-add', PARAMS).public()
    assert [r['code'] for r in pub['refusals']] == ['domain_job_running'], pub['refusals']
    assert f'The job datastore-grow ({jid}) holds the claim of the domain' in pub['refusals'][0]['message']
    # a job of the cluster before it had a domain is another claim
    ocfs2_state.finish_job(jid, 'done')
    ocfs2_state.start_job(CID, 'domain-create', ocfs2_jobs.claim_of(CID), 'here:1', 300)
    assert plan(e, 'node-add', PARAMS).public()['ok']


def test_remove_node_takes_back_an_add_and_retires_the_number_it_spent(e):
    _cut_after(e, 'node1', 'member')
    M.run(e, 'node-add', PARAMS)
    e.c.on_call = None
    pub = plan(e, 'node-remove', {'node': 'node4'}).public()
    assert pub['ok'] and pub['facts']['mode'] == 'takeback', pub['refusals']
    row = M.run(e, 'node-remove', {'node': 'node4'})
    assert row['state'] == 'done', row
    for n in ('node1', 'node2', 'node3'):
        assert M.configfs_nodes(e, n) == ['node1', 'node2', 'node3'], n
    # only node1 had to go back
    assert [n for n, _d in M.calls_of(e, 'member')[1:]] == ['node1']
    d = M.domain()
    assert d['pending'] is None and [n['node'] for n in d['nodes']] == ['node1', 'node2', 'node3']
    assert [(r['number'], r['how']) for r in d['retired']] == [(4, 'removed')]
    assert not M.FF.pegaprox_files(e.c.nodes['node4'])


def test_an_add_cut_before_any_member_registered_spends_no_number(e):
    _cut_after(e, 'node1', 'verify')
    row = M.run(e, 'node-add', PARAMS)
    assert row['state'] == 'interrupted' and not M.calls_of(e, 'member'), row
    assert M.domain()['pending']['kind'] == 'add'
    row = M.run(e, 'node-remove', {'node': 'node4'})
    assert row['state'] == 'done', row
    d = M.domain()
    assert d['pending'] is None and d['retired'] == []


def test_another_change_noted_meanwhile_stops_the_job_before_any_member(e):
    def meanwhile(p):
        d = M.domain()
        rows = [{'node': n['node'], 'number': n['number'], 'ip': n['ip']} for n in d['nodes']]
        assert ocfs2_state.set_pending(N.CLUSTER, CID, {
            'kind': 'remove', 'node': 'node2', 'number': 2, 'ip': '192.0.2.12',
            'old_generation': F.generation(d), 'new_generation': F.generation(F.with_nodes(d, rows[::2])),
            'job_id': 'b' * 16, 'at': '2026-12-01T10:00:00+00:00'})
    row = M.run(e, 'node-add', PARAMS, before=meanwhile)
    assert row['state'] == 'failed' and 'noted meanwhile' in row['error'], row
    assert not M.calls_of(e, 'member')
    assert M.domain()['pending']['node'] == 'node2'


def test_the_note_is_there_before_the_first_member_changes(e):
    notes = []
    e.c.on_call = lambda node, script: notes.append(M.domain()['pending']) \
        if script == ocfs2_steps.SCRIPTS['member'] and not notes else None
    row = M.run(e, 'node-add', PARAMS)
    assert row['state'] == 'done' and notes and notes[0]['kind'] == 'add', row
    assert notes[0]['new_generation'] == M.domain()['generation']
