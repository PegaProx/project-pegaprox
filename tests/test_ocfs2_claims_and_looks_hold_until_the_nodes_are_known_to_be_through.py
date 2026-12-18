"""The claims, leases and looks of the OCFS2 jobs and the status loop, and how a job reads
what it brought back.

  * a job whose lease keeper does not start lets go of its claim at once
  * a command the job got no answer to keeps the claim with the job until its deadline, also
    once the job ended; a command that answered lets go of it as before
  * the end of one command never writes its "nothing out" over a command let out meanwhile
  * the budget of a status cycle counts the watched nodes a look reads, and a refresh a job
    asked for is done only by a look whose facts were read after it
  * multipath's map count of active paths is held against the path list of the same answer
  * the dead time is kept only where the database took it, and a node that runs the new
    threshold needs the new /etc/default/o2cb too
  * a node is back in the domain only with o2cb.service active and a heartbeat on a region,
    and the retry timer is promised only where the maintenance marker went

MK Dec 2026
"""
import threading
import time

import pytest

from pegaprox.background import ocfs2_health as H
from pegaprox.core import multipath_parse as MP
from pegaprox.core import ocfs2_deadtime as DT
from pegaprox.core import ocfs2_flows as FL
from pegaprox.core import ocfs2_jobs as J
from pegaprox.core import ocfs2_state as S
from pegaprox.core import ocfs2_window as W

CID = 'cluster_1'
NAME = 'ppaaaaaaaaaa'


@pytest.fixture
def on(db, monkeypatch):
    S.save_switch('ocfs2_enabled', True)
    started = []
    start = J.Run.start

    def tracked(self):
        job = start(self)
        started.append(self)
        return job
    monkeypatch.setattr(J.Run, 'start', tracked)
    yield db
    for run in started:
        run.finish('failed')
    for run in started:
        if run._keeper is not None:
            run._keeper.join(5)


# --- claims -----------------------------------------------------------------------------------------

def test_a_job_whose_lease_keeper_does_not_start_lets_go_of_its_claim(on, monkeypatch):
    class NoThread:
        def __init__(self, *a, **kw):
            pass

        def start(self):
            raise RuntimeError("can't start new thread")
    run = J.Run(CID, 'scripts-update', domain=NAME, user='root')
    with monkeypatch.context() as m:
        m.setattr(J.threading, 'Thread', NoThread)
        with pytest.raises(J.Refused) as got:
            run.start()
    assert got.value.status == 503
    assert S.get_job(run.id)['state'] == 'failed'
    again = J.Run(CID, 'scripts-update', domain=NAME, user='root')
    assert again.start()


class Shell:
    def __init__(self, answer):
        self.answer = answer

    def run(self, script, data=None, timeout=None, limit=None):
        return self.answer

    def close(self):
        pass


def _run():
    run = J.Run(CID, 'scripts-update', domain=NAME, user='root')
    run.start()
    return run


@pytest.mark.parametrize('answer', [(124, '', 'no answer within 60 s'), (255, '', 'EOFError')])
def test_a_command_without_an_answer_keeps_the_claim_past_the_end_of_its_job(on, answer):
    run = _run()
    FL._Leased(run, Shell(answer)).run('true', timeout=60)
    run.finish('failed', 'the step gave no answer')
    row = S.get_job(run.id)
    assert row['state'] == 'failed' and row['cover_until'] >= int(time.time()) + 60
    with pytest.raises(J.Refused) as got:
        J.Run(CID, 'scripts-update', domain=NAME, user='root').start()
    assert got.value.code == 'claim_held'
    # once its deadline is past the claim is free
    S.get_db().conn.execute('UPDATE ocfs2_jobs SET cover_until = ? WHERE id = ?', (int(time.time()) - 1, run.id))
    S.get_db().conn.commit()
    assert J.Run(CID, 'scripts-update', domain=NAME, user='root').start()


def test_a_command_that_answered_lets_the_claim_go_with_the_job(on):
    run = _run()
    FL._Leased(run, Shell((0, 'ok\n', ''))).run('true', timeout=60)
    run.finish('done')
    assert S.get_job(run.id)['cover_until'] == 0
    assert J.Run(CID, 'scripts-update', domain=NAME, user='root').start()


def test_the_end_of_one_command_does_not_write_over_a_command_let_out_meanwhile(on, monkeypatch):
    run = _run()
    first = run.cover(30)
    assert first is None
    a = run.take_cover()
    real = S.set_cover
    other = {}

    def slow_set(job_id, holder, until, now=None):
        if 'b' not in other:
            # the second command is let out while the first one's end is on its way
            t = threading.Thread(target=lambda: other.update(b=run.cover(600)))
            t.start()
            t.join(0.5)
            other['t'] = t
        return real(job_id, holder, until, now)
    monkeypatch.setattr(S, 'set_cover', slow_set)
    run.uncover(a)
    other['t'].join(5)
    assert other['b'] is None
    assert S.get_job(run.id)['cover_until'] >= int(time.time()) + 600


# --- the status loop -----------------------------------------------------------------------------

def test_the_budget_of_a_cycle_counts_the_watched_nodes(monkeypatch):
    from pegaprox.core import ocfs2_members
    target = {'cluster_id': CID, 'name': NAME, 'managed': True, 'nodes': ['node1', 'node2']}
    monkeypatch.setattr(ocfs2_members, 'watch_nodes', lambda t: ['node3', 'node4', 'node5'])
    monkeypatch.setattr(S, 'list_domains', lambda cid=None: [{'cluster_id': CID, 'name': NAME}])
    monkeypatch.setattr(H, 'targets', lambda managed: [target])
    monkeypatch.setattr(H, '_forget_gone', lambda managed: None)
    seen = {}
    import pegaprox.utils.concurrent as conc
    monkeypatch.setattr(conc, 'run_per_node', lambda fns, **kw: seen.update(kw) or {})
    H.run_cycle()
    assert seen['timeout'] >= H.look_deadline(5) + 30
    assert H._look_count(target) == 5


def test_a_refresh_is_done_only_by_a_look_read_after_the_job(monkeypatch):
    key = (CID, NAME)
    monkeypatch.setattr(H, '_due', {key: 1000.0})
    look = {'cluster_id': CID, 'domain': NAME, 'checked_at': 1005.0, 'read_from': 990.0, 'datastores': []}
    monkeypatch.setattr(H, '_cache', {key: look})
    # stored after the job, read before it: still refreshing, and still due
    assert H._view(look, 1010.0).get('refreshing') is True
    assert not H._read_after(look, 1000.0)
    look['read_from'] = 1001.0
    assert H._read_after(look, 1000.0) and not H._view(look, 1010.0).get('refreshing')
    assert 'read_from' not in H._view(look, 1010.0)


def test_a_cycle_reads_its_facts_from_the_time_its_reads_began(monkeypatch):
    monkeypatch.setattr(H, '_now', lambda: 1234.0)
    assert H._Seen(CID, None).since == 1234.0


# --- multipath ------------------------------------------------------------------------------------

def _sec(lines):
    return {'rc': '0', 'lines': list(lines)}


def test_a_map_that_counts_more_active_paths_than_the_path_list_shows_takes_the_smaller():
    sections = {'maps': _sec(['mpatha 3600a0 dm-3 2']),
                'paths': _sec(['mpatha sdb active ready 3:0:0:1']),
                'sizes': _sec(['dm-3 2097152'])}
    devs, _totals, problem = MP.devices(sections)
    assert problem is None
    assert devs[0]['active_paths'] == 1 and devs[0]['total_paths'] == 1 and devs[0]['status'] == 'degraded'
    sections['paths'] = _sec(['mpatha sdb active ready 3:0:0:1', 'mpatha sdc active ready 4:0:0:1'])
    devs, _t, _p = MP.devices(sections)
    assert devs[0]['active_paths'] == 2 and devs[0]['status'] == 'healthy'


# --- the dead time --------------------------------------------------------------------------------------

def test_a_node_on_the_new_threshold_with_the_old_o2cb_defaults_is_not_through():
    gen, cfs_old, cfs_new, want = 'g' * 64, 'o' * 64, 'n' * 64, 'w' * 64
    r = {'ok': True, 'online': True, 'configfs': cfs_new, 'cluster_conf': gen, 'o2cb_defaults': 'x' * 64}
    assert DT._check({'node1': r}, gen, want, cfs_old, cfs_new) == {
        'node1': 'runs the new threshold, but /etc/default/o2cb is not the new one'}
    assert DT._check({'node1': dict(r, o2cb_defaults=want)}, gen, want, cfs_old, cfs_new) == {}


def test_a_dead_time_the_database_did_not_keep_fails_the_job(monkeypatch):
    from pegaprox.core import ocfs2_steps
    monkeypatch.setattr(S, 'set_dead_time', lambda *a, **kw: False)
    ended = {}
    monkeypatch.setattr(FL, '_end', lambda run, trail, step, message, *a, **kw: ended.update(
        step=step, message=message, undo=list(trail.undo)))
    monkeypatch.setattr(FL, '_open', lambda run, mgr, nodes: {n: object() for n in nodes})
    monkeypatch.setattr(W, 'down', lambda run, trail, shells, d, w: [])
    monkeypatch.setattr(W, 'up', lambda *a, **kw: pytest.fail('brought up as if it were kept'))
    d = {'name': NAME, 'threshold': 61, 'nodes': [{'node': 'node1', 'number': 1, 'ip': '192.0.2.1'}],
         'datastores': [], 'regions': [], 'luns': []}
    monkeypatch.setattr(FL, '_expected', lambda dom: ('g' * 64, 'o' * 64, ('n' if dom['threshold'] != 61 else 'o') * 64))
    monkeypatch.setattr(FL, 'conf_format', lambda *a: 2)
    monkeypatch.setattr(DT, '_files', lambda dom, fmt: {})
    monkeypatch.setattr(FL, '_install', lambda *a, **kw: {'node1': {'ok': True}})
    monkeypatch.setattr(FL, '_require', lambda *a, **kw: None)
    monkeypatch.setattr(FL, '_undo_install', lambda *a, **kw: (lambda: None))
    calls = []

    def on(shells, nodes, call):
        calls.append(call.step)
        if len(calls) == 1:
            return {'node1': {'ok': True, 'online': False, 'o2cb': 'inactive', 'mounts': 0, 'cluster_conf': 'g' * 64}}
        return {'node1': {'ok': True, 'online': False, 'o2cb': 'inactive', 'mounts': 0, 'cluster_conf': 'g' * 64,
                          'o2cb_defaults': want_of(d)}}
    monkeypatch.setattr(FL, '_on', on)

    def want_of(dom):
        from pegaprox.core import ocfs2_files
        return ocfs2_files.sha256(ocfs2_files.o2cb_defaults(dom['name'], 31))

    class Run:
        cluster_id, user, id, lost = CID, 'root', 'f' * 16, False

        def check(self, step):
            pass

        def log(self, *a):
            pass
    plan = type('P', (), {})()
    plan.ctx = {'mgr': object(), 'domain': d, 'window': {'mounted': {}, 'running': []}}
    plan.params = {'dead_time': 'standard'}
    plan.facts = {'threshold': 31, 'dead_time': {'mode': 'standard'}}
    monkeypatch.setattr(DT.ocfs2_eval, 'dead_time_basis', lambda view: '')
    DT.run_dead_time(Run(), plan)
    assert ended['step'] == 'database' and 'gone from the database' in ended['message']
    # the trail is still there for the rollback to go by
    assert ended['undo']


# --- the domain back up -----------------------------------------------------------------------------

HB = {'livenodes': [1, 2], 'live_regions': ['A' * 32], 'quorum_regions': ['A' * 32], 'failed_regions': []}


@pytest.mark.parametrize('change,why', [
    ({'o2cb': 'inactive'}, 'o2cb.service is inactive'),
    ({'heartbeat': None}, 'its heartbeat could not be read'),
    ({'heartbeat': dict(HB, live_regions=[])}, 'its heartbeat runs on no region'),
    ({'configfs': 'x' * 64}, 'cluster.conf or configfs is not the one of the domain'),
])
def test_a_node_back_up_needs_o2cb_active_and_a_heartbeat(change, why):
    r = dict({'ok': True, 'cluster_conf': 'g' * 64, 'configfs': 'c' * 64, 'o2cb': 'active', 'heartbeat': HB}, **change)
    assert W.runs_why(r, 'g' * 64, 'c' * 64) == why
    whole = {'ok': True, 'cluster_conf': 'g' * 64, 'configfs': 'c' * 64, 'o2cb': 'active', 'heartbeat': HB}
    assert W.runs_why(whole, 'g' * 64, 'c' * 64) is None


def test_the_retry_timer_is_promised_only_where_the_marker_went(monkeypatch):
    logged = []

    class Run:
        def log(self, step, state, message=''):
            logged.append((step, state, message))

        def check(self, step):
            pass

    def on(shells, nodes, call):
        if call.step == 'units':
            return {n: {'ok': n != 'node2', 'error': 'no answer'} for n in nodes}
        return {n: {'ok': False, 'error': 'busy'} for n in nodes}
    monkeypatch.setattr(FL, '_on', on)
    monkeypatch.setattr(FL, '_expected', lambda d: ('g', 'o', 'c'))
    w = {'mounted': {'node1': ['ocfsdata'], 'node2': ['ocfsdata']}, 'running': []}
    left = W.up(Run(), {'node1': object(), 'node2': object()}, {'name': NAME}, w, [])
    assert left
    said = next(m for s, st, m in logged if s == 'up')
    assert 'the retry timer mounts what is left on node1 once o2cb runs there' in said.lower()
    assert 'node2 keeps the maintenance marker and mounts nothing until rejoined or rebooted' in said
