"""Leaving maintenance on a node of an OCFS2 domain (core/ocfs2_maint.py exit_gate; the callers
in core/manager.py, api/settings.py, api/helpers.py and api/vms.py).

The rejoin comes first, in one of three ways. 'sync' waits for it: the finish of a rolling
node and the end of an update task, which go on to the next node only with the datastores
back. 'async' starts the rejoin job with the exit to follow and holds the exit meanwhile: the
routes (202 with the job), a failed rolling node and the cleanup at the end of a run, none of
which may wait minutes per node. 'checked' is the job itself coming back to exit. A node in no
domain leaves at once; with OCFS2 changes off the rejoin is a look that every datastore is
mounted.

Starting the rejoin takes the claim and nothing more: the job reads the node for its plan,
so the route answers 202 before any node is read (the lab waited 19 to 26 s for two plans
that each read every node of the domain), and the plan reads that node alone. A plan that
refuses ends the job failed with its reasons, and the exit stays held.

MK Dec 2026
"""
import time
from unittest.mock import MagicMock

import pytest

from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env
from pegaprox.core import ocfs2_flows as FL, ocfs2_jobs as J, ocfs2_maint as M, ocfs2_state

SID = 'ocfsdata'


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    e.pve.data['/cluster/resources?type=vm'] = []
    e.mgr.nodes_in_maintenance = {'node2': object()}
    e.mgr._maint_exit_held = {}
    e.mgr.exit_maintenance_mode.return_value = True
    monkeypatch.setattr(M, 'REJOIN_POLL', 0.05)
    return e


def _rejoins():
    return [j for j in ocfs2_state.list_jobs(CID) if j['kind'] == 'maint-rejoin']


def _settle():
    end = time.time() + 30
    while time.time() < end and any(j['state'] == 'running' for j in ocfs2_state.list_jobs(CID)):
        time.sleep(0.05)


def test_a_node_in_no_domain_leaves_at_once(env):
    for mode in M.MODES:
        assert M.exit_gate(env.mgr, 'node9', 'root', mode) is None
    assert _rejoins() == [] and env.c.calls == []


def test_checked_is_the_job_itself_and_starts_nothing(env):
    assert M.exit_gate(env.mgr, 'node2', 'root', 'checked') is None
    assert _rejoins() == []


def test_sync_waits_for_the_rejoin_and_lets_the_exit_go_on(env):
    env.c.nodes['node2'].maint_marker = 1764590000
    env.c.nodes['node2'].mounts.pop(SID)
    assert M.exit_gate(env.mgr, 'node2', 'root', 'sync') is None
    (job,) = _rejoins()
    assert job['state'] == 'done' and SID in env.c.nodes['node2'].mounts
    # the job exits nothing itself: the caller does, right after
    env.mgr.exit_maintenance_mode.assert_not_called()


def test_sync_holds_the_exit_when_the_rejoin_fails(env):
    env.c.fail[('node2', f'mount:{SID}')] = 'mount failed'
    env.c.nodes['node2'].mounts.pop(SID)
    held = M.exit_gate(env.mgr, 'node2', 'root', 'sync')
    assert held and 'ended failed' in held


def test_async_starts_the_job_and_holds_the_exit_until_it_comes_back(env):
    held = M.exit_gate(env.mgr, 'node2', 'root', 'async')
    assert held.startswith('rejoin job ')
    _settle()
    (job,) = _rejoins()
    assert held == f"rejoin job {job['id']}"
    env.mgr._maint_exit_held = {'node2': held}
    assert M.rejoin_job_of(env.mgr, 'node2') == job['id']
    assert env.mgr.exit_maintenance_mode.call_args.kwargs.get('ocfs2') == 'checked'


def test_a_rejoin_that_cannot_start_holds_the_exit_with_the_reason(env):
    run = J.Run(CID, 'scripts-update', domain=ocfs2_state.list_domains(CID)[0]['name'], user='root')
    run.start()
    try:
        held = M.exit_gate(env.mgr, 'node2', 'root', 'async')
        assert held and 'did not start' in held and 'Another OCFS2 job' in held
    finally:
        run.finish('done')


def _running_rejoin():
    run = J.Run(CID, 'maint-rejoin', domain=ocfs2_state.list_domains(CID)[0]['name'], user='root')
    run.start()
    return run


def test_a_second_exit_while_the_rejoin_runs_goes_with_that_job(env):
    run = _running_rejoin()
    try:
        env.mgr._maint_exit_held = {'node2': f'rejoin job {run.id}'}
        assert M.exit_gate(env.mgr, 'node2', 'root', 'async') == f'rejoin job {run.id}'
        assert [j['id'] for j in _rejoins()] == [run.id]
    finally:
        run.finish('done')
    # an ended one is no reason to wait: the next exit starts its own
    held = M.exit_gate(env.mgr, 'node2', 'root', 'async')
    _settle()
    assert held.startswith('rejoin job ') and held != f'rejoin job {run.id}' and len(_rejoins()) == 2


def test_a_waiting_exit_waits_for_the_rejoin_that_already_runs(env):
    import threading
    run = _running_rejoin()
    env.mgr._maint_exit_held = {'node2': f'rejoin job {run.id}'}
    threading.Timer(0.3, run.finish, args=('done',)).start()
    assert M.exit_gate(env.mgr, 'node2', 'root', 'sync') is None
    assert [j['id'] for j in _rejoins()] == [run.id]


def test_with_changes_off_a_mounted_node_leaves_and_an_unmounted_one_stays(env):
    ocfs2_state.save_switch('ocfs2_enabled', False)
    assert M.exit_gate(env.mgr, 'node2', 'root', 'async') is None
    env.c.nodes['node2'].mounts.pop(SID)
    held = M.exit_gate(env.mgr, 'node2', 'root', 'async')
    assert held and 'pegaprox-ocfs2-retry.service' in held
    assert _rejoins() == []


def test_the_callers_wait_only_where_they_may():
    import inspect
    from pegaprox.api import settings, helpers
    from pegaprox.core.manager import PegaProxManager
    upd = inspect.getsource(PegaProxManager._perform_node_update)
    assert "exit_maintenance_mode(node_name, ocfs2='sync')" in upd
    worker = inspect.getsource(settings.run_rolling_update)
    assert "sync = ocfs2_maint.exit_kwargs(mgr, 'sync')" in worker
    assert 'exit_maintenance_mode(node_name, **sync)' in worker
    # the failure path of a node and the cleanup of a run take the default, which waits for nothing
    assert 'exited = mgr.exit_maintenance_mode(node_name)\n' in worker
    assert 'mgr.exit_maintenance_mode(nn)' in inspect.getsource(helpers.rolling_wind_down)
    assert inspect.signature(PegaProxManager.exit_maintenance_mode).parameters['ocfs2'].default == 'async'


def test_the_mode_goes_only_to_a_manager_that_takes_it():
    class Proxmox:
        def exit_maintenance_mode(self, node, who='system', ocfs2='async'):
            pass

    class Other:
        def exit_maintenance_mode(self, node, who='system'):
            pass
    class Loose:
        def exit_maintenance_mode(self, node, **kw):
            pass
    assert M.exit_kwargs(Proxmox(), 'sync') == {'ocfs2': 'sync'}
    assert M.exit_kwargs(Other(), 'sync') == {}
    assert M.exit_kwargs(object(), 'sync') == {}
    # a stand-in that takes anything is not told a mode it never heard of
    assert M.exit_kwargs(Loose(), 'sync') == {}
    assert M.exit_kwargs(MagicMock(), 'sync') == {}


def test_the_cleanup_of_a_run_says_the_rejoin_job_and_counts_no_failure(env, monkeypatch):
    from pegaprox.api import helpers
    from pegaprox.core import rolling_runs
    env.mgr._maint_exit_held = {'node2': 'rejoin job 0123456789abcdef'}
    env.mgr.exit_maintenance_mode.return_value = False
    changes = []
    monkeypatch.setattr(rolling_runs, 'current', lambda mgr: {'node_state': {'node2': {'in_maintenance': True}}})
    monkeypatch.setattr(rolling_runs, 'change', lambda mgr, **kw: changes.append(kw))
    monkeypatch.setattr(helpers, 'rolling_in_maintenance', lambda mgr, n, status=None: True)
    monkeypatch.setattr(helpers, 'rolling_rules_back_on', lambda mgr, who: [])
    monkeypatch.setattr(helpers, 'rolling_log', lambda mgr, line: None)
    env.mgr.get_node_status.return_value = {}
    undone = helpers.rolling_wind_down(env.mgr, 'root', settle=0)
    # MK Dec 2026 - the node is still in maintenance till the job is done: the report of a
    # cancel names it, pending on that job, and no failure is counted
    assert undone == [{'kind': 'maintenance', 'node': 'node2', 'pending': True,
                       'job': '0123456789abcdef'}]
    assert any('maintenance ends through the OCFS2 rejoin job 0123456789abcdef' in str(c.get('log')) for c in changes)
    assert not any('failed_nodes' in (c.get('add') or {}) for c in changes)


def test_the_log_of_a_cancel_says_the_rejoin_job_takes_a_pending_node_out():
    """MK Dec 2026 - a node whose rejoin job takes it out is no node to take out by hand: the
    log of the cancel says which job does it, a node stuck for good stays a plain line."""
    from pegaprox.api.settings import _rolling_report_lines
    lines = _rolling_report_lines([{'kind': 'maintenance', 'node': 'node2', 'pending': True, 'job': '0123456789abcdef'},
                                   {'kind': 'maintenance', 'node': 'node3'}])
    assert lines == ['Not undone yet: node2 is still in maintenance and leaves it through the OCFS2 rejoin job '
                     '0123456789abcdef once its datastores are mounted again',
                     'Not undone: node3 is still in maintenance']


# --- the routes ----------------------------------------------------------------------------

@pytest.fixture
def route(env, api, seed):
    api.set_manager(CID, env.mgr)
    return api.as_user(seed.user('root', role='admin'))


def _exit_holds(env, held):
    def exit_(node, **kw):
        env.mgr._maint_exit_held[node] = held
        return False
    env.mgr.exit_maintenance_mode.side_effect = exit_


@pytest.mark.parametrize('method', ['delete', 'put'])
def test_the_route_answers_202_with_the_job_while_the_rejoin_runs(env, route, method):
    _exit_holds(env, 'rejoin job 0123456789abcdef')
    path = f'/api/clusters/{CID}/nodes/node2/maintenance'
    r = route.delete(path) if method == 'delete' else route.put(path, json={'enable': False})
    assert r.status_code == 202, r.get_json()
    assert r.get_json()['code'] == 'OCFS2_REJOIN_STARTED' and r.get_json()['job_id'] == '0123456789abcdef'


def test_the_route_answers_409_when_the_rejoin_cannot_go(env, route):
    _exit_holds(env, 'sdb is not mounted read-write on node2, and OCFS2 changes are switched off')
    r = route.delete(f'/api/clusters/{CID}/nodes/node2/maintenance')
    assert r.status_code == 409 and r.get_json()['code'] == 'OCFS2_REJOIN_FAILED'


def test_the_clock_of_the_wait_is_the_one_in_place_when_it_runs(monkeypatch):
    # the module is imported late, inside an exit; a clock bound then would stay a stand-in
    slept = []
    monkeypatch.setattr(time, 'sleep', slept.append)
    monkeypatch.setattr(time, 'monotonic', lambda: 42.0)
    M._sleep(3)
    assert slept == [3] and M._mono() == 42.0


# what one look at the nodes takes in the fake below; the lab took several seconds per plan
PROBE_S = 1.5


def test_the_exit_answers_before_any_node_is_read_and_the_job_reads_that_node_alone(env, route, monkeypatch):
    real, read = FL._probe, []

    def slow(mgr, nodes, online, full):
        read.append(list(nodes))
        time.sleep(PROBE_S)
        return real(mgr, nodes, online, full)
    monkeypatch.setattr(FL, '_probe', slow)

    def exit_(node, ocfs2='async', **kw):
        if ocfs2 == 'checked':
            return True
        held = M.exit_gate(env.mgr, node, 'root', ocfs2)
        if held:
            env.mgr._maint_exit_held[node] = held
        return not held
    env.mgr.exit_maintenance_mode.side_effect = exit_
    env.c.nodes['node2'].mounts.pop(SID)
    t0 = time.monotonic()
    r = route.delete(f'/api/clusters/{CID}/nodes/node2/maintenance')
    took = time.monotonic() - t0
    assert r.status_code == 202 and r.get_json()['code'] == 'OCFS2_REJOIN_STARTED', r.get_json()
    assert took < PROBE_S, took
    _settle()
    (job,) = _rejoins()
    assert job['id'] == r.get_json()['job_id'] and job['state'] == 'done', job
    assert SID in env.c.nodes['node2'].mounts
    assert read == [['node2']]


def test_a_rejoin_whose_plan_refuses_ends_failed_and_the_exit_stays_held(env):
    env.c.fail[('node2', 'login')] = 'no route to host'
    held = M.exit_gate(env.mgr, 'node2', 'root', 'sync')
    assert held and 'ended failed' in held and 'node2 could not be read' in held, held
    (job,) = _rejoins()
    assert job['state'] == 'failed'
    env.mgr.exit_maintenance_mode.assert_not_called()


def test_a_node_not_in_maintenance_is_still_a_400(env, route):
    env.mgr.nodes_in_maintenance = {}
    env.mgr.exit_maintenance_mode.return_value = False
    assert route.delete(f'/api/clusters/{CID}/nodes/node2/maintenance').status_code == 400
