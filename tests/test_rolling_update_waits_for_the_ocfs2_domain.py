"""A rolling update and the OCFS2 domain of its nodes (api/settings.py, core/ocfs2_maint.py).

Before a node goes into maintenance and before its update the run asks the domain
(ocfs2_maint.rolling_gate); while it says no the run pauses with the reason 'ocfs2' and each
Continue asks again. Only ocfs2_busy and ocfs2_domain_small (the node name typed) can be
accepted, for that one node. A reboot the update task held pauses the run too, and Continue
installs again and asks once more. The finish of a node waits for its rejoin ('sync'). The
held OCFS2 packages go along only when the run was started with that option. The node goes
into maintenance under the hold of its domain (ocfs2_maint.entering): when another node of
the domain went in since the gate, the run goes back to the gate instead.

MK Dec 2026
"""
import pytest

from pegaprox.core import ocfs2_maint, rolling_runs
from pegaprox.models.tasks import MaintenanceTask, UpdateTask
from test_rolling_runs_survive_restart import (CID, NODES, _a_fresh_process, _Cluster, _start,  # noqa: F401
                                               _until, _worker_gone, fast, root)

ONE, TWO = NODES


class _Domain(_Cluster):
    def exit_maintenance_mode(self, node, who='system', ocfs2='async'):
        self.calls.append(('exit-mode', node, ocfs2))
        return super().exit_maintenance_mode(node, who)


class _Gate:
    """rolling_gate as the test scripts it: {(node, phase): [verdict, ...]} taken in turn, ok
    once a list is used up; every call kept with what it was handed."""

    def __init__(self, script=None):
        self.script = {k: list(v) for k, v in (script or {}).items()}
        self.calls = []

    def __call__(self, mgr, node, phase, *, sleep, stop, accepted=(), include_reboot=False):
        self.calls.append((node, phase, sorted(accepted)))
        left = self.script.get((node, phase)) or []
        return left.pop(0) if left else {'ok': True, 'skipped': True}


def _held(code, node=ONE):
    return {'ok': False, 'code': code, 'node': node, 'message': f'{node} held for {code}',
            'acceptable': code in ocfs2_maint.ACCEPTABLE, 'typed': node if code in ocfs2_maint.TYPED else None}


@pytest.fixture
def gate(monkeypatch):
    g = _Gate()
    monkeypatch.setattr(ocfs2_maint, 'rolling_gate', g)
    return g


def _paused(cluster):
    return _until(lambda: (rolling_runs.current(cluster) or {}).get('status') == 'paused')


def _resume(api, root, body=None):  # noqa: F811
    kw = {'json': body} if body is not None else {}
    return api.as_user(root).post(f'/api/clusters/{CID}/updates/rolling/resume', **kw)


def test_a_domain_that_cannot_spare_the_node_holds_it_before_maintenance(api, seed, db, root, fast, gate):  # noqa: F811
    gate.script = {(ONE, 'maintenance'): [_held('ocfs2_second_node')]}
    cluster = api.set_manager(CID, _Domain())
    _start(api, root)
    assert _paused(cluster)
    state = rolling_runs.current(cluster)
    assert state['paused_reason'] == 'ocfs2' and state['current_step'] == 'paused_ocfs2'
    d = state['paused_details']
    assert (d['node'], d['code'], d['phase'], d['acceptable']) == (ONE, 'ocfs2_second_node', 'maintenance', False)
    assert state['resume_at'] == {'index': 0, 'phase': 'maintenance'}
    assert ('enter', ONE) not in cluster.calls
    # nothing to accept here
    r = _resume(api, root, {'accept_ocfs2_risk': True})
    assert r.status_code == 400
    # Continue asks again; the domain spares it now and the run ends
    assert _resume(api, root).status_code == 200
    _worker_gone()
    state = rolling_runs.current(cluster)
    assert state['status'] == 'completed' and state['completed_nodes'] == list(NODES), state['logs']


def test_a_busy_mount_can_be_accepted_for_that_node_only(api, seed, db, root, fast, gate):  # noqa: F811
    gate.script = {(ONE, 'updating'): [_held('ocfs2_busy')], (TWO, 'updating'): [_held('ocfs2_busy', TWO)]}
    cluster = api.set_manager(CID, _Domain())
    _start(api, root)
    assert _paused(cluster)
    r = _resume(api, root, {'accept_ocfs2_risk': True, 'hold': {'node': ONE, 'code': 'ocfs2_busy'}})
    assert r.status_code == 200, r.get_json()
    assert _until(lambda: (rolling_runs.current(cluster).get('paused_details') or {}).get('node') == TWO)
    state = rolling_runs.current(cluster)
    assert state['ocfs2_risk_accepted'] == [f'{ONE}:ocfs2_busy']
    assert (ONE, 'updating', ['ocfs2_busy']) in gate.calls and (TWO, 'updating', []) in gate.calls
    audit = db.conn.execute("SELECT details FROM audit_log WHERE action = 'node.rolling_update_resumed'").fetchone()[0]
    assert f'the OCFS2 risk ocfs2_busy accepted for {ONE}' in audit
    rolling_runs.change(cluster, status='cancelled')
    _worker_gone()


def test_a_yes_for_one_hold_does_not_take_the_run_past_another(api, seed, db, root, fast, gate):  # noqa: F811
    """MK Dec 2026 - the dialog asked about ONE; by the time the yes came, the run was held on
    TWO. The yes named no node and was taken for TWO, which nobody had looked at."""
    gate.script = {(ONE, 'updating'): [_held('ocfs2_busy')], (TWO, 'updating'): [_held('ocfs2_busy', TWO)]}
    cluster = api.set_manager(CID, _Domain())
    _start(api, root)
    assert _paused(cluster)
    assert _resume(api, root, {'accept_ocfs2_risk': True, 'hold': {'node': ONE, 'code': 'ocfs2_busy'}}).status_code == 200
    assert _until(lambda: (rolling_runs.current(cluster).get('paused_details') or {}).get('node') == TWO)
    assert _paused(cluster)
    # the dialog of ONE, sent again; one that names no hold; one that names another code
    for shown in ({'node': ONE, 'code': 'ocfs2_busy'}, None, {'node': TWO, 'code': 'ocfs2_domain_small'}):
        body = {'accept_ocfs2_risk': True, **({'hold': shown} if shown else {})}
        r = _resume(api, root, body)
        assert r.status_code == 409, (shown, r.get_json())
        assert r.get_json()['code'] == 'OCFS2_HOLD_CHANGED' and r.get_json()['hold'] == {'node': TWO, 'code': 'ocfs2_busy'}
    state = rolling_runs.current(cluster)
    assert state['status'] == 'paused' and state['ocfs2_risk_accepted'] == [f'{ONE}:ocfs2_busy']
    # the hold of now, as shown, goes on
    assert _resume(api, root, {'accept_ocfs2_risk': True, 'hold': {'node': TWO, 'code': 'ocfs2_busy'}}).status_code == 200
    _worker_gone()
    assert rolling_runs.current(cluster)['ocfs2_risk_accepted'] == [f'{ONE}:ocfs2_busy', f'{TWO}:ocfs2_busy']


def test_a_small_domain_is_accepted_only_with_the_node_typed(api, seed, db, root, fast, gate):  # noqa: F811
    gate.script = {(ONE, 'maintenance'): [_held('ocfs2_domain_small')]}
    cluster = api.set_manager(CID, _Domain())
    _start(api, root)
    assert _paused(cluster)
    shown = {'node': ONE, 'code': 'ocfs2_domain_small'}
    for body in ({'accept_ocfs2_risk': True, 'hold': shown}, {'accept_ocfs2_risk': True, 'typed': TWO, 'hold': shown},
                 {'accept_ocfs2_risk': True, 'typed': [TWO], 'hold': shown}):
        r = _resume(api, root, body)
        assert r.status_code == 400 and r.get_json()['code'] == 'typed', body
    for bad in ({'accept_ocfs2_risk': 'yes'}, {'accept_ocfs2_risk': True, 'typed': 5},
                {'accept_ocfs2_risk': True, 'typed': [ONE, ONE]}, {'accept_ocfs2_risk': True, 'typed': [5]}):
        assert _resume(api, root, bad).status_code == 400
    assert rolling_runs.current(cluster)['status'] == 'paused'
    # the panel sends the typed name as a list of one, like every other OCFS2 confirmation
    assert _resume(api, root, {'accept_ocfs2_risk': True, 'typed': [ONE], 'hold': shown}).status_code == 200
    _worker_gone()
    state = rolling_runs.current(cluster)
    assert state['status'] == 'completed' and state['ocfs2_risk_accepted'] == [f'{ONE}:ocfs2_domain_small']


def test_a_held_reboot_pauses_and_continue_asks_again(api, seed, db, root, fast, gate):  # noqa: F811
    cluster = _Domain()
    orig = cluster.start_node_update
    held = {ONE: [{'ok': False, 'code': 'ocfs2_kernel_untested', 'node': ONE, 'message': 'not on the list'}]}

    def update(node, reboot=False, force=False):
        t = orig(node, reboot=reboot, force=force)
        t.reboot_held = (held.get(node) or [None]).pop(0) if held.get(node) else None
        if t.reboot_held:
            t.reboot_issued = False
        return t
    cluster.start_node_update = update
    api.set_manager(CID, cluster)
    _start(api, root, include_reboot=True)
    assert _paused(cluster)
    state = rolling_runs.current(cluster)
    assert state['paused_reason'] == 'ocfs2' and state['paused_details']['code'] == 'ocfs2_kernel_untested'
    assert state['resume_at'] == {'index': 0, 'phase': 'updating'} and ONE in cluster.nodes_in_maintenance
    assert _resume(api, root).status_code == 200
    _worker_gone()
    assert [c for c in cluster.calls if c == ('update', ONE)] == [('update', ONE)] * 2
    assert rolling_runs.current(cluster)['status'] == 'completed'


def test_another_node_taken_in_since_the_gate_sends_the_run_back_to_it(api, seed, db, root, fast,  # noqa: F811
                                                                         monkeypatch):
    domain = {'cluster_id': CID, 'name': 'ppdomain0001', 'nodes': [{'node': n} for n in NODES]}
    monkeypatch.setattr(ocfs2_maint, 'domain_of', lambda cid, node: domain if node in NODES else None)
    cluster = api.set_manager(CID, _Domain())
    looks = []

    def gate(mgr, node, phase, *, sleep, stop, accepted=(), include_reboot=False):
        looks.append((node, phase))
        if (node, phase) == (ONE, 'maintenance') and looks.count((ONE, 'maintenance')) == 1:
            # another request takes TWO into maintenance right after the gate let ONE go
            cluster.nodes_in_maintenance[TWO] = MaintenanceTask(TWO)
            return {'ok': True}
        if node == ONE and TWO in cluster.nodes_in_maintenance:
            return _held('ocfs2_second_node')
        return {'ok': True, 'skipped': True}
    monkeypatch.setattr(ocfs2_maint, 'rolling_gate', gate)
    _start(api, root)
    assert _paused(cluster)
    state = rolling_runs.current(cluster)
    assert state['paused_reason'] == 'ocfs2' and state['paused_details']['code'] == 'ocfs2_second_node'
    assert ('enter', ONE) not in cluster.calls and looks.count((ONE, 'maintenance')) == 2
    # TWO is back: Continue asks the gate again, and ONE goes in
    cluster.nodes_in_maintenance.pop(TWO)
    assert _resume(api, root).status_code == 200
    _worker_gone()
    assert ('enter', ONE) in cluster.calls and rolling_runs.current(cluster)['status'] == 'completed'
    assert ocfs2_maint._entering == {}


def test_the_finish_of_a_node_waits_for_its_rejoin(api, seed, db, root, fast, gate):  # noqa: F811
    cluster = api.set_manager(CID, _Domain())
    _start(api, root)
    _worker_gone()
    assert ('exit-mode', ONE, 'sync') in cluster.calls and ('exit-mode', TWO, 'sync') in cluster.calls


@pytest.mark.parametrize('on', [True, False])
def test_the_held_packages_go_along_only_when_asked(api, seed, db, root, fast, gate, monkeypatch, on):  # noqa: F811
    seen = []
    cluster = api.set_manager(CID, _Domain())

    def update_packages(mgr, node, who='system'):
        seen.append(node)
        cluster.calls.append(('packages', node))
        return {'state': 'updated', 'message': 'x'}
    monkeypatch.setattr(ocfs2_maint, 'update_packages', update_packages)
    _start(api, root, ocfs2_packages=on)
    _worker_gone()
    assert seen == (list(NODES) if on else [])
    if on:
        assert any(f'OCFS2 packages on {ONE}: updated' in line for line in rolling_runs.current(cluster)['logs'])
        # the plan asks apt what is newer: the lists of the node are refreshed right before it
        for n in NODES:
            calls = cluster.calls
            assert calls[calls.index(('packages', n)) - 1] == ('refresh', n), calls


def test_a_cluster_without_a_domain_runs_as_before(api, seed, db, root, fast):  # noqa: F811
    cluster = api.set_manager(CID, _Domain())
    _start(api, root)
    _worker_gone()
    state = rolling_runs.current(cluster)
    assert state['status'] == 'completed' and not any('OCFS2' in line for line in state['logs'])


def test_the_update_task_says_why_its_reboot_was_held():
    from pegaprox.core.manager import UpdateTask as Task
    t = Task(ONE)
    assert t.reboot_held is None and t.to_dict()['reboot_held'] is None
    t.reboot_held = {'code': 'ocfs2_busy'}
    assert t.to_dict()['reboot_held'] == {'code': 'ocfs2_busy'}
    assert getattr(UpdateTask(ONE), 'reboot_held', None) is None


# MK Dec 2026 - a Cancel during a gate's wait, a package step that did not work, and a node
# whose only updates are the held OCFS2 packages

def test_a_cancel_during_the_gate_is_not_overtaken_by_its_ok(api, seed, db, root, fast, monkeypatch):  # noqa: F811
    cluster = api.set_manager(CID, _Domain())

    def gate(mgr, node, phase, *, sleep, stop, accepted=(), include_reboot=False):
        # the admin cancels while the gate looks, then the domain can spare the node
        rolling_runs.change(cluster, status='cancelled')
        return {'ok': True}
    monkeypatch.setattr(ocfs2_maint, 'rolling_gate', gate)
    _start(api, root)
    _worker_gone()
    assert not [c for c in cluster.calls if c[0] in ('enter', 'update')], cluster.calls
    assert rolling_runs.current(cluster)['status'] == 'cancelled'


def test_a_cancel_during_the_package_step_starts_no_update(api, seed, db, root, fast, gate, monkeypatch):  # noqa: F811
    cluster = api.set_manager(CID, _Domain())

    def update_packages(mgr, node, who='system'):
        rolling_runs.change(cluster, status='cancelled')
        return {'state': 'updated', 'message': ''}
    monkeypatch.setattr(ocfs2_maint, 'update_packages', update_packages)
    _start(api, root, ocfs2_packages=True)
    _worker_gone()
    assert ('update', ONE) not in cluster.calls, cluster.calls


@pytest.mark.parametrize('state', ['failed', 'refused'])
def test_held_packages_that_were_not_updated_fail_the_node(api, seed, db, root, fast, gate, monkeypatch,  # noqa: F811
                                                           state):
    cluster = api.set_manager(CID, _Domain())
    monkeypatch.setattr(ocfs2_maint, 'update_packages',
                        lambda mgr, node, who='system': {'state': state, 'message': 'apt held back'})
    _start(api, root, ocfs2_packages=True)
    assert _paused(cluster)
    run = rolling_runs.current(cluster)
    assert run['paused_reason'] == 'node_failure', run['logs']
    assert [f['node'] for f in run['failed_nodes']] == [ONE]
    assert ('update', ONE) not in cluster.calls and ONE not in (run.get('completed_nodes') or [])
    rolling_runs.change(cluster, status='cancelled')
    _worker_gone()


@pytest.mark.parametrize('on', [True, False])
def test_a_node_with_only_held_ocfs2_updates_is_not_skipped_when_they_are_asked_for(
        api, seed, db, root, fast, gate, monkeypatch, on):  # noqa: F811
    domain = {'cluster_id': CID, 'name': 'ppdomain0001', 'held': ['ocfs2-tools'],
              'nodes': [{'node': n} for n in NODES]}
    monkeypatch.setattr(ocfs2_maint, 'domain_of', lambda cid, node: domain if node in NODES else None)
    seen = []

    def update_packages(mgr, node, who='system'):
        seen.append(node)
        return {'state': 'updated', 'message': 'ocfs2-tools 1.8.8 -> 1.8.9'}
    monkeypatch.setattr(ocfs2_maint, 'update_packages', update_packages)
    # the ordinary list of the nodes is empty
    cluster = api.set_manager(CID, _Domain(pending={n: 0 for n in NODES}))
    _start(api, root, ocfs2_packages=on)
    _worker_gone()
    run = rolling_runs.current(cluster)
    if on:
        assert seen == list(NODES) and run['completed_nodes'] == list(NODES), run['logs']
        assert not run.get('skipped_nodes')
    else:
        assert seen == [] and run['skipped_nodes'] == list(NODES)
