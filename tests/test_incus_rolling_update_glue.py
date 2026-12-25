"""A rolling update of an Incus cluster runs the loop of Proxmox VE (api/settings.py
run_rolling_update) with what an Incus member is: no OCFS2 domain, no HA stack of Proxmox
VE, no Ceph health read; its restore waited for before the next member is evacuated; a
reboot proven by the manager's own look (a new boot_id), not by a cached node status; and
an update list that was not read is no member that is up to date. The update check of the
cluster asks the manager for its members, not the REST API of Proxmox VE (section 0.5 of
the phase 3 plan), and does not wait out a refresh that is over when it returns.

The manager here is a stand-in with the signatures core/incus_maintenance.py and
core/incus_ssh.py give these methods (PHASE3.md section 2); the run is started and
followed through the routes.

MK Dec 2026 (#542)
"""
import threading
import time
import types

import pytest

from pegaprox.core import rolling_runs
from pegaprox.core.manager import UnreadDict, UnreadList
from pegaprox.models.tasks import MaintenanceTask, UpdateTask

CID = 'inc0roll'
MEMBERS = ('incus-1', 'incus-2')


class _FastTime:
    def __getattr__(self, name):
        return getattr(time, name)

    @staticmethod
    def sleep(_s):
        time.sleep(0.001)


class _Incus:
    """An Incus cluster as the worker sees it, with the interfaces of phase 3a."""
    cluster_type = 'incus'
    is_connected = True

    def __init__(self, pending=None, unread=(), looks=None, update_fails=(), restore_fails=()):
        self.id = CID
        self.config = types.SimpleNamespace(name='lab')
        self.nodes_in_maintenance = {}
        self.maintenance_lock = threading.Lock()
        self._rolling_update = None
        self.calls = []
        self.pending = dict({m: 2 for m in MEMBERS}, **(pending or {}))
        self.unread = set(unread)
        self.looks = {m: list(rows) for m, rows in (looks or {}).items()}
        self.update_fails = set(update_fails)
        self.restore_fails = set(restore_fails)
        self.fresh = True

    def get_node_status(self):
        return {m: {'status': 'online', 'uptime': 10 ** 6, 'maintenance_mode': m in self.nodes_in_maintenance}
                for m in MEMBERS}

    def get_nodes(self):
        return [{'node': m, 'status': 'online'} for m in MEMBERS]

    def get_vm_resources(self, *a, **k):
        return []

    def refresh_now(self, *steps, **kw):
        return self.fresh

    def get_maintenance_status(self, node_name):
        t = self.nodes_in_maintenance.get(node_name)
        return {'status': t.status, 'error': t.error} if t is not None else None

    def refresh_node_apt(self, node):
        self.calls.append(('refresh', node))
        return {'success': True, 'task': None}

    def get_node_apt_updates(self, node):
        if node in self.unread:
            return UnreadList('apt-get over SSH gave no answer')
        return [{'Package': f'p{i}'} for i in range(self.pending.get(node, 0))]

    def refresh_maintenance_status(self):
        pass

    def enter_maintenance_mode(self, node_name, skip_evacuation=False, allow_local_disks=False, *, who='system',
                               mode=None):
        self.calls.append(('enter', node_name, who, mode))
        t = MaintenanceTask(node_name)
        t.status = 'completed'
        with self.maintenance_lock:
            self.nodes_in_maintenance[node_name] = t
        return t

    def exit_maintenance_mode(self, node_name, who='system', *, restore_mode=None, wait=False):
        self.calls.append(('exit', node_name, who, restore_mode, wait))
        if node_name in self.restore_fails:
            t = self.nodes_in_maintenance.get(node_name)
            if t is not None:
                t.status, t.error = 'completed_with_errors', f'The restore of {node_name} failed'
            return False
        return self.nodes_in_maintenance.pop(node_name, None) is not None

    def start_node_update(self, node_name, reboot=True, force=False):
        self.calls.append(('update', node_name, reboot, force))
        t = UpdateTask(node_name, reboot=reboot)
        if node_name in self.update_fails:
            t.status, t.error = 'failed', 'dpkg was interrupted'
            return t
        t.status, t.phase = 'completed', 'done'
        self.pending[node_name] = 0
        # the task sent the reboot and did not wait for the member: the run looks itself
        t.reboot_issued, t.back_online = bool(reboot), False
        return t

    def node_reboot_look(self, node_name):
        self.calls.append(('look', node_name))
        rows = self.looks.get(node_name) or []
        return dict(rows.pop(0) if len(rows) > 1 else rows[0]) if rows else None

    def _get_native_ha_maintenance_nodes(self):
        self.calls.append(('native-ha',))
        return set()


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    rolling_runs.reset_for_tests()
    import pegaprox.api.settings as settings_mod
    settings_mod._update_check_cache.clear()
    yield
    rolling_runs.reset_for_tests()
    settings_mod._update_check_cache.clear()


@pytest.fixture
def fast(monkeypatch):
    import pegaprox.api.settings as settings_mod
    monkeypatch.setattr(settings_mod, 'time', _FastTime())


@pytest.fixture
def gates(monkeypatch):
    """What the run asks of OCFS2: an Incus member is in no domain, nothing is asked."""
    from pegaprox.core import ocfs2_maint
    asked = []
    real = ocfs2_maint.rolling_gate

    def gate(*a, **k):
        asked.append(a[1] if len(a) > 1 else k.get('node'))
        return real(*a, **k)
    monkeypatch.setattr(ocfs2_maint, 'rolling_gate', gate)
    return asked


@pytest.fixture
def root(seed):
    return seed.user('root', role='admin')


def _until(pred, seconds=20):
    deadline = time.time() + seconds
    while time.time() < deadline and not pred():
        time.sleep(0.01)
    return pred()


def _state(cluster):
    return rolling_runs.current(cluster) or {}


def _run(api, root, cluster, **body):
    api.set_manager(CID, cluster)
    r = api.as_user(root).post(f'/api/clusters/{CID}/updates/rolling',
                               json=dict({'include_reboot': False, 'skip_up_to_date': True}, **body))
    assert r.status_code == 200, r.get_data(as_text=True)
    return r


def _over(cluster):
    """True once the run ended and its worker is gone, or it waits paused."""
    def done():
        status = _state(cluster).get('status')
        return status == 'paused' or (status in ('completed', 'failed', 'cancelled') and not rolling_runs._live)
    return _until(done)


@pytest.fixture
def cancel_after(api, root):
    """A run a test leaves paused is cancelled, so its worker ends with the test."""
    made = []
    yield made
    for cluster in made:
        if _state(cluster).get('status') in ('running', 'paused'):
            api.as_user(root).delete(f'/api/clusters/{CID}/updates/rolling')
        _until(lambda: not rolling_runs._live)


def test_each_member_is_restored_and_waited_for_before_the_next(api, seed, db, root, fast, gates, cancel_after):
    cluster = _Incus()
    cancel_after.append(cluster)
    _run(api, root, cluster)
    assert _over(cluster), _state(cluster).get('logs')
    state = _state(cluster)
    assert state['status'] == 'completed' and state['completed_nodes'] == list(MEMBERS), state['logs']
    exits = [c for c in cluster.calls if c[0] == 'exit']
    assert exits == [('exit', m, 'root', None, True) for m in MEMBERS], cluster.calls
    # the evacuation names who it is for, and the order is enter, update, exit per member
    assert [c for c in cluster.calls if c[0] == 'enter'] == [('enter', m, 'root', None) for m in MEMBERS]
    order = [c[:2] for c in cluster.calls if c[0] in ('enter', 'update', 'exit')]
    assert order == [(k, m) for m in MEMBERS for k in ('enter', 'update', 'exit')], order
    # nothing of Proxmox VE: no OCFS2 gate, no HA stack waited for between two members
    assert gates == [] and ('native-ha',) not in cluster.calls, (gates, cluster.calls)
    logs = '\n'.join(state['logs'])
    assert 'Ceph' not in logs.split('=== Processing')[0], logs


def test_an_update_list_that_was_not_read_is_no_member_that_is_up_to_date(api, seed, db, root, fast,
                                                                           cancel_after):
    cluster = _Incus(pending={'incus-1': 0}, unread={'incus-2'})
    cancel_after.append(cluster)
    _run(api, root, cluster)
    assert _over(cluster), _state(cluster).get('logs')
    state = _state(cluster)
    assert state['skipped_nodes'] == ['incus-1'], state['logs']
    assert state['completed_nodes'] == ['incus-2'] and ('update', 'incus-2', False, False) in cluster.calls
    assert any('could not be read' in line for line in state['logs']), state['logs']
    # the refresh is over when it returns: no wait after it
    assert [c for c in cluster.calls if c[0] == 'refresh'] == [('refresh', 'incus-1'), ('refresh', 'incus-2')]


def test_the_reboot_is_the_members_word_not_a_cached_status(api, seed, db, root, fast, cancel_after):
    """incus-1 rebooted between two looks: its uptime is still the one read before (the member
    state is cached), and it was never seen down. The manager's look says it booted (a new
    boot_id): the run goes on. A cached node status, or the uptime alone, waits out the
    timeout and pauses the run."""
    up_old = {'status': 'online', 'uptime': 10 ** 6}
    cluster = _Incus(looks={'incus-1': [dict(up_old, booted=False), dict(up_old, booted=True)],
                            'incus-2': [dict(up_old, booted=True)]})
    cancel_after.append(cluster)
    _run(api, root, cluster, include_reboot=True, reboot_timeout=60)
    assert _over(cluster), _state(cluster).get('logs')
    state = _state(cluster)
    assert state['status'] == 'completed', (state.get('paused_reason'), state['logs'])
    assert state['completed_nodes'] == list(MEMBERS)
    assert ('look', 'incus-1') in cluster.calls
    assert any('incus-1 back online' in line or 'incus-1 has already restarted' in line
               for line in state['logs']), state['logs']


def test_a_failed_update_restores_the_member_and_waits_for_it(api, seed, db, root, fast, cancel_after):
    cluster = _Incus(update_fails={'incus-1'})
    cancel_after.append(cluster)
    _run(api, root, cluster)
    assert _until(lambda: _state(cluster).get('status') == 'paused'), _state(cluster).get('logs')
    assert _state(cluster)['paused_reason'] == 'node_failure'
    assert ('exit', 'incus-1', 'root', None, True) in cluster.calls, cluster.calls


def test_a_member_that_was_not_restored_pauses_the_run_before_the_next(api, seed, db, root, fast, cancel_after):
    """The restore of incus-1 failed (a backup made meanwhile, say): it stays evacuated with guests
    away from it, and the run pauses as on a failed node before it evacuates incus-2."""
    cluster = _Incus(restore_fails={'incus-1'})
    cancel_after.append(cluster)
    _run(api, root, cluster)
    assert _until(lambda: _state(cluster).get('status') == 'paused'), _state(cluster).get('logs')
    state = _state(cluster)
    assert state['paused_reason'] == 'node_failure', state
    assert any('incus-1 was not restored: The restore of incus-1 failed' in line for line in state['logs']), state['logs']
    assert ('enter', 'incus-2', 'root', None) not in cluster.calls, cluster.calls


def test_a_rolling_update_of_incus_members_asks_what_their_maintenance_asks(api, seed, db, root, cancel_after):
    """Each member is evacuated and restored through Incus, which the maintenance routes give only
    with node.maintenance: a run started, continued or scheduled without it is a 403 and touches
    nothing; at run time the schedule of a creator without it does not arm."""
    from pegaprox.api.schedules import _creator_may_update
    cluster = _Incus()
    cancel_after.append(cluster)
    api.set_manager(CID, cluster)
    upd = api.as_user(seed.user('upd', role='viewer', permissions=['node.view', 'node.update']))
    for path, body in (('/updates/rolling', {'include_reboot': False}), ('/updates/rolling/resume', {}),
                       ('/updates/schedule', {'enabled': True, 'include_reboot': False})):
        r = upd.post(f'/api/clusters/{CID}{path}', json=body)
        assert r.status_code == 403 and r.get_json()['required'] == 'node.maintenance', (path, r.data)
    assert cluster.calls == [] and not _state(cluster)
    assert _creator_may_update(CID, {'created_by': 'upd', 'include_reboot': False}) is False
    seed.user('ops', role='viewer', permissions=['node.view', 'node.update', 'node.maintenance'])
    assert _creator_may_update(CID, {'created_by': 'ops', 'include_reboot': False}) is True
    _run(api, root, cluster)
    assert _over(cluster), _state(cluster).get('logs')


def test_a_cancel_of_an_incus_run_asks_what_its_restores_ask(api, seed, db, root):
    """A run no worker follows here is wound down by the cancel itself, which restores the members
    it evacuated: without node.maintenance that is a 403 and nothing is restored, with it the
    member comes out."""
    cluster = _Incus()
    api.set_manager(CID, cluster)
    task = MaintenanceTask('incus-1')
    task.status = 'completed'
    cluster.nodes_in_maintenance['incus-1'] = task
    rolling_runs.begin(cluster, CID, {'status': 'paused', 'paused_reason': 'node_failure', 'nodes': list(MEMBERS),
                                      'logs': []}, 'root')
    rolling_runs.change(cluster, node=('incus-1', {'in_maintenance': True}))
    upd = api.as_user(seed.user('upd', role='viewer', permissions=['node.view', 'node.update']))
    r = upd.delete(f'/api/clusters/{CID}/updates/rolling')
    assert r.status_code == 403 and r.get_json()['required'] == 'node.maintenance', r.data
    assert not [c for c in cluster.calls if c[0] == 'exit'], cluster.calls
    assert _state(cluster)['status'] == 'paused' and 'incus-1' in cluster.nodes_in_maintenance
    ops = api.as_user(seed.user('ops', role='viewer', permissions=['node.view', 'node.update', 'node.maintenance']))
    r = ops.delete(f'/api/clusters/{CID}/updates/rolling')
    assert r.status_code == 200, r.data
    assert ('exit', 'incus-1', 'ops', None, True) in cluster.calls and _state(cluster)['status'] == 'cancelled'


def test_a_run_over_members_that_were_not_read_does_not_start(api, seed, db, root, monkeypatch):
    cluster = _Incus()
    monkeypatch.setattr(cluster, 'get_node_status', lambda: UnreadDict('the members were not read yet'))
    api.set_manager(CID, cluster)
    r = api.as_user(root).post(f'/api/clusters/{CID}/updates/rolling', json={'include_reboot': False})
    assert r.status_code >= 500 and r.get_json()['code'] == 'PVE_READ_FAILED', r.get_data(as_text=True)
    assert rolling_runs.current(cluster) is None and cluster.calls == []


def test_the_update_check_asks_the_members_and_counts_an_unread_one_as_failed(api, seed, db, root, monkeypatch):
    import pegaprox.api.settings as settings_mod
    slept = []
    clock = _FastTime()
    clock.sleep = lambda s: slept.append(s)
    monkeypatch.setattr(settings_mod, 'time', clock)
    cluster = _Incus(pending={'incus-1': 3}, unread={'incus-2'})
    api.set_manager(CID, cluster)
    r = api.as_user(root).post(f'/api/clusters/{CID}/updates/check', json={'force': True})
    assert r.status_code == 200, r.get_data(as_text=True)
    body = r.get_json()
    assert body['nodes']['incus-1']['count'] == 3 and body['nodes']['incus-1']['success'] is True
    assert body['nodes']['incus-2']['count'] == -1 and body['nodes']['incus-2']['success'] is False, body
    assert body['summary']['total_updates'] == 3 and body['summary']['nodes_failed'] == 1
    # the apt-get update of a member is over when it returns: nothing is waited out
    assert [s for s in slept if s >= 10] == [], slept
    monkeypatch.setattr(cluster, 'get_nodes', lambda: UnreadList('the members were not read yet'))
    r = api.as_user(root).post(f'/api/clusters/{CID}/updates/check', json={'force': True})
    assert r.status_code >= 500 and r.get_json()['code'] == 'PVE_READ_FAILED', r.get_data(as_text=True)


def test_a_member_stuck_in_maintenance_is_told_how_incus_restores_it(db):
    from pegaprox.api.helpers import rolling_wind_down
    cluster = _Incus()
    cluster.nodes_in_maintenance['incus-1'] = MaintenanceTask('incus-1')
    cluster.exit_maintenance_mode = lambda node, who='system', *, restore_mode=None, wait=False: \
        cluster.calls.append(('exit', node, who, restore_mode, wait)) and False
    rolling_runs.begin(cluster, CID, {'status': 'running', 'nodes': list(MEMBERS), 'logs': [],
                                      'node_state': {'incus-1': {'in_maintenance': True}}}, 'root')
    rolling_runs.change(cluster, node=('incus-1', {'in_maintenance': True}))
    undone = rolling_wind_down(cluster, 'root', settle=0)
    assert undone == [{'kind': 'maintenance', 'node': 'incus-1'}]
    assert cluster.calls == [('exit', 'incus-1', 'root', None, True)]
    assert any('incus cluster restore incus-1' in line for line in _state(cluster)['logs'])


def test_a_cancel_names_only_the_guests_that_did_not_come_back(db):
    """The exit of an Incus member is a restore that brings its guests back (seen on Incus 7.0.2: the
    cancel of a run said alp1 stayed off incus-3 when the restore had brought it home). The
    report reads where they are now; when they could not be read, their place is unknown."""
    from pegaprox.api.helpers import rolling_guests_left_moved
    cluster = _Incus()
    rolling_runs.begin(cluster, CID, {'status': 'running', 'nodes': list(MEMBERS), 'logs': []}, 'root')
    rolling_runs.change(cluster, node=('incus-2', {'result': 'failed', 'moved_count': 2,
                                                   'moved': [{'vmid': 100, 'name': 'alp1', 'to': 'incus-1'},
                                                             {'vmid': 104, 'name': 'web2', 'to': 'incus-1'}]}))
    cluster.get_vm_resources = lambda: [{'vmid': 100, 'node': 'incus-2'}, {'vmid': 104, 'node': 'incus-1'}]
    assert rolling_guests_left_moved(cluster) == [{'kind': 'guests_stay', 'node': 'incus-2', 'count': 1}]
    cluster.get_vm_resources = lambda: [{'vmid': 100, 'node': 'incus-2'}, {'vmid': 104, 'node': 'incus-2'}]
    assert rolling_guests_left_moved(cluster) == []
    cluster.get_vm_resources = lambda: UnreadList()
    assert rolling_guests_left_moved(cluster) == [{'kind': 'guests_unknown', 'node': 'incus-2', 'count': 2}]
    # a cache of before the restore is no reading either: where they are is not known
    cluster.get_vm_resources = lambda: [{'vmid': 100, 'node': 'incus-2'}, {'vmid': 104, 'node': 'incus-2'}]
    cluster.fresh = False
    assert rolling_guests_left_moved(cluster) == [{'kind': 'guests_unknown', 'node': 'incus-2', 'count': 2}]
    from pegaprox.api.settings import _rolling_report_lines
    assert any('could not be read' in line for line in _rolling_report_lines(rolling_guests_left_moved(cluster)))
