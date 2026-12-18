"""A node of an OCFS2 domain in maintenance (core/ocfs2_maint.py, ops maint-leave and
maint-rejoin; core/manager.py).

The leave runs once the guests are gone and before the task says completed: the marker first,
then each datastore unmounted through its unit, o2cb left running. A busy mount puts back
what the leave unmounted, marker off first (the mount unit refuses while it is there), and
names the processes. It is refused for node scripts other than the shipped ones, a fsck on
the node, a second node out, HA that does not hold the node in maintenance and a guest still
running there with a disk on the domain. Where HA was asked to hold the node, the leave first
waits a bounded time until HA shows it, and stops waiting when the maintenance is called off. With OCFS2 changes off it is skipped. A leave that
was refused, failed or found a busy mount leaves the task completed with an error that says
so; what held the mount stays on task.ocfs2, which a confined caller does not get.

The rejoin runs before Proxmox VE HA maintenance is lifted: marker off, units started, the
domain checked in configfs, every datastore mounted and probed; with then_exit it takes the
node out of maintenance itself. exit_maintenance_mode asks it first and keeps the node in
maintenance while it fails.

MK Dec 2026
"""
import threading
import time
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, plan, run_job
from pegaprox.core import nodejobs, ocfs2_files as F, ocfs2_maint as M, ocfs2_state
from pegaprox.core.manager import PegaProxManager
from pegaprox.models.tasks import MaintenanceTask

SID = 'ocfsdata'


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    e.pve.data['/cluster/resources?type=vm'] = []
    e.mgr.nodes_in_maintenance = {}
    e.mgr._maint_exit_held = {}
    return e


def _calls(env, node, *kinds):
    return [c[1] for c in env.c.calls if c[0] == node and (not kinds or c[1].split(':')[0] in kinds)]


# --- the leave ---------------------------------------------------------------------------

def test_the_leave_writes_the_marker_then_unmounts_and_keeps_o2cb(env):
    got = M.leave(env.mgr, 'node2')
    assert got['state'] == 'left', got
    n = env.c.nodes['node2']
    assert n.maint_marker and SID not in n.mounts and n.online
    order = _calls(env, 'node2', 'units', 'unmount')
    assert order.index('units:leave-hold') < order.index(f'unmount:{SID}')
    assert not [c for c in order if 'o2cb' in c]
    # the other nodes are not touched
    assert SID in env.c.nodes['node1'].mounts and SID in env.c.nodes['node3'].mounts
    assert ocfs2_state.get_job(got['job_id'], CID)['state'] == 'done'


def test_a_busy_mount_is_put_back_marker_first_and_names_its_users(env):
    env.c.nodes['node2'].busy.add(SID)
    got = M.leave(env.mgr, 'node2')
    assert got['state'] == 'busy' and got['users'] and got['users'][0]['command'] == 'kvm', got
    n = env.c.nodes['node2']
    assert n.maint_marker is None and SID in n.mounts


def test_the_rollback_mounts_again_only_after_the_marker_is_gone(env):
    # the unmount went through, the look afterwards still finds a mount: everything goes back
    env.c.verify_edit['node2'] = lambda lines: ['mounts 1' if ln.startswith('mounts') else ln for ln in lines]
    got = M.leave(env.mgr, 'node2')
    assert got['state'] == 'failed', got
    acts = _calls(env, 'node2', 'units', 'mount', 'unmount')
    assert acts.index(f'unmount:{SID}') < acts.index('units:leave-release') < acts.index(f'mount:{SID}')
    assert env.c.nodes['node2'].maint_marker is None and SID in env.c.nodes['node2'].mounts


def test_with_ocfs2_changes_off_the_leave_is_skipped_and_reaches_no_node(env):
    ocfs2_state.save_switch('ocfs2_enabled', False)
    got = M.leave(env.mgr, 'node2')
    assert got['state'] == 'skipped' and 'unmount them' in got['message']
    assert env.c.calls == []


def test_a_node_in_no_domain_has_no_leave(env):
    assert M.leave(env.mgr, 'node9') is None


def _refused(env, node='node2'):
    got = M.leave(env.mgr, node)
    assert got['state'] == 'refused', got
    assert not _calls(env, node, 'units', 'unmount')
    return got


def test_other_node_scripts_refuse_the_leave(env):
    n = env.c.nodes['node2']
    n.files[F.BUNDLE_CONF] = n.files[F.BUNDLE_CONF].replace('VERSION=', 'VERSION=9')
    assert 'scripts_outdated' in _refused(env)['codes']


def test_a_fsck_on_the_node_refuses_the_leave(env):
    env.c.nodes['node2'].fsck_units[SID] = 'active'
    assert 'ocfs2_fsck_running' in _refused(env)['codes']


def test_a_second_node_out_refuses_the_leave(env):
    env.c.nodes['node3'].maint_marker = 1764590000
    env.c.nodes['node3'].mounts.pop(SID)
    assert 'ocfs2_second_node' in _refused(env)['codes']


def test_ha_that_does_not_hold_the_node_in_maintenance_refuses(env):
    env.pve.data['/cluster/ha/resources'] = [{'sid': 'vm:100', 'state': 'started'}]
    env.pve.data['/cluster/ha/status/manager_status'] = {'manager_status': {'node_status': {'node2': 'online'}}}
    assert 'ha_not_in_maintenance' in _refused(env)['codes']
    env.c.calls.clear()
    env.pve.data['/cluster/ha/status/manager_status'] = {'manager_status': {'node_status': {'node2': 'maintenance'}}}
    assert M.leave(env.mgr, 'node2')['state'] == 'left'


class _HaClock:
    """The wait for Proxmox VE HA: each sleep moves the clock on, and after `after` sleeps HA
    shows the node in maintenance (None: never)."""
    def __init__(self, env, monkeypatch, after):
        self.env, self.after, self.now, self.slept = env, after, 0.0, 0
        env.pve.data['/cluster/ha/resources'] = [{'sid': 'vm:100', 'state': 'started'}]
        self._show('online')
        monkeypatch.setattr(M, '_mono', lambda: self.now)
        monkeypatch.setattr(M, '_sleep', self.sleep)

    def _show(self, state):
        self.env.pve.data['/cluster/ha/status/manager_status'] = {'manager_status': {'node_status': {'node2': state}}}

    def sleep(self, s):
        self.now += s
        self.slept += 1
        if self.after is not None and self.slept >= self.after:
            self._show('maintenance')


def test_the_leave_waits_until_ha_shows_the_node_in_maintenance(env, monkeypatch):
    # a node without guests: the evacuation is over before the HA manager took the request
    clock = _HaClock(env, monkeypatch, after=6)
    got = M.leave(env.mgr, 'node2', ha_asked=True, wanted=lambda: True)
    assert got['state'] == 'left', got
    assert clock.slept == 6 and clock.now == 6 * M.HA_CONFIRM_POLL


def test_the_wait_for_ha_is_bounded_and_the_plan_then_refuses(env, monkeypatch):
    clock = _HaClock(env, monkeypatch, after=None)
    assert 'ha_not_in_maintenance' in M.leave(env.mgr, 'node2', ha_asked=True)['codes']
    assert clock.now == M.HA_CONFIRM_WAIT
    assert not _calls(env, 'node2', 'units', 'unmount')


def test_a_maintenance_called_off_during_the_wait_leaves_nothing(env, monkeypatch):
    clock = _HaClock(env, monkeypatch, after=None)
    asked = []
    got = M.leave(env.mgr, 'node2', ha_asked=True, wanted=lambda: asked.append(1) or len(asked) < 3)
    assert got['state'] == 'skipped' and 'called off' in got['message'], got
    assert clock.slept == 2 and env.c.calls == []


def test_without_the_ha_request_or_ha_resources_nothing_waits(env, monkeypatch):
    clock = _HaClock(env, monkeypatch, after=None)
    assert 'ha_not_in_maintenance' in M.leave(env.mgr, 'node2')['codes'] and clock.slept == 0
    env.pve.data['/cluster/ha/resources'] = []
    assert M.leave(env.mgr, 'node2', ha_asked=True)['state'] == 'left' and clock.slept == 0


def test_a_guest_still_running_there_with_a_disk_on_the_domain_refuses(env):
    env.pve.data['/cluster/resources?type=vm'] = [{'vmid': 101, 'node': 'node2', 'type': 'qemu', 'status': 'running'}]
    env.pve.data['/nodes/node2/qemu/101/config'] = {'scsi0': f'{SID}:101/vm-101-disk-0.qcow2,size=8G'}
    got = _refused(env)
    assert 'guests_still_here' in got['codes'] and '101' in got['message']


def test_a_guest_there_without_a_disk_on_the_domain_does_not(env):
    env.pve.data['/cluster/resources?type=vm'] = [{'vmid': 102, 'node': 'node2', 'type': 'qemu', 'status': 'running'}]
    env.pve.data['/nodes/node2/qemu/102/config'] = {'scsi0': 'local-lvm:vm-102-disk-0,size=8G'}
    env.pve.data['/nodes/node2/qemu/102/snapshot'] = [{'name': 'current'}]
    assert M.leave(env.mgr, 'node2')['state'] == 'left'


# --- the rejoin --------------------------------------------------------------------------

def test_the_rejoin_lifts_the_marker_before_it_mounts_and_probes(env):
    assert M.leave(env.mgr, 'node2')['state'] == 'left'
    env.c.calls.clear()
    row = run_job(env, 'maint-rejoin', {'node': 'node2'})
    assert row['state'] == 'done', row
    n = env.c.nodes['node2']
    assert n.maint_marker is None and SID in n.mounts
    acts = _calls(env, 'node2', 'units', 'verify', 'mount', 'probe')
    assert acts.index('units:leave-release') < acts.index('verify') < acts.index(f'mount:{SID}') < acts.index('probe')


def test_a_node_that_runs_another_cluster_conf_does_not_mount(env):
    M.leave(env.mgr, 'node2')
    env.c.nodes['node2'].files[F.CLUSTER_CONF] += '# changed\n'
    row = run_job(env, 'maint-rejoin', {'node': 'node2'})
    assert row['state'] == 'failed' and SID not in env.c.nodes['node2'].mounts
    # it stays out of the domain: the marker is back, so its node scripts mount nothing
    assert env.c.nodes['node2'].maint_marker is not None and 'rolled back' in row['error']


def test_o2cb_taken_offline_by_hand_is_stopped_and_started_again(env):
    # the runbook of a node back inside the dead time, or a stop the region jobs accept:
    # o2cb.init offline leaves o2cb.service active, and a start alone does nothing
    M.leave(env.mgr, 'node2')
    n = env.c.nodes['node2']
    n.online = False
    assert n.units['o2cb.service'][1] == 'active'
    env.c.calls.clear()
    p = plan(env, 'maint-rejoin', {'node': 'node2'})
    assert p.ok and p.facts['o2cb_offline'] is True
    assert any('not online' in s['text'] for s in p.public()['steps'])
    row = run_job(env, 'maint-rejoin', {'node': 'node2'})
    assert row['state'] == 'done', row
    assert 'units:o2cb-start' in _calls(env, 'node2', 'units')
    assert n.online and SID in n.mounts and n.maint_marker is None
    assert any('o2cb stopped first' in s['message'] for s in row['steps'] if s['step'] == 'start')


def test_a_running_o2cb_is_not_stopped_on_rejoin(env):
    M.leave(env.mgr, 'node2')
    env.c.calls.clear()
    assert plan(env, 'maint-rejoin', {'node': 'node2'}).facts['o2cb_offline'] is False
    assert run_job(env, 'maint-rejoin', {'node': 'node2'})['state'] == 'done'
    assert 'units:o2cb-stop' not in _calls(env, 'node2', 'units')


def test_a_rejoin_with_the_exit_takes_the_node_out_as_checked(env):
    M.leave(env.mgr, 'node2')
    env.mgr.exit_maintenance_mode.return_value = True
    row = run_job(env, 'maint-rejoin', {'node': 'node2', 'then_exit': True})
    assert row['state'] == 'done'
    assert env.mgr.exit_maintenance_mode.call_args.kwargs.get('ocfs2') == 'checked'


def test_an_exit_that_does_not_go_through_leaves_the_rejoin_partial(env):
    M.leave(env.mgr, 'node2')
    env.mgr.exit_maintenance_mode.return_value = False
    row = run_job(env, 'maint-rejoin', {'node': 'node2', 'then_exit': True})
    assert row['state'] == 'partial' and 'still in maintenance' in row['error']


def test_a_datastore_held_offline_stays_unmounted_on_rejoin(env):
    M.leave(env.mgr, 'node2')
    hold = {'reason': 'fsck', 'id': '0123456789abcdef', 'since': 1764500000, 'mode': 'check', 'node': 'node1',
            'remount': True, 'reenable': [SID]}
    conf, _l = F.datastore_files(N.CLUSTER, ocfs2_state.list_domains(CID)[0]['datastores'][0], offline=hold)
    env.c.nodes['node2'].install(F.manifest(conf)[0])
    row = run_job(env, 'maint-rejoin', {'node': 'node2'})
    assert row['state'] == 'done' and SID not in env.c.nodes['node2'].mounts


# --- the manager -------------------------------------------------------------------------

class _Mgr(PegaProxManager):
    pass


def _manager(native=True):
    m = _Mgr.__new__(_Mgr)
    m.id = CID
    m.logger, m.config = MagicMock(), MagicMock()
    m.maintenance_lock = threading.Lock()
    task = MaintenanceTask('node2')
    task.native_ha = native
    m.nodes_in_maintenance = {'node2': task}
    m._maint_exit_held = {}
    m.trail = []
    m._try_disable_native_ha_maintenance = lambda node: m.trail.append('ha') or True
    m._unset_ceph_maintenance_flags = lambda node: m.trail.append('ceph')
    m.restore_suspended_ha_rules = lambda **kw: None
    return m


def test_exit_asks_the_ocfs2_side_before_it_lifts_ha_maintenance(db, monkeypatch):
    m = _manager()
    monkeypatch.setattr(M, 'exit_gate', lambda mgr, node, who, mode, ip=None: m.trail.append(('ocfs2', mode)))
    assert m.exit_maintenance_mode('node2') is True
    assert m.trail[:2] == [('ocfs2', 'async'), 'ha'] and 'node2' not in m.nodes_in_maintenance


def test_a_held_exit_keeps_ha_maintenance_and_the_node(db, monkeypatch):
    m = _manager()
    monkeypatch.setattr(M, 'exit_gate', lambda mgr, node, who, mode, ip=None: 'rejoin job 0123456789abcdef')
    assert m.exit_maintenance_mode('node2') is False
    assert m.trail == [] and 'node2' in m.nodes_in_maintenance
    assert m._maint_exit_held == {'node2': 'rejoin job 0123456789abcdef'}
    assert M.rejoin_job_of(m, 'node2') == '0123456789abcdef'


def test_an_exit_whose_rejoin_job_took_the_node_out_meanwhile_lifts_nothing_twice(db, monkeypatch):
    m = _manager()

    def gate(mgr, node, who, mode, ip=None):
        # the job an earlier exit started came back and took the node out while this one waited
        mgr.nodes_in_maintenance.pop(node)
    monkeypatch.setattr(M, 'exit_gate', gate)
    assert m.exit_maintenance_mode('node2', ocfs2='sync') is True
    assert m.trail == []


def test_a_mode_nobody_knows_is_taken_as_async(db, monkeypatch):
    m = _manager()
    seen = []
    monkeypatch.setattr(M, 'exit_gate', lambda mgr, node, who, mode, ip=None: seen.append(mode))
    m.exit_maintenance_mode('node2', ocfs2='later')
    assert seen == ['async']


def test_the_leave_comes_before_the_status_the_rolling_update_waits_for(db, monkeypatch):
    m = _manager()
    task = m.nodes_in_maintenance['node2']
    task._registered = True
    task.status = 'evacuating'
    seen = []

    def leave(mgr, node, who='system', **_kw):
        seen.append(task.status)
        return {'state': 'left', 'message': 'ok', 'users': [], 'job_id': 'x'}
    monkeypatch.setattr(M, 'leave', leave)
    m._maintenance_ready('node2', task, 'completed')
    assert seen == ['evacuating'] and task.status == 'completed' and task.ocfs2['state'] == 'left'
    assert task.to_dict()['ocfs2']['state'] == 'left'


@pytest.mark.parametrize('native', [True, False])
def test_the_leave_waits_for_ha_only_where_ha_was_asked_and_stops_with_the_maintenance(db, monkeypatch, native):
    m = _manager(native=native)
    task = m.nodes_in_maintenance['node2']
    task._registered = True
    task.status = 'evacuating'
    seen = {}

    def leave(mgr, node, who='system', ha_asked=False, wanted=None):
        seen.update(ha_asked=ha_asked, before=wanted())
        m.nodes_in_maintenance.pop('node2')
        seen['after'] = wanted()
        return {'state': 'skipped', 'message': 'called off', 'users': [], 'job_id': None}
    monkeypatch.setattr(M, 'leave', leave)
    m._maintenance_ready('node2', task, 'completed')
    assert seen == {'ha_asked': native, 'before': True, 'after': False}
    assert task.status == 'cancelled'


@pytest.mark.parametrize('state,error', [('left', False), ('skipped', False), ('refused', True), ('failed', True),
                                         ('busy', True)])
def test_a_leave_that_did_not_happen_is_an_error_on_the_task(db, monkeypatch, state, error):
    from pegaprox.api.helpers import maintenance_without_guests
    m = _manager()
    task = m.nodes_in_maintenance['node2']
    task._registered = True
    task.status = 'evacuating'
    monkeypatch.setattr(M, 'leave', lambda mgr, node, who='system', **_kw: {
        'state': state, 'message': 'kvm (4711) holds ocfsdata', 'users': [{'pid': 4711}], 'job_id': None})
    m._maintenance_ready('node2', task, 'completed')
    assert task.status == 'completed' and task.ocfs2['state'] == state
    if not error:
        assert task.error is None
        return
    assert f'did not leave its OCFS2 domain ({state})' in task.error and '4711' not in task.error
    view = maintenance_without_guests(task.to_dict())
    assert view['error'] == task.error and 'ocfs2' not in view


def test_a_confined_caller_does_not_see_who_held_a_mount():
    from pegaprox.api.helpers import maintenance_without_guests
    view = maintenance_without_guests({'status': 'completed', 'ocfs2': {'state': 'busy', 'message': 'kvm (4711)',
                                                                         'users': [{'pid': 4711}], 'job_id': 'x'}})
    assert view == {'status': 'completed'}


# --- a held exit ends with the maintenance it held ---------------------------------------
# The exit of an HA maintenance found by the poll is held for its rejoin job. When PVE ends
# that maintenance itself meanwhile, the poll takes the node out: the held entry went with it
# only on a successful exit, and it refused the rolling update of every other member of the
# domain (ocfs2_rejoin_failed) until PegaProx restarted.

@pytest.fixture
def held_env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    e.pve.data['/cluster/resources?type=vm'] = []
    t = MaintenanceTask('node2')
    t.native_ha = True
    t._discovered_by_refresh = True       # set outside PegaProx, found by the poll
    t.status = 'completed'
    e.mgr.nodes_in_maintenance = {'node2': t}
    e.mgr.maintenance_lock = threading.Lock()
    e.mgr._maint_exit_held = {}
    e.mgr._maint_left_at = {}
    e.mgr.exit_maintenance_mode.side_effect = lambda node, **kw: PegaProxManager.exit_maintenance_mode(e.mgr, node, **kw)
    monkeypatch.setattr(M, 'REJOIN_POLL', 0.05)
    return e


def _settle():
    end = time.time() + 30
    while time.time() < end and any(j['state'] == 'running' for j in ocfs2_state.list_jobs(CID)):
        time.sleep(0.05)


def _pve_ends_the_maintenance(mgr):
    """The real poll, with PVE naming nobody in HA maintenance any more"""
    mgr._get_native_ha_maintenance_nodes = lambda: set()
    mgr._ha_maint_poll_ok = True
    mgr._api_get = lambda url, **kw: SimpleNamespace(status_code=200, json=lambda: {'data': [
        {'node': n, 'status': 'online'} for n in ('node1', 'node2', 'node3')]})
    PegaProxManager.refresh_maintenance_status(mgr)


def test_a_held_exit_goes_when_pve_ends_the_maintenance_while_its_rejoin_runs(held_env, monkeypatch):
    real = M.rejoin_steps

    def steps(*a, **kw):
        real(*a, **kw)
        _pve_ends_the_maintenance(held_env.mgr)
    monkeypatch.setattr(M, 'rejoin_steps', steps)
    assert PegaProxManager.exit_maintenance_mode(held_env.mgr, 'node2') is False
    assert M.rejoin_job_of(held_env.mgr, 'node2')
    _settle()
    assert 'node2' not in held_env.mgr.nodes_in_maintenance
    assert 'node2' not in held_env.mgr._maint_exit_held
    assert M._rolling_look(held_env.mgr, 'node1', 'maintenance', (), False).get('code') != 'ocfs2_rejoin_failed'


def test_a_held_exit_whose_rejoin_failed_goes_when_pve_ends_the_maintenance(held_env, monkeypatch):
    def fails(*a, **kw):
        raise nodejobs.StepFailed('release', 'node2 cannot be reached')
    monkeypatch.setattr(M, 'rejoin_steps', fails)
    assert PegaProxManager.exit_maintenance_mode(held_env.mgr, 'node2') is False
    _settle()
    _pve_ends_the_maintenance(held_env.mgr)
    assert 'node2' not in held_env.mgr.nodes_in_maintenance
    # the rolling update of another member does not wait for the entry the poll left behind
    assert M._rolling_look(held_env.mgr, 'node1', 'maintenance', (), False).get('code') != 'ocfs2_rejoin_failed'
    # and the exit an admin tries finds no maintenance and takes the entry along
    assert PegaProxManager.exit_maintenance_mode(held_env.mgr, 'node2') is False
    assert 'node2' not in held_env.mgr._maint_exit_held


def test_a_rejoin_job_ends_only_the_maintenance_whose_exit_started_it(held_env, monkeypatch):
    """MK Dec 2026 - an async exit started the rejoin job for one maintenance. That one ended
    and a new maintenance of the node began while the job ran: its exit at the end took the
    new one out, native HA maintenance and record with it. It is left now, and the job says
    the node is still in maintenance."""
    real = M.rejoin_steps
    later = MaintenanceTask('node2')
    later.status = 'completed'

    def steps(*a, **kw):
        real(*a, **kw)
        with held_env.mgr.maintenance_lock:
            held_env.mgr.nodes_in_maintenance['node2'] = later
    monkeypatch.setattr(M, 'rejoin_steps', steps)
    assert PegaProxManager.exit_maintenance_mode(held_env.mgr, 'node2') is False
    job = M.rejoin_job_of(held_env.mgr, 'node2')
    assert job
    _settle()
    assert held_env.mgr.nodes_in_maintenance.get('node2') is later, 'the new maintenance was ended'
    row = ocfs2_state.get_job(job, CID)
    assert row['state'] == 'partial' and 'still in maintenance' in row['error']


def test_a_rejoin_job_with_its_exit_ends_the_maintenance_it_started_in(held_env, monkeypatch):
    first = held_env.mgr.nodes_in_maintenance['node2']
    assert PegaProxManager.exit_maintenance_mode(held_env.mgr, 'node2') is False
    _settle()
    assert 'node2' not in held_env.mgr.nodes_in_maintenance
    assert held_env.mgr.exit_maintenance_mode.call_args.kwargs.get('task') is first
