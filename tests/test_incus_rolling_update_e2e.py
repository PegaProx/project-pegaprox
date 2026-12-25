"""A rolling update of the Incus lab, started through its route and run by the loop of
api/settings.py, with the SSH side of core/incus_ssh.py for real: each member's packages
refreshed and read over SSH, upgraded, rebooted, the reboot proven by a new boot_id, the next
member only after the one before is back and restored. incus-3 has no internet: its list is
unread, not up to date, its update fails at apt-get update and the run pauses there.

The maintenance of a member is a stand-in that evacuates and restores it in the protocol fake
(what core/incus_maintenance.py does through the member state API): this test is about the
update and the reboot, tests/test_incus_evacuate_restore.py about the evacuation.

MK Dec 2026 - Incus support, phase 3a (#542)
"""
import threading
import time

import pytest

from _incus_ssh_lab import CID, ran, ssh_lab
from pegaprox.core import incus_routes, rolling_runs
from pegaprox.core.config import save_config
from pegaprox.models.tasks import MaintenanceTask
from test_ha_api import _admin

PKGS = [('openssl', '3.5.1-1', '3.5.4-1~deb13u1'), ('linux-image-amd64', '6.12.41-1', '6.12.57-1')]
ROUTES = {'settings.start_rolling_update', 'settings.get_cluster_update_status', 'settings.cancel_rolling_update',
          'settings.resume_rolling_update', 'settings.clear_rolling_update_status'}


class _FastTime:
    """The run's clock a hundred times faster: its polls of the update task count 10 s each, and
    the update of a member here takes a second or two."""
    def __getattr__(self, name):
        return getattr(time, name)

    @staticmethod
    def sleep(s):
        time.sleep(min(s, 30) / 100)


class _Maintenance:
    """enter and exit as the rolling update calls them on an Incus manager (PHASE3.md section
    2), in the fake's member state; each call noted."""

    def __init__(self, fake, mgr):
        self.fake, self.mgr, self.calls = fake, mgr, []
        self.lock = threading.Lock()

    def enter(self, node_name, skip_evacuation=False, allow_local_disks=False, *, who='system', mode=None):
        self.calls.append(('enter', node_name, who))
        failures = [] if skip_evacuation else self.fake.evacuate_member(node_name)
        t = MaintenanceTask(node_name)
        t.status = 'completed_with_errors' if failures else 'completed'
        with self.mgr.maintenance_lock:
            self.mgr.nodes_in_maintenance[node_name] = t
        self.mgr.refresh_now('members')
        return t

    def exit(self, node_name, who='system', *, restore_mode=None, wait=False):
        self.calls.append(('exit', node_name, who, wait, self.fake.members[node_name]['status']))
        self.fake.restore_member(node_name, restore_mode)
        with self.mgr.maintenance_lock:
            self.mgr.nodes_in_maintenance.pop(node_name, None)
        self.mgr.refresh_now('members')
        return True


@pytest.fixture
def env(api, seed, db, tmp_path, monkeypatch):
    import pegaprox.api.settings as settings_mod
    from pegaprox.background import alerts
    rolling_runs.reset_for_tests()
    settings_mod._update_check_cache.clear()
    monkeypatch.setattr(settings_mod, 'time', _FastTime())
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | ROUTES)
    notes = []
    monkeypatch.setattr(alerts, 'note_update_reboot', lambda cid, node, waited: notes.append((cid, node, waited)))
    with ssh_lab(db, tmp_path, monkeypatch) as (fake, ssh, mgr):
        maint = _Maintenance(fake, mgr)
        monkeypatch.setattr(mgr, 'enter_maintenance_mode', maint.enter, raising=False)
        monkeypatch.setattr(mgr, 'exit_maintenance_mode', maint.exit, raising=False)
        monkeypatch.setattr(mgr, 'refresh_maintenance_status', lambda: None, raising=False)
        api.set_manager(CID, mgr)
        save_config()
        admin = _admin(api, seed)
        try:
            yield admin, fake, ssh, mgr, maint, notes
        finally:
            if (rolling_runs.current(mgr) or {}).get('status') in ('running', 'paused'):
                admin.delete(f'/api/clusters/{CID}/updates/rolling')
            _until(lambda: not rolling_runs._live)
            rolling_runs.reset_for_tests()
            settings_mod._update_check_cache.clear()


def _until(pred, seconds=60):
    deadline = time.time() + seconds
    while time.time() < deadline and not pred():
        time.sleep(0.02)
    return pred()


def _state(mgr):
    return rolling_runs.current(mgr) or {}


def test_each_member_is_upgraded_rebooted_proven_back_and_the_one_without_its_mirror_stops_the_run(env):
    admin, fake, ssh, mgr, maint, notes = env
    for name in ('incus-1', 'incus-2'):
        ssh.set_updates(name, PKGS)
    boots = {n: m.boot_id for n, m in ssh.members.items()}
    r = admin.post(f'/api/clusters/{CID}/updates/rolling',
                   json={'include_reboot': True, 'skip_up_to_date': True, 'reboot_timeout': 60})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _until(lambda: _state(mgr).get('status') in ('paused', 'completed', 'failed')), _state(mgr).get('logs')
    state = _state(mgr)
    logs = '\n'.join(state.get('logs') or [])
    assert state['status'] == 'paused' and state.get('paused_reason') == 'node_failure', (state.get('status'), logs)
    assert state['completed_nodes'] == ['incus-1', 'incus-2'], logs
    # no Ceph step on Incus, and the log of the run says none (seen on Incus 7.0.2)
    assert 'Ceph' not in logs, logs

    # each one rebooted for real: a new boot id, one more boot, the new kernel
    for name in ('incus-1', 'incus-2'):
        m = ssh.members[name]
        assert m.boot_id != boots[name] and m.boots == 2 and m.kernel.startswith('6.12.57'), name
        assert len(ran(ssh, name, 'systemctl', 'reboot')) == 1
        assert f'{name} rebooted during the update and is back online' in logs
    # the next member only once the one before is back and restored; the restore waited for
    order = [c[:2] for c in maint.calls]
    assert order[:4] == [('enter', 'incus-1'), ('exit', 'incus-1'), ('enter', 'incus-2'), ('exit', 'incus-2')], order
    assert all(c[3] is True and c[2] == 'root' for c in maint.calls if c[0] == 'exit'), maint.calls
    # it came back Evacuated, as Incus keeps it through a reboot, and was restored from there
    assert [c[4] for c in maint.calls if c[0] == 'exit'][:2] == ['Evacuated', 'Evacuated'], maint.calls
    assert fake.members['incus-1']['status'] == fake.members['incus-2']['status'] == 'Online'

    # incus-3: its list was not read, it is no member that is up to date; the update stopped at
    # apt-get update and nothing rebooted it
    assert 'The updates of incus-3 could not be read' in logs, logs
    assert 'Failed to fetch' in logs and ssh.members['incus-3'].boots == 1
    assert ran(ssh, 'incus-3', 'systemctl', 'reboot') == []
    # the node watcher heard of each reboot with the run's timeout (#1219)
    assert notes == [(CID, 'incus-1', 60), (CID, 'incus-2', 60)], notes
    # never incus itself
    assert ssh.incus_stops == []
    # the run took incus-3 out of maintenance after its update failed: a restore, alp1 is back
    assert fake.instance('alp1')['location'] == 'incus-3'
