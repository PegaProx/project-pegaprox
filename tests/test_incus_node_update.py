"""The update of an Incus member over SSH (core/incus_ssh.py): apt-get update, the upgrade,
the reboot, and the proof that the member rebooted and is back. Against the lab's SSH side
(tests/_incus_ssh_fake.py) linked to the protocol fake: a reboot there takes the member
Offline in Incus, and it comes back with a new boot_id and uptime 0.

The proof of a reboot is a boot_id other than the one before and Incus serving the member
again. An uptime alone passes a member that never rebooted (one that booted a moment before
the command went out, or whose reboot was a no-op), which is the case pinned here. The node
watcher hears of the reboot and pages no DOWN (#1219). A member without apt-get is refused,
one without its mirror is unread and not up to date, and incus is never stopped.

MK Dec 2026 - Incus support, phase 3a (#542)
"""
import time

import pytest

import pegaprox.globals as ppglobals
from _incus_env import wait_for
from _incus_ssh_lab import CID, ran, ssh_lab, wait_task
from pegaprox.core import incus_ssh
from pegaprox.core.manager import UnreadList
from pegaprox.models.tasks import MaintenanceTask

PKGS = [('openssl', '3.5.1-1', '3.5.4-1~deb13u1'), ('linux-image-amd64', '6.12.41-1', '6.12.57-1')]


@pytest.fixture
def lab(db, tmp_path, monkeypatch):
    with ssh_lab(db, tmp_path, monkeypatch) as got:
        yield got


@pytest.fixture
def watcher(monkeypatch):
    """What the node watcher was told (note_update_reboot), and when."""
    from pegaprox.background import alerts
    notes = []
    real = alerts.note_update_reboot

    def note(cluster_id, node, waited):
        notes.append((cluster_id, node, waited))
        return real(cluster_id, node, waited)
    monkeypatch.setattr(alerts, 'note_update_reboot', note)
    for name in ('_node_last_status', '_node_offline_streak', '_node_reboot_hold', '_node_reboot_away'):
        monkeypatch.setattr(alerts, name, {})
    return notes


def _in_maintenance(mgr, node, status='completed'):
    t = MaintenanceTask(node)
    t.status = status
    mgr.nodes_in_maintenance[node] = t
    return t


def test_an_update_upgrades_reboots_and_proves_the_reboot_by_a_new_boot_id(lab, watcher):
    fake, ssh, mgr = lab
    ssh.set_updates('incus-2', PKGS)
    _in_maintenance(mgr, 'incus-2')
    boot0 = ssh.members['incus-2'].boot_id
    task = mgr.start_node_update('incus-2', reboot=True)
    assert task is not None and mgr.start_node_update('incus-2') is task, 'a second start is the running task'
    wait_task(task)
    assert task.status == 'completed', (task.error, [o['text'] for o in task.output_lines])
    assert task.reboot_issued and task.back_online and task.packages_upgraded == 2
    m = ssh.members['incus-2']
    assert m.boot_id != boot0 and m.boots == 2 and m.kernel.startswith('6.12.57')
    # apt-get update, the upgrade with -y, then the reboot, each as root through sudo -n
    runs = ssh.runs_on('incus-2')
    first = {what: next(i for i, r in enumerate(runs) if r.ran(*what))
             for what in (('apt-get', '-q', '-o', 'APT::Update::Error-Mode=any', 'update'), ('systemctl', 'reboot'))}
    upgrade = next(i for i, r in enumerate(runs) if r.ran('apt-get') and 'dist-upgrade' in r.command
                   and ' -s ' not in r.command)
    assert first[('apt-get', '-q', '-o', 'APT::Update::Error-Mode=any', 'update')] < upgrade \
        < first[('systemctl', 'reboot')]
    assert ' -y ' in runs[upgrade].command and runs[upgrade].sudo_n
    assert all(r.sudo_n for r in runs if r.sudo) and all(step[1] for r in runs if r.sudo for step in r.steps
                                                         if step[0][0] in ('apt-get', 'systemctl'))
    # never incus itself: stopping it takes the guests of the member down
    assert ssh.incus_stops == [] and not [r for r in runs if r.ran('systemctl', 'stop')]
    # the watcher heard of the reboot with the time this update waits for it
    assert watcher == [(CID, 'incus-2', incus_ssh.REBOOT_WAIT)]
    # the member stays in maintenance: its exit is a restore with its own choice
    assert 'incus-2' in mgr.nodes_in_maintenance
    assert mgr.get_node_apt_updates('incus-2') == []
    st = mgr.get_update_status('incus-2')
    assert st['status'] == 'completed' and st['phase'] == 'done'
    assert mgr.clear_update_status('incus-2') is True and mgr.get_update_status('incus-2') is None


def test_no_command_goes_out_after_the_cluster_was_paused_during_an_update(lab, monkeypatch):
    """The pause stops the manager while apt-get update runs on the member: that one is let end,
    neither the upgrade nor the reboot goes out after it."""
    fake, ssh, mgr = lab
    ssh.set_updates('incus-2', PKGS)
    real = mgr._ssh_stream

    def stream(client, cmd, task, total, idle, seen=None):
        got = real(client, cmd, task, total, idle, seen=seen)
        if 'dist-upgrade' not in cmd:
            mgr.stop_event.set()            # what the pause does to the manager meanwhile
        return got
    monkeypatch.setattr(mgr, '_ssh_stream', stream)
    task = wait_task(mgr.start_node_update('incus-2', reboot=True, force=True))
    assert task.status == 'failed' and 'was not sent' in task.error, task.error
    runs = ssh.runs_on('incus-2')
    assert not [r for r in runs if 'dist-upgrade' in r.command and ' -s ' not in r.command]
    assert not [r for r in runs if r.ran('systemctl', 'reboot')]


@pytest.mark.parametrize('during', ['command -v apt-get', 'test -f /run/reboot-required'])
def test_no_command_goes_out_after_a_pause_during_the_step_before_it(lab, monkeypatch, during):
    """The pause comes while the look for apt-get, or the look whether a reboot is due, runs: the
    command after it (apt-get update, the reboot) does not go out."""
    fake, ssh, mgr = lab
    ssh.set_updates('incus-2', PKGS)
    real = mgr._ssh_run

    def run(client, cmd, timeout):
        got = real(client, cmd, timeout)
        if cmd.startswith(during):
            mgr.stop_event.set()
        return got
    monkeypatch.setattr(mgr, '_ssh_run', run)
    task = wait_task(mgr.start_node_update('incus-2', reboot=True, force=True))
    assert task.status == 'failed' and 'was not sent' in task.error, task.error
    runs = ssh.runs_on('incus-2')
    assert not [r for r in runs if r.ran('systemctl', 'reboot')]
    if during == 'command -v apt-get':
        assert not [r for r in runs if r.ran('apt-get', '-q', '-o', 'APT::Update::Error-Mode=any', 'update')]
    # MK Dec 2026 - and nothing at all after it: not the look at the boot id either
    assert runs and during in runs[-1].command, [r.command for r in runs[-3:]]


def test_no_command_goes_out_after_a_pause_during_the_login_for_the_reboot(lab, monkeypatch):
    """The upgrade restarted sshd (its login is gone): the reboot gets a login of its own, and the
    pause comes while it logs in. Neither the look whether a reboot is due nor the reboot goes out."""
    fake, ssh, mgr = lab
    ssh.set_updates('incus-2', PKGS)
    real_open, real_stream, opened = mgr._ssh_open, mgr._ssh_stream, []

    def stream(client, cmd, task, total, idle, seen=None):
        got = real_stream(client, cmd, task, total, idle, seen=seen)
        if 'dist-upgrade' in cmd and ' -s ' not in cmd:
            client.get_transport().close()          # what a restart of sshd does to the login
        return got

    def ssh_open(node, **kw):
        got = real_open(node, **kw)
        opened.append(node)
        if len(opened) == 2:
            mgr.stop_event.set()                    # the pause, while the second login is made
        return got
    monkeypatch.setattr(mgr, '_ssh_stream', stream)
    monkeypatch.setattr(mgr, '_ssh_open', ssh_open)
    task = wait_task(mgr.start_node_update('incus-2', reboot=True, force=True))
    assert task.status == 'failed' and 'was not sent' in task.error, task.error
    runs = ssh.runs_on('incus-2')
    assert len(opened) == 2, opened
    assert not [r for r in runs if 'reboot-required' in r.command or r.ran('systemctl', 'reboot')]
    assert 'dist-upgrade' in runs[-1].command, [r.command for r in runs[-3:]]


def _evacuated(fake, mgr, node='incus-2'):
    task = mgr.enter_maintenance_mode(node, who='root')
    assert wait_for(lambda: task.status in ('completed', 'completed_with_errors'), timeout=15), task.to_dict()
    return task


def _restores(fake, node='incus-2'):
    return [c for c in fake.calls if c.method == 'POST' and c.path == f'/1.0/cluster/members/{node}/state'
            and (c.json or {}).get('action') == 'restore']


def test_a_manual_exit_is_refused_while_the_member_is_updated(lab):
    """While its update runs the member stays in maintenance: a manual exit restores nothing and
    says why; once the update ended it goes through. MK Dec 2026"""
    fake, ssh, mgr = lab
    ssh.set_updates('incus-2', PKGS)
    ssh.members['incus-2'].upgrade_takes = 1.5
    maint = _evacuated(fake, mgr)
    task = mgr.start_node_update('incus-2', reboot=False)
    assert wait_for(lambda: task.phase == 'apt_dist_upgrade'), task.to_dict()
    fake.clear_calls()
    assert mgr.exit_maintenance_mode('incus-2', who='root') is False
    assert 'being updated' in (maint.error or '') and not _restores(fake), maint.error
    assert getattr(task, '_halt', None) is None
    assert wait_task(task).status == 'completed', task.error
    assert mgr.exit_maintenance_mode('incus-2', who='root', wait=True) is True
    assert len(_restores(fake)) == 1


def test_a_rolling_exit_lets_the_upgrade_end_and_restores_once_the_update_ended(lab, monkeypatch):
    """A rolling run gave up on the update of incus-2 (its timeout, a cancel) and takes the member
    out: the upgrade that runs is let end, neither the look for a reboot nor the reboot goes out
    after it, and Incus restores the member only once the update ended. MK Dec 2026"""
    fake, ssh, mgr = lab
    ssh.set_updates('incus-2', PKGS)
    ssh.members['incus-2'].upgrade_takes = 1.5
    _evacuated(fake, mgr)
    task = mgr.start_node_update('incus-2', reboot=True)
    assert wait_for(lambda: task.phase == 'apt_dist_upgrade'), task.to_dict()
    seen, real = [], mgr._mnt_restore

    def restore(client, t, who, mode, wait):
        seen.append(task.status)
        return real(client, t, who, mode, wait)
    monkeypatch.setattr(mgr, '_mnt_restore', restore)
    assert mgr.exit_maintenance_mode('incus-2', who='root', wait=True) is True
    assert seen == ['failed'] and 'the maintenance of incus-2 ends' in task.error, (seen, task.error)
    runs = ssh.runs_on('incus-2')
    assert [r for r in runs if 'dist-upgrade' in r.command and ' -s ' not in r.command and r.rc == 0]
    assert not [r for r in runs if 'reboot-required' in r.command or r.ran('systemctl', 'reboot')]
    assert 'incus-2' not in mgr.nodes_in_maintenance


def test_an_exit_in_a_request_does_not_wait_for_the_update(lab):
    """The cancel of a run no worker follows winds it down in its request: the update is told to
    send nothing more, and the exit is refused instead of holding the request. MK Dec 2026"""
    import flask
    fake, ssh, mgr = lab
    ssh.set_updates('incus-2', PKGS)
    ssh.members['incus-2'].upgrade_takes = 1.5
    maint = _evacuated(fake, mgr)
    task = mgr.start_node_update('incus-2', reboot=True)
    assert wait_for(lambda: task.phase == 'apt_dist_upgrade'), task.to_dict()
    fake.clear_calls()
    with flask.Flask('incus-exit').test_request_context():
        assert mgr.exit_maintenance_mode('incus-2', who='root', wait=True) is False
    assert getattr(task, '_halt', None) and 'being updated' in maint.error and not _restores(fake)
    assert wait_task(task).status == 'failed' and 'the maintenance of incus-2 ends' in task.error, task.error
    assert not [r for r in ssh.runs_on('incus-2') if r.ran('systemctl', 'reboot')]


def test_a_failed_upgrade_counts_no_package_as_upgraded(lab, monkeypatch):
    """apt prints how many it will upgrade before it downloads them: an upgrade that fails then
    upgraded none."""
    fake, ssh, mgr = lab
    ssh.set_updates('incus-2', PKGS)
    real = mgr._ssh_stream

    def stream(client, cmd, task, total, idle, seen=None):
        if 'dist-upgrade' in cmd:
            ssh.members['incus-2'].internet = False         # the download of the archives fails
        return real(client, cmd, task, total, idle, seen=seen)
    monkeypatch.setattr(mgr, '_ssh_stream', stream)
    task = wait_task(mgr.start_node_update('incus-2', reboot=False, force=True))
    assert task.status == 'failed' and task.packages_upgraded == 0, (task.error, task.packages_upgraded)


def test_a_stderr_quiet_while_the_output_goes_on_is_read_to_its_end(lab, monkeypatch):
    """stderr says nothing for longer than the idle time while the upgrade prints on, then much at
    once: its reader times out on the way and reads on, and the upgrade ends as apt says."""
    fake, ssh, mgr = lab
    monkeypatch.setattr(incus_ssh, 'UPGRADE_IDLE', 1.5)
    ssh.set_updates('incus-2', PKGS)
    ssh.members['incus-2'].stderr_late = (3.0, 3 << 20)
    task = wait_task(mgr.start_node_update('incus-2', reboot=False, force=True))
    assert task.status == 'completed' and task.packages_upgraded == 2, (task.error, task.packages_upgraded)


def test_the_package_count_outlasts_the_tail_of_a_long_upgrade(lab, monkeypatch):
    """The output is kept as its tail: on a long upgrade the summary line of apt is gone from it by
    the end, so it is counted as the line comes."""
    fake, ssh, mgr = lab
    monkeypatch.setattr(incus_ssh, 'STREAM_KEEP', 3)
    ssh.set_updates('incus-2', PKGS)
    task = wait_task(mgr.start_node_update('incus-2', reboot=False, force=True))
    assert task.status == 'completed' and task.packages_upgraded == 2, (task.error, task.packages_upgraded)


def test_much_on_stderr_does_not_hold_the_output_of_the_upgrade(lab, monkeypatch):
    """The window of a channel is per stream (2 MiB in paramiko): stderr that nobody reads fills it,
    and the member stops sending stdout too. It is read beside stdout, the upgrade ends as apt says."""
    fake, ssh, mgr = lab
    monkeypatch.setattr(incus_ssh, 'UPGRADE_IDLE', 5)
    ssh.set_updates('incus-2', PKGS)
    ssh.members['incus-2'].stderr_noise = 3 << 20
    task = wait_task(mgr.start_node_update('incus-2', reboot=False, force=True))
    assert task.status == 'completed' and task.packages_upgraded == 2, (task.error, task.packages_upgraded)


def test_an_uptime_only_proof_passes_a_member_that_never_rebooted(lab, monkeypatch):
    """incus-2 booted a moment ago and its reboot is a no-op: the command answers 0 and nothing
    goes down. Its uptime is below the time since the reboot was sent, which is what an
    uptime check takes for a reboot. Its boot_id is the one of before: no reboot, the update
    fails when its wait is over and the look says not booted."""
    fake, ssh, mgr = lab
    monkeypatch.setattr(incus_ssh, 'REBOOT_WAIT', 1.5)
    m = ssh.members['incus-2']
    m.reboot_mode, m.uptime0, m.boot_at = 'noop', 0.5, ssh.clock()
    boot0 = m.boot_id
    sent = time.time()
    task = wait_task(mgr.start_node_update('incus-2', reboot=True, force=True))
    assert task.status == 'failed' and task.phase == 'wait_timeout', (task.status, task.phase, task.error)
    assert task.reboot_issued and not task.back_online and 'boot id did not change' in task.error
    look = mgr.node_reboot_look('incus-2')
    assert look['status'] == 'online' and look['booted'] is False, look
    # what an uptime-only proof would have said
    assert 0 < look['uptime'] < time.time() - sent + 1
    assert m.boot_id == boot0 and m.boots == 1


def test_a_session_that_drops_under_the_reboot_is_proven_by_the_boot_id(lab):
    fake, ssh, mgr = lab
    ssh.members['incus-1'].reboot_mode = 'drop'
    boot0 = ssh.members['incus-1'].boot_id
    task = wait_task(mgr.start_node_update('incus-1', reboot=True, force=True))
    assert task.status == 'completed' and task.back_online, task.error
    assert ssh.members['incus-1'].boot_id != boot0


def test_a_member_back_on_ssh_is_back_only_once_incus_serves_it(lab):
    fake, ssh, mgr = lab
    hold = fake.fail('/1.0/cluster/members/incus-2/state', status=500, message='Failed to connect', times=None,
                     exact=True)
    boot0 = ssh.members['incus-2'].boot_id
    task = mgr.start_node_update('incus-2', reboot=True, force=True)
    assert wait_for(lambda: ssh.members['incus-2'].boot_id != boot0 and not ssh.members['incus-2'].down)
    time.sleep(0.5)
    assert task.status == 'waiting_online' and not task.back_online
    assert mgr.node_reboot_look('incus-2') is None
    fake.faults.remove(hold)
    wait_task(task)
    assert task.status == 'completed' and task.back_online, task.error
    assert mgr.node_reboot_look('incus-2')['booted'] is True


def test_no_reboot_when_none_is_asked_for(lab):
    fake, ssh, mgr = lab
    ssh.set_updates('incus-1', PKGS[:1])
    task = wait_task(mgr.start_node_update('incus-1', reboot=False, force=True))
    assert task.status == 'completed' and not task.reboot_issued and task.packages_upgraded == 1
    assert ran(ssh, 'incus-1', 'systemctl', 'reboot') == [] and ssh.members['incus-1'].boots == 1


def test_an_update_needs_maintenance_unless_it_is_forced(lab):
    fake, ssh, mgr = lab
    assert mgr.start_node_update('incus-1') is None
    _in_maintenance(mgr, 'incus-1', status='evacuating')
    assert mgr.start_node_update('incus-1') is None
    assert ssh.dials() == [] and mgr.get_update_status('incus-1') is None
    mgr.nodes_in_maintenance['incus-1'].status = 'completed_with_errors'
    task = wait_task(mgr.start_node_update('incus-1', reboot=False))
    assert task.status == 'completed', task.error


def test_a_member_without_apt_is_refused_and_the_others_are_not(lab):
    fake, ssh, mgr = lab
    ssh.members['incus-2'].apt = False
    task = wait_task(mgr.start_node_update('incus-2', reboot=True, force=True))
    assert task.status == 'failed' and 'has no apt-get' in task.error, task.error
    assert ran(ssh, 'incus-2', 'apt-get') == [] and ran(ssh, 'incus-2', 'systemctl', 'reboot') == []
    got = mgr.get_node_apt_updates('incus-2')
    assert isinstance(got, UnreadList) and got.status == 409 and 'has no apt-get' in got.text
    refused = mgr.refresh_node_apt('incus-2')
    assert refused['code'] == 'INCUS_NOT_APT' and refused['http_status'] == 409
    assert mgr.refresh_node_apt('incus-1') == {'success': True, 'task': None}


def test_a_member_without_its_mirror_is_unread_not_up_to_date(lab):
    """incus-3 has no internet: apt-get update fails there. Its cached list says nothing is
    waiting, which is no member that is up to date."""
    fake, ssh, mgr = lab
    got = mgr.refresh_node_apt('incus-3')
    assert got['success'] is False and got['code'] == 'INCUS_APT_FAILED' and got['http_status'] == 502, got
    assert 'Failed to fetch' in got['error']
    listed = mgr.get_node_apt_updates('incus-3')
    assert isinstance(listed, UnreadList) and 'could not be refreshed' in listed.text, listed
    task = wait_task(mgr.start_node_update('incus-3', reboot=True, force=True))
    assert task.status == 'failed' and task.phase == 'apt_update' and 'Failed to fetch' in task.error
    assert ran(ssh, 'incus-3', 'systemctl', 'reboot') == []
    # once its mirror answers, the list is read again
    ssh.members['incus-3'].internet = True
    ssh.set_updates('incus-3', PKGS[:1])
    assert mgr.refresh_node_apt('incus-3')['success'] is True
    assert [r['Package'] for r in mgr.get_node_apt_updates('incus-3')] == ['openssl']


def test_the_update_list_is_the_upgrade_plan_in_the_rows_of_proxmox_ve(lab):
    fake, ssh, mgr = lab
    ssh.set_updates('incus-1', PKGS, refreshed=True)
    rows = mgr.get_node_apt_updates('incus-1')
    assert rows == [
        {'Package': 'openssl', 'OldVersion': '3.5.1-1', 'Version': '3.5.4-1~deb13u1', 'Origin': 'Debian',
         'Section': 'trixie-security', 'Arch': 'amd64'},
        {'Package': 'linux-image-amd64', 'OldVersion': '6.12.41-1', 'Version': '6.12.57-1', 'Origin': 'Debian',
         'Section': 'trixie-security', 'Arch': 'amd64'}]
    # the plan is read as the login, no sudo and no lock: nothing on the member changes
    (plan,) = [r for r in ssh.runs_on('incus-1') if r.ran('apt-get') and ' -s ' in r.command]
    assert not plan.sudo and ssh.members['incus-1'].upgradable


def test_the_plan_lines_of_apt_as_debian_13_prints_them():
    text = ('NOTE: This is only a simulation!\n'
            'Inst libssl3t64 [3.5.1-1] (3.5.4-1~deb13u1 Debian-Security:13/stable-security [amd64])\n'
            'Inst openssh-server [1:10.0p1-7] (1:10.0p1-7+deb13u1 Debian:13.2/stable, '
            'Debian-Security:13/stable-security [amd64]) []\n'
            'Inst linux-image-6.12.57+deb13-amd64 (6.12.57-1 Debian-Security:13/stable-security [amd64])\n'
            'Inst tzdata [2025b-4] (2025c-0+deb13u1 Debian:13.2/stable-updates [all])\n'
            'Conf libssl3t64 (3.5.4-1~deb13u1 Debian-Security:13/stable-security [amd64])\n'
            'Remv old-thing [1.0]\n')
    rows = incus_ssh.plan_rows(text)
    assert [(r['Package'], r['OldVersion'], r['Version'], r['Origin'], r['Section'], r['Arch']) for r in rows] == [
        ('libssl3t64', '3.5.1-1', '3.5.4-1~deb13u1', 'Debian-Security', 'stable-security', 'amd64'),
        ('openssh-server', '1:10.0p1-7', '1:10.0p1-7+deb13u1', 'Debian-Security', 'stable-security', 'amd64'),
        ('linux-image-6.12.57+deb13-amd64', '', '6.12.57-1', 'Debian-Security', 'stable-security', 'amd64'),
        ('tzdata', '2025b-4', '2025c-0+deb13u1', 'Debian', 'stable-updates', 'all')]


@pytest.mark.parametrize('knob,said', [
    ('sudo', 'may not run apt-get with sudo -n'),
    ('lock', 'Could not get lock'),
])
def test_a_sudo_that_wants_a_password_and_the_dpkg_lock_fail_the_update_with_their_reason(lab, knob, said):
    fake, ssh, mgr = lab
    m = ssh.members['incus-1']
    if knob == 'sudo':
        m.sudo = 'password'
    else:
        m.apt_busy = True
    began = time.monotonic()
    task = wait_task(mgr.start_node_update('incus-1', reboot=True, force=True))
    assert time.monotonic() - began < 10
    assert task.status == 'failed' and said in task.error, task.error
    assert ran(ssh, 'incus-1', 'systemctl', 'reboot') == [] and m.boots == 1


def test_a_finished_update_leaves_the_node_rows_after_its_grace(lab, monkeypatch):
    fake, ssh, mgr = lab
    monkeypatch.setattr(incus_ssh, 'CLEAR_AFTER', {'completed': 0.3, 'failed': 0.3})
    task = mgr.start_node_update('incus-1', reboot=False, force=True)
    assert mgr.clear_update_status('incus-1') is False, 'a running update is not cleared'
    wait_task(task)
    assert mgr.get_update_status('incus-1')['status'] == 'completed'
    assert wait_for(lambda: mgr.get_update_status('incus-1') is None, timeout=5)


def test_the_node_watcher_says_rebooting_for_an_update_and_pages_no_down(lab, watcher, monkeypatch):
    """#1219: PegaProx sent the reboot, so the member that goes away is said to reboot for an
    update (a warning), not to be DOWN (critical); back, it is said so."""
    fake, ssh, mgr = lab
    from pegaprox.background import alerts
    events = []
    monkeypatch.setattr(alerts, '_emit_node_status_event',
                        lambda cid, node, status, message, severity, recipients: events.append(
                            (cid, node, status, severity)))
    monkeypatch.setattr(alerts, 'load_server_settings',
                        lambda: {'alert_node_status': True, 'alert_node_status_flap_threshold': 2})
    monkeypatch.setitem(ppglobals.cluster_managers, CID, mgr)
    alerts.check_node_status_transitions()
    assert events == []
    ssh.down_for = 3.0
    task = mgr.start_node_update('incus-2', reboot=True, force=True)
    assert wait_for(lambda: fake.members['incus-2']['status'] == 'Offline', timeout=15), task.status
    for _ in range(2):
        assert mgr.refresh_now('members')
        assert mgr.get_node_status()['incus-2']['status'] == 'offline'
        alerts.check_node_status_transitions()
    assert [(e[1], e[2], e[3]) for e in events] == [('incus-2', 'rebooting', 'warning')], events
    wait_task(task)
    assert task.status == 'completed', task.error
    assert mgr.refresh_now('members')
    alerts.check_node_status_transitions()
    assert [(e[1], e[2]) for e in events] == [('incus-2', 'rebooting'), ('incus-2', 'online')], events


def test_a_login_that_dropped_after_the_upgrade_is_opened_again_for_the_reboot(lab, monkeypatch):
    fake, ssh, mgr = lab
    real = mgr._ssh_stream
    cut = []

    def stream(client, cmd, task, total, idle, seen=None):
        got = real(client, cmd, task, total, idle, seen=seen)
        if 'dist-upgrade' in cmd:
            # the connection goes once the upgrade is through (a network blip, sshd restarted)
            ssh._cut(ssh.members['incus-1'])
            assert wait_for(lambda: not client.get_transport().is_active())
            cut.append(len(ssh.dials('incus-1')))
        return got
    monkeypatch.setattr(mgr, '_ssh_stream', stream)
    boot0 = ssh.members['incus-1'].boot_id
    task = wait_task(mgr.start_node_update('incus-1', reboot=True, force=True))
    assert task.status == 'completed' and task.back_online, task.error
    assert ssh.members['incus-1'].boot_id != boot0
    # the reboot went out on a login of its own
    (reboot,) = ran(ssh, 'incus-1', 'systemctl', 'reboot')
    assert cut and len(ssh.dials('incus-1')) > cut[0]
    assert ssh.dials('incus-1')[cut[0]]['authenticated']


def test_the_update_task_names_neither_the_login_nor_the_address(lab):
    """Its rows reach a caller confined to a guest of the member (/node-progress, the node
    status): who logged in where goes to the log only, for a login that goes through and for
    one the member refuses."""
    from _incus_ssh_fake import make_ssh_key
    from pegaprox.utils.ssh import node_login
    fake, ssh, mgr = lab
    login = node_login(mgr.config)

    def said(task):
        return '\n'.join([o['text'] for o in task.output_lines] + [str(task.error or '')])
    task = wait_task(mgr.start_node_update('incus-1', reboot=False, force=True))
    assert task.status == 'completed', task.error
    text = said(task)
    assert 'SSH connection established' in text
    assert mgr.member_node_ip('incus-1') not in text and f'{login}@' not in text, text
    mgr.config.ssh_key = make_ssh_key('not-authorized').private
    task = wait_task(mgr.start_node_update('incus-2', reboot=False, force=True))
    assert task.status == 'failed' and 'incus-2 refused the login with the stored SSH key' in task.error, task.error
    text = said(task)
    assert mgr.member_node_ip('incus-2') not in text and f'as {login}' not in text, text
    # the routes of the admin say it all (the apt refresh, unconfined only)
    got = mgr.refresh_node_apt('incus-2')
    assert got['code'] == 'INCUS_SSH_LOGIN_REFUSED' and f'as {login}' in got['error'], got


def test_the_node_status_carries_the_update_task_as_on_proxmox_ve(lab):
    """The node card draws its update banner, phase, log and failure box from update_task
    (web/src/tables.js): None there would show no progress and no error for a member."""
    fake, ssh, mgr = lab
    task = wait_task(mgr.start_node_update('incus-1', reboot=False, force=True))
    assert task.status == 'completed', task.error
    assert mgr.refresh_cache(force=True)
    row = mgr.get_node_status()['incus-1']
    assert row['is_updating'] is True and isinstance(row['update_task'], dict), row
    assert (row['update_task']['node'], row['update_task']['status']) == ('incus-1', 'completed'), row['update_task']
    assert mgr.clear_update_status('incus-1') and mgr.refresh_cache(force=True)
    row = mgr.get_node_status()['incus-1']
    assert (row['is_updating'], row['update_task']) == (False, None)
