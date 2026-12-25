"""One command on an Incus member over SSH (core/incus_ssh.py _ssh_open, _ssh_exec): to the
address Incus names for the member and its own port, with the stored key, under PegaProx's
host key policy, sudo -n where the login is not root. Against the SSH fake
(tests/_incus_ssh_fake.py), real paramiko on both ends.

A name that is no member, a member at an address PegaProx does not dial, SSH switched off,
a paused cluster and a missing key dial nothing. A changed host key, an unknown one in strict
mode or on a standby is refused before any credential is sent. A refusal of the HA guard or
the federation's lease is raised, not turned into "no SSH". The key is in no log line and in
no answer.

MK Dec 2026 - Incus support, phase 3a (#542)
"""
import logging
import time

import pytest

from _incus_ssh_lab import KEY, ssh_lab
from _incus_ssh_fake import make_ssh_key
from pegaprox.core import ha, incus_ssh


@pytest.fixture
def lab(db, tmp_path, monkeypatch):
    with ssh_lab(db, tmp_path, monkeypatch) as got:
        yield got


def test_a_name_that_is_no_member_and_an_address_pegaprox_does_not_dial_get_nothing(lab):
    fake, ssh, mgr = lab
    failure = {}
    rc, out, err = mgr._ssh_exec('incus-9', 'hostname', failure=failure)
    assert (rc, out) == (-1, '') and failure['kind'] == 'not_member' and 'no member' in err
    assert mgr.get_node_syslog('incus-9').status == 404
    assert mgr.refresh_node_apt('incus-9')['code'] == 'INCUS_NOT_A_MEMBER'
    assert mgr.start_node_update('incus-9', force=True) is None
    # a member Incus reports at a metadata address: the cluster's word, not the admin's
    fake.set_member('incus-2', url='https://169.254.169.254:8443')
    assert mgr.refresh_now('members')
    assert mgr.member_node_ip('incus-2') is None
    assert mgr._ssh_exec('incus-2', 'hostname')[0] == -1
    assert mgr.get_node_apt_updates('incus-2').status == 404
    assert ssh.dials() == [] and ssh.runs == []
    # the members still answer where Incus says they are
    assert mgr._ssh_exec('incus-1', 'hostname')[:2] == (0, 'incus-1\n')


def test_each_member_is_dialled_at_its_own_port_with_the_stored_key(lab):
    fake, ssh, mgr = lab
    for name in ('incus-1', 'incus-2', 'incus-3'):
        assert mgr._ssh_exec(name, 'hostname')[:2] == (0, f'{name}\n')
        (dial,) = ssh.dials(name)
        assert dial['authenticated'] and dial['user'] == 'debian'
        assert [a[0] for a in dial['auth']] == ['publickey'], dial['auth']


def test_the_first_host_key_is_pinned_and_a_changed_one_is_refused_before_any_credential(lab, tmp_path):
    fake, ssh, mgr = lab
    assert mgr._ssh_exec('incus-2', 'hostname')[0] == 0
    pins = (tmp_path / 'known_hosts').read_text()
    assert ssh.known_hosts_line('incus-2') in pins
    ssh.rotate_host_key('incus-2')
    failure = {}
    rc, _out, err = mgr._ssh_exec('incus-2', 'hostname', failure=failure)
    assert rc == -1 and failure['kind'] == 'host_key', failure
    assert ssh.dials('incus-2')[-1]['auth'] == [], 'a credential went to a host with another key'
    assert mgr._ssh_failed(failure)[:2] == (502, 'INCUS_SSH_HOST_KEY')
    # the pin stays the first key
    assert (tmp_path / 'known_hosts').read_text() == pins
    assert mgr.get_node_syslog('incus-2').unavailable


def test_strict_mode_and_a_standby_refuse_a_host_key_they_do_not_know(lab, tmp_path, monkeypatch):
    fake, ssh, mgr = lab
    monkeypatch.setenv('PEGAPROX_SSH_STRICT_HOST_KEYS', '1')
    failure = {}
    assert mgr._ssh_exec('incus-1', 'hostname', failure=failure)[0] == -1
    assert failure['kind'] == 'host_key' and ssh.dials('incus-1')[-1]['auth'] == []
    assert not (tmp_path / 'known_hosts').exists()
    monkeypatch.delenv('PEGAPROX_SSH_STRICT_HOST_KEYS')

    # a standby checks against the keys it holds and learns none
    monkeypatch.setattr(ha, 'is_standby', lambda: True)
    failure = {}
    assert mgr._ssh_exec('incus-1', 'hostname', failure=failure)[0] == -1
    assert failure['kind'] == 'host_key' and ssh.dials('incus-1')[-1]['auth'] == []
    assert not (tmp_path / 'known_hosts').exists()
    (tmp_path / 'known_hosts').write_text(ssh.known_hosts_line('incus-1') + '\n')
    assert mgr._ssh_exec('incus-1', 'hostname')[:2] == (0, 'incus-1\n')
    assert (tmp_path / 'known_hosts').read_text() == ssh.known_hosts_line('incus-1') + '\n'


def test_a_login_that_is_not_root_runs_what_needs_root_with_sudo_n(lab):
    fake, ssh, mgr = lab
    assert mgr.refresh_node_apt('incus-1') == {'success': True, 'task': None}
    assert not getattr(mgr.get_node_syslog('incus-1', 0, 5), 'unavailable', False)
    with_sudo = [r for r in ssh.runs_on('incus-1') if r.sudo]
    assert with_sudo and all(r.sudo_n for r in with_sudo), [r.command for r in with_sudo]
    assert any(r.ran('apt-get') and any(step[0][0] == 'apt-get' and step[1] for step in r.steps) for r in with_sudo)
    assert any(r.ran('journalctl') for r in with_sudo)

    # a sudo that wants a password says so at once, it does not wait at a prompt
    ssh.members['incus-1'].sudo = 'password'
    began = time.monotonic()
    got = mgr.refresh_node_apt('incus-1')
    assert time.monotonic() - began < 5
    assert got['success'] is False and got['code'] == 'INCUS_SSH_SUDO' and got['http_status'] == 409, got
    assert mgr.get_node_syslog('incus-1').status == 409


def test_an_apt_get_update_that_does_not_end_is_ended_on_the_member_too(lab, monkeypatch):
    """Seen on Incus 7.0.2: on incus-3 (no internet) apt-get update waits minutes on DNS. PegaProx stops
    reading after APT_REFRESH_TIMEOUT, and the member ends it a little before, so the next
    one does not meet the lists lock of the one left running."""
    fake, ssh, mgr = lab
    monkeypatch.setattr(incus_ssh, 'APT_REFRESH_TIMEOUT', 2)
    m = ssh.members['incus-3']
    m.internet, m.resolve_takes = False, 4.0
    got = mgr.refresh_node_apt('incus-3')
    assert got['success'] is False and got['code'] == 'INCUS_APT_FAILED', got
    assert 'did not end in time' in got['error'], got
    assert not m.apt_busy, 'the apt-get update runs on with the lists lock'
    m.resolve_takes = 0.0
    got = mgr.refresh_node_apt('incus-3')
    assert 'Could not get lock' not in got['error'] and 'Temporary failure resolving' in got['error'], got
    assert any('timeout -k 5 1 apt-get' in r.command for r in ssh.runs_on('incus-3'))


def test_a_root_login_runs_its_commands_without_sudo(lab):
    fake, ssh, mgr = lab
    ssh.authorize(KEY.public, user='root')
    mgr.config.ssh_user = 'root'
    assert mgr.refresh_node_apt('incus-2')['success'] is True
    assert mgr._ssh_exec('incus-2', 'id -u')[:2] == (0, '0\n')
    assert ssh.runs_on('incus-2') and not any(r.sudo for r in ssh.runs_on('incus-2'))
    assert {r.user for r in ssh.runs_on('incus-2')} == {'root'}


@pytest.mark.parametrize('change,kind,code', [
    ({'ssh_disabled': True}, 'blocked', 'SSH_DISABLED'),
    ({'paused': True}, 'blocked', 'CLUSTER_PAUSED'),
    ({'ssh_key': ''}, 'no_key', 'INCUS_NO_SSH_KEY'),
    ({'ssh_key': 'not a key at all'}, 'key', 'INCUS_SSH_KEY_INVALID'),
])
def test_nothing_is_dialled_with_ssh_off_a_paused_cluster_or_no_usable_key(lab, change, kind, code):
    fake, ssh, mgr = lab
    for k, v in change.items():
        setattr(mgr.config, k, v)
    failure = {}
    assert mgr._ssh_exec('incus-1', 'hostname', failure=failure)[0] == -1
    assert failure['kind'] == kind and mgr._ssh_failed(failure)[1] == code, failure
    assert mgr.refresh_node_apt('incus-1')['code'] == code
    # the reads say it with the same code, and their routes answer it (seen on Incus 7.0.2: the syslog said
    # PVE_READ_FAILED)
    import flask
    from pegaprox.api.helpers import unread_failure
    got = mgr.get_node_syslog('incus-1')
    assert got.unavailable and got.code == code, (got.code, got.text)
    assert mgr.get_node_apt_updates('incus-1').code == code
    with flask.Flask('t').app_context():
        resp, status = unread_failure(got, 'the system log of node incus-1')
        assert (status, resp.get_json()['code']) == (409, code), resp.get_json()
    assert ssh.dials() == []


def test_the_key_is_in_no_log_line_and_in_no_answer(lab, caplog):
    fake, ssh, mgr = lab
    body = [ln for ln in KEY.private.splitlines() if ln and not ln.startswith('-----')]
    caplog.set_level(logging.DEBUG)
    said = [mgr._ssh_exec('incus-1', 'hostname')]
    other = make_ssh_key('not-authorized')
    real = mgr.config.ssh_key
    mgr.config.ssh_key = other.private
    said += [mgr._ssh_exec('incus-1', 'hostname'), mgr.refresh_node_apt('incus-1'), mgr.get_node_syslog('incus-1')]
    mgr.config.ssh_key = real
    ssh.rotate_host_key('incus-2')
    said += [mgr._ssh_exec('incus-2', 'hostname'), mgr.get_node_apt_updates('incus-2')]
    assert ssh.dials('incus-1')[1]['auth'] and not ssh.dials('incus-1')[1]['authenticated']
    text = '\n'.join([r.getMessage() for r in caplog.records] + [repr(s) for s in said] +
                     [str(getattr(s, 'text', '')) for s in said])
    for secret in (body + [ln for ln in other.private.splitlines() if ln and not ln.startswith('-----')]):
        assert secret not in text


def test_a_refusal_of_the_guard_is_raised_and_no_command_goes_out(lab, monkeypatch):
    """In an automatic group the exit asks the guard for every SSH command that is no read; a
    refusal is the route's 409 of the guard, not a member that gave no answer."""
    fake, ssh, mgr = lab
    from pegaprox.core import ha_transport
    asked = []

    def guard(action, kind=None, need=None, again=False):
        asked.append((action, kind))
        if not ha.reading_now():
            raise ha.GuardRefused(action, 'this instance does not hold the lease (test)')
    monkeypatch.setattr(ha, 'guard_on', lambda: True)
    monkeypatch.setattr(ha, 'guard', guard)
    assert ha_transport.ha is ha
    with pytest.raises(ha.GuardRefused):
        mgr.refresh_node_apt('incus-2')
    assert ssh.runs_on('incus-2') == [] and asked and asked[-1][1] == 'ssh'
    # a read passes as one
    assert not getattr(mgr.get_node_syslog('incus-2', 0, 3), 'unavailable', False)
    assert [r.command for r in ssh.runs_on('incus-2')][-1].endswith('journalctl --no-pager -q -o short-iso -n 3')


def test_a_command_that_outlasts_its_time_is_no_answer(lab, monkeypatch):
    fake, ssh, mgr = lab
    monkeypatch.setattr(incus_ssh, 'SYSLOG_TIMEOUT', 1)
    ssh.hold('journalctl', 3, member='incus-3')
    got = mgr.get_node_syslog('incus-3')
    assert getattr(got, 'unavailable', False) and 'exit code 124' in got.text, got
    # the other members answer meanwhile
    assert not getattr(mgr.get_node_syslog('incus-1', 0, 2), 'unavailable', False)


def test_a_member_whose_sshd_is_off_is_unreachable_not_empty(lab):
    fake, ssh, mgr = lab
    ssh.sshd_off('incus-2')
    failure = {}
    assert mgr._ssh_exec('incus-2', 'hostname', failure=failure)[0] == -1
    assert failure['kind'] in ('unreachable', 'error'), failure
    got = mgr.get_node_apt_updates('incus-2')
    assert got.unavailable and got.status == 0 and 'incus-2' in got.text
    assert mgr.node_reboot_look('incus-2') is None
