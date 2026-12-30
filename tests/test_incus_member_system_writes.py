"""The writes of the DNS, hosts and time of an Incus member (core/incus_member_system.py) and the
SSH seam under them (core/incus_ssh.py), against the SSH fake with the system files of a member
(tests/_incus_ssh_fake_system.py):

- a hosts file that is no UTF-8 is shown, with encoding not-utf-8, and not written: saving the
  text shown would put U+FFFD where its bytes were;
- a hosts change to the text the file has sends nothing, as DNS and time do;
- the rename goes onto the path: a directory that took the place of the file makes it fail and
  says nothing was replaced, where a plain mv moved the temp file into it and said saved;
- a DNS change refused for its manager names the manager's kind, as the read does;
- a write is sent once its exec request may have gone out, not before: one whose session channel
  did not open sent nothing (no read back, no claim kept), one whose exec request went out and
  then broke is read back;
- the read back of a lost write waits for the member's deadline counted from when the command was
  handed to the member: a loss seen after that deadline is read back at once.

MK Dec 2026 - Incus support, phase 4c (#542)
"""
import os
import time

import paramiko

from pegaprox.core import incus_member_system as ms, incus_ssh
from test_incus_member_system import ROOT, _audit, _sha, _url, _writes_sent, env, lab  # noqa: F401


def _is_write(command):
    text = command.decode('utf-8', 'replace') if isinstance(command, bytes) else str(command)
    return 'read -r want' in text


# -- hosts ----------------------------------------------------------------------------------

def test_a_hosts_file_that_is_no_utf8_is_shown_and_not_written(env):
    raw = b'127.0.0.1 localhost\n# caf\xe9 of the lab\n10.0.0.2 incus-2\n'
    env.ssh.set_hosts('incus-2', raw)
    got = env.admin.get(_url('incus-2', 'hosts')).get_json()
    assert got['writable'] is False and got['encoding'] == 'not-utf-8' and '�' in got['data'], got
    assert got['digest'] == _sha(raw) and got['size'] == len(raw)
    r = env.admin.post(_url('incus-2', 'hosts'), json={'data': got['data'], 'digest': got['digest']})
    body = r.get_json()
    assert r.status_code == 409 and body['code'] == 'INCUS_FILE_NOT_UTF8' and 'UTF-8' in body['error'], body
    assert env.ssh.file('incus-2', '/etc/hosts') == raw and _writes_sent(env.ssh) == 0
    assert _audit(env.seed, 'incus.node.hosts_changed') == []
    # one that is UTF-8 says so and stays writable
    other = env.mgr.get_node_hosts('incus-1', caller=ROOT)
    assert other['encoding'] == 'utf-8' and other['writable'] is True


def test_a_hosts_change_to_the_text_the_file_has_sends_nothing(env):
    shown = env.admin.get(_url('incus-2', 'hosts')).get_json()
    inode = os.stat(env.ssh._path('incus-2', '/etc/hosts')).st_ino
    r = env.admin.post(_url('incus-2', 'hosts'), json={'data': shown['data'], 'digest': shown['digest']})
    got = r.get_json()
    assert r.status_code == 200 and got['changed'] is False and got['message'] == 'Hosts unchanged', got
    assert got['digest'] == shown['digest'] and got['read_back'] is False and got['size'] == shown['size']
    assert _writes_sent(env.ssh) == 0 and os.stat(env.ssh._path('incus-2', '/etc/hosts')).st_ino == inode
    assert _audit(env.seed, 'incus.node.hosts_changed') == []


def test_the_text_of_a_hosts_file_without_a_final_newline_sent_back_as_it_is_sends_nothing(env):
    """The write ends the text with a newline; the text the file has, sent back without one as an
    API client reads it, is still nothing to change."""
    env.ssh.set_hosts('incus-2', '127.0.0.1\tlocalhost')
    shown = env.admin.get(_url('incus-2', 'hosts')).get_json()
    assert shown['data'] == '127.0.0.1\tlocalhost' and shown['writable'] is True, shown
    inode = os.stat(env.ssh._path('incus-2', '/etc/hosts')).st_ino
    r = env.admin.post(_url('incus-2', 'hosts'), json={'data': shown['data'], 'digest': shown['digest']})
    got = r.get_json()
    assert r.status_code == 200 and got['changed'] is False and got['message'] == 'Hosts unchanged', got
    assert got['size'] == shown['size'] == len('127.0.0.1\tlocalhost'), got
    assert _writes_sent(env.ssh) == 0 and os.stat(env.ssh._path('incus-2', '/etc/hosts')).st_ino == inode
    assert env.ssh.file('incus-2', '/etc/hosts') == b'127.0.0.1\tlocalhost'
    # another text is written, with the newline
    more = {'data': shown['data'] + '\n10.0.0.2\tb', 'digest': shown['digest']}
    r = env.admin.post(_url('incus-2', 'hosts'), json=more)
    assert r.status_code == 200 and r.get_json()['changed'] is True, r.data
    assert env.ssh.file('incus-2', '/etc/hosts') == b'127.0.0.1\tlocalhost\n10.0.0.2\tb\n'


def test_a_directory_that_takes_the_place_of_the_file_before_the_rename_is_no_save(env):
    shown = env.mgr.get_node_hosts('incus-3', caller=ROOT)
    env.ssh.at('incus-3', 'mv', 'hosts-becomes-a-dir')
    got = env.mgr.update_node_hosts('incus-3', shown['data'] + '10.0.0.30 late\n', shown['digest'], caller=ROOT)
    assert got['http_status'] == 502 and got['code'] == 'INCUS_WRITE_FAILED' and 'was not changed' in got['error'], got
    where = env.ssh._path('incus-3', '/etc/hosts')
    # nothing went into the directory, and the temp file is gone
    assert os.path.isdir(where) and os.listdir(where) == [] and env.ssh.temp_files('incus-3') == []
    assert _audit(env.seed, 'incus.node.hosts_changed') == []


# -- DNS ------------------------------------------------------------------------------------

def test_a_dns_change_refused_for_its_manager_names_its_kind(env):
    env.ssh.set_resolv('incus-2', mode='resolved')
    shown = env.admin.get(_url('incus-2', 'dns')).get_json()
    r = env.admin.put(_url('incus-2', 'dns'), json=dict(shown, dns1='9.9.9.9'))
    body = r.get_json()
    assert r.status_code == 409 and body['code'] == 'INCUS_DNS_MANAGED', body
    assert body['manager'] == shown['manager'] == 'systemd-resolved' and 'systemd-resolved' in body['error'], body


# -- the SSH seam: when a command counts as sent ----------------------------------------------

def test_the_seam_marks_a_command_sent_once_its_exec_request_may_have_gone_out(lab, monkeypatch):
    fake, ssh, mgr = lab
    real_exec = paramiko.Channel.exec_command

    def refuse(*a, **k):
        raise paramiko.ChannelException(1, 'Administratively prohibited')

    def broke(self, command):
        real_exec(self, command)
        raise paramiko.SSHException('Channel closed.')
    # the session channel did not open: nothing went out
    with monkeypatch.context() as mp:
        mp.setattr(paramiko.Transport, 'open_session', refuse)
        failure = {}
        assert mgr._ssh_exec('incus-1', 'hostname', failure=failure)[0] == -1
    assert failure['kind'] == 'error' and failure['sent'] is False and 'started' not in failure, failure
    # the exec request went out and the answer to it broke: it may have run
    with monkeypatch.context() as mp:
        mp.setattr(paramiko.Channel, 'exec_command', broke)
        failure = {}
        assert mgr._ssh_exec('incus-1', 'hostname', failure=failure)[0] == -1
    assert failure['kind'] == 'error' and failure['sent'] is True and 'started' not in failure, failure
    # one that came back was handed to the member then; the transport is as paramiko made it
    failure = {}
    before = time.monotonic()
    assert mgr._ssh_exec('incus-1', 'hostname', failure=failure)[0] == 0
    assert before <= failure['started'] <= time.monotonic() and 'sent' not in failure, failure


def test_a_write_whose_session_channel_did_not_open_sent_nothing_and_keeps_no_claim(env, monkeypatch):
    shown = env.mgr.get_node_hosts('incus-1', caller=ROOT)
    real_run = env.mgr._ssh_run

    def no_session(client, cmd, timeout, **kw):
        if _is_write(cmd):
            def refuse(*a, **k):
                raise paramiko.ChannelException(1, 'Administratively prohibited')
            client.get_transport().open_session = refuse
        return real_run(client, cmd, timeout, **kw)
    monkeypatch.setattr(env.mgr, '_ssh_run', no_session)
    got = env.mgr.update_node_hosts('incus-1', shown['data'] + '10.0.0.40 x\n', shown['digest'], caller=ROOT)
    assert got['http_status'] == 502 and got['code'] == 'INCUS_NO_SSH' and 'was not changed' in got['error'], got
    # no read back after it: the read of the page and the one before the write
    assert _writes_sent(env.ssh) == 0 and len(env.ssh.runs_on('incus-1')) == 2
    monkeypatch.setattr(env.mgr, '_ssh_run', real_run)
    assert env.mgr.update_node_hosts('incus-1', shown['data'] + '10.0.0.40 x\n', shown['digest'],
                                     caller=ROOT)['success']


def test_a_write_whose_exec_request_went_out_before_it_broke_is_read_back(env, monkeypatch):
    """The request reached the member and the answer to it broke: it may have run, so it is read
    back once its deadline is past and never sent again. (Its stdin never came, so it wrote
    nothing and reads as before.)"""
    shown = env.mgr.get_node_hosts('incus-2', caller=ROOT)
    real_exec = paramiko.Channel.exec_command

    def broke(self, command):
        real_exec(self, command)
        if _is_write(command):
            raise paramiko.SSHException('Channel closed.')
    monkeypatch.setattr(paramiko.Channel, 'exec_command', broke)
    got = env.mgr.update_node_hosts('incus-2', shown['data'] + '10.0.0.41 x\n', shown['digest'], caller=ROOT)
    assert got['http_status'] == 502 and got['code'] == 'INCUS_WRITE_LOST' and 'reads as before' in got['error'], got
    assert _writes_sent(env.ssh) == 1 and env.ssh.file('incus-2', '/etc/hosts').decode() == shown['data']


def test_a_loss_seen_after_the_members_deadline_is_read_back_at_once(env, monkeypatch):
    """The answer broke only after the member's own limit of the command had passed: what it did is
    final, so the read back follows at once. Counted from when the loss was seen it slept one more
    deadline."""
    monkeypatch.setattr(ms, 'MEMBER_LIMIT', 3)
    deadline = ms.MEMBER_LIMIT + ms.MEMBER_KILL + ms.SETTLE
    shown = env.mgr.get_node_hosts('incus-2', caller=ROOT)
    real_open, real_collect = env.mgr._ssh_open, incus_ssh._collect
    seen, calls = {}, {'collect': 0}

    def broke_late(*a, **k):
        calls['collect'] += 1
        if calls['collect'] == 2:
            time.sleep(deadline + 0.5)
            seen['lost'] = time.monotonic()
            raise EOFError('the channel went')
        return real_collect(*a, **k)

    def open_and_note(*a, **k):
        if 'lost' in seen and 'back' not in seen:
            seen['back'] = time.monotonic()
        return real_open(*a, **k)
    monkeypatch.setattr(incus_ssh, '_collect', broke_late)
    monkeypatch.setattr(env.mgr, '_ssh_open', open_and_note)
    text = shown['data'] + '10.0.0.42 done-late\n'
    got = env.mgr.update_node_hosts('incus-2', text, shown['digest'], caller=ROOT)
    assert got.get('success') is True and got['read_back'] is True, got
    assert env.ssh.file('incus-2', '/etc/hosts') == text.encode() and _writes_sent(env.ssh) == 1
    assert seen['back'] - seen['lost'] < deadline / 2, (seen, deadline)
