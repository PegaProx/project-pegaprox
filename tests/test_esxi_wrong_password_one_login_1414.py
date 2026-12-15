"""A wrong ESXi password costs one failed login per start, not a locked account (#1414).

ESXi locks an account after a few failed logins (Security.AccountLockFailures, 5 by
default, for 15 minutes), and a locked root refuses the right password too. With a wrong
password from the migration dialog, the first SSH call of a run cost six logins there:
keyboard-interactive on two sockets, paramiko's password login twice (it falls back to
keyboard-interactive where the password method is off), then sshpass, whose ssh opened a
second prompt that sshpass stopped at. One start was enough to lock root, and the run said
"Authentication failed".

Now the ESXi logins of a run log in once each, the way the host takes the password (the
password method where it offers it, else one keyboard-interactive conversation), and a
refused password is not sent again in that run. The login is the first step of a run, a
refusal stops it there with a message that says what happened, and a bulk run starts no
further guest with that password.

The ESXi host here is an sshd on this machine (paramiko's server) that counts every login
carrying the password: each keyboard-interactive conversation it opened, the one left
unanswered too (ESXi's PAM counts it when it starts), and each request of the password
method where that is on. The sshpass legs run the real sshpass and ssh against it and are
skipped where those are not installed.
MK
"""
import shutil
import socket
import subprocess
import threading
import time
import types

import pytest

paramiko = pytest.importorskip('paramiko')

import pegaprox.core.v2p as v2p
import pegaprox.utils.ssh as ssh_mod
import pegaprox.utils.ssh_security as sshsec
import test_esxi_bulk as tb
from pegaprox.core import esxi_bulk as ebulk
from pegaprox.core import ha_transport
from test_esxi_bulk import core, env  # noqa: F401  (the worker's and the bulk route's fixtures)

GOOD = 'Right-pw-1414'
WRONG = 'Wrong-pw-1414'
ESXI = 'publickey,keyboard-interactive'          # what an ESXi sshd offers
both = pytest.mark.parametrize('methods', [ESXI, 'publickey,keyboard-interactive,password',
                                           'publickey,password'],
                               ids=['esxi', 'both-methods', 'password-only'])
needs_sshpass = pytest.mark.skipif(not (shutil.which('sshpass') and shutil.which('ssh')),
                                   reason='sshpass and ssh are not installed here')


class Sshd:
    """An sshd on 127.0.0.1 taking GOOD for root through `methods`. events holds what each
    connection asked for, in order; logins() counts the ones that carry the password."""

    def __init__(self, methods=ESXI):
        self.methods = methods
        # how the password is answered: 'now', 'slow' (after the client stopped waiting) or
        # 'drop' (the connection goes down instead)
        self.answer = 'now'
        self.banner = None
        self.events = []
        self.commands = []
        self.key = paramiko.ECDSAKey.generate()
        self.sock = socket.socket()
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.transports = []
        threading.Thread(target=self._accept, daemon=True).start()

    def logins(self):
        return sum(1 for e in self.events if e in ('keyboard-interactive', 'password'))

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        t = paramiko.Transport(conn)
        self.transports.append(t)
        t.add_server_key(self.key)
        server = _Server(self, t)
        try:
            t.start_server(server=server)
            chan = t.accept(20)
            if chan is not None and server.asked.wait(10):
                if server.command == 'fail5':
                    # a command of its own that fails with 5, as sshpass does at a second prompt
                    chan.sendall_stderr(b'vmkfstools: Failed to open the disk\n')
                    chan.send_exit_status(5)
                else:
                    chan.sendall(b'esx1\n')
                    chan.send_exit_status(0)
                chan.close()
                time.sleep(0.3)
        except Exception:
            pass
        t.close()

    def close(self):
        self.sock.close()
        for t in self.transports:
            t.close()


class _Server(paramiko.ServerInterface):
    def __init__(self, sshd, transport):
        self.sshd = sshd
        self.transport = transport
        self.command = None
        self.asked = threading.Event()

    def _answering(self):
        if self.sshd.answer == 'slow':
            time.sleep(2)
        elif self.sshd.answer == 'drop':
            try:
                self.transport.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def get_allowed_auths(self, username):
        return self.sshd.methods

    def get_banner(self):
        return (self.sshd.banner, 'en-US') if self.sshd.banner else (None, None)

    def check_auth_none(self, username):
        self.sshd.events.append('none')
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        self.sshd.events.append('publickey')
        return paramiko.AUTH_FAILED

    def check_auth_password(self, username, password):
        if 'password' not in self.sshd.methods.split(','):
            # sshd with the method off never hands it to PAM
            self.sshd.events.append('password (off)')
            return paramiko.AUTH_FAILED
        self.sshd.events.append('password')
        self._answering()
        return paramiko.AUTH_SUCCESSFUL if (username, password) == ('root', GOOD) else paramiko.AUTH_FAILED

    def check_auth_interactive(self, username, submethods):
        if 'keyboard-interactive' not in self.sshd.methods.split(','):
            self.sshd.events.append('keyboard-interactive (off)')
            return paramiko.AUTH_FAILED
        self.sshd.events.append('keyboard-interactive')
        q = paramiko.InteractiveQuery('', '')
        q.add_prompt('Password: ', False)
        return q

    def check_auth_interactive_response(self, responses):
        self.sshd.events.append('answer')
        self._answering()
        return paramiko.AUTH_SUCCESSFUL if list(responses) == [GOOD] else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_exec_request(self, channel, command):
        self.command = command.decode() if isinstance(command, bytes) else command
        self.sshd.commands.append(self.command)
        self.asked.set()
        return True


@pytest.fixture(autouse=True)
def known_hosts(tmp_path, monkeypatch):
    monkeypatch.setattr(sshsec, '_KNOWN_HOSTS', str(tmp_path / 'known_hosts'))
    monkeypatch.setattr(ssh_mod, '_logins_refused', {}, raising=False)
    # no ControlMaster left running after a test
    monkeypatch.setattr('pegaprox.utils.ssh_pool.controlmaster_args', lambda *a, **k: [])


@pytest.fixture
def sshd(request):
    servers = []

    def make(methods=ESXI):
        s = Sshd(methods)
        servers.append(s)
        return s
    yield make
    for s in servers:
        s.close()


def _settled(sshd, n_events, seconds=3.0):
    """The sshd's threads append after the client returned: wait for what is due."""
    deadline = time.time() + seconds
    while time.time() < deadline and len(sshd.events) < n_events:
        time.sleep(0.02)
    time.sleep(0.2)
    return list(sshd.events)


def _to_sshd(monkeypatch, sshd, name='esx1.lab'):
    """The code dials name:22 as it does for the ESXi host; the TCP connection and the ssh
    argv land on the sshd."""
    real_connect = socket.create_connection

    def connect(addr, *a, **kw):
        if tuple(addr[:2]) == (name, 22):
            addr = ('127.0.0.1', sshd.port)
        return real_connect(addr, *a, **kw)
    monkeypatch.setattr(socket, 'create_connection', connect)
    real_cmd = ha_transport.node_cmd
    ran = []

    def node_cmd(argv, **kw):
        argv = list(argv)
        if name in argv:
            at = argv.index('-l')
            argv[at:at] = ['-p', str(sshd.port)]
            argv[argv.index(name)] = '127.0.0.1'
        ran.append(argv)
        return real_cmd(argv, **kw)
    monkeypatch.setattr(ha_transport, 'node_cmd', node_cmd)
    return ran


# --- one login per call -------------------------------------------------------------------------

@both
def test_a_wrong_password_is_one_login_and_is_not_sent_again(sshd, methods):
    s = sshd(methods)
    rc, out, err = ssh_mod._ssh_exec('127.0.0.1', 'root', WRONG, 'hostname', port=s.port, one_login=True)
    events = _settled(s, 2)
    assert s.logins() == 1, events
    assert rc != 0 and 'authentication failed' in err
    # the password goes out in the one way the host takes it, and in no other
    way = 'password' if 'password' in methods.split(',') else 'keyboard-interactive'
    assert [e for e in events if e not in ('none', 'answer')] == [way], events
    assert ssh_mod.login_refused('127.0.0.1', 'root', WRONG, port=s.port)

    # the next call of the run with that password does not reach the host
    rc2, _, err2 = ssh_mod._ssh_exec('127.0.0.1', 'root', WRONG, 'ls', port=s.port, one_login=True)
    assert rc2 != 0 and 'not tried again' in err2
    assert _settled(s, len(events)) == events

    # a start forgets it: one more login, never more
    ssh_mod.forget_login_refusal('127.0.0.1', 'root', WRONG, port=s.port)
    ssh_mod._ssh_exec('127.0.0.1', 'root', WRONG, 'ls', port=s.port, one_login=True)
    _settled(s, len(events) + 2)
    assert s.logins() == 2


@both
def test_the_right_password_logs_in_once_and_runs_the_command(sshd, methods):
    s = sshd(methods)
    rc, out, err = ssh_mod._ssh_exec('127.0.0.1', 'root', GOOD, 'hostname', port=s.port, one_login=True)
    assert (rc, out.strip()) == (0, 'esx1'), err
    assert s.commands == ['hostname']
    assert s.logins() == 1, s.events
    assert not ssh_mod.login_refused('127.0.0.1', 'root', GOOD, port=s.port)


def _short_auth_timeout(monkeypatch, seconds=0.5):
    """paramiko waits 30 s for the answer to a login; the tests wait less"""
    real_init = paramiko.Transport.__init__

    def init(self, *a, **kw):
        real_init(self, *a, **kw)
        self.auth_timeout = seconds
    monkeypatch.setattr(paramiko.Transport, '__init__', init)


@pytest.mark.parametrize('methods', [ESXI, 'publickey,password'], ids=['esxi', 'password-only'])
@pytest.mark.parametrize('answer', ['refused', 'slow', 'drop'])
def test_only_the_host_saying_no_is_noted_as_a_refused_password(sshd, monkeypatch, methods, answer):
    """paramiko raises the same AuthenticationException when the host says no, when it does
    not answer within the auth timeout and when the connection ends during the login. Only
    the first is a wrong password. The other two are a connection problem: not 'refused',
    the host not shut out for the next calls, and still no second try with the password."""
    s = sshd(methods)
    password = WRONG if answer == 'refused' else GOOD
    if answer != 'refused':
        s.answer = answer
        _short_auth_timeout(monkeypatch)
    rc, out, err = ssh_mod._ssh_exec('127.0.0.1', 'root', password, 'hostname', port=s.port, one_login=True)
    events = _settled(s, 3 if methods == ESXI else 2)
    assert s.logins() == 1 and s.commands == [], events
    noted = ssh_mod.login_refused('127.0.0.1', 'root', password, port=s.port)
    if answer == 'refused':
        assert (rc, err, noted) == (255, 'root@127.0.0.1: authentication failed', True)
        return
    assert (rc, noted) == (1, False), (rc, err)
    assert err.startswith('SSH login to root@127.0.0.1 failed: ') and 'refused' not in err, err
    if answer == 'slow':
        assert err.endswith('Authentication timeout.'), err
    # the next call goes out, and logs in once
    s.answer = 'now'
    rc, out, err = ssh_mod._ssh_exec('127.0.0.1', 'root', GOOD, 'ls', port=s.port, one_login=True)
    assert (rc, out.strip()) == (0, 'esx1'), err
    assert s.logins() == 2 and s.commands == ['ls']


def test_no_password_is_no_login(sshd):
    s = sshd()
    rc, _, err = ssh_mod._ssh_exec('127.0.0.1', 'root', '', 'hostname', port=s.port, one_login=True)
    assert rc != 0 and s.events == [] and 'no password' in err


# --- the sshpass legs ---------------------------------------------------------------------------

@needs_sshpass
@both
def test_the_sshpass_leg_of_a_call_whose_paramiko_never_got_to_the_login_asks_once(sshd, monkeypatch, methods):
    s = sshd(methods)

    def no_kex(self, *a, **kw):
        raise paramiko.SSHException('no matching key exchange method found')
    monkeypatch.setattr(paramiko.Transport, 'start_client', no_kex)
    rc, out, err = ssh_mod._ssh_exec('127.0.0.1', 'root', WRONG, 'hostname', port=s.port, one_login=True)
    assert rc != 0
    events = _settled(s, 2)
    assert s.logins() == 1, events
    assert ssh_mod.login_refused('127.0.0.1', 'root', WRONG, port=s.port), (rc, out, err)

    ok = ssh_mod._ssh_exec('127.0.0.1', 'root', GOOD, 'hostname', port=s.port, one_login=True)
    assert ok[0] == 0 and ok[1].strip() == 'esx1', ok


@needs_sshpass
@both
def test_the_ssh_of_the_clone_steps_asks_once_and_not_again(sshd, monkeypatch, methods):
    s = sshd(methods)
    ran = _to_sshd(monkeypatch, s)
    rc, out, err = v2p._ssh_esxi_exec('esx1.lab', 'root', WRONG, 'vim-cmd vmsvc/getallvms')
    assert rc != 0
    events = _settled(s, 2)
    assert s.logins() == 1, (events, rc, err)
    assert ssh_mod.login_refused('esx1.lab', 'root', WRONG)
    v2p._ssh_esxi_exec('esx1.lab', 'root', WRONG, 'ls')
    assert len(ran) == 1 and _settled(s, len(events)) == events

    rc, out, err = v2p._ssh_esxi_exec('esx1.lab', 'root', GOOD, 'hostname')
    assert (rc, out.strip()) == (0, 'esx1'), err


KNOWN = "Warning: Permanently added 'esx1.lab' (ED25519) to the list of known hosts.\n"


@pytest.mark.parametrize('rc, out, err, refused', [
    (255, '', 'root@esx1.lab: Permission denied (publickey,keyboard-interactive).\n', True),
    (255, '', KNOWN + 'root@esx1.lab: Permission denied (publickey,password).\n', True),
    (5, '', '', True),
    (5, '', KNOWN, True),
    (5, '', 'vmkfstools: Failed to open the disk\n', False),
    (5, '', KNOWN + 'vmkfstools: Failed to open the disk\n', False),
    (5, '4242\n', '', False),
    (255, '', "cat: can't open '/vmfs/volumes/ds1/app01.vmdk': Permission denied\n", False),
    (255, '', 'ssh: connect to host esx1.lab port 22: Connection refused\n', False),
    (1, '', 'root@esx1.lab: Permission denied (publickey).\n', False),
])
def test_sshpass_refused_tells_a_refused_login_from_a_command_that_failed(rc, out, err, refused):
    """sshpass answers 5 when it stops at a second prompt, ssh 255 when it gives up, and a
    remote command can end with either. What ran said so on stdout or stderr."""
    assert ssh_mod.sshpass_refused(rc, out, err) is refused


@needs_sshpass
def test_a_command_that_exits_5_with_an_error_of_its_own_is_no_refused_login(sshd, monkeypatch):
    s = sshd()
    _to_sshd(monkeypatch, s)
    rc, out, err = v2p._ssh_esxi_exec('esx1.lab', 'root', GOOD, 'fail5')
    assert (rc, out) == (5, '') and 'Failed to open the disk' in err, err
    assert not ssh_mod.login_refused('esx1.lab', 'root', GOOD)
    # so the next step of the run still goes out
    rc, out, err = v2p._ssh_esxi_exec('esx1.lab', 'root', GOOD, 'hostname')
    assert (rc, out.strip()) == (0, 'esx1'), err


@needs_sshpass
def test_a_login_banner_does_not_hide_a_refusal_from_the_clone_steps(sshd, monkeypatch):
    """A host that offers the password method as well: sshpass stops at ssh's second prompt
    (5). Without LogLevel=ERROR the host's login banner is on stderr there, and reads as the
    output of a command that ran."""
    s = sshd('publickey,keyboard-interactive,password')
    s.banner = 'Authorized users only. Activity is logged.\n'
    _to_sshd(monkeypatch, s)
    rc, out, err = v2p._ssh_esxi_exec('esx1.lab', 'root', WRONG, 'hostname')
    assert (rc, out) == (5, ''), (rc, out, err)
    assert ssh_mod.login_refused('esx1.lab', 'root', WRONG), err
    _settled(s, 3)
    assert s.logins() == 1, s.events
    assert err.strip() == ''


class _Clock:
    def __init__(self):
        self.now = 1000.0

    def sleep(self, s):
        self.now += s

    def monotonic(self):
        return self.now


def test_the_clone_poll_stops_at_a_refused_login_instead_of_asking_all_day(monkeypatch):
    """ESXi refused the password while vmkfstools ran (the account locked meanwhile): the
    poll asked every 10 s for up to a day, and every time the refusal ran out that was one
    more failed login."""
    clock = _Clock()
    monkeypatch.setattr(time, 'sleep', clock.sleep)
    monkeypatch.setattr(time, 'monotonic', clock.monotonic)
    sent = []

    def node_cmd(argv, **kw):
        sent.append(argv[-1])
        if 'vmkfstools -i' in argv[-1]:
            return subprocess.CompletedProcess(argv, 0, '4242\n', '')
        return subprocess.CompletedProcess(argv, 255, '', 'root@esx1.lab: Permission denied '
                                                          '(publickey,keyboard-interactive).\n')
    monkeypatch.setattr(ha_transport, 'node_cmd', node_cmd)
    log = []
    task = types.SimpleNamespace(log=log.append)
    got = v2p._esxi_vmkfstools_clone('esx1.lab', 'root', 'pw', 'ds1', 'app01', 'app01.vmdk',
                                     '_pegaprox_clone_1', task=task, timeout=86400)
    assert got == (None, None)
    # the launch and one refused poll went to ESXi, nothing after
    assert len(sent) == 2, sent
    assert any('ESXi refused the password for root@esx1.lab' in line for line in log), log


def test_a_refusal_in_the_clone_steps_marks_the_task_so_a_bulk_run_stops(monkeypatch):
    # MK Dec 2026 - the clone noted the refusal but the task did not say it: the next guest of a
    # bulk run cleared the refusal and sent the password once more
    clock = _Clock()
    monkeypatch.setattr(time, 'sleep', clock.sleep)
    monkeypatch.setattr(time, 'monotonic', clock.monotonic)

    def node_cmd(argv, **kw):
        return subprocess.CompletedProcess(argv, 255, '', 'root@esx1.lab: Permission denied '
                                                          '(publickey,keyboard-interactive).\n')
    monkeypatch.setattr(ha_transport, 'node_cmd', node_cmd)
    log = []
    task = types.SimpleNamespace(log=log.append, login_refused=False)
    assert v2p._esxi_vmkfstools_clone('esx1.lab', 'root', 'pw2', 'ds1', 'app01', 'app01.vmdk',
                                      '_pegaprox_clone_1', task=task, timeout=600) == (None, None)
    assert task.login_refused is True
    assert any('ESXi refused the password for root@esx1.lab' in line for line in log), log
    # a launch that failed for another reason leaves the flag alone
    monkeypatch.setattr(ha_transport, 'node_cmd', lambda argv, **kw: subprocess.CompletedProcess(
        argv, 1, '', 'vmkfstools: no such file\n'))
    other = types.SimpleNamespace(log=log.append, login_refused=False)
    assert v2p._esxi_vmkfstools_clone('esx1.lab', 'root', 'pw3', 'ds1', 'app01', 'app01.vmdk',
                                      '_pegaprox_clone_1', task=other, timeout=600) == (None, None)
    assert other.login_refused is False


def test_a_run_that_fails_after_a_later_refusal_says_the_password_was_refused(monkeypatch):
    monkeypatch.setattr(v2p, 'broadcast_sse', lambda *a, **k: None)
    monkeypatch.setattr(v2p, 'log_audit', lambda *a, **k: None)
    monkeypatch.setattr(v2p, '_pve_node_exec', lambda *a, **k: (0, '', ''))
    for refused in (True, False):
        pw = f'late-{refused}'
        task = v2p.V2PMigrationTask('m1', 'vw1', 'vm-42', 'pve-cl', 'pve1', 'local-lvm',
                                    config={'esxi_password': pw})
        task._esxi_login = ('esx1.lab', 'root')
        if refused:
            ssh_mod.note_login_refused('esx1.lab', 'root', pw)
        task.set_phase('failed', 'the copy failed')
        assert task.login_refused is refused
        assert task.esxi_password == ''


# --- the run -------------------------------------------------------------------------------------

class _Esxi:
    host = 'esx1.lab'

    def __init__(self):
        self.calls = []

    def get_vm_disks_for_export(self, vm_id):
        self.calls.append('get_vm_disks_for_export')
        return {'error': 'stopped by the test after the login'}

    def get_vm(self, vm_id):
        self.calls.append('get_vm')
        return {}


def _run(monkeypatch, password):
    esxi = _Esxi()
    node = []
    monkeypatch.setattr(v2p, 'vmware_managers', {'vw1': esxi})
    monkeypatch.setattr(v2p, 'cluster_managers', {'pve-cl': types.SimpleNamespace(host='pve1.lab', api_port=8006)})
    monkeypatch.setattr(v2p, 'broadcast_sse', lambda *a, **k: None)
    monkeypatch.setattr(v2p, 'log_audit', lambda *a, **k: None)
    monkeypatch.setattr(v2p, '_pve_node_exec', lambda mgr, n, cmd, *a, **k: node.append(cmd) or (0, '', ''))
    task = v2p.V2PMigrationTask('m1414', 'vw1', 'vm-42', 'pve-cl', 'pve1', 'local-lvm', vm_name='app01',
                                config={'esxi_password': password, 'transfer_mode': 'vmkfstools_clone'})
    v2p._run_v2p_migration(task)
    return task, esxi, node


def test_a_run_with_a_wrong_password_stops_at_its_first_login_and_says_why(sshd, monkeypatch):
    s = sshd()
    _to_sshd(monkeypatch, s)
    task, esxi, node = _run(monkeypatch, WRONG)
    _settled(s, 2)
    assert s.logins() == 1, s.events
    assert task.status == 'failed' and task.login_refused is True
    assert task.error == ("ESXi refused the password for root@esx1.lab: authentication failed; check the "
                          "password before starting again, the account may lock after repeated failures")
    assert any(task.error in line for line in task.log_lines)
    # nothing else happened: the VM was not read, the node got no command
    assert esxi.calls == [] and node == []


def test_a_run_with_the_right_password_goes_on_after_one_login(sshd, monkeypatch):
    s = sshd()
    _to_sshd(monkeypatch, s)
    task, esxi, node = _run(monkeypatch, GOOD)
    assert s.logins() == 1 and s.commands == ['hostname']
    assert task.login_refused is False
    assert any('SSH OK: esx1' in line for line in task.log_lines)
    # the next step ran (and the test stopped the run there)
    assert esxi.calls == ['get_vm_disks_for_export']
    assert task.error.startswith('Cannot get VM info')


def test_a_login_esxi_does_not_answer_in_time_fails_the_run_as_a_connection_problem(sshd, monkeypatch):
    """Not 'refused the password ... check the password': the password may be right, and a
    bulk run goes on with its next guest"""
    s = sshd()
    s.answer = 'slow'
    _short_auth_timeout(monkeypatch)
    _to_sshd(monkeypatch, s)
    task, esxi, node = _run(monkeypatch, GOOD)
    _settled(s, 3)
    assert s.logins() == 1, s.events
    assert task.status == 'failed' and task.login_refused is False
    assert task.error == 'Cannot SSH to ESXi esx1.lab: SSH login to root@esx1.lab failed: Authentication timeout.'
    assert not ssh_mod.login_refused('esx1.lab', 'root', GOOD)
    assert esxi.calls == [] and node == []


def test_a_start_tries_again_where_an_earlier_run_saw_the_password_refused(sshd, monkeypatch):
    """Whoever starts a run again may have fixed what refused it (unlocked the account):
    the refusal an earlier run noted does not stop the new run's one login."""
    s = sshd()
    _to_sshd(monkeypatch, s)
    ssh_mod.note_login_refused('esx1.lab', 'root', GOOD)
    task, esxi, node = _run(monkeypatch, GOOD)
    assert s.logins() == 1 and task.login_refused is False
    assert esxi.calls == ['get_vm_disks_for_export']


# --- a bulk run ---------------------------------------------------------------------------------

@pytest.fixture
def bulk(env, monkeypatch, sshd):
    """The bulk route of tests/test_esxi_bulk.py, with the real job of each guest"""
    s = sshd()
    _to_sshd(monkeypatch, s)
    sent = []
    monkeypatch.setattr(env.module, '_run_v2p_migration', v2p._run_v2p_migration)
    monkeypatch.setattr(v2p, '_pve_node_exec', lambda mgr, n, cmd, *a, **k: sent.append(cmd) or (0, '', ''))
    return types.SimpleNamespace(base=env, sshd=s, node=sent, ebulk=ebulk, tb=tb)


def test_a_bulk_run_with_a_wrong_password_costs_one_login_and_starts_no_other_guest(bulk):
    tb, ebulk = bulk.tb, bulk.ebulk
    r = bulk.base.post(vms=['vm-1', 'vm-2', 'vm-3', 'vm-4'], width=2, esxi_password=WRONG)
    run_id = tb._started(r)['id']
    tb._wait(lambda: tb._over(run_id), seconds=20, what='the run to end')
    _settled(bulk.sshd, 2)
    assert bulk.sshd.logins() == 1, bulk.sshd.events
    run = ebulk.get(run_id)
    items = {it['vm_id']: it for it in run.items_copy()}
    failed = [it for it in items.values() if it['state'] == 'failed']
    assert len(failed) == 1 and failed[0]['note'].startswith('ESXi refused the password for root@esx1.lab')
    assert sorted(it['state'] for it in items.values()) == ['cancelled', 'cancelled', 'cancelled', 'failed']
    assert all(it['note'] == 'Not started: ESXi refused the password of the run'
               for it in items.values() if it['state'] == 'cancelled')
    assert run.state == 'stopped' and run.reason == failed[0]['note']
    assert run.password() is None
    # the target node only got the package check of the submit, nothing of a run
    assert bulk.node and all(c.rstrip().endswith('V2P_PKG_PROBE_END') for c in bulk.node), bulk.node


class _RefusedAtOnce(tb.Fleet):
    """A guest whose migration already failed on the login when the worker asks how it is
    getting on: ESXi refused the password faster than the worker came round"""

    def start(self, run, item):
        res = super().start(run, item)
        t = self.tasks[res['migration_id']]
        t.status, t.phase, t.login_refused = 'failed', 'failed', True
        t.error = v2p.esxi_password_refused('root', 'esx1.lab')
        return res


def test_a_migration_refused_before_the_worker_looked_again_starts_no_other_guest(core):
    """_settling holds the next start only while a migration is still running in its
    planning. One that has already failed on the refused password does not hold it, and
    _follow only sees it after the next poll: without a look of its own the worker would
    fill the width with more starts, each one more failed login on ESXi."""
    run, fleet = core.make(n=4, width=3, fleet=_RefusedAtOnce())
    tb._wait(lambda: run.state != 'running', what='the run to end')
    assert fleet.order == ['vm-0']
    items = {it['vm_id']: it for it in run.items_copy()}
    assert items['vm-0']['state'] == 'failed'
    assert all(items[v]['state'] == 'cancelled' and
               items[v]['note'] == 'Not started: ESXi refused the password of the run'
               for v in ('vm-1', 'vm-2', 'vm-3')), items
    assert run.state == 'stopped' and run.reason == v2p.esxi_password_refused('root', 'esx1.lab')
    assert run.password() is None


@both
def test_a_command_that_fails_after_the_login_sends_no_second_login(sshd, methods, monkeypatch):
    """MK Dec 2026 - the host took the password, then refused the session channel: the
    failed command went on to sshpass, a second login with the same password."""
    s = sshd(methods)
    monkeypatch.setattr(_Server, 'check_channel_request',
                        lambda self, kind, chanid: paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED)
    fallback = []
    monkeypatch.setattr(ha_transport, 'node_cmd', lambda argv, **kw: fallback.append(argv) or
                        types.SimpleNamespace(returncode=255, stdout='', stderr='refused'))
    rc, out, err = ssh_mod._ssh_exec('127.0.0.1', 'root', GOOD, 'hostname', port=s.port, one_login=True)
    events = _settled(s, 2)
    assert rc != 0 and 'after the login' in err, err
    assert fallback == [], 'the sshpass leg ran after the host took the password'
    assert s.logins() == 1, events
    assert not ssh_mod.login_refused('127.0.0.1', 'root', GOOD, port=s.port)
