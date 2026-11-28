"""Commands on a node (core/nodejobs.py): who they run as, how long they may take, and what
counts as an answer. Offline: fake managers and SSH clients, and one SSH server in this
process for paramiko's own wait.
MK Nov 2026
"""
import shlex
import socket
import threading
import time

import pytest

from pegaprox.core import nodejobs


class _Chan:
    def __init__(self, rc=0):
        self.rc, self.closed = rc, threading.Event()

    def close(self):
        self.closed.set()

    def shutdown_write(self):
        pass

    def recv_exit_status(self):
        return -1 if self.closed.is_set() else self.rc


class _Stream:
    def __init__(self, chan, data=b'', fail=None, drip=False):
        self.channel, self.data, self.fail, self.drip = chan, data, fail, drip

    def read(self, n=-1):
        if self.fail is not None:
            e, self.fail = self.fail, None
            raise e
        if self.drip:
            if self.channel.closed.is_set():
                return b''
            time.sleep(0.05)
            return b'x'
        d, self.data = self.data, b''
        return d

    def write(self, b):
        pass

    def flush(self):
        pass


class _Client:
    """Answers `id -u` with `uid`, every other command with `answer`: (rc, out, err), an
    exception exec_command raises, or 'drip' for one byte every 50 ms."""

    def __init__(self, uid=(0, '0\n', ''), answer=(0, 'ok\n', ''), stdout_fails=None):
        self.uid, self.answer, self.stdout_fails = uid, answer, stdout_fails
        self.cmds, self.chans, self.closed = [], [], False

    def exec_command(self, cmd, timeout=None):
        self.cmds.append(cmd)
        a = self.uid if cmd == 'id -u' else self.answer
        if isinstance(a, BaseException):
            raise a
        if a == 'drip':
            chan = _Chan()
            self.chans.append(chan)
            return _Stream(chan), _Stream(chan, drip=True), _Stream(chan)
        rc, out, err = a
        chan = _Chan(rc)
        self.chans.append(chan)
        fail = self.stdout_fails if cmd != 'id -u' else None
        return _Stream(chan), _Stream(chan, out.encode(), fail=fail), _Stream(chan, err.encode())

    def close(self):
        self.closed = True


class _Mgr:
    def __init__(self, client):
        self.client = client

    def member_node_ip(self, node):
        return '192.0.2.11' if node == 'pve1' else None

    def _ssh_connect(self, ip, **kw):
        return self.client


def _in_thread(fn, wait):
    box = {}

    def go():
        try:
            box['value'] = fn()
        except BaseException as e:      # what the call raised is the result here
            box['error'] = e
    t = threading.Thread(target=go, daemon=True)
    started = time.monotonic()
    t.start()
    t.join(wait)
    return t.is_alive(), time.monotonic() - started, box


# --- who a command runs as ----------------------------------------------------------------

@pytest.mark.parametrize('uid,lead', [('0', ['bash', '-c']), ('1000', ['sudo', '-n', 'bash', '-c'])])
def test_a_root_login_runs_the_script_itself_and_any_other_login_through_sudo_n(uid, lead):
    client = _Client(uid=(0, f'{uid}\n', ''))
    shell = nodejobs.NodeShell(_Mgr(client), 'pve1')
    # node data with quotes, a semicolon and a $: one argument of bash -c, nothing more
    script = "printf '%s\\n' \"$1\" 'it''s'; echo $(hostname) ; rm -rf -- /nothing"
    assert shell.run(script) == (0, 'ok\n', '')
    assert client.cmds[0] == 'id -u'
    assert shlex.split(client.cmds[1]) == lead + [script]


# what ~/.bashrc of a Debian login may print before every command sshd runs; longer than
# the 64 bytes NodeShell kept of the answer
BANNER = ('Welcome to pve1, a node of the storage cluster.\n'
          'Unauthorised access is prohibited and will be logged.\n\n')


@pytest.mark.parametrize('uid,lead', [('0', ['bash', '-c']), ('1000', ['sudo', '-n', 'bash', '-c'])])
def test_a_banner_of_the_login_script_before_the_uid_still_tells_who_the_login_is(uid, lead):
    client = _Client(uid=(0, f'{BANNER}{uid}\n', ''))
    shell = nodejobs.NodeShell(_Mgr(client), 'pve1')
    assert shell.run('true') == (0, 'ok\n', '')
    assert shlex.split(client.cmds[1]) == lead + ['true']
    assert not client.closed


@pytest.mark.parametrize('answer', [
    (0, BANNER, ''),                         # a banner and no uid after it
    (0, f'{BANNER}0\nlogged out\n', ''),     # the last line is what counts, and it is no uid
    (0, f"{'#' * nodejobs.UID_OUT_MAX}\n0\n", ''),   # too long to keep: the uid is cut off
    (1, '', 'id: command not found'),
    (0, '', ''),
    (0, 'root\n', ''),
    (0, '٣\n', ''),                 # a digit, but not one id prints
])
def test_a_login_whose_user_cannot_be_told_is_refused_and_closed(answer):
    client = _Client(uid=answer)
    with pytest.raises(nodejobs.NodeError, match='cannot be told'):
        nodejobs.NodeShell(_Mgr(client), 'pve1')
    assert client.closed and client.cmds == ['id -u']


def test_a_login_that_runs_no_command_is_refused_and_closed():
    client = _Client(uid=socket.timeout('timed out'))
    with pytest.raises(nodejobs.NodeError, match='no answer within 15 s'):
        nodejobs.NodeShell(_Mgr(client), 'pve1')
    assert client.closed
    client = _Client(uid=EOFError('gone'))
    with pytest.raises(nodejobs.NodeError, match='EOFError'):
        nodejobs.NodeShell(_Mgr(client), 'pve1')
    assert client.closed


def test_a_name_that_is_no_member_or_has_no_login_gets_no_shell():
    with pytest.raises(nodejobs.NodeError, match='no address'):
        nodejobs.NodeShell(_Mgr(_Client()), 'elsewhere')

    class NoLogin(_Mgr):
        def _ssh_connect(self, ip, **kw):
            kw['failure'].update(kind='auth')
    with pytest.raises(nodejobs.NodeError, match=r'cannot log in over SSH \(auth\)'):
        nodejobs.NodeShell(NoLogin(_Client()), 'pve1')


# --- how long it may take -----------------------------------------------------------------

def test_a_node_that_drips_its_answer_is_cut_at_the_deadline():
    client = _Client(answer='drip')
    shell = nodejobs.NodeShell(_Mgr(client), 'pve1')
    alive, took, box = _in_thread(lambda: shell.run('pvecm status', timeout=0.5), wait=6)
    assert not alive, 'the command went on past its deadline'
    rc, out, err = box['value']
    assert rc == 124 and out == '' and 'no answer within 0.5 s' in err
    assert client.chans[-1].closed.is_set() and took < 6


class _Unanswered:
    """exec_command waits for the answer to the exec request the way paramiko does: with
    no timeout of its own, until the login goes."""

    def __init__(self):
        self.gone = threading.Event()
        self.cmds = []

    def exec_command(self, cmd, timeout=None):
        self.cmds.append(cmd)
        self.gone.wait(30)
        raise EOFError('Channel closed.')

    def close(self):
        self.gone.set()


def test_an_exec_request_nobody_answers_is_cut_at_the_deadline():
    client = _Unanswered()
    alive, took, box = _in_thread(lambda: nodejobs.exec_bounded(client, 'id -u', None, 0.5, 64), wait=6)
    assert not alive, 'the exec request held the caller past its deadline'
    assert isinstance(box.get('error'), socket.timeout), box
    assert client.gone.is_set() and took < 6


def test_an_exec_request_a_real_ssh_server_never_answers_is_cut_at_the_deadline():
    paramiko = pytest.importorskip('paramiko')
    release = threading.Event()

    class Server(paramiko.ServerInterface):
        def check_channel_request(self, kind, chanid):
            return paramiko.OPEN_SUCCEEDED

        def check_auth_none(self, username):
            return paramiko.AUTH_SUCCESSFUL

        def get_allowed_auths(self, username):
            return 'none'

        def check_channel_exec_request(self, channel, command):
            release.wait(30)            # the answer comes long after any deadline
            return False

    a, b = socket.socketpair()
    server = paramiko.Transport(b)
    server.add_server_key(paramiko.RSAKey.generate(1024))
    threading.Thread(target=lambda: server.start_server(server=Server()), daemon=True).start()
    transport = paramiko.Transport(a)
    try:
        transport.start_client(timeout=10)
        transport.auth_none('root')

        class Client:
            # SSHClient.exec_command and close on this transport
            def exec_command(self, cmd, timeout=None):
                ch = transport.open_session(timeout=timeout)
                ch.settimeout(timeout)
                ch.exec_command(cmd)
                return ch.makefile_stdin('wb'), ch.makefile('rb'), ch.makefile_stderr('rb')

            def close(self):
                transport.close()
        alive, took, box = _in_thread(lambda: nodejobs.exec_bounded(Client(), 'id -u', None, 1.0, 64), wait=8)
        assert not alive, 'the exec request held the caller past its deadline'
        assert isinstance(box.get('error'), socket.timeout), box
        assert took < 8
    finally:
        release.set()
        transport.close()
        server.close()


@pytest.mark.parametrize('fail,rc', [(socket.timeout('timed out'), 124), (OSError('connection reset'), 255)])
def test_a_read_that_broke_off_is_no_answer_whatever_exit_status_follows(fail, rc):
    # the command ends with 0 a moment after the read gave up: half an answer is none
    client = _Client(answer=(0, 'name=pve\ndevice=0\n', ''), stdout_fails=fail)
    shell = nodejobs.NodeShell(_Mgr(client), 'pve1')
    got = shell.run('cat /etc/pve/corosync.conf', timeout=30)
    assert got[0] == rc and got[1] == '', got


@pytest.mark.parametrize('timeout', [None, 0, -1, float('inf'), float('nan'), True, '30'])
def test_a_command_without_a_usable_deadline_is_never_sent(timeout):
    client = _Client()
    with pytest.raises(ValueError):
        nodejobs.exec_bounded(client, 'true', None, timeout, 64)
    assert client.cmds == []
    shell = nodejobs.NodeShell(_Mgr(client), 'pve1')
    assert shell.run('true', timeout=timeout)[0] == 255
    assert client.cmds == ['id -u']


# --- what counts as an answer ------------------------------------------------------------

def _job():
    return nodejobs.Job(nodejobs.Board('test'), 'setup', 'admin', '198.51.100.20')


def test_every_node_with_exit_0_passes_the_step():
    job = _job()
    nodejobs.all_ok(job, 'c1', 'start', {'pve1': (0, '', ''), 'pve2': (0, 'x', '')}, ['pve1', 'pve2'], 'Started')
    assert [(s['step'], s['state'], s['message']) for s in job.view()['steps']] == \
        [('start', 'ok', 'Started: 2 node(s)')]


@pytest.mark.parametrize('answer,said', [
    ((1, '', 'unit not found'), 'pve2: unit not found'),
    ((2, 'only stdout', ''), 'pve2: only stdout'),
    ((3, '', ''), 'pve2: exit 3'),
    ((124, '', 'no answer within 60 s'), 'pve2: no answer within 60 s'),
    (None, 'pve2: no answer in time'),
    ((False, '', ''), 'pve2: no usable answer'),
    ([0, ''], 'pve2: no usable answer'),
    (0, 'pve2: no usable answer'),
])
def test_a_node_without_exit_0_fails_the_step(answer, said):
    job = _job()
    with pytest.raises(nodejobs.StepFailed) as e:
        nodejobs.all_ok(job, 'c1', 'start', {'pve1': (0, '', ''), 'pve2': answer}, ['pve1', 'pve2'], 'Started')
    assert e.value.step == 'start' and said in e.value.message
    assert job.view()['steps'] == []


def test_a_step_on_no_node_at_all_is_no_success():
    job = _job()
    with pytest.raises(nodejobs.StepFailed, match='no node'):
        nodejobs.all_ok(job, 'c1', 'start', {}, [], 'Started')
    assert job.view()['steps'] == []


class _Shell:
    def __init__(self, node, wait=0.0):
        self.node, self.wait, self.closed = node, wait, threading.Event()

    def run(self, script, data=None, timeout=None, limit=None):
        time.sleep(self.wait)
        return 0, '', ''

    def close(self):
        self.closed.set()


def test_a_node_past_the_budget_of_the_fan_out_has_no_answer(monkeypatch):
    monkeypatch.setattr(nodejobs, 'budget', lambda count, each: 0.3)
    shells = {'pve1': _Shell('pve1'), 'pve2': _Shell('pve2', wait=2)}
    res = nodejobs.per_node(shells, lambda s: s.run('true'))
    assert res == {'pve1': (0, '', ''), 'pve2': None}
    with pytest.raises(nodejobs.StepFailed, match='pve2: no answer in time'):
        nodejobs.all_ok(_job(), 'c1', 'start', res, ['pve1', 'pve2'], 'Started')


def test_a_login_that_comes_in_after_the_fan_out_gave_up_is_closed_again(monkeypatch):
    monkeypatch.setattr(nodejobs, 'budget', lambda count, each: 0.3)
    opened = {}

    def opener(mgr, node):
        time.sleep(1.0 if node == 'pve2' else 0)
        opened[node] = _Shell(node)
        return opened[node]
    shells, errors = nodejobs.open_shells(object(), ['pve1', 'pve2'], opener=opener)
    assert list(shells) == ['pve1'] and errors == {'pve2': 'node pve2: no SSH login in time'}
    deadline = time.monotonic() + 5
    while 'pve2' not in opened and time.monotonic() < deadline:
        time.sleep(0.05)
    assert opened['pve2'].closed.wait(5), 'the late login stayed open'
    assert not shells['pve1'].closed.is_set()


def test_an_opener_that_hands_out_nothing_is_an_error():
    shells, errors = nodejobs.open_shells(object(), ['pve1'], opener=lambda m, n: None)
    assert shells == {} and errors == {'pve1': 'node pve1: no SSH login'}
