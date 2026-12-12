"""A root login whose ~/.bashrc prints a banner still runs its commands without sudo.

Debian's bash reads ~/.bashrc for a command sshd runs, so whatever it prints comes before the
answer of `id -u`. The node update, the reboot after it and the node reboot route, the SMBIOS
helpers, the PBS update and the QNetd host took the whole answer for the uid: a root login
with a banner read as some other user and got `sudo`, which a stock Proxmox VE node does not
have. The uid is the last non-empty line now, and only digits are one; an answer without one
reads as before, as a login that is not root.
"""
import time
import types
from unittest.mock import MagicMock

import pytest

from _multipath_node import _Chan, _File
from pegaprox.utils.ssh import login_uid
import gevent

# longer than the 64 bytes the QNetd host kept of the answer
BANNER = ('Welcome to pve1, a node of the storage cluster.\n'
          'Unauthorised access is prohibited and will be logged.\n\n')

ROOT = BANNER + '0\n'
ANSWERS = [
    pytest.param(ROOT, True, id='root behind a banner'),
    pytest.param('0\n', True, id='root'),
    pytest.param('1000\n', False, id='another user'),
    pytest.param(BANNER + '1000\n', False, id='another user behind a banner'),
    pytest.param(BANNER, False, id='a banner and no uid'),
    pytest.param(BANNER + '0\nlogged out\n', False, id='the last line is no uid'),
    pytest.param('', False, id='no answer'),
]


class _Shutdown:
    def __init__(self, sent):
        self.sent = sent

    def get_pty(self):
        pass

    def settimeout(self, t):
        pass

    def exec_command(self, cmd):
        self.sent.append(cmd)

    def recv(self, n):
        return b''

    def close(self):
        pass


class _Login:
    """An SSH client whose `id -u` answers `answer`; every command, the ones on a channel of
    its transport too, lands in `sent`"""

    def __init__(self, answer, sent=None, rc=0):
        self.answer, self.rc = answer.encode(), rc
        self.sent = [] if sent is None else sent

    def connect(self, **kw):
        pass

    def exec_command(self, cmd, *a, **k):
        self.sent.append(cmd)
        chan = _Chan(self.rc if cmd == 'id -u' else 0)
        out = self.answer if cmd == 'id -u' else b''
        if cmd.endswith('sign --name pve'):
            out = b'{"ok": true, "crt_b64": "eA=="}'
        return _File(chan=chan), _File(out, chan), _File(b'', chan)

    def get_transport(self):
        return types.SimpleNamespace(open_session=lambda: _Shutdown(self.sent))

    def close(self):
        pass


class _NoWait:
    def __getattr__(self, name):
        return getattr(time, name)

    @staticmethod
    def sleep(_s):
        pass


def test_the_uid_is_the_last_line_and_only_digits_are_one():
    assert login_uid(ROOT) == '0' and login_uid(b'1000\r\n') == '1000'
    assert login_uid(BANNER) is None and login_uid('') is None and login_uid(None) is None
    assert login_uid('0\nroot\n') is None and login_uid('٣\n') is None
    assert login_uid('0\n[... output truncated at 64 of 99+ bytes ...]') is None


# --- the node update and its reboot -------------------------------------------------------

@pytest.mark.parametrize('answer, root', ANSWERS)
def test_the_node_update_and_its_reboot_run_without_sudo_as_root(monkeypatch, answer, root):
    import pegaprox.core.manager as mgrmod
    from pegaprox.core.manager import PegaProxManager, UpdateTask
    monkeypatch.setattr(mgrmod, 'time', _NoWait())
    sent, logins = [], []
    m = PegaProxManager.__new__(PegaProxManager)
    m.logger = MagicMock()
    m.nodes_in_maintenance = {}
    m._get_node_ip = lambda node: '10.0.0.5'
    m._ssh_connect = lambda ip, **kw: logins.append(ip) or _Login(answer, sent)
    # needrestart is not installed: the reboot is forced
    m._ssh_execute = lambda ssh, cmd, task=None: (sent.append(cmd) or
                                                  (1 if 'dpkg -s needrestart' in cmd else 0, '', ''))
    m._wait_for_node_online = lambda node, **kw: True
    m._schedule_update_clear = lambda node, task: None
    m.exit_maintenance_mode = MagicMock(return_value=True)
    task = UpdateTask('pve1', reboot=True)
    PegaProxManager._perform_node_update(m, 'pve1', task)
    assert task.status == 'completed', task.error
    # the update and the reboot each log in and ask who they are
    assert len(logins) == 2 and sent.count('id -u') == 2
    apt = [c for c in sent if 'apt-get' in c]
    assert len(apt) == 4
    assert all(c.startswith('sudo ') is not root for c in apt), apt
    assert sent[-1] == ('shutdown -r now' if root else 'sudo shutdown -r now')


# --- the node reboot route ----------------------------------------------------------------

@pytest.mark.parametrize('answer, root', ANSWERS)
def test_the_node_reboot_runs_without_sudo_as_root(api, seed, monkeypatch, answer, root):
    import pegaprox.api.vms as vms_api
    monkeypatch.setattr(vms_api.time, 'sleep', lambda s: gevent.sleep(0))
    client = _Login(answer)
    m = api.make_fake_manager('c1')
    m.nodes_in_maintenance = {'pve1': types.SimpleNamespace(status='completed')}
    m._get_node_ip = lambda n: '10.0.0.11'
    m._ssh_connect = lambda ip, **k: client
    api.set_manager('c1', m)
    r = api.as_user(seed.user('root1', role='admin')).post('/api/clusters/c1/nodes/pve1/action/reboot')
    assert r.status_code == 200, r.data
    assert client.sent == ['id -u', 'shutdown -r now' if root else 'sudo shutdown -r now']


# --- the SMBIOS helpers -------------------------------------------------------------------

@pytest.mark.parametrize('answer, root', ANSWERS)
def test_the_smbios_helpers_run_without_sudo_as_root(answer, root):
    from pegaprox.api.nodes import _ssh_sudo_prefix
    ssh = _Login(answer)
    assert _ssh_sudo_prefix(ssh) == ('' if root else 'sudo -n ')
    assert ssh.sent == ['id -u']


# --- the PBS update -----------------------------------------------------------------------

@pytest.mark.parametrize('answer, root', ANSWERS)
def test_the_pbs_update_runs_without_sudo_as_root(answer, root):
    from pegaprox.core.pbs import PBSManager
    from pegaprox.models.tasks import UpdateTask
    client = _Login(answer)
    pbs = PBSManager.__new__(PBSManager)
    pbs.host, pbs.ssh_port, pbs.name = '192.0.2.20', 22, 'pbs1'
    pbs._ssh_connect = lambda: (client, None)
    task = UpdateTask('pbs1', False)
    PBSManager._perform_update(pbs, task)
    assert task.status == 'completed', task.error
    apt = [c for c in client.sent if 'apt-get' in c]
    assert len(apt) == 4
    assert all(c.startswith('sudo ') is not root for c in apt), apt


# --- the QNetd host -----------------------------------------------------------------------

@pytest.mark.parametrize('answer, root', ANSWERS)
def test_the_qnetd_helper_runs_without_sudo_as_root(monkeypatch, answer, root):
    import pegaprox.utils.ssh_security as sec
    from pegaprox.core import qnetd
    client = _Login(answer)
    monkeypatch.setattr(sec, 'secure_ssh_client', lambda pk: client)
    monkeypatch.setattr(sec, 'persist_host_keys', lambda c: None)
    tr = qnetd.SshTransport({'ssh_host': '192.0.2.30', 'ssh_port': 22, 'ssh_user': 'root',
                             'password': 'hunter2-secret'})
    assert tr.call('sign', name='pve', data={'crq_b64': 'Y3Jx'})['ok']
    sign = next(c for c in client.sent if c.endswith('sign --name pve'))
    assert sign == ('' if root else 'sudo -n ') + f'{qnetd.HELPER_PATH} sign --name pve'


def test_the_qnetd_helper_keeps_sudo_where_id_failed(monkeypatch):
    # a uid on a failed `id -u` is no answer, as before
    import pegaprox.utils.ssh_security as sec
    from pegaprox.core import qnetd
    client = _Login(ROOT, rc=1)
    monkeypatch.setattr(sec, 'secure_ssh_client', lambda pk: client)
    monkeypatch.setattr(sec, 'persist_host_keys', lambda c: None)
    tr = qnetd.SshTransport({'ssh_host': '192.0.2.30', 'ssh_port': 22, 'ssh_user': 'root',
                             'password': 'hunter2-secret'})
    tr.call('sign', name='pve', data={'crq_b64': 'Y3Jx'})
    assert f'sudo -n {qnetd.HELPER_PATH} sign --name pve' in client.sent
