"""No other account of a node can read a custom script while it runs there.

A custom script runs as root and carries what its job needs: a backup repository's
password, an API token, a registry login. Its file was made in /tmp by SFTP, under the
node's umask (0644), and then chmodded to 0755, so anyone with a local account on the node
could list /tmp and read it until the run ended. A failed upload or run left it behind.

The node below keeps every mode the script's file ever had. What must hold: none of them
has a bit for group or others, the owner can still execute it, and the file is gone at the
end, after a failed upload too. A path the node answers that mktemp would not make runs
nothing.

MK Jan 2027
"""
import itertools
import re
from unittest.mock import MagicMock

import pytest

from pegaprox.utils.auth import hash_password

PW = 'pw-123456'
SECRET = "export PBS_PASSWORD='backup-server-secret'\n"


class _Out:
    def __init__(self, data=b'', rc=0):
        self._data = data
        self.channel = MagicMock()
        self.channel.recv_exit_status.return_value = rc

    def read(self, _n=-1):
        data, self._data = self._data, b''
        return data


class _Node:
    """A node's /tmp over SSH and SFTP: the modes each file had, the commands that ran."""
    UMASK = 0o022

    def __init__(self, sftp_fails=False, mktemp_says=None):
        self.files = {}
        self.modes = {}
        self.ran = []
        self.closed = False
        self.sftp_fails = sftp_fails
        self.mktemp_says = mktemp_says
        self._names = (f'{n:012d}' for n in itertools.count(1))

    def _mode(self, path, mode):
        self.files.setdefault(path, '')
        self.modes.setdefault(path, []).append(mode)

    def exec_command(self, cmd, timeout=None):
        made = re.fullmatch(r'umask 077 && mktemp (/tmp/\S*?)(X+)(\.\w+)?', cmd)
        if made:
            if self.mktemp_says is not None:
                return _Out(), _Out(self.mktemp_says.encode() + b'\n'), _Out()
            path = made.group(1) + next(self._names)[:len(made.group(2))] + (made.group(3) or '')
            self._mode(path, 0o600)
            return _Out(), _Out(path.encode() + b'\n'), _Out()
        gone = re.fullmatch(r'rm -f (\S+)', cmd)
        if gone:
            self.files.pop(gone.group(1), None)
            return _Out(), _Out(), _Out()
        self.ran.append((cmd, dict(self.files)))
        return _Out(), _Out(b'done\n'), _Out()

    def open_sftp(self):
        return self

    def close(self):
        self.closed = True

    def file(self, path, _mode='r'):
        node = self
        if node.sftp_fails:
            raise IOError('Failure')
        if path not in node.files:
            node._mode(path, 0o666 & ~node.UMASK)

        class _File:
            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                return False

            def write(self, data):
                node.files[path] += data
        return _File()

    def chmod(self, path, mode):
        self._mode(path, mode)


@pytest.fixture
def run(api, seed):
    """Stores a script holding SECRET and runs it on cluster_1's one node; (answer, node)."""
    salt, h = hash_password(PW)
    seed.db.save_user('root', {'password_salt': salt, 'password_hash': h, 'role': 'admin',
                               'tenant_id': 'default', 'enabled': True, 'permissions': []})
    u = seed.db.get_user('root')
    u['username'] = 'root'
    root = api.as_user(u)
    seed.db.execute('''INSERT INTO clusters (id, name, host, user, pass_encrypted)
                       VALUES ('cluster_1', 'cluster_1', '10.0.0.1', 'root@pam', 'x')''')

    def _run(script_type='bash', **node_kw):
        node = _Node(**node_kw)
        m = api.make_fake_manager('cluster_1')
        m.host, m.api_port = '10.0.0.1', 8006
        m.config.name = 'cluster_1'
        status = MagicMock(status_code=200)
        status.json.return_value = {'data': [{'type': 'node', 'name': 'pve1'}]}
        m._create_session.return_value.get.return_value = status
        m._get_node_ip.return_value = '192.0.2.10'
        m._ssh_connect.return_value = node
        api.set_manager('cluster_1', m)

        assert root.get('/api/clusters/cluster_1/scripts').status_code == 200
        made = root.post('/api/clusters/cluster_1/scripts',
                         json={'name': 'backup', 'type': script_type, 'content': SECRET})
        assert made.status_code == 200, made.get_data(as_text=True)
        r = root.post(f"/api/clusters/cluster_1/scripts/{made.get_json()['id']}/run",
                      json={'password': PW})
        assert r.status_code == 200, r.get_data(as_text=True)
        return r.get_json(), node
    return _run


@pytest.mark.parametrize('script_type, interpreter, ext',
                         [('bash', 'bash', '.sh'), ('python', 'python3', '.py')])
def test_the_script_runs_from_a_file_only_its_owner_reads(run, script_type, interpreter, ext):
    answer, node = run(script_type)

    assert answer['success'] is True and answer['results'][0]['output'] == 'done\n', answer
    (cmd, files), = node.ran
    path, = files
    assert cmd == f'{interpreter} {path} 2>&1' and path.endswith(ext)
    assert files[path] == SECRET, 'what ran on the node is not the stored script'
    assert [oct(m) for m in node.modes[path] if m & 0o077] == [], \
        'the script was open to other accounts of the node'
    assert node.modes[path][-1] == 0o700, 'the owner lost x: a script that calls "$0" fails'


def test_the_script_is_gone_after_the_run(run):
    _answer, node = run()

    assert node.files == {} and node.closed


def test_a_failed_upload_leaves_no_file_and_runs_nothing(run):
    answer, node = run(sftp_fails=True)

    assert answer['success'] is False and answer['results'][0]['error'] == 'Failure', answer
    assert node.ran == []
    assert node.files == {} and node.closed


@pytest.mark.parametrize('says', ['/tmp/pegaprox_script_x; reboot.sh', '/etc/shadow', ''])
def test_a_path_mktemp_would_not_make_runs_nothing(run, says):
    answer, node = run(mktemp_says=says)

    assert answer['success'] is False, answer
    assert 'private temporary file' in answer['results'][0]['error']
    assert node.ran == [] and node.files == {} and node.closed
