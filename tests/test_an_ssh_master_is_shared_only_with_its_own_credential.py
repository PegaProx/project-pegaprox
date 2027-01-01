"""A call rides an OpenSSH master connection only when it holds the credential that opened it.

An ssh that finds a master at its ControlPath runs the command inside that connection and
does not log in, so the password it was handed is never looked at. The socket was named
after user, host and port alone, in one directory for the whole process. A cluster whose
API placed one of its nodes at the address of another tenant's ESXi host therefore had its
node command run there as root, in the connection the owner's password had opened up to
five minutes before, while the host refused the cluster's own password at every login.

The credential is part of the socket name now, as an HMAC under a key only this process
holds. A call with another password finds no master and has to log in itself, and a call
with none gets no sharing at all.

MK Jan 2027
"""
import hashlib
import types
from unittest.mock import MagicMock

import pytest

from pegaprox.utils import ssh_pool

HOST = '10.20.0.5'
OWNER, OTHER = 'the-owners-password', 'another-tenants-password'


@pytest.fixture
def cm_dir(monkeypatch, tmp_path):
    monkeypatch.setattr(ssh_pool, '_cm_dir', str(tmp_path))
    return str(tmp_path)


def _control_path(argv):
    paths = [a.split('=', 1)[1] for a in argv if a.startswith('ControlPath=')]
    assert len(paths) == 1, f'no connection sharing in {argv}'
    return paths[0]


def test_the_socket_is_named_after_the_credential_too(cm_dir):
    owner = _control_path(ssh_pool.controlmaster_args(HOST, 'root', OWNER))
    assert owner == _control_path(ssh_pool.controlmaster_args(HOST, 'root', OWNER))
    for credential in (OTHER, OWNER + ' ', OWNER.encode() + b'\0'):
        assert _control_path(ssh_pool.controlmaster_args(HOST, 'root', credential)) != owner


@pytest.mark.parametrize('credential', ['', None, b''])
def test_no_credential_shares_nothing(cm_dir, credential):
    # one socket for everybody who came without a password is the hole itself
    assert ssh_pool.controlmaster_args(HOST, 'root', credential) == []


def test_a_credential_is_not_optional():
    with pytest.raises(TypeError):
        ssh_pool.controlmaster_args(HOST, 'root')


def test_the_socket_name_says_nothing_of_the_credential(cm_dir, monkeypatch):
    path = _control_path(ssh_pool.controlmaster_args(HOST, 'root', OWNER))
    assert OWNER not in path
    # nor a plain digest of it, which a word list could be checked against
    assert not any(hashlib.new(h, OWNER.encode()).hexdigest()[:16] in path
                   for h in ('md5', 'sha1', 'sha256', 'sha512'))
    monkeypatch.setattr(ssh_pool, '_cm_key', b'\1' * 32)     # what a second process draws
    assert _control_path(ssh_pool.controlmaster_args(HOST, 'root', OWNER)) != path


def test_the_socket_path_fits_whatever_the_host_is_called(monkeypatch):
    # sun_path has 108 bytes, and while a master comes up it listens on the name with 17
    # random characters appended; %C becomes 40 hex digits
    host = 'esxi-' + 'a' * 58 + '.' + 'b' * 63 + '.example.com'
    for d in ssh_pool._CM_DIR_CANDIDATES:
        monkeypatch.setattr(ssh_pool, '_cm_dir', d)
        path = _control_path(ssh_pool.controlmaster_args(host, 'root', OWNER))
        assert host not in path and path.endswith('-%C')
        assert len(path) - 2 + 40 + 17 < 108


@pytest.fixture
def system_ssh_only(monkeypatch, cm_dir):
    """Every paramiko login fails, which sends _ssh_exec to its sshpass leg; the command
    lines both callers build are kept, with the SSHPASS each gives, and nothing runs."""
    import socket
    import paramiko
    import pegaprox.core.ha_transport as ha_transport
    import pegaprox.utils.ssh as ssh_mod

    monkeypatch.setattr(ssh_mod, '_logins_refused', {}, raising=False)
    monkeypatch.setattr(socket, 'create_connection',
                        lambda *a, **k: (_ for _ in ()).throw(OSError('no network in tests')))
    client = MagicMock()
    client.return_value.connect.side_effect = OSError('Authentication failed.')
    monkeypatch.setattr(paramiko, 'SSHClient', client)
    monkeypatch.setattr(ha_transport, 'guard_ssh', lambda *a, **k: None)
    calls = []

    def node_cmd(argv, **kw):
        calls.append((list(argv), kw.get('env', {}).get('SSHPASS')))
        return types.SimpleNamespace(returncode=0, stdout='ok', stderr='')
    monkeypatch.setattr(ha_transport, 'node_cmd', node_cmd)
    return calls


def test_a_node_command_does_not_ride_a_master_of_another_password(system_ssh_only):
    from pegaprox.utils.ssh import _ssh_exec
    for password in (OWNER, OWNER, OTHER):
        assert _ssh_exec(HOST, 'root', password, 'uptime', use_controlmaster=True)[0] == 0
    (first, p1), (again, p2), (other, p3) = ((_control_path(a), pw) for a, pw in system_ssh_only)
    assert (p1, p2, p3) == (OWNER, OWNER, OTHER)
    assert first == again, 'the same credential no longer shares its connection'
    assert other != first


def test_an_esxi_command_does_not_ride_a_master_of_another_password(system_ssh_only):
    from pegaprox.core.v2p import _ssh_esxi_exec
    for password in (OWNER, OWNER, OTHER):
        assert _ssh_esxi_exec(HOST, 'root', password, 'uptime')[0] == 0
    (first, p1), (again, p2), (other, p3) = ((_control_path(a), pw) for a, pw in system_ssh_only)
    assert (p1, p2, p3) == (OWNER, OWNER, OTHER)
    assert first == again, 'the same credential no longer shares its connection'
    assert other != first


def test_a_node_command_of_another_tenant_finds_no_master_of_an_esxi_migration(system_ssh_only):
    # what a migration sends to the ESXi host and what the node-exec leg sends, for one
    # host and one login: the same password shares, another one does not
    from pegaprox.core.v2p import _ssh_esxi_exec
    from pegaprox.utils.ssh import _ssh_exec
    _ssh_esxi_exec(HOST, 'root', OWNER, 'uptime')
    _ssh_exec(HOST, 'root', OWNER, 'uptime', use_controlmaster=True)
    _ssh_exec(HOST, 'root', OTHER, 'uptime', use_controlmaster=True)
    esxi, node, other = (_control_path(a) for a, _pw in system_ssh_only)
    assert esxi == node and other != esxi
