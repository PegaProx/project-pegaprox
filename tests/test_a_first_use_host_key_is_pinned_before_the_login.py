"""The paramiko trust-on-first-use policy kept a new host key in the client's memory and
left writing it to persist_host_keys(), which every caller runs once connect() returned.
A host that turned the login down (PermitRootLogin prohibit-password, a wrong user or
password) made connect() raise, so the key never reached config/.ssh_known_hosts, and the
same happened on a full config volume, which the writability check does not see. Every
later connect was a first use again: any key answering at the address was taken and sent
the stored root password.

The policy now writes the pin between key exchange and the login, under the rules
verify_transport_host_key already keeps: the file is read again in the lock, a pin that
landed meanwhile decides, and a key that cannot be written is refused before any
credential goes out.

The host is an sshd on this machine (paramiko's server) that records every password it
is sent and refuses them all, or takes them where it is told to.
"""
import errno
import os
import socket
import threading

import paramiko
import pytest

import pegaprox.utils.ssh_security as sec

PASSWORD = 'root-password-of-12'


class Sshd:
    """One address and port; `key` is the host key the next connection is shown."""

    def __init__(self, accept=False):
        self.key = paramiko.ECDSAKey.generate()
        self.accept = accept
        self.passwords = []
        self.sock = socket.socket()
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.name = f'[127.0.0.1]:{self.port}'
        self.transports = []
        threading.Thread(target=self._accept, daemon=True).start()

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
        try:
            t.start_server(server=_Login(self))
            t.accept(5)
        except Exception:
            pass
        t.close()

    def close(self):
        self.sock.close()
        for t in self.transports:
            t.close()


class _Login(paramiko.ServerInterface):
    def __init__(self, sshd):
        self.sshd = sshd

    def get_allowed_auths(self, username):
        return 'password'

    def check_auth_password(self, username, password):
        self.sshd.passwords.append((username, password))
        return paramiko.AUTH_SUCCESSFUL if self.sshd.accept else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED


@pytest.fixture
def known_hosts(tmp_path, monkeypatch):
    folder = tmp_path / 'config'
    folder.mkdir()
    path = str(folder / '.ssh_known_hosts')
    monkeypatch.setattr(sec, '_KNOWN_HOSTS', path)
    monkeypatch.setattr(sec, 'strict_host_keys_enabled', lambda: False)
    monkeypatch.setattr(sec, 'pins_host_keys_here', lambda: True)
    return path


@pytest.fixture
def sshd():
    s = Sshd()
    yield s
    s.close()


def _client():
    client = paramiko.SSHClient()
    sec.apply_host_key_policy(client, paramiko)
    return client


def _connect(client, sshd):
    try:
        client.connect('127.0.0.1', port=sshd.port, username='root', password=PASSWORD, timeout=10,
                       banner_timeout=10, auth_timeout=10, allow_agent=False, look_for_keys=False)
        sec.persist_host_keys(client)
    finally:
        client.close()


def _pins(path):
    hk = paramiko.hostkeys.HostKeys()
    if os.path.exists(path):
        hk.load(path)
    return hk


def test_a_host_that_refuses_the_login_is_pinned_all_the_same(known_hosts, sshd):
    with pytest.raises(paramiko.AuthenticationException):
        _connect(_client(), sshd)

    assert sshd.passwords == [('root', PASSWORD)]
    assert _pins(known_hosts).lookup(sshd.name)[sshd.key.get_name()] == sshd.key


def test_then_another_key_at_that_address_is_sent_no_password(known_hosts, sshd):
    with pytest.raises(paramiko.AuthenticationException):
        _connect(_client(), sshd)
    genuine = sshd.key
    sshd.passwords.clear()
    sshd.key = paramiko.ECDSAKey.generate()           # somebody else answers there now

    with pytest.raises(paramiko.BadHostKeyException):
        _connect(_client(), sshd)

    assert sshd.passwords == []
    assert _pins(known_hosts).lookup(sshd.name)[genuine.get_name()] == genuine


def test_a_pin_that_cannot_be_written_sends_no_password(known_hosts, sshd, monkeypatch):
    def no_space(self, filename):
        raise OSError(errno.ENOSPC, 'No space left on device')
    monkeypatch.setattr(paramiko.hostkeys.HostKeys, 'save', no_space)

    with pytest.raises(paramiko.SSHException, match='could not be written'):
        _connect(_client(), sshd)

    assert sshd.passwords == []
    assert not os.path.exists(known_hosts)
    assert sorted(os.listdir(os.path.dirname(known_hosts))) == []


def test_a_pin_that_landed_since_the_client_was_made_decides(known_hosts, sshd):
    client = _client()                                # loaded the file while it was empty
    other = paramiko.ECDSAKey.generate()
    hk = paramiko.hostkeys.HostKeys()
    hk.add(sshd.name, other.get_name(), other)
    hk.save(known_hosts)

    with pytest.raises(paramiko.BadHostKeyException):
        _connect(client, sshd)

    assert sshd.passwords == []
    assert _pins(known_hosts).lookup(sshd.name)[other.get_name()] == other


def test_a_host_that_takes_the_login_is_pinned_once(known_hosts):
    sshd = Sshd(accept=True)
    try:
        _connect(_client(), sshd)
        with open(known_hosts) as f:
            first = f.read()
        _connect(_client(), sshd)
        with open(known_hosts) as f:
            assert f.read() == first
    finally:
        sshd.close()

    assert sshd.passwords == [('root', PASSWORD)] * 2
    assert _pins(known_hosts).lookup(sshd.name)[sshd.key.get_name()] == sshd.key
