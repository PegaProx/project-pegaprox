"""The keyboard-interactive way into a migration host dials with a connect timeout.

xhm._connect_ssh tries a key, then keyboard-interactive, then a password. The middle one
opened paramiko.Transport((host, port)), whose connect has no timeout: a host that drops the
packets held the migration for the kernel's SYN retries (about 127 s) on top of the 30 s of
each other way in. The Transport gets a socket dialled with a 30 s timeout now, as
utils/ssh.py does it.

MK Dec 2026
"""
import socket
import types

import paramiko
import pytest


def test_the_transport_gets_a_socket_dialled_with_a_timeout(monkeypatch):
    from pegaprox.core import xhm
    dials, handed = [], []

    def create_connection(addr, timeout=None, **kw):
        dials.append((addr, timeout))
        raise socket.timeout('timed out')      # the host drops the packets

    def transport(arg):
        handed.append(arg)
        raise OSError('not in a test')

    def connect(self, hostname, **kw):
        raise paramiko.AuthenticationException('not in a test')
    monkeypatch.setattr(socket, 'create_connection', create_connection)
    monkeypatch.setattr(paramiko, 'Transport', transport)
    monkeypatch.setattr(paramiko.SSHClient, 'connect', connect)

    with pytest.raises(paramiko.AuthenticationException):
        xhm._connect_ssh('10.255.255.1', 'root', 'pw', port=22)

    assert dials == [(('10.255.255.1', 22), 30)]
    assert handed == [], f'a Transport dialled on its own, without a timeout: {handed}'


def test_a_host_that_answers_gets_its_transport_on_that_socket(monkeypatch):
    from pegaprox.core import xhm
    sock = types.SimpleNamespace()
    handed = []
    monkeypatch.setattr(socket, 'create_connection', lambda addr, timeout=None, **kw: sock)

    def transport(arg):
        handed.append(arg)
        raise OSError('not in a test')
    monkeypatch.setattr(paramiko, 'Transport', transport)
    monkeypatch.setattr(paramiko.SSHClient, 'connect',
                        lambda self, hostname, **kw: (_ for _ in ()).throw(
                            paramiko.AuthenticationException('not in a test')))

    with pytest.raises(paramiko.AuthenticationException):
        xhm._connect_ssh('10.0.0.9', 'root', 'pw', port=22)
    assert handed == [sock]
