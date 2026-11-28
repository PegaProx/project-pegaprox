"""_ssh_connect closes the client it made when a deadline of its caller cuts it off.

A gevent Timeout is no Exception, so it went past every except of the connect loop: a
client cut off in the middle of the login, or right after it while the host key was being
saved, stayed logged in on the node with nobody holding it to close it. The multipath
status gives a node 30 s, less than a NodeShell login may take with its retry. An
ordinary failure and a login that went through come back as before.

MK Nov 2026
"""
import threading
import types

import gevent
import pytest
from gevent import Timeout

from test_node_exec_stored_key_1224 import _real_manager


def _paramiko(monkeypatch, connect):
    """A paramiko whose SSHClient.connect is `connect`; returns (the clients it made, the
    connection slots)."""
    import paramiko
    import pegaprox.core.manager as manager_mod
    from pegaprox import globals as g
    made = []

    class Ssh:
        def __init__(self):
            self.closed = False
            made.append(self)

        def set_missing_host_key_policy(self, *a):
            pass

        def connect(self, **kw):
            connect()

        def close(self):
            self.closed = True

    loads = types.SimpleNamespace(from_private_key=lambda f: object())
    fake = types.SimpleNamespace(SSHClient=Ssh, ssh_exception=paramiko.ssh_exception,
                                 RSAKey=loads, Ed25519Key=loads, ECDSAKey=loads)
    monkeypatch.setattr(manager_mod, 'get_paramiko', lambda: fake)
    monkeypatch.setattr('pegaprox.utils.ssh_security.apply_host_key_policy', lambda c, p: None)
    monkeypatch.setattr('pegaprox.utils.ssh_security.persist_host_keys', lambda c: None)
    slots = threading.Semaphore(2)
    monkeypatch.setattr(g, '_ssh_semaphore', slots)
    return made, slots


def _all_slots_free(slots):
    return all(slots.acquire(blocking=False) for _ in range(2))


def test_a_deadline_in_the_middle_of_the_login_closes_the_client(db, monkeypatch):
    made, slots = _paramiko(monkeypatch, lambda: gevent.sleep(5))
    m = _real_manager()
    deadline = Timeout(0.2)
    with pytest.raises(Timeout) as raised:
        with deadline:
            m._ssh_connect('10.0.0.7', retries=2, retry_delay=0.01, failure={})
    # the caller's own deadline, not another try or a None
    assert raised.value is deadline
    assert len(made) == 1 and made[0].closed
    assert _all_slots_free(slots)


def test_a_deadline_right_after_the_login_closes_the_client(db, monkeypatch):
    made, slots = _paramiko(monkeypatch, lambda: None)

    def saving_the_host_key(client):
        raise Timeout()
    monkeypatch.setattr('pegaprox.utils.ssh_security.persist_host_keys', saving_the_host_key)
    m = _real_manager()
    with pytest.raises(Timeout):
        m._ssh_connect('10.0.0.7', retries=1, failure={})
    assert len(made) == 1 and made[0].closed
    assert _all_slots_free(slots)


def test_a_login_that_went_through_is_handed_out_open(db, monkeypatch):
    made, _slots = _paramiko(monkeypatch, lambda: None)
    client = _real_manager()._ssh_connect('10.0.0.7', retries=1, failure={})
    assert client is made[0] and not client.closed


def test_a_refused_login_is_still_a_none_with_the_reason(db, monkeypatch):
    import paramiko

    def refuse():
        raise paramiko.ssh_exception.AuthenticationException('Authentication failed.')
    made, slots = _paramiko(monkeypatch, refuse)
    failure = {}
    assert _real_manager()._ssh_connect('10.0.0.7', retries=2, failure=failure) is None
    assert failure['kind'] == 'auth' and failure['refused'] is True
    assert len(made) == 1
    assert _all_slots_free(slots)
