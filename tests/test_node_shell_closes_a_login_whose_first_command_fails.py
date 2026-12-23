"""NodeShell closes the SSH login when its `id -u` raises.

The login was open by then and nothing held the shell yet, so a node that took the login
and then did not answer (or a deadline of the caller that ran out in that moment) left the
session open for as long as the node kept it. An ordinary error comes back as NodeError,
the deadline of the caller as itself.

MK Nov 2026
"""
import socket
import types

import pytest
from gevent import Timeout

from pegaprox.core import nodejobs, qnetd


class _Client:
    def __init__(self, exc):
        self.exc, self.closed = exc, False

    def exec_command(self, cmd, timeout=None):
        raise self.exc

    def close(self):
        self.closed = True


def _mgr(client):
    return types.SimpleNamespace(member_node_ip=lambda n: '10.0.0.1',
                                 _ssh_connect=lambda ip, **k: client)


# the last one is the deadline of the multipath status of one node, which ends it from outside
@pytest.mark.parametrize('exc, raised', [
    (socket.timeout('no answer within 15 s'), nodejobs.NodeError),
    (EOFError(), nodejobs.NodeError),
    (Timeout(), Timeout),
])
def test_the_login_is_closed_when_id_u_raises(exc, raised):
    client = _Client(exc)
    with pytest.raises(raised):
        nodejobs.NodeShell(_mgr(client), 'pve1')
    assert client.closed


def test_qdevice_still_reaches_the_same_shell():
    assert qnetd.NodeShell is nodejobs.NodeShell
