"""The SSH fence of a node counts only when the node took the poweroff: ssh answered 0,
or the node closed the session while it went down. A login that never happened, refused,
timed out or stopped at the host key, is no fence, and the recovery must not log one."""
import types

import pytest

import pegaprox.core.manager as mgrmod

from tests.test_node_commands_use_the_cluster_ssh_port import _mgr

FENCE = {'fencing': {'pve2': {'type': 'ssh', 'host': '10.0.0.12', 'user': 'root'}}}


@pytest.fixture
def fence(monkeypatch):
    class _Time:
        def __getattr__(self, name):
            import time
            return getattr(time, name)

        @staticmethod
        def sleep(_s):
            import gevent
            gevent.sleep(0)
    monkeypatch.setattr(mgrmod, 'time', _Time())

    def run(returncode, stderr):
        monkeypatch.setattr(mgrmod, 'node_cmd', lambda argv, **kw: types.SimpleNamespace(
            returncode=returncode, stdout=b'', stderr=stderr))
        return _mgr(None, ha_config=FENCE)._ha_fence_node('pve2')
    return run


@pytest.mark.parametrize('returncode, stderr', [
    (0, b''),
    (255, b'Connection to 10.0.0.12 closed by remote host.\r\n'),
    (255, 'Connection to 10.0.0.12 closed by remote host.'),
], ids=['answered', 'closed-while-going-down', 'text-stderr'])
def test_a_poweroff_the_node_took_is_a_fence(fence, returncode, stderr):
    assert fence(returncode, stderr) is True


@pytest.mark.parametrize('returncode, stderr', [
    (255, b'ssh: connect to host 10.0.0.12 port 22: Connection refused\r\n'),
    (255, b'ssh: connect to host 10.0.0.12 port 22: Connection timed out\r\n'),
    (255, b'@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\r\n'
          b'@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\r\n'
          b'Host key verification failed.\r\n'),
    (255, b'Connection closed by 10.0.0.12 port 22\r\n'),
    (1, b'poweroff: command not found\r\n'),
    (255, None),
], ids=['refused', 'timed-out', 'host-key', 'closed-before-login', 'command-failed', 'no-stderr'])
def test_a_login_that_never_happened_is_no_fence(fence, returncode, stderr):
    assert fence(returncode, stderr) is False
