"""A kept lease connection on a platform without poll() (Windows): the check for a
connection the member closed falls back to select(), so a kept connection is used
again and a closed one is not, as where poll() exists (tests/test_ha_lease_link.py).

MK Dec 2026 (#625)
"""
import select
import time

import pytest

from pegaprox.core import ha
from test_ha_lease_link import _call, _Member, kept, member  # noqa: F401 - fixtures by name


@pytest.fixture
def no_poll(monkeypatch):
    """select as Windows has it: no poll, no POLL* flags, and gevent keeps no original of it."""
    from gevent import monkey
    real = monkey.get_original

    def get_original(mod, name):
        if mod == 'select' and name == 'poll':
            raise AttributeError("module 'select' has no attribute 'poll'")
        return real(mod, name)
    monkeypatch.setattr(monkey, 'get_original', get_original)
    for name in ('poll', 'POLLIN', 'POLLPRI'):
        monkeypatch.delattr(select, name, raising=False)


def test_a_kept_connection_is_used_again_without_poll(member, kept, no_poll):
    answers = [_call(member) for _ in range(5)]
    assert [a.status_code for a in answers] == [200] * 5
    assert member.connections == 1, f'{member.connections} connections for 5 calls'


def test_a_closed_connection_is_still_not_used_again_without_poll(member, kept, no_poll):
    member.close_after = True
    for _ in range(3):
        assert _call(member).status_code == 200
        time.sleep(0.05)
    assert member.connections == 3 and len(member.requests) == 3


def test_the_check_reads_a_closed_peer_as_readable_and_a_quiet_one_not(no_poll):
    import socket
    quiet, peer = socket.socketpair()
    gone, closer = socket.socketpair()
    try:
        closer.close()
        assert ha._readable_now(quiet) is False
        assert ha._readable_now(gone) is True
    finally:
        for s in (quiet, peer, gone):
            s.close()
