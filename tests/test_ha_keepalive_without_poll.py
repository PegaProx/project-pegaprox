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
    """select as Windows has it: no poll, no POLL* flags, and gevent keeps no original of it.
    Windows' select() takes any descriptor. Linux's refuses one above 1023, and a worker that
    has run a few hundred HA tests before this one hands out sockets numbered 1200: there the
    answer comes from poll, as Windows' select would give it."""
    from gevent import monkey
    real = monkey.get_original
    real_select, real_poll = real('select', 'select'), real('select', 'poll')
    wanted = select.POLLIN | select.POLLPRI | select.POLLHUP | select.POLLERR

    def select_without_a_ceiling(rlist, wlist, xlist, timeout=None):
        if not wlist and not xlist and any(s.fileno() >= 1024 for s in rlist):
            p = real_poll()
            for s in rlist:
                p.register(s, wanted)
            ready = {fd for fd, _ev in p.poll(None if timeout is None else timeout * 1000)}
            return [s for s in rlist if s.fileno() in ready], [], []
        return real_select(rlist, wlist, xlist, timeout)

    def get_original(mod, name):
        if mod == 'select' and name == 'poll':
            raise AttributeError("module 'select' has no attribute 'poll'")
        if mod == 'select' and name == 'select':
            return select_without_a_ceiling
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
