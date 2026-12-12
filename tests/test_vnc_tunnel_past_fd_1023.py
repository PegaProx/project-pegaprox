"""The SSH tunnel's pump carries a console whose descriptors are numbered above 1023.

_Pumper waited on the local socket and the SSH channel with select.select. select() refuses
a descriptor above 1023, gevent's patched one as well (it runs the real call first), and a
busy instance holds more than 1024 descriptors (about 1130 at 25 users). Every console and
screenshot tile of a cluster with the VNC tunnel then died on the pump's first wait, before
PVE's first byte, logged as "pump ended: ValueError('filedescriptor out of range in
select()')". It waits with a selector now: gevent's watcher, epoll without gevent.

MK Dec 2026
"""
import logging
import os
import socket
import types

import gevent
import pytest

from pegaprox.utils import vnc_tunnel


class _Channel:
    """paramiko channel stand-in: one end of a socketpair."""

    def __init__(self, sock):
        self._s = sock

    def fileno(self):
        return self._s.fileno()

    def recv_ready(self):
        return True

    def recv(self, n):
        return self._s.recv(n)

    def sendall(self, d):
        self._s.sendall(d)

    def exit_status_ready(self):
        return False

    def close(self):
        try:
            self._s.close()
        except Exception:
            pass


@pytest.fixture
def leg_past_1023(caplog):
    """A pump between a local socket and a channel, both numbered above 1023."""
    caplog.set_level(logging.INFO)
    resource = pytest.importorskip('resource')
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = 1400
    if hard != resource.RLIM_INFINITY and hard < want:
        pytest.skip(f'hard descriptor limit {hard}')
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, want), hard))
    held = []
    socks = []
    pumper = None
    try:
        while True:
            fd = os.open(os.devnull, os.O_RDONLY)
            held.append(fd)
            if fd >= 1100:
                break
        browser, local = socket.socketpair()
        pve, ch_end = socket.socketpair()
        socks += [browser, local, pve, ch_end]
        assert min(local.fileno(), ch_end.fileno()) > 1023
        pumper = vnc_tunnel._Pumper(local, _Channel(ch_end), 0)
        pumper.start()
        yield types.SimpleNamespace(pumper=pumper, browser=browser, pve=pve)
    finally:
        if pumper is not None:
            pumper.stop()
        for s in socks:
            s.close()
        for fd in held:
            os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def _recv(sock, n, seconds=5.0):
    sock.settimeout(seconds)
    got = b''
    while len(got) < n:
        d = sock.recv(n - len(got))
        if not d:
            break
        got += d
    return got


def test_a_console_past_descriptor_1023_carries_bytes_both_ways(leg_past_1023, caplog):
    leg = leg_past_1023
    gevent.sleep(0.3)       # a few turns of the pump's wait
    assert leg.pumper.is_alive(), [r.getMessage() for r in caplog.get_records('setup') + caplog.records
                                   if 'VncTunnel' in r.getMessage()]
    for k in range(5):
        leg.pve.sendall(b'RFB 003.008\n' + bytes([k]))
        assert _recv(leg.browser, 13) == b'RFB 003.008\n' + bytes([k])
        leg.browser.sendall(b'client-' + bytes([k]))
        assert _recv(leg.pve, 8) == b'client-' + bytes([k])
    gevent.sleep(0.05)
    assert leg.pumper.is_alive(), 'the pump ended on a descriptor past 1023'
