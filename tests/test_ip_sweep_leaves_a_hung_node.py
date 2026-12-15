"""The IP/disk sweep leaves out the rest of a node whose guest calls get no answer.

refresh_ip_cache asks every running guest's agent for its addresses and its disk usage, two
calls with an 8 s timeout each, on a pool of 25 slots all clusters share. A node that accepts
the connection and lets its proxied calls hang cost 16 s per guest: 100 guests on it held the
pool for about 64 s, and every other cluster's sweep queued behind. The 15 s of run_concurrent
never cut it, the spawns wait for a free slot before it starts. The sweep now gives up on a
node after a few calls without an answer (the guest's own agent hanging is one call, not the
node), skips the disk call of a guest whose probe got none, and asks the node's breaker.

MK Dec 2026
"""
import gevent
import pytest
import requests

import pegaprox.core.manager as mgrmod
from pegaprox.models.tasks import PegaProxConfig

IFACES = {'result': [{'name': 'eth0', 'ip-addresses': [{'ip-address': '10.0.0.5',
                                                        'ip-address-type': 'ipv4'}]}]}


class _Resp:
    def __init__(self, status, data=None):
        self.status_code, self._data, self.text = status, data, ''

    def json(self):
        return {'data': self._data}


class _Session:
    def __init__(self, pve):
        self.pve = pve

    def get(self, url, params=None, timeout=None):
        path = url.split('/api2/json', 1)[1]
        if path == '/cluster/resources':
            return _Resp(200, [dict(g) for g in self.pve.guests])
        node = path.split('/')[2]
        self.pve.calls.append((node, path.rsplit('/', 1)[1]))
        if node == 'hung':
            gevent.sleep(0.01)          # the timeout, scaled down
            raise requests.exceptions.ReadTimeout('read timed out')
        if path.endswith('/agent/network-get-interfaces'):
            return _Resp(200, IFACES)
        if path.endswith('/agent/get-fsinfo'):
            return _Resp(200, {'result': [{'mountpoint': '/', 'total-bytes': 100, 'used-bytes': 40}]})
        return _Resp(404)


@pytest.fixture
def mgr():
    m = mgrmod.PegaProxManager('c1', PegaProxConfig({'name': 't', 'host': '127.0.0.1', 'user': 'root@pam',
                                                     'pass': 'pw'}))
    m.is_connected, m.session = True, object()
    m.guests = [{'vmid': 100 + i, 'node': 'hung' if i % 2 else 'pve1', 'type': 'qemu',
                 'status': 'running', 'maxmem': 1, 'mem': 0} for i in range(120)]
    m.calls = []
    m._create_session = lambda: _Session(m)
    return m


def test_a_hung_node_is_left_after_a_few_calls_and_the_others_are_swept(mgr):
    mgr.refresh_ip_cache()

    hung = [c for c in mgr.calls if c[0] == 'hung']
    healthy = [c for c in mgr.calls if c[0] == 'pve1']
    # what was in flight when the node was given up, never one call per guest and kind (120)
    assert len(hung) <= 3 + mgrmod.IP_SWEEP_CONCURRENCY, len(hung)
    assert not any(kind == 'get-fsinfo' for _n, kind in hung), 'disk asked after the probe got no answer'
    assert len(healthy) == 120          # 60 guests, probe and disk each
    assert all(mgr._ip_cache[('pve1', 100 + i)] == ['10.0.0.5'] for i in range(0, 120, 2))


def test_a_node_the_breaker_holds_is_not_asked(mgr):
    with mgr._node_lock:
        mgr._node_blocked_until['hung'] = mgrmod.time.time() + 60
    mgr.refresh_ip_cache()
    assert not [c for c in mgr.calls if c[0] == 'hung']


def test_one_guest_whose_agent_hangs_is_not_the_node(mgr):
    """Two calls without an answer on a node are guests, not the node: its other guests are
    asked as before."""
    mgr.guests = [{'vmid': 100 + i, 'node': 'pve1', 'type': 'qemu', 'status': 'running',
                   'maxmem': 1, 'mem': 0} for i in range(40)]
    real_get = _Session.get

    def get(self, url, params=None, timeout=None):
        if url.endswith(('/qemu/100/agent/network-get-interfaces', '/qemu/101/agent/network-get-interfaces')):
            self.pve.calls.append(('pve1', 'slow'))
            raise requests.exceptions.ReadTimeout('read timed out')
        return real_get(self, url, params, timeout)
    mgr._create_session = lambda: type('S', (_Session,), {'get': get})(mgr)

    mgr.refresh_ip_cache()

    assert len([c for c in mgr.calls if c[1] == 'network-get-interfaces']) == 38
    assert all(mgr._ip_cache[('pve1', 100 + i)] == ['10.0.0.5'] for i in range(2, 40))


def test_a_guest_that_answered_keeps_its_answer_while_another_node_goes_quiet(mgr):
    """A real call yields to the hub, so the guests of the sweep run side by side: the calls of
    the hung node that get no answer meanwhile say nothing about a guest of pve1 that got its
    answers. Its addresses are taken and its disk is asked."""
    real_get = _Session.get

    def get(self, url, params=None, timeout=None):
        if '/nodes/pve1/' in url:
            gevent.sleep(0.005)
        return real_get(self, url, params, timeout)
    mgr._create_session = lambda: type('S', (_Session,), {'get': get})(mgr)

    mgr.refresh_ip_cache()

    healthy = [c for c in mgr.calls if c[0] == 'pve1']
    assert len([c for c in healthy if c[1] == 'get-fsinfo']) == 60, healthy
    missing = [100 + i for i in range(0, 120, 2) if mgr._ip_cache.get(('pve1', 100 + i)) != ['10.0.0.5']]
    assert not missing, missing


def test_the_guests_left_out_of_a_sweep_go_first_in_the_next(mgr):
    """MK Dec 2026 - three guests at the front of a node that never answer left the guests
    behind them out of every sweep: the list comes by VMID. The guests left out go first next
    time, those that got no answer last, so each of them is asked in turn."""
    stuck = {100, 101, 102}
    mgr.guests = [{'vmid': 100 + i, 'node': 'pve2', 'type': 'qemu', 'status': 'running',
                   'maxmem': 1, 'mem': 0} for i in range(8)]
    real_get = _Session.get

    def get(self, url, params=None, timeout=None):
        vmid = int(url.split('/qemu/')[1].split('/')[0]) if '/qemu/' in url else None
        if vmid in stuck:
            self.pve.calls.append(('pve2', f'stuck-{vmid}'))
            raise requests.exceptions.ReadTimeout('read timed out')
        return real_get(self, url, params, timeout)
    mgr._create_session = lambda: type('S', (_Session,), {'get': get})(mgr)
    mgrmod_run = mgrmod.run_concurrent

    def one_by_one(tasks, timeout=None, pool=None):
        return [t() for t in tasks]
    mgrmod.run_concurrent = one_by_one
    try:
        mgr.refresh_ip_cache()
        assert not any(k[1] == 103 for k in mgr._ip_cache), 'the node was given up before 103'
        mgr.refresh_ip_cache()
    finally:
        mgrmod.run_concurrent = mgrmod_run
    assert all(mgr._ip_cache.get(('pve2', v)) == ['10.0.0.5'] for v in range(103, 108)), mgr._ip_cache
