"""An API host that does not answer at all is counted and left, by the calls and by the HA monitor.

The entry node of a cluster stops answering without refusing: a firewall drops the packets, a
WAN link is gone. requests raises ConnectTimeout, which is a Timeout and a ConnectionError at
once, and the wrappers' Timeout branch (slow is not offline, on purpose) took it first: it was
never counted and the cluster stayed "connected" on the dead host. The HA monitor's pass logged
the failed node list and asked the same host again next time, so with the API host being the
node that died no node was judged until the daemon's connection check, up to 300 s later, and
its guests waited that long plus the fence time.

Now a ConnectTimeout counts like a refused connection, and the monitor marks a host that did
not answer its node list cold and takes another one, as the datacenter status read does. A
slow host (ReadTimeout) still does not mark the cluster offline in the wrappers.

MK Dec 2026
"""
import threading

import pytest
import requests

from pegaprox.core.manager import PegaProxManager

from test_ha_node_safety import _split, quiet, audits  # noqa: F401


def _connects_to_the_first_warm_host(m):
    m._host_failure_lock = threading.Lock()
    m._host_last_failure = {}
    m._host_skip_window = 60
    tried = []

    def connect():
        for h in [m.config.host] + list(m.config.fallback_hosts):
            if not m._host_recently_failed(h):
                tried.append(h)
                m.current_host, m.is_connected = h, True
                return True
        return False
    m.connect_to_proxmox = connect
    return tried


@pytest.mark.parametrize('exc', [requests.exceptions.ConnectTimeout, requests.exceptions.ReadTimeout,
                                 requests.exceptions.ConnectionError])
def test_the_monitor_leaves_a_dead_api_host_and_recovers_its_node(quiet, audits, exc):
    """pve1 is the API host and the node that died: every call to it goes unanswered, pve2
    and pve3 list it offline."""
    m = _split(sides=(('pve2', 'pve3'), ('pve1',)))
    inner = m.session_mock.get.side_effect

    def get(url, timeout=10, **kw):
        if '//10.9.0.1:' in url:
            m.asked.append(('10.9.0.1', url.rsplit('/', 1)[1]))
            raise exc('no answer')
        return inner(url, timeout=timeout, **kw)
    m.session_mock.get.side_effect = get
    tried = _connects_to_the_first_warm_host(m)

    for _ in range(m.ha_failure_threshold + 1):
        m._ha_check_nodes()

    assert tried and m.current_host == '10.9.0.2', (tried, m.current_host)
    assert sum(1 for h, _ in m.asked if h == '10.9.0.1') == 1, 'the dead host was asked again'
    assert m.triggered == ['pve1']


def _caller(exc):
    m = PegaProxManager.__new__(PegaProxManager)
    m.api_timeout = 5
    m.is_connected = True
    m.connection_error = None
    m._consecutive_failures = 0
    m.logger = None

    class _Session:
        def get(self, url, **kw):
            raise exc('no answer')
        post = put = delete = get
    m._create_session = lambda: _Session()
    return m


@pytest.mark.parametrize('call', ['_api_get', '_api_post', '_api_put', '_api_delete'])
def test_a_connect_timeout_counts_toward_offline_and_a_read_timeout_does_not(call):
    import logging
    m = _caller(requests.exceptions.ConnectTimeout)
    m.logger = logging.getLogger('test')
    for _ in range(3):
        with pytest.raises(requests.exceptions.ConnectTimeout):
            getattr(m, call)('https://10.9.0.1:8006/api2/json/nodes')
    assert m.is_connected is False and m._consecutive_failures == 3

    slow = _caller(requests.exceptions.ReadTimeout)
    slow.logger = logging.getLogger('test')
    for _ in range(3):
        with pytest.raises(requests.exceptions.ReadTimeout):
            getattr(slow, call)('https://10.9.0.1:8006/api2/json/nodes')
    assert slow.is_connected is True and slow._consecutive_failures == 0


def test_a_primary_by_dns_name_is_marked_cold_by_that_name(quiet, audits):
    """MK Dec 2026 - with TLS verification off the login resolves the name and talks to the
    address: the address was marked cold, the connect loop asks after the name, and it went
    back to the same dead primary before a fallback that answers."""
    m = _split(sides=(('pve2', 'pve3'), ('pve1',)))
    m.config.host = 'pve1.lab.example'
    m._original_host = 'pve1.lab.example'
    inner = m.session_mock.get.side_effect

    def get(url, timeout=10, **kw):
        if '//10.9.0.1:' in url:
            m.asked.append(('10.9.0.1', url.rsplit('/', 1)[1]))
            raise requests.exceptions.ConnectTimeout('no answer')
        return inner(url, timeout=timeout, **kw)
    m.session_mock.get.side_effect = get
    tried = _connects_to_the_first_warm_host(m)

    m._ha_check_nodes()

    assert m._host_recently_failed('pve1.lab.example')
    assert tried == ['10.9.0.2'] and m.current_host == '10.9.0.2', tried
