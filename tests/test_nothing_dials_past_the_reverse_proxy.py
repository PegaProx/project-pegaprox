"""Behind a reverse proxy (via_proxy) the proxy is the cluster's only door.

The fallback hosts a cluster keeps are node addresses (discovered, or from before the
switch): behind the proxy they are hidden, or they reach pveproxy past it. None of the
places that walk them dials them there: the connection check, the QDevice reads, the HA
reachability look, the Site Recovery fence, the console ticket mint, the terminal socket
and the HA look for the quorate side. The proxy is no node either: its certificate is not
compared with the nodes', the VNC SSH tunnel does not log in to it, and a remote migration
into the cluster names the proxy with its port and certificate. Each case also runs
without the switch, where the same call still reaches the fallback host as before.

Real connects on loopback: a Recorder on 127.0.0.2 at the cluster's API port stands for
a fallback host and counts who dials it; the API host itself answers nothing.

MK Dec 2026
"""
import ast
import pathlib
import types

import pytest

import pegaprox.core.manager as mgrmod
from pegaprox.api import vms
from pegaprox.background import sr_fence
from pegaprox.core import conncheck, ha, qdevice, transfer_net
from pegaprox.core.manager import PegaProxManager
from pegaprox.models.tasks import PegaProxConfig
from tests._pve_behind_a_proxy import NAME, PASSWORD, Recorder, free_port

REPO = pathlib.Path(__file__).resolve().parent.parent


@pytest.fixture
def door(monkeypatch):
    """The API host 'localhost' on a port nothing listens on, and a fallback host
    127.0.0.2 that counts who connects on that port."""
    monkeypatch.setattr(mgrmod, 'save_config', lambda *a, **k: None)
    port = free_port()
    fallback = Recorder('127.0.0.2', port)
    ssh = Recorder('127.0.0.1')
    yield types.SimpleNamespace(port=port, fallback=fallback, ssh_port=ssh.port)
    fallback.stop()
    ssh.stop()


def _mgr(door, via_proxy, **extra):
    data = {'name': 'proxied', 'host': NAME, 'api_port': door.port, 'user': 'root@pam', 'pass': PASSWORD,
            'ssl_verification': False, 'via_proxy': via_proxy, 'fallback_hosts': ['127.0.0.2'],
            'ssh_port': door.ssh_port}
    data.update(extra)
    return PegaProxManager('cdoor', PegaProxConfig(data))


@pytest.mark.parametrize('via_proxy', [True, False], ids=['behind-proxy', 'direct'])
def test_the_ha_reachability_look_asks_the_proxy_alone(door, via_proxy):
    got = ha._reaches(_mgr(door, via_proxy))
    assert bool(door.fallback.hits) is (not via_proxy)
    assert not got


@pytest.mark.parametrize('via_proxy', [True, False], ids=['behind-proxy', 'direct'])
def test_the_site_recovery_fence_takes_a_silent_proxy_as_away(door, via_proxy):
    """Any connection made is an answer there: a node reached past the proxy is not one."""
    assert sr_fence.answers(_mgr(door, via_proxy), timeout=2) is (not via_proxy)
    assert bool(door.fallback.hits) is (not via_proxy)


@pytest.mark.parametrize('via_proxy', [True, False], ids=['behind-proxy', 'direct'])
def test_the_console_ticket_is_minted_at_the_proxy_alone(door, via_proxy):
    assert _mgr(door, via_proxy).mint_console_auth_ticket() is None
    assert bool(door.fallback.hits) is (not via_proxy)


@pytest.mark.parametrize('via_proxy', [True, False], ids=['behind-proxy', 'direct'])
def test_the_qdevice_reads_place_the_proxy_alone(door, via_proxy):
    nodes = [{'name': 'pve1', 'ip': '10.0.0.1', 'online': 1}, {'name': 'pve2', 'ip': '10.0.0.2', 'online': 1}]
    placed = qdevice._place('cdoor-q' + str(via_proxy), _mgr(door, via_proxy), nodes, 1000.0)
    assert sorted(placed) == ([NAME] if via_proxy else ['127.0.0.2', NAME])
    assert bool(door.fallback.hits) is (not via_proxy)


@pytest.mark.parametrize('via_proxy', [True, False], ids=['behind-proxy', 'direct'])
def test_the_connection_check_probes_the_proxy_alone(door, via_proxy):
    report = conncheck.run_check(_mgr(door, via_proxy), include_ssh=False)
    hosts = sorted(i['host'] for i in report['items'] if i['kind'] == 'api_host')
    assert hosts == ([NAME] if via_proxy else ['127.0.0.2', NAME])
    assert report['via_proxy'] is via_proxy


def test_one_api_address_behind_the_proxy_is_no_warning(monkeypatch, door):
    """With two nodes and no fallback host the check warns (api_no_fallback); behind the
    proxy one address is what there is."""
    nodes = [{'name': 'pve1', 'ip': '10.0.0.1', 'online': 0}, {'name': 'pve2', 'ip': '10.0.0.2', 'online': 0}]
    monkeypatch.setattr(conncheck, '_cluster_status', lambda mgr: ({'quorate': 1}, nodes))
    for via_proxy, warned in ((True, False), (False, True)):
        m = _mgr(door, via_proxy, fallback_hosts=[])
        m.is_connected = True
        monkeypatch.setattr(conncheck, 'check_privileges', lambda mgr: conncheck._item('privileges', 'ok'))
        report = conncheck.run_check(m, include_ssh=False)
        assert any(i['kind'] == 'api_fallbacks' for i in report['items']) is warned


def test_the_proxy_is_placed_on_no_node():
    """conncheck._host_nodes: an API address named like a node is that node, and its
    certificate is compared with the node's. The proxy's is its own."""
    nodes = [{'name': 'pve1', 'ip': '10.0.0.1'}]
    for via_proxy, placed in ((False, {'pve1.example.test': 'pve1'}), (True, {})):
        mgr = types.SimpleNamespace(config=PegaProxConfig({
            'name': 'p', 'host': 'pve1.example.test', 'user': 'root@pam', 'via_proxy': via_proxy}),
            _resolve_host=lambda h: h)
        assert conncheck._host_nodes(mgr, nodes) == placed


def test_the_terminal_socket_dials_the_proxy_alone(api, seed, monkeypatch):
    """The page names the host of the terminal; a fallback host of the cluster is one it
    may name (test_console_one_port), behind the proxy it is not."""
    from test_console_one_port import _cluster, _query, _refusal, _terminal, _token, _admin
    import pegaprox.utils.realtime as rtu
    import websocket
    for name, value in (('_held_ws', {}), ('_held_ws_sid', {}), ('_held_consoles', set()),
                        ('_held_bodies', {}), ('_request_pools', [])):
        monkeypatch.setattr(rtu, name, value)
    dialled = []
    monkeypatch.setattr(websocket, 'create_connection', lambda url, **kw: dialled.append(url) or 1 / 0)
    _admin(seed)
    mgr = _cluster(api)
    mgr.config.via_proxy = True
    said, _ = _refusal(_terminal(api, _query(_token('root'), host='10.0.0.6')))
    assert 'is not a known node of cluster' in said
    assert dialled == [] and not mgr.mint_console_auth_ticket.called
    _terminal(api, _query(_token('root'), host='10.0.0.5'))
    assert [u.split('/api2', 1)[0] for u in dialled] == ['wss://10.0.0.5:8443']


def test_the_vnc_tunnel_does_not_log_in_to_the_proxy(door):
    assert vms._vnc_tunnel_wanted(_mgr(door, False, vnc_tunnel=True))
    assert not vms._vnc_tunnel_wanted(_mgr(door, True, vnc_tunnel=True))


def test_the_ha_look_for_the_quorate_side_stays_at_the_proxy(door, monkeypatch):
    asked = []

    def status(self, host=None, timeout=10):
        asked.append(host)
        return [{'type': 'cluster', 'quorate': 1}, {'type': 'node', 'name': 'pve2', 'online': 1}]
    monkeypatch.setattr(PegaProxManager, '_ha_cluster_status', status)
    for via_proxy in (True, False):
        m = _mgr(door, via_proxy)
        m.current_host = NAME
        m.__dict__['_ha_status_ips'] = {'pve2': '10.0.0.2'}
        moved = m._ha_move_to_quorate_side(now=True)
        if via_proxy:
            assert (moved, asked, m.current_host) == (False, [], NAME)
        else:
            assert moved and m.current_host in ('10.0.0.2', '127.0.0.2') and asked


# --- a remote migration into a cluster behind the proxy ------------------------------------

@pytest.mark.parametrize('via_proxy, port', [(True, 18443), (False, 8006)], ids=['behind-proxy', 'direct'])
def test_the_target_fingerprint_is_read_where_the_endpoint_points(door, monkeypatch, via_proxy, port):
    read = []
    monkeypatch.setattr(PegaProxManager, 'tls_fingerprint',
                        staticmethod(lambda host, p, timeout=None: read.append((host, p)) or 'AA:BB'))
    m = _mgr(door, via_proxy, api_port=18443)
    m.is_connected = True
    got = m.get_cluster_fingerprint()
    assert read == [(NAME, port)]
    assert got == {'success': True, 'fingerprint': 'AA:BB', 'host': NAME, 'port': port}


def test_the_endpoint_names_a_port_that_is_not_pves_own():
    token = {'token_id': 'root@pam!x', 'token_value': 'v'}
    plain = 'apitoken=PVEAPIToken=root@pam!x=v,host=h,fingerprint=AA'
    assert transfer_net.endpoint(token, 'h', 'AA') == plain
    for port in (None, '', 8006, '8006', 'x', 0, 70000):
        assert transfer_net.endpoint(token, 'h', 'AA', port) == plain
    assert transfer_net.endpoint(token, 'h', 'AA', 18443) == plain + ',port=18443'
    assert transfer_net.endpoint(token, 'h', 'AA', '443') == plain + ',port=443'


def test_every_remote_migration_hands_the_port_on():
    """Each place that builds a target endpoint passes the port the fingerprint was read
    at (none for a transfer network address, which is a node's own)."""
    calls = []
    for rel in ('pegaprox/api/vms.py', 'pegaprox/background/site_recovery.py',
                'pegaprox/background/cross_cluster_lb.py', 'pegaprox/core/federation_migrate.py'):
        tree = ast.parse((REPO / rel).read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr == 'endpoint' and getattr(node.func.value, 'id', '') == 'transfer_net':
                calls.append((rel, node.lineno, len(node.args) + len(node.keywords)))
    assert len(calls) == 5, calls
    assert [c for c in calls if c[2] != 4] == []


def test_the_self_fence_agent_address_is_looked_up_towards_the_api_port(door, monkeypatch):
    """No packet goes out (a UDP connect); the port is the cluster's all the same."""
    import socket
    dialled = []

    class _Udp:
        def __init__(self, *a):
            pass

        def connect(self, addr):
            dialled.append(addr)

        def getsockname(self):
            return ('192.0.2.50', 4711)

        def close(self):
            pass
    m = _mgr(door, True, api_port=18443)
    monkeypatch.setattr(m, '_resolve_host', lambda h: '127.0.0.1')
    monkeypatch.setattr(socket, 'socket', _Udp)
    got = m._get_pegaprox_server_ip()
    monkeypatch.undo()
    assert got == '192.0.2.50' and dialled == [('127.0.0.1', 18443)]
