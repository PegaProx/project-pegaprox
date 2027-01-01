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

# MK Jan 2027 - a direct cluster on another port is read there too, where the token is made:
# 8006 of the host is only kept when it shows the same certificate (the same server)
@pytest.mark.parametrize('via_proxy, on_8006, read_at, port', [
    (True, None, [18443], 18443),
    (False, 'AA:BB', [18443, 8006], 8006),
    (False, 'CC:DD', [18443, 8006], 18443),
    (False, OSError('refused'), [18443, 8006], 18443),
], ids=['behind-proxy', 'direct-same-server-on-8006', 'direct-another-server-on-8006', 'direct-8006-closed'])
def test_the_target_fingerprint_is_read_where_the_endpoint_points(door, monkeypatch, via_proxy, on_8006,
                                                                   read_at, port):
    read = []

    def tls(host, p, timeout=None, verify=False):
        read.append((host, p))
        if p == 8006:
            if isinstance(on_8006, Exception):
                raise on_8006
            return on_8006
        return 'AA:BB'
    monkeypatch.setattr(PegaProxManager, 'tls_fingerprint', staticmethod(tls))
    m = _mgr(door, via_proxy, api_port=18443)
    m.is_connected = True
    got = m.get_cluster_fingerprint()
    assert read == [(NAME, p) for p in read_at]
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


def test_the_endpoint_port_is_a_port_and_no_other_number():
    """A port as node_endpoints takes one (endpoint_port): True is no port 1, 443.9 no 443."""
    token = {'token_id': 'root@pam!x', 'token_value': 'v'}
    plain = 'apitoken=PVEAPIToken=root@pam!x=v,host=h,fingerprint=AA'
    for port in (True, False, 443.9, '443.9', [443]):
        assert transfer_net.endpoint(token, 'h', 'AA', port) == plain, port
    assert transfer_net.endpoint(token, 'h', 'AA', 443) == plain + ',port=443'


# --- what was the door before -------------------------------------------------------------------

@pytest.mark.parametrize('via_proxy', [True, False], ids=['behind-proxy', 'direct'])
def test_the_fence_check_asks_no_connected_host_from_before(door, via_proxy):
    """The host the API was connected to: behind the proxy one from before the switch (a node)
    or before the proxy moved is no door, and a node answering there says nothing of the proxy.
    Without the switch it is asked first, as before."""
    m = _mgr(door, via_proxy, fallback_hosts=[])
    m.current_host = '127.0.0.2'
    assert sr_fence.answers(m, timeout=2) is (not via_proxy)
    assert bool(door.fallback.hits) is (not via_proxy)


def test_no_ssh_login_goes_to_the_host_the_api_is_connected_to(door):
    """Behind the proxy the connected host is a proxy too (the old one after a move). A node's
    own address goes on; without the switch nothing changes."""
    m = _mgr(door, True, host='proxy-b.example.test')
    m.current_host = 'proxy-a.example.test'
    assert m.ssh_blocked_reason('proxy-a.example.test') == 'SSH_PROXY_HOST'
    assert m.ssh_blocked_reason('proxy-b.example.test') == 'SSH_PROXY_HOST'
    assert m.ssh_blocked_reason('10.0.0.1') is None
    d = _mgr(door, False, host='proxy-b.example.test')
    d.current_host = 'proxy-a.example.test'
    assert d.ssh_blocked_reason('proxy-a.example.test') is None


class _Answer:
    def __init__(self, data):
        self.status_code, self._data, self.text = 200, data, ''

    def json(self):
        return {'data': self._data}


@pytest.mark.parametrize('token', [False, True], ids=['password', 'api-token'])
@pytest.mark.parametrize('switched', [True, False], ids=['switched-meanwhile', 'as-before'])
def test_a_login_on_its_way_when_the_proxy_is_switched_on_is_dropped(monkeypatch, token, switched):
    """The registered host timed out and the login at a fallback node waits for its answer
    while an admin switches the cluster behind a proxy (and names the proxy). That answer came
    from a node past the proxy: kept, every call after it went there."""
    import requests
    asked = []
    m = PegaProxManager('cmid', PegaProxConfig({
        'name': 'mid', 'host': 'pve-old.example.test', 'user': 'root@pam!pp' if token else 'root@pam',
        'pass': PASSWORD, 'ssl_verification': False, 'fallback_hosts': ['10.9.0.2']}))
    monkeypatch.setattr(m, '_try_create_api_token', lambda *a, **k: None)
    monkeypatch.setattr(m, '_note_pve_cluster_id', lambda *a, **k: None)

    class _Login:
        def __init__(self, *a, **k):
            self.verify, self.headers, self.cookies = True, {}, {}

        def mount(self, *a, **k):
            pass

        def post(self, url, data=None, timeout=None, **kw):
            host = url.split('//')[1].split(':')[0]
            asked.append(host)
            if host != '10.9.0.2':
                raise requests.exceptions.ConnectTimeout('no answer')
            if switched:
                m.config.via_proxy, m.config.host = True, 'proxy.example.test'
            return _Answer({'ticket': 'PVE:root@pam:new', 'CSRFPreventionToken': 'csrf'})

        def get(self, url, **kw):
            return self.post(url)

        def close(self):
            pass
    monkeypatch.setattr(mgrmod.requests, 'Session', _Login)
    got = m.connect_to_proxmox()
    assert '10.9.0.2' in asked
    if switched:
        assert (got, m.is_connected, m.current_host, m._ticket) == (False, False, None, None)
        assert m.host == 'proxy.example.test'
    else:
        assert (got, m.is_connected, m.current_host) == (True, True, '10.9.0.2')


@pytest.mark.parametrize('token', [False, True], ids=['password', 'api-token'])
@pytest.mark.parametrize('switched', [True, False], ids=['switched-meanwhile', 'as-before'])
def test_a_login_past_its_check_does_not_commit_over_a_switch(monkeypatch, token, switched):
    """The answer of the fallback node is in and the login has looked at the switch: still
    off. It looks the host up before it notes it, and an admin switches the cluster behind
    a proxy meanwhile, which clears the connection (_after_proxy_switch). The login then
    noted the node past the proxy as connected over that. Without the switch as before."""
    import requests
    from pegaprox.api.clusters import _after_proxy_switch
    m = PegaProxManager('cmid', PegaProxConfig({
        'name': 'mid', 'host': 'pve-old.example.test', 'user': 'root@pam!pp' if token else 'root@pam',
        'pass': PASSWORD, 'ssl_verification': False, 'fallback_hosts': ['10.9.0.2']}))
    monkeypatch.setattr(m, '_try_create_api_token', lambda *a, **k: None)
    monkeypatch.setattr(m, '_note_pve_cluster_id', lambda *a, **k: None)
    looked = []

    def lookup(host):
        looked.append(host)
        if switched:
            m.config.via_proxy, m.config.host = True, 'proxy.example.test'
            _after_proxy_switch(m)
        return host
    monkeypatch.setattr(m, '_resolve_host', lookup)

    class _Login:
        def __init__(self, *a, **k):
            self.verify, self.headers, self.cookies = True, {}, {}

        def mount(self, *a, **k):
            pass

        def post(self, url, data=None, timeout=None, **kw):
            if url.split('//')[1].split(':')[0] != '10.9.0.2':
                raise requests.exceptions.ConnectTimeout('no answer')
            return _Answer({'ticket': 'PVE:root@pam:new', 'CSRFPreventionToken': 'csrf'})

        def get(self, url, **kw):
            return self.post(url)

        def close(self):
            pass
    monkeypatch.setattr(mgrmod.requests, 'Session', _Login)
    got = m.connect_to_proxmox()
    assert looked == ['10.9.0.2']
    if switched:
        assert (got, m.is_connected, m.current_host, m._ticket) == (False, False, None, None)
    else:
        assert (got, m.is_connected, m.current_host) == (True, True, '10.9.0.2')


# --- the QDevice view ---------------------------------------------------------------------------

QDEVICE = {'State': 'Connected', 'Model': 'Net', 'QNetd host': '10.0.0.9', 'Algorithm': 'Fifty-Fifty split',
           'Tie-breaker': 'Node with lowest node ID', 'Last poll call': 'Wed Dec 25 10:00:00 2026',
           'Echo reply': '1 ms'}


@pytest.mark.parametrize('via_proxy', [True, False], ids=['behind-proxy', 'direct'])
def test_the_qdevice_view_ties_no_answer_through_the_proxy_to_a_node(monkeypatch, via_proxy):
    """The proxy may hand /cluster/status to pve1 and the QDevice read to pve2: pve2's daemon
    would show as pve1's, in the view, the alert rule, the export and the quorum check of a
    rolling update. Behind it the set-up is shown and no node counts as asked or connected."""
    asked = []

    def get(mgr, host, path):
        asked.append((host, path))
        if path == '/cluster/status':
            return 200, [{'type': 'cluster', 'quorate': 1},
                         {'type': 'node', 'name': 'pve1', 'local': 1, 'online': 1, 'ip': '10.0.0.1'},
                         {'type': 'node', 'name': 'pve2', 'online': 1, 'ip': '10.0.0.2'}], None
        return 200, dict(QDEVICE), None
    monkeypatch.setattr(qdevice, '_get', get)
    cid = f'cqd-{via_proxy}'
    for cache in (qdevice._places, qdevice._views):
        cache.pop(cid, None)
    m = PegaProxManager(cid, PegaProxConfig({'name': 'q', 'host': NAME if via_proxy else '10.0.0.1',
                                            'user': 'root@pam', 'pass': PASSWORD, 'via_proxy': via_proxy}))
    v = qdevice.read(cid, m, now=1000.0)
    qdevice._seen.discard(cid)
    assert v['present'] is True and v['qnetd_host'] == '10.0.0.9' and v['algorithm'] == 'Fifty-Fifty split'
    rows = {r['node']: (r['asked'], r['answered'], r['connected']) for r in v['nodes']}
    if via_proxy:
        assert rows == {'pve1': (False, False, None), 'pve2': (False, False, None)}
        assert (v['answered_by'], v['state'], v['last_poll'], v['echo_reply']) == (None, None, None, None)
        assert v['proxy_answered'] is True
        assert asked == [(None, '/cluster/status'), (None, '/cluster/config/qdevice')]
    else:
        assert rows == {'pve1': (True, True, True), 'pve2': (False, False, None)}
        assert (v['answered_by'], v['state']) == ('pve1', 'Connected') and 'proxy_answered' not in v


def test_the_qdevice_route_says_there_is_none_when_the_proxy_said_so(api, seed, monkeypatch):
    """No node answers as itself behind the proxy; the proxy's answer without a QDevice is one.
    Where no node answered without the proxy the route says so, as before."""
    import pegaprox.globals as ppglobals
    from test_ha_api import _admin
    admin = _admin(api, seed)
    rows = [{'node': 'pve1', 'online': True, 'api_host': False, 'asked': True, 'answered': False,
             'present': None, 'connected': None, 'error': 'timed out'}]
    views = {'proxy': {'present': False, 'proxy_answered': True, 'nodes': [dict(rows[0], asked=False, error=None)]},
             'direct': {'present': False, 'nodes': rows}}
    monkeypatch.setattr(qdevice, 'view', lambda cid, mgr: views[cid])
    for cid in views:
        ppglobals.cluster_managers[cid] = types.SimpleNamespace(cluster_type='proxmox', is_connected=True,
                                                                config=types.SimpleNamespace(name=cid))
    try:
        r = admin.get('/api/clusters/proxy/qdevice')
        assert (r.status_code, r.get_json()) == (200, {'present': False})
        r = admin.get('/api/clusters/direct/qdevice')
        assert r.status_code == 503 and r.get_json()['error'] == 'No node answered'
    finally:
        for cid in views:
            ppglobals.cluster_managers.pop(cid, None)


# --- Site Recovery ------------------------------------------------------------------------------

from test_a_paused_cluster_is_left_alone import _plan, _up, heartbeat, managers  # noqa: E402,F401 - fixtures by name


def test_site_recovery_fails_over_from_no_source_behind_the_proxy(db, managers, heartbeat):
    """The proxy is the source's only door: one that is away reads as a site that is down
    while the guests there run on. Without the switch the same outage fails over as before."""
    plan_id = _plan(db)
    src = _up('prod', connected=False)
    src.config.via_proxy = True
    managers['prod'] = src
    managers['dr'] = _up('dr')
    heartbeat.sr._proxy_logged.clear()
    heartbeat.sr._last_fail_times[plan_id] = 1.0
    try:
        heartbeat.sr._heartbeat_check()
        heartbeat.sr._heartbeat_check()
        assert heartbeat.fired == [] and plan_id not in heartbeat.sr._last_fail_times
        assert plan_id in heartbeat.sr._proxy_logged
        src.config.via_proxy = False
        heartbeat.sr._heartbeat_check()
        heartbeat.sr._last_fail_times[plan_id] = 1.0
        heartbeat.sr._heartbeat_check()
        assert heartbeat.fired, 'the outage of a source without the switch fails over as before'
    finally:
        heartbeat.sr._proxy_logged.clear()


@pytest.mark.parametrize('switched', [True, False], ids=['switched-meanwhile', 'as-before'])
def test_site_recovery_claims_no_failover_for_a_source_switched_while_it_was_asked(db, managers, heartbeat,
                                                                                   monkeypatch, switched):
    """The heartbeat finds the source direct and asks it, and an admin puts it behind a
    reverse proxy while it waits for the answer. The plan was claimed and its failover
    started on what was seen before the switch. Without the switch the outage fails over
    as before."""
    plan_id = _plan(db)
    src = _up('prod', connected=False)
    managers['prod'] = src
    managers['dr'] = _up('dr')
    asked = []

    def probe(mgr):
        asked.append(mgr.config.name)
        if switched:
            src.config.via_proxy = True
        return False
    monkeypatch.setattr(heartbeat.sr.sr_fence, 'answers', probe)
    heartbeat.sr._proxy_logged.clear()
    heartbeat.sr._last_fail_times[plan_id] = 1.0
    try:
        heartbeat.sr._heartbeat_check()
        assert asked == ['prod']
        status = db.query_one('SELECT status FROM site_recovery_plans WHERE id = ?', (plan_id,))['status']
        if switched:
            assert (heartbeat.fired, status) == ([], 'ready')
            assert plan_id not in heartbeat.sr._last_fail_times and plan_id in heartbeat.sr._proxy_logged
        else:
            assert heartbeat.fired == [(plan_id, 'emergency')] and status == 'running'
    finally:
        heartbeat.sr._proxy_logged.clear()


def test_the_heartbeats_run_holds_for_a_source_switched_after_its_claim(db, managers, heartbeat, monkeypatch):
    """Claimed on a direct source that was away, the run begins after an admin put the
    source behind a reverse proxy: a proxy that cannot tell whether a guest still runs let
    its replica start beside it, unfenced. The heartbeat's own run is held there, before it
    asks the source or starts a guest; an emergency failover by hand goes on."""
    import contextlib
    import pegaprox.api.site_recovery as sr_api
    sr = heartbeat.sr
    plan_id = _plan(db)
    src = _up('prod', connected=False)
    managers['prod'] = src
    managers['dr'] = _up('dr')
    spawned, looked = [], []
    monkeypatch.setattr(sr_api, '_safe_spawn_failover', lambda fn, *a: spawned.append((fn, a)) or True)
    monkeypatch.setattr(sr.sr_fence, 'answers', lambda mgr: False)

    class _GoesOn(Exception):
        pass

    def look_again(mgr):
        looked.append(mgr.config.name)
        raise _GoesOn()
    monkeypatch.setattr(sr, '_look_again', look_again)
    sr._last_fail_times[plan_id] = 1.0
    sr._heartbeat_check()
    (run, args), = spawned
    assert args == (plan_id, 'emergency')
    src.config.via_proxy = True          # the admin's switch, before the run's first turn
    with contextlib.suppress(_GoesOn):
        run(*args)
    assert looked == [], 'the run went on to ask the source'
    assert db.query_one('SELECT status FROM site_recovery_plans WHERE id = ?', (plan_id,))['status'] == 'failed'
    event = db.query_one('SELECT status, details FROM site_recovery_events WHERE plan_id = ?', (plan_id,))
    assert event['status'] == 'failed' and 'reverse proxy' in event['details']
    # by hand, with the guests the route approved, it goes on to ask the source
    with contextlib.suppress(_GoesOn):
        sr.execute_failover(plan_id, 'emergency', [100])
    assert looked == ['prod']
