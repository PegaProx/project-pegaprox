"""A Proxmox VE cluster added through a reverse proxy that routes by name (via_proxy).

People put nginx or HAProxy in front of their cluster and add that name. With
certificate checking off, PegaProx swapped the host name for its IP once the login went
through, so every call after it went to the bare IP: no SNI, Host the IP, and a proxy
with one server_name answers that with another site, here 421. The add still said 201,
the cluster stayed "connected" and every read failed. Behind the proxy the node addresses
the cluster reports are hidden too, and the API host is the proxy, no node, so neither
may stand in for anything: no fallback host, no SSH login there.

With via_proxy on the name stays for every call, the console included, no node address
is discovered or dialled as a fallback host (nor one node_endpoints names: those stay
the nodes' SSH addresses), and the proxy host is nobody's node address. A cluster without it behaves as before.

Real requests: the repo's FakePVE behind a TLS proxy on loopback (tests/_pve_behind_a_proxy.py).

MK Dec 2026
"""
import socket
import types

import gevent

import pytest

import pegaprox.core.manager as mgrmod
import pegaprox.globals as ppglobals
from pegaprox.core import node_creds
from pegaprox.core.manager import PegaProxManager
from pegaprox.models.tasks import PegaProxConfig
from pegaprox.utils.realtime import create_ws_token
from tests._pve_behind_a_proxy import (NAME, PASSWORD, RFB, NameProxy, ProxiedPVE, Recorder,
                                       cert_pair, no_dns_for_the_node_names, recorders_on_one_port,
                                       serve_pve)
from test_console_one_port import held  # noqa: F401 - fixture by name

CID = 'cproxy'


@pytest.fixture
def rig(tmp_path, db, monkeypatch):
    """The fake PVE, the proxy in front of it, and recorders on the SSH port of the node
    addresses the fake reports (pve1 127.0.0.3, pve2 127.0.0.2) and of 127.0.0.1, so a
    reachability probe there answers and an SSH login goes nowhere real. The node names
    are resolved nowhere (no_dns_for_the_node_names)."""
    monkeypatch.setattr(mgrmod, 'save_config', lambda *a, **k: None)
    no_dns_for_the_node_names(monkeypatch)
    node_creds.forget_cluster(CID)
    fake = ProxiedPVE()
    srv = serve_pve(fake, *cert_pair(tmp_path, names=('pve1.fake.internal',), cn='pve1.fake.internal'))
    proxy_cert = cert_pair(tmp_path)
    proxy = NameProxy(srv.port, *proxy_cert)
    ssh, *ssh_nodes = recorders_on_one_port(('127.0.0.1', '127.0.0.2', '127.0.0.3'))
    ns = types.SimpleNamespace(fake=fake, srv=srv, proxy=proxy, proxy_cert=proxy_cert, ssh=ssh,
                               ssh_port=ssh.port, tmp=tmp_path, extra=[])
    yield ns
    proxy.stop()
    for r in [ssh] + ssh_nodes + ns.extra:
        r.stop()
    srv.shutdown()
    srv.server_close()


def _cluster(rig, via_proxy=True, host=NAME, port=None, ssl=False, user='root@pam', pw=PASSWORD, **extra):
    data = {'name': 'proxied', 'host': host, 'api_port': port or rig.proxy.port, 'user': user,
            'pass': pw, 'ssl_verification': ssl, 'via_proxy': via_proxy, 'ssh_port': rig.ssh_port}
    data.update(extra)
    return PegaProxManager(CID, PegaProxConfig(data))


def _misdirected(rig):
    return [s for s in rig.proxy.seen if not s['routed']]


# --- the bug, as it was ------------------------------------------------------------------------

@pytest.fixture
def adding(api, seed, rig, monkeypatch):
    monkeypatch.setattr(PegaProxManager, 'start', lambda self: None)
    monkeypatch.setattr(node_creds, 'check_in_background', lambda cid: None)
    admin = api.as_user(seed.user('root', role='admin'))

    def add(client=None, **over):
        body = {'name': 'proxied', 'host': NAME, 'api_port': rig.proxy.port, 'user': 'root@pam',
                'pass': PASSWORD, 'ssl_verification': False, 'ssh_port': rig.ssh_port, 'via_proxy': True}
        body.update(over)
        return (client or admin).post('/api/clusters', json=body)
    return types.SimpleNamespace(add=add, admin=admin)


def test_without_the_switch_every_call_after_the_login_goes_to_the_bare_ip(adding, rig):
    """The repro of the report: the add answers 201, and every read after it is a 421."""
    r = adding.add(via_proxy=False)
    assert r.status_code == 201, r.get_data(as_text=True)
    mgr = ppglobals.cluster_managers[r.get_json()['id']]
    assert mgr.current_host == '127.0.0.1'

    nodes = adding.admin.get(f"/api/clusters/{r.get_json()['id']}/nodes")
    assert nodes.status_code != 200
    wrong = _misdirected(rig)
    assert wrong and all(s['sni'] is None and s['host'].startswith('127.0.0.1') for s in wrong), wrong
    # the login itself went by name
    assert rig.proxy.seen[0]['routed'] and rig.proxy.seen[0]['path'] == '/api2/json/access/ticket'


# --- with the switch ------------------------------------------------------------------------------

class _Browser:
    """The page's console socket: stays until PVE's first bytes came through, then leaves."""

    connected = True

    def __init__(self):
        self.sent = []

    def send(self, data):
        self.sent.append(data)

    def receive(self, timeout=None):
        for _ in range(500):
            if self.sent:
                break
            gevent.sleep(0.01)
        self.connected = False
        return None

    def close(self, *a, **k):
        self.connected = False


def _console(api, cid):
    view = api.app.view_functions['__flask_sock.vnc_websocket_proxy'].__wrapped__
    browser = _Browser()
    path = f'/api/clusters/{cid}/vms/pve1/qemu/100/vncwebsocket?token={create_ws_token("root", "admin")}'
    with api.app.test_request_context(path):
        view(browser, cid, 'pve1', 'qemu', 100)
    return browser


def test_with_the_switch_the_add_the_reads_and_the_console_go_through_the_proxy(adding, api, rig, held):  # noqa: F811
    r = adding.add()
    assert r.status_code == 201, r.get_data(as_text=True)
    cid = r.get_json()['id']
    mgr = ppglobals.cluster_managers[cid]
    assert mgr.current_host == NAME and mgr.host == NAME

    nodes = adding.admin.get(f'/api/clusters/{cid}/nodes')
    assert nodes.status_code == 200, nodes.get_data(as_text=True)
    assert sorted(n['node'] for n in nodes.get_json()) == ['pve1', 'pve2']
    guests = adding.admin.get(f'/api/clusters/{cid}/resources')
    assert guests.status_code == 200, guests.get_data(as_text=True)
    assert [g.get('vmid') for g in guests.get_json() if g.get('type') == 'qemu'] == [100]

    browser = _console(api, cid)
    assert browser.sent and browser.sent[0] == RFB, browser.sent
    assert rig.fake.consoles == ['/api2/json/nodes/pve1/qemu/100/vncwebsocket']

    assert _misdirected(rig) == []
    assert all(s['sni'] == NAME for s in rig.proxy.seen)
    assert any(s['upgrade'] for s in rig.proxy.seen)
    # PegaProx made its API token through the proxy as well, and the cluster is still at it
    assert mgr.current_host == NAME


def test_a_token_login_keeps_the_name_as_well(rig):
    """The API token path of connect_to_proxmox, a cluster added with a token as its login."""
    rig.fake.tokens['root@pam!ops'] = 'the-secret'
    m = _cluster(rig, user='root@pam!ops', pw='the-secret')
    assert m.connect_to_proxmox(), m.connection_error
    assert m._using_api_token and m.current_host == NAME
    assert m.nodes and _misdirected(rig) == []


def test_a_cluster_without_the_switch_is_dialled_as_before(rig):
    """Straight to the fake (no proxy): the IP of the host is pinned after the login with
    certificate checking off, and the other nodes are found as fallback hosts."""
    m = _cluster(rig, via_proxy=False, port=rig.srv.port)
    assert m.connect_to_proxmox(), m.connection_error
    assert m.current_host == '127.0.0.1'
    assert '127.0.0.2' in m.config.fallback_hosts
    # the local node is the connected host, as before
    assert m._get_node_ip_impl('pve1') == '127.0.0.1'


# --- no node address stands in for the proxy -------------------------------------------------

def test_no_fallback_host_is_discovered_behind_the_proxy(rig):
    """pve2 answers on its SSH port at the address the cluster gives it: without the
    switch that becomes a fallback host (test above), behind the proxy it does not."""
    m = _cluster(rig)
    assert m.connect_to_proxmox(), m.connection_error
    assert m.config.fallback_hosts == []
    m._ha_discover_fallback_hosts()
    m._ha_update_fallback_hosts()
    assert m.config.fallback_hosts == []


def test_a_stored_fallback_host_is_not_dialled_behind_the_proxy(rig):
    """A fallback host from before the switch (or typed in) gets no login: when the proxy
    does not log in, nothing else is tried."""
    stand_in = Recorder('127.0.0.2', rig.proxy.port)
    rig.extra.append(stand_in)
    rig.fake.login_down = True
    m = _cluster(rig, fallback_hosts=['127.0.0.2'])
    assert not m.connect_to_proxmox()
    assert stand_in.hits == []
    assert m.connection_error == f'The reverse proxy at {NAME}:{rig.proxy.port} answered the login with HTTP 503'


def test_a_node_endpoint_is_no_way_past_the_proxy(rig):
    """An address node_endpoints gives a node, on the cluster's ports, stands in for the
    cluster host after a failover. Behind the proxy that port is the proxy's, and the
    entry (cluster.config may write one) would take the login past it: the proxy is
    asked alone. Without the switch the entry is dialled as before."""
    endpoint = Recorder('127.0.0.4', rig.proxy.port)
    rig.extra.append(endpoint)
    rig.fake.login_down = True
    m = _cluster(rig, node_endpoints={'pve2': {'host': '127.0.0.4'}})
    assert not m.connect_to_proxmox()
    assert endpoint.hits == []
    assert m.connection_error == f'The reverse proxy at {NAME}:{rig.proxy.port} answered the login with HTTP 503'
    # the entry is still pve2's address for SSH
    assert m.node_endpoint('pve2') == {'host': '127.0.0.4'}

    direct = _cluster(rig, via_proxy=False, node_endpoints={'pve2': {'host': '127.0.0.4'}})
    assert not direct.connect_to_proxmox()
    assert len(endpoint.hits) == 1


def test_the_proxy_is_no_node_address(rig):
    m = _cluster(rig)
    assert m.connect_to_proxmox(), m.connection_error
    # pve1 is the node pveproxy answers on: its own address, not the proxy's
    assert m._get_node_ip_impl('pve1') == '127.0.0.3'
    # nor is the proxy noted as where pve1's own root password goes (#1136)
    assert node_creds.nodes_at(CID, NAME) == set()
    assert node_creds.nodes_at(CID, '127.0.0.3') == {'pve1'}


def test_a_node_without_a_reachable_address_has_none(rig):
    """pve1 is the node behind the proxy and its reported address does not answer: it
    has no address then (its name is not in DNS here), rather than the proxy's."""
    m = _cluster(rig)
    assert m.connect_to_proxmox(), m.connection_error
    rig.fake.ips = ('127.0.0.9', '127.0.0.8')
    assert m._get_node_ip_impl('pve1') is None


def test_a_node_named_like_the_proxy_is_not_given_its_address(rig, monkeypatch):
    """The last resort of the lookup took the API host for a node of its name."""
    m = _cluster(rig)
    assert m.connect_to_proxmox(), m.connection_error
    rig.fake.ips = ('', '')
    monkeypatch.setattr(PegaProxManager, 'nodes', property(lambda self: {NAME: {'node': NAME}}))
    assert m._get_node_ip_impl(NAME) is None


@pytest.mark.parametrize('via_proxy', [True, False])
def test_a_node_name_is_not_looked_up_in_dns_behind_the_proxy(rig, monkeypatch, via_proxy):
    """A member whose reported address does not answer: behind the proxy its name is looked up
    nowhere (this box's resolver may know another host of that name, and the SSH login would
    go there); a cluster without the switch asks DNS, and takes no answer whose host key was
    never pinned (tests/test_node_ip_dns_needs_a_pinned_host_key.py)."""
    m = _cluster(rig, via_proxy=via_proxy)
    assert m.connect_to_proxmox(), m.connection_error
    rig.fake.ips = ('127.0.0.9', '127.0.0.8')
    monkeypatch.setattr(PegaProxManager, 'nodes', property(lambda self: {'pve1': {'node': 'pve1'}}))
    asked = []
    real = socket.getaddrinfo

    def resolver(host, *a, **k):
        if host == 'pve1':
            asked.append(host)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.0.2.77', 8006))]
        return real(host, *a, **k)
    monkeypatch.setattr(socket, 'getaddrinfo', resolver)
    got = m._get_node_ip_impl('pve1')
    assert got is None
    assert asked == ([] if via_proxy else ['pve1'])


def test_ssh_to_the_proxy_host_is_refused(rig):
    m = _cluster(rig)
    assert m.ssh_blocked_reason(NAME) == 'SSH_PROXY_HOST'
    assert m.ssh_blocked_reason('127.0.0.3') is None
    failure = {}
    assert m._ssh_connect(NAME, retries=1, connect_timeout=2, failure=failure) is None
    assert failure == {'kind': 'blocked', 'detail': 'SSH_PROXY_HOST'}
    assert rig.ssh.hits == []
    # an address an admin gave a node is that node's, the proxy host included
    m.config.node_endpoints = {'pve1': {'host': NAME, 'ssh_port': 2201}}
    assert m.ssh_blocked_reason(NAME) is None
    # without the switch the cluster host is a node, as before
    assert _cluster(rig, via_proxy=False).ssh_blocked_reason(NAME) is None


# --- what the add says when the proxy refuses ---------------------------------------------------

def test_a_name_the_proxy_has_no_site_for_is_said(adding, rig):
    r = adding.add(host='127.0.0.1')
    assert r.status_code == 400
    assert r.get_json()['error'] == (f'Failed to connect: The reverse proxy at 127.0.0.1:{rig.proxy.port} '
                                     f'answered the login with HTTP 421 (421: it has no site for this name)')
    assert ppglobals.cluster_managers == {}


def test_a_token_login_the_proxy_has_no_site_for_is_said(rig):
    rig.fake.tokens['root@pam!ops'] = 'the-secret'
    m = _cluster(rig, host='127.0.0.1', user='root@pam!ops', pw='the-secret')
    assert not m.connect_to_proxmox()
    assert '421: it has no site for this name' in m.connection_error


def test_an_untrusted_proxy_certificate_is_said(adding, rig):
    r = adding.add(ssl_verification=True)
    assert r.status_code == 400
    assert r.get_json()['error'] == (f'Failed to connect: SSL error connecting to the reverse proxy at '
                                     f'{NAME}: its certificate is not trusted by this PegaProx')


def test_the_ssh_recorders_pick_another_port_when_one_address_has_it_taken():
    """The rig's port is free on 127.0.0.1 but taken on 127.0.0.2 (another worker's
    socket): the recorders move to a port free on every address instead of the rig
    failing with EADDRINUSE."""
    hold = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    hold.bind(('127.0.0.2', 0))
    hold.listen(1)
    taken = hold.getsockname()[1]
    try:
        got = recorders_on_one_port(('127.0.0.1', '127.0.0.2'), first=taken)
        try:
            assert len({r.port for r in got}) == 1
            assert got[0].port != taken
        finally:
            for r in got:
                r.stop()
    finally:
        hold.close()
