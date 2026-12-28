"""Several nodes behind one forward: which password, which port, which listener.

node_endpoints lets five nodes share one public address, a port each. The address then
no longer says which node is behind it, the listener (address and port) does. What these
tests hold on to:

  * a failover only lands on an entry whose ports are both the cluster's, since every leg
    that dials the connected host takes the cluster's ports along (the API, the console
    tunnel, the SSH fallbacks); the fallback discovery takes no other entry either
  * a node's own root password (#1136) goes to that node's listener and no other: picked
    by the node the dial is for, right after a start as well as later
  * the SSH paths that came with Testing (NodeShell, the reboot of a node, the node
    commands' address cache, the node-to-node copy) dial a node with its own port
  * an edit that points a node elsewhere, a swap of two ports included, drops that node's
    own password, and a connection left on an entry that went away is given up

Nothing leaves the machine: paramiko, the subprocesses and the sessions are stubs.
MK Dec 2026 (#1333 review)
"""
import threading
import types

import pytest

import pegaprox.api.clusters as clusters_api
import pegaprox.core.manager as mgrmod
from pegaprox.core import node_creds
from pegaprox.models.tasks import PegaProxConfig

PUBLIC = '203.0.113.9'
HOST = '10.40.0.1'
CID = 'c1'
PW_1, PW_2 = 'node01-own-root', 'node02-own-root'
CLUSTER_PW = 'stored-cluster-password'

# node01 and node02 share the forward, each with its own SSH port; node01's GUI is on the
# cluster's port there, node02's on one of its own
NAT = {'node01': {'host': PUBLIC, 'ssh_port': 2201, 'api_port': 8006},
       'node02': {'host': PUBLIC, 'ssh_port': 2202, 'api_port': 8007}}


@pytest.fixture(autouse=True)
def _fresh():
    def clean():
        node_creds.invalidate()
        with node_creds._lock:
            node_creds._addresses.clear()
            node_creds._absent.clear()
            node_creds._swept.clear()
    clean()
    yield
    clean()


def _row(**over):
    row = dict(name='lab', host=HOST, user='root@pam', ssl_verification=True, fallback_hosts=[],
               ssh_user='', ssh_key='', ssh_port=22, cluster_type='proxmox', api_port=8006)
    row['pass'] = CLUSTER_PW
    row.update(over)
    return row


def _mgr(endpoints=None, **over):
    m = mgrmod.PegaProxManager(CID, PegaProxConfig(_row(node_endpoints=endpoints or {}, **over)))
    m._cached_node_dict = {'node01': {}, 'node02': {}, 'node03': {}}
    return m


@pytest.fixture
def offered(monkeypatch):
    """(host, port, password) of every paramiko login _ssh_connect makes."""
    import paramiko
    import pegaprox.globals as ppglobals
    import pegaprox.core.ha_transport as ha_transport
    seen = []

    class _Client(paramiko.SSHClient):
        def connect(self, **kw):
            seen.append((kw['hostname'], kw['port'], kw.get('password')))

    fake = types.SimpleNamespace(**{k: getattr(paramiko, k) for k in dir(paramiko) if not k.startswith('__')})
    fake.SSHClient = _Client
    monkeypatch.setattr(mgrmod, 'get_paramiko', lambda: fake)
    monkeypatch.setattr(ppglobals, '_ssh_semaphore', threading.BoundedSemaphore(4))
    monkeypatch.setattr(ha_transport, 'guard_client', lambda client, host, **kw: client)
    return seen


# --- 1. a failover lands only where both ports are the cluster's --------------------------

def _tried_by_connect(monkeypatch, m):
    import requests
    tried = []

    class _Session:
        def __init__(self):
            self.verify, self.headers = True, {}

        def post(self, url, **kw):
            tried.append(url.split('/api2')[0])
            raise requests.exceptions.ConnectionError('down')
        get = post

    monkeypatch.setattr(mgrmod.requests, 'Session', _Session)
    assert m.connect_to_proxmox() is False
    return tried


def test_an_entry_with_an_ssh_port_of_its_own_is_no_failover_host(monkeypatch):
    """node01 answers on the cluster's API port at the forward, its SSH on 2201: once
    connected there, the console tunnel and the SSH fallbacks would dial PUBLIC:22, the
    forward's own sshd, with the cluster password."""
    tried = _tried_by_connect(monkeypatch, _mgr(NAT))
    assert tried == [f'https://{HOST}:8006']


def test_an_entry_on_the_clusters_ports_is_one(monkeypatch):
    eps = dict(NAT, node03={'host': '198.51.100.7'})
    tried = _tried_by_connect(monkeypatch, _mgr(eps))
    assert tried == [f'https://{HOST}:8006', 'https://198.51.100.7:8006']


def test_the_fallback_discovery_takes_no_entry_with_a_port_of_its_own(monkeypatch):
    m = _mgr(dict(NAT, node03={'host': '198.51.100.7'}))
    listing = {'data': [{'node': n, 'status': 'online'} for n in ('node01', 'node02', 'node03')]}
    session = types.SimpleNamespace(get=lambda url, **kw: types.SimpleNamespace(
        status_code=200, json=lambda: listing))
    monkeypatch.setattr(m, '_create_session', lambda: session)
    monkeypatch.setattr(mgrmod, 'save_config', lambda: True)
    m._ha_update_fallback_hosts()
    assert m.config.fallback_hosts == ['198.51.100.7']


# --- 2. a node's own password goes to its own listener ------------------------------------

@pytest.fixture
def own(db):
    db.save_node_credential(CID, 'node01', PW_1, 'alice')
    db.save_node_credential(CID, 'node02', PW_2, 'alice')
    return db


def test_right_after_a_start_another_nodes_password_goes_to_no_listener(db, offered):
    """Nothing resolved yet, and the only node with a password of its own was last seen at
    the forward: node01's login there must not get node02's password."""
    db.save_node_credential(CID, 'node02', PW_2, 'alice')
    db.set_node_credential_address(CID, 'node02', PUBLIC)
    m = _mgr(NAT)
    m._ssh_connect(PUBLIC, retries=1, node='node01')
    m._ssh_connect(PUBLIC, retries=1)
    assert offered == [(PUBLIC, 2201, CLUSTER_PW), (PUBLIC, 22, CLUSTER_PW)]


def test_each_node_behind_the_forward_logs_in_with_its_own_password(own, offered):
    """Both nodes placed at the forward: the address names nobody, the port does."""
    for node in ('node01', 'node02'):
        node_creds.note_address(CID, node, PUBLIC)
    m = _mgr(NAT)
    m._ssh_connect(PUBLIC, retries=1, node='node01')
    m._ssh_connect(PUBLIC, retries=1, node='node02')
    assert offered == [(PUBLIC, 2201, PW_1), (PUBLIC, 2202, PW_2)]


def test_the_connection_check_names_the_password_the_login_sent(own, offered):
    """The check logs in to each node at the forward with its own password, and said
    'cluster' for both: it asked by the address alone, the cluster's port there."""
    from pegaprox.core import conncheck
    m = _mgr(NAT)
    m.ssh_diagnose = lambda n: None
    got = [conncheck.probe_ssh(m, n) for n in ('node01', 'node02')]
    assert offered == [(PUBLIC, 2201, PW_1), (PUBLIC, 2202, PW_2)]
    assert [(i['node'], i['code'], i['credential']) for i in got] == [
        ('node01', 'OK', 'node'), ('node02', 'OK', 'node')]


def test_a_migration_leg_logs_in_as_the_node_on_its_port(own):
    """The three legs of the cross-hypervisor migrations pick their login in one place,
    the password and the port for the same node at the same address."""
    import ast
    import inspect
    from pegaprox.core import xhm
    m = _mgr(NAT)
    assert xhm._pve_login(m, PUBLIC, 'node01') == ('root', PW_1, '', 2201)
    assert xhm._pve_login(m, PUBLIC, 'node02') == ('root', PW_2, '', 2202)
    tree = ast.parse(inspect.getsource(xhm))
    picks = {f.name for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)
             for c in ast.walk(f) if isinstance(c, ast.Call)
             and getattr(c.func, 'id', None) in ('ssh_password_to', 'ssh_port_of')}
    assert picks == {'_pve_login'}


def test_the_api_login_at_the_forward_sends_the_password_of_the_node_on_its_port(own):
    for node in ('node01', 'node02'):
        node_creds.note_address(CID, node, PUBLIC)
    m = _mgr(NAT)
    # the API port of a login is the cluster's: node01 is the one behind PUBLIC:8006
    assert m.api_password_for(PUBLIC) == PW_1


def test_a_password_step_hands_no_password_on_to_another_nodes_listener(own, monkeypatch):
    """node01 placed at the forward first; the step for node02 there sends node02's own
    password, whatever the caller handed in, and never node01's."""
    node_creds.note_address(CID, 'node01', PUBLIC)
    sent = []

    def node_cmd(cmd, **kw):
        sent.append(((kw.get('env') or {}).get('SSHPASS'), cmd))
        return types.SimpleNamespace(returncode=0, stdout='ok\n', stderr='')
    monkeypatch.setattr(mgrmod, 'node_cmd', node_cmd)
    monkeypatch.setattr(mgrmod.subprocess, 'run', lambda *a, **k: types.SimpleNamespace(returncode=0))
    m = _mgr(NAT)
    assert m._ssh_run_command_with_password(PUBLIC, 'root', 'true', CLUSTER_PW, node='node02')
    assert [pw for pw, _cmd in sent] == [PW_2]
    assert '2202' in sent[0][1]


def test_an_entry_taken_away_leaves_no_note_that_sends_its_password_to_the_forward(own):
    """An address node_endpoints gives a node goes into no address book: once the entry is
    gone, the forward on the cluster's port is nobody's."""
    m = _mgr(NAT)
    assert m._get_node_ip('node02') == PUBLIC
    m.config.node_endpoints = {}
    assert m.ssh_password_to_offer(PUBLIC) == CLUSTER_PW


# --- 3. the SSH paths Testing added dial the node with its own port ---------------------

def test_a_node_shell_logs_in_as_the_node_it_was_opened_for():
    from pegaprox.core.nodejobs import NodeError, NodeShell
    asked = []
    m = types.SimpleNamespace(member_node_ip=lambda n: PUBLIC,
                              _ssh_connect=lambda ip, **kw: asked.append((ip, kw.get('node'))))
    with pytest.raises(NodeError):
        NodeShell(m, 'node02')
    assert asked == [(PUBLIC, 'node02')]


def test_the_reboot_of_one_node_logs_in_as_that_node(monkeypatch):
    m = _mgr(NAT)
    asked = []
    monkeypatch.setattr(m, '_get_node_ip', lambda n: PUBLIC)
    monkeypatch.setattr(m, '_ssh_connect', lambda ip, **kw: asked.append((ip, kw.get('node'))))
    sent, _why = m.reboot_node_now('node02')
    assert sent is False and asked == [(PUBLIC, 'node02')]


def test_a_node_command_reads_the_entry_each_time_and_caches_no_forward(monkeypatch):
    """The node commands keep a resolved address five minutes. An entry's address is not
    kept there: taken away, the node is reached at its own address at once, not the forward
    on the cluster's port."""
    import pegaprox.utils.ssh as ssh_mod
    from pegaprox.models.tasks import node_endpoint_of
    from test_node_commands_use_the_cluster_ssh_port import _Mgr, _port_of, NODE_IP, wire  # noqa: F401
    m = _Mgr(22)
    m.config.node_endpoints = {'n1': {'host': PUBLIC, 'ssh_port': 2201}}
    m._get_node_ip = lambda n: node_endpoint_of(m.config, n).get('host') or NODE_IP
    dialled = []
    monkeypatch.setattr(ssh_mod, '_ssh_exec', lambda host, *a, port=22, **k: dialled.append((host, port)) or (0, 'ok', ''))
    ssh_mod._node_ip_cache.clear()
    try:
        assert ssh_mod._pve_node_exec(m, 'n1', 'uptime')[0] == 0
        assert ('c1', 'n1') not in ssh_mod._node_ip_cache
        m.config.node_endpoints = {}
        assert ssh_mod._pve_node_exec(m, 'n1', 'uptime')[0] == 0
    finally:
        ssh_mod._node_ip_cache.clear()
    assert dialled == [(PUBLIC, 2201), (NODE_IP, 22)]


def test_the_evpn_check_seeds_no_entry_address_into_that_cache():
    import pegaprox.utils.ssh as ssh_mod
    from pegaprox.api.multi_sdn import _node_address
    m = types.SimpleNamespace(id='c9', config=PegaProxConfig(_row(node_endpoints=NAT)),
                              _get_node_ip=lambda n: PUBLIC)
    ssh_mod._node_ip_cache.pop(('c9', 'node02'), None)
    assert _node_address(m, 'node02') == PUBLIC
    assert ('c9', 'node02') not in ssh_mod._node_ip_cache


def test_the_node_to_node_copy_dials_the_target_on_its_own_port(db):
    """The scp runs on the source node and gets the target's password (or the cluster's):
    on 22 of a shared forward another listener would take it."""
    from test_node_credentials_1136 import _mgr as _bare, _placed, _sync_to, B
    m = _bare()
    m.config.node_endpoints = {'pve2': {'host': B, 'ssh_port': 2202}}
    _placed()
    log, _dialled, _res = _sync_to(m, 'pve2')
    scp = [cmd for _h, cmd, _w in log if 'scp ' in cmd]
    assert scp and ' -P 2202 ' in scp[0], scp


# --- 4. edits of the map --------------------------------------------------------------------

@pytest.fixture
def env(api, seed, monkeypatch):
    monkeypatch.setattr(clusters_api, 'save_config', lambda: True)
    seed.db.save_cluster(CID, _row())
    m = mgrmod.PegaProxManager(CID, PegaProxConfig(seed.db.get_cluster(CID)))
    m.current_host = HOST
    m.is_connected = True
    m._ticket = 'PVE:root@pam:TICKET'
    api.set_manager(CID, m)
    admin = seed.user('root', role='admin')
    return types.SimpleNamespace(mgr=m, c=api.as_user(admin), db=seed.db)


def test_a_swap_of_two_ports_drops_both_nodes_own_passwords(env):
    """Both listeners are the cluster's already, so the cluster credential needs no
    re-entry. The nodes' own passwords followed their old ports; they are dropped."""
    assert env.c.put(f'/api/clusters/{CID}', json={'node_endpoints': NAT, 'pass': CLUSTER_PW}).status_code == 200
    env.db.save_node_credential(CID, 'node01', PW_1, 'alice')
    env.db.save_node_credential(CID, 'node02', PW_2, 'alice')
    node_creds.invalidate(CID)
    swapped = {'node01': NAT['node02'], 'node02': NAT['node01']}
    r = env.c.patch(f'/api/clusters/{CID}/config', json={'node_endpoints': swapped})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json().get('node_passwords_cleared') == ['node01', 'node02']
    assert node_creds.secrets_of(CID) == {}
    assert env.mgr.config.node_endpoints == swapped


def test_an_edit_that_leaves_a_node_as_it_was_keeps_its_password(env):
    assert env.c.put(f'/api/clusters/{CID}', json={'node_endpoints': NAT, 'pass': CLUSTER_PW}).status_code == 200
    env.db.save_node_credential(CID, 'node01', PW_1, 'alice')
    node_creds.invalidate(CID)
    # node03 at the cluster host on the cluster's ports: no move, and node01 stays where it is
    r = env.c.patch(f'/api/clusters/{CID}/config', json={'node_endpoints': dict(NAT, node03={'host': HOST})})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert 'node_passwords_cleared' not in r.get_json()
    assert node_creds.secrets_of(CID) == {'node01': PW_1}


def test_a_connection_left_on_an_entry_that_went_away_is_given_up(env):
    eps = {'node03': {'host': '198.51.100.7'}}
    assert env.c.put(f'/api/clusters/{CID}', json={'node_endpoints': eps, 'pass': CLUSTER_PW}).status_code == 200
    env.mgr.current_host = env.mgr._original_host = '198.51.100.7'
    env.mgr.is_connected = True
    r = env.c.patch(f'/api/clusters/{CID}/config', json={'node_endpoints': {}})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert env.mgr.current_host is None and env.mgr.is_connected is False


def test_a_connection_on_the_cluster_host_stays_through_an_edit(env):
    r = env.c.patch(f'/api/clusters/{CID}/config', json={'node_endpoints': {'node03': {'host': HOST}}})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert env.mgr.current_host == HOST and env.mgr.is_connected is True


def test_a_repin_of_the_host_keys_takes_the_forward_and_its_ports(api, seed, monkeypatch):
    admin = seed.user('root', role='admin', tenant_id='default')
    fake = api.make_fake_manager(cluster_id='cluster_1', get_nodes=[])
    fake.host = HOST
    fake.config.ssh_port = 22
    fake.config.node_endpoints = NAT
    api.set_manager('cluster_1', fake)
    captured = {}

    def fake_remove(hosts, ports=(), **kw):
        captured.update(hosts=set(hosts), ports=list(ports))
        return 2
    monkeypatch.setattr('pegaprox.utils.ssh_security.remove_host_keys', fake_remove)
    r = api.as_user(admin).post('/api/clusters/cluster_1/ssh/repin-host-keys', json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert PUBLIC in captured['hosts']
    assert {2201, 2202} <= set(captured['ports'])


# --- 5. the password goes with the node its port was picked for, on every path ---------

def _password_calls_without_the_node():
    """(path:line func) of every password lookup that leaves the node out, in a function
    whose dial names a node (node= on the connect, or a port picked by node)."""
    import ast
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    dials = {'_ssh_connect', '_ssh_run_command', '_ssh_run_command_output', '_ssh_run_command_with_key',
             '_ssh_run_command_with_key_output', '_ssh_run_command_with_password',
             '_ssh_run_command_with_password_output', '_ssh_read_output', '_ha_agent_ssh'}
    lookups = {'ssh_password_to': 3, 'ssh_password_to_offer': 2, '_own_password_at': 2, '_step_password': 3}
    found = []
    for base, _dirs, files in os.walk(os.path.join(root, 'pegaprox')):
        for fn in files:
            if not fn.endswith('.py'):
                continue
            path = os.path.join(base, fn)
            tree = ast.parse(open(path, encoding='utf-8').read())
            for func in ast.walk(tree):
                if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)) or func.name in lookups:
                    continue
                calls = [c for c in ast.walk(func) if isinstance(c, ast.Call)]
                name = lambda c: getattr(c.func, 'attr', None) or getattr(c.func, 'id', None)
                by_node = any((name(c) in dials and any(k.arg == 'node' for k in c.keywords))
                              or (name(c) in ('ssh_port_of', 'node_ssh_port') and len(c.args) >= 2)
                              for c in calls)
                if not by_node:
                    continue
                for c in calls:
                    want = lookups.get(name(c))
                    if want and len(c.args) < want and not any(k.arg == 'node' for k in c.keywords):
                        found.append(f'{os.path.relpath(path, root)}:{c.lineno} {func.name}')
    return found


def test_every_password_lookup_beside_a_dial_by_node_names_that_node():
    """Port by node and password by address alone is the pairing that sent node02's
    password to node01's listener behind a shared forward."""
    assert _password_calls_without_the_node() == []
