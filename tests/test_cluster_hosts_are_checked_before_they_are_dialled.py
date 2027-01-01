"""Every address a cluster is dialled at goes through the address rule before PegaProx
connects to it.

POST /api/clusters/<id>/reconfigure took host, api_port and cluster_type from its body,
built a manager from them and connected straight away; when that failed, the manager's
connection error went out in the 400. Somebody with cluster.config in a tenant could ask
for 127.0.0.1 on one api_port after the other and tell the open ports of this server's
loopback from the shut ones. With cluster_type xcpng and an http:// URL as host the same
account had an XML-RPC POST delivered to a port and path of its choice there, and was
handed the first line of the reply. A cluster.add holder got the same from
POST /api/clusters, and the edit routes (PUT /api/clusters/<id>, PATCH .../config,
PUT .../fallback-hosts) wrote such an address down for the next reconnect.

A PBS or an ESXi host is kept away from those addresses by
url_security.infra_target_refusal, and so is every cluster address now (host, fallback
hosts, node endpoints): private ranges stay reachable, link-local and cloud metadata are
refused to everybody, loopback is a global admin's, and an XCP-ng host may carry a scheme
and a port but nothing beyond. An address the cluster is dialled at already, on the same
port, is not asked about again.
"""
import socket
import types

import pytest

import pegaprox.api.clusters as clusters_api
import pegaprox.core.manager as mgrmod
import pegaprox.utils.url_security as url_security
from pegaprox.core.xcpng import XcpngManager, xapi_target_refusal
from pegaprox.models.tasks import PegaProxConfig
from test_ha_api import _admin, ADMIN_PW


LAN_HOST = '10.40.0.1'
LAN_FALLBACK = '10.40.0.2'


# -- an XCP-ng host: a name, an address or a URL --------------------------------------------------

@pytest.mark.parametrize('host,admin,refused', [
    ('10.0.0.5', False, ''),
    ('xcp-master.lab', False, ''),
    ('https://10.0.0.5', False, ''),
    ('http://10.0.0.5:8080', False, ''),
    ('https://10.0.0.5:8443/', False, ''),
    ('https://[fd12:3456::5]:8443', False, ''),
    ('127.0.0.1', False, 'loopback'),
    ('localhost', False, 'loopback'),
    ('http://127.0.0.1:25/', False, 'loopback'),
    ('http://LOCALHOST:25', False, 'loopback'),
    ('https://[::1]:5000', False, 'loopback'),
    ('http://[::ffff:127.0.0.1]', False, 'loopback'),
    ('http://127.0.0.1:8080', True, ''),
    ('http://169.254.169.254', True, 'link-local'),
    ('[fd00:ec2::254]', True, 'metadata'),
    # the path of the URL is where XenAPI posts, and what follows an '@' is where it connects
    ('http://10.0.0.5/RPC2', True, 'must be'),
    ('http://10.0.0.5:8080/other', True, 'must be'),
    ('http://10.0.0.5/?x=1', True, 'must be'),
    ('http://10.0.0.5?x=1', True, 'must be'),
    ('http://10.0.0.5/;x', True, 'must be'),
    ('http://10.0.0.5/#x', True, 'must be'),
    ('http://10.0.0.5@127.0.0.1:25', True, 'must be'),
    ('http://10.0.0.5\\@127.0.0.1:25', True, 'must be'),
    ('10.0.0.5/x', True, 'must be'),
    ('user@10.0.0.5', True, 'must be'),
    ('http://10.0.0.5:port', True, 'must be'),
    ('http://10.0.0.5:99999', True, 'must be'),
    ('http://10.0.0.5:', True, 'must be'),
    ('http://::1', True, 'must be'),
    ('http://', True, 'must be'),
    ('httpd-01.lab', True, 'must be'),                  # a URL in the eyes of _get_xapi_url
    ('HTTP://10.0.0.5', True, 'must be'),               # while this is a name to it
    ('ftp://10.0.0.5', True, 'must be'),
    ('', True, 'must be'),
    (None, True, 'must be'),
    (5, True, 'must be'),
])
def test_which_xcp_ng_hosts_are_dialled(host, admin, refused):
    why = xapi_target_refusal(host, allow_loopback=admin)
    if refused:
        assert refused in why, (host, why)
    else:
        assert why == '', (host, why)


# -- add, re-configure and the edits --------------------------------------------------------------

def _row(**over):
    row = dict(name='lab', host=LAN_HOST, user='root@pam', ssl_verification=True,
               fallback_hosts=[LAN_FALLBACK], ssh_user='', ssh_key='', ssh_port=22,
               cluster_type='proxmox', api_port=8006)
    row['pass'] = 'stored-cluster-password'
    row.update(over)
    return row


@pytest.fixture
def dialled(monkeypatch):
    """Every connect a route asked a manager for, in order. No connection is opened."""
    calls = []

    def connect(self):
        kind = 'xcpng' if isinstance(self, XcpngManager) else 'proxmox'
        calls.append((kind, self.config.host, self.config.api_port, list(self.config.fallback_hosts or [])))
        self.connection_error = 'stub refused'
        return False
    monkeypatch.setattr(mgrmod.PegaProxManager, 'connect_to_proxmox', connect)
    monkeypatch.setattr(XcpngManager, 'connect', connect)
    monkeypatch.setattr(clusters_api, 'XENAPI_AVAILABLE', True)
    return calls


def _env(api, seed, monkeypatch, **row):
    monkeypatch.setattr(clusters_api, 'save_config', lambda: True)
    seed.db.save_cluster('c1', _row(**row))
    m = mgrmod.PegaProxManager('c1', PegaProxConfig(seed.db.get_cluster('c1')))
    m.is_connected = True
    api.set_manager('c1', m)
    return types.SimpleNamespace(
        mgr=m,
        admin=_admin(api, seed),
        # holds the cluster rights without being a global admin, like the administrator of a tenant
        ops=_admin(api, seed, name='cl_ops', role='user', permissions=['cluster.config', 'cluster.add']))


@pytest.fixture
def env(api, seed, monkeypatch):
    """A stored cluster with host and fallback host on the LAN."""
    return _env(api, seed, monkeypatch)


@pytest.fixture
def local_env(api, seed, monkeypatch):
    """A stored cluster on 127.0.0.1, as a global admin sets it up with PegaProx on a node."""
    return _env(api, seed, monkeypatch, host='127.0.0.1', fallback_hosts=[])


def _dialog(**body):
    return dict({'name': 'lab', 'user': 'root@pam', 'pass': 'typed', 'current_password': ADMIN_PW}, **body)


def _reconfigure(client, **body):
    r = client.post('/api/clusters/c1/reconfigure', json=_dialog(**body))
    return r.status_code, (r.get_json() or {}).get('error', '')


REFUSED = [
    ({'host': '127.0.0.1', 'api_port': 25}, 'loopback'),
    ({'host': 'localhost'}, 'loopback'),
    ({'host': '[::1]'}, 'loopback'),
    ({'host': '169.254.169.254'}, 'link-local'),
    ({'host': '127.0.0.1/x'}, 'host must be'),
    ({'host': '10.0.0.5#@127.0.0.1'}, 'host must be'),
    ({'host': 5}, 'host must be'),
    ({'host': 'http://127.0.0.1:25/', 'cluster_type': 'xcpng'}, 'loopback'),
    ({'host': 'http://10.0.0.5:8080/other', 'cluster_type': 'xcpng'}, 'must be'),
    ({'host': '10.0.0.5', 'fallback_hosts': ['127.0.0.1']}, 'loopback'),
    ({'host': '10.0.0.5', 'fallback_hosts': ['10.0.0.6/x']}, 'fallback_hosts entries'),
    ({'host': '10.0.0.5', 'fallback_hosts': '127.0.0.1'}, 'must be a list'),
    ({'host': '10.0.0.5', 'node_endpoints': {'pve1': {'host': '127.0.0.1', 'api_port': 25}}}, 'loopback'),
]


@pytest.mark.parametrize('body,word', REFUSED, ids=[str(sorted(b.items())) for b, _ in REFUSED])
def test_a_re_configure_refuses_before_it_dials(env, dialled, body, word):
    status, error = _reconfigure(env.ops, **body)
    assert status == 400 and word in error, (body, status, error)
    assert dialled == []
    assert env.mgr.config.host == LAN_HOST


def test_an_open_and_a_shut_port_of_the_loopback_read_the_same(env, dialled):
    assert _reconfigure(env.ops, host='127.0.0.1', api_port=25) == _reconfigure(env.ops, host='127.0.0.1', api_port=26)
    assert dialled == []


def test_a_re_configure_still_reaches_the_lan_and_an_admin_the_loopback(env, dialled):
    assert _reconfigure(env.ops, host='10.0.0.5', api_port=8443) == (400, 'Connection failed: stub refused')
    assert _reconfigure(env.ops, host='http://10.0.0.5:8080', cluster_type='xcpng') == \
        (400, 'Connection failed: stub refused')
    assert _reconfigure(env.admin, host='127.0.0.1') == (400, 'Connection failed: stub refused')
    assert [c[:3] for c in dialled] == [('proxmox', '10.0.0.5', 8443), ('xcpng', 'http://10.0.0.5:8080', 8006),
                                        ('proxmox', '127.0.0.1', 8006)]
    # being a global admin opens neither link-local nor the metadata address
    status, error = _reconfigure(env.admin, host='169.254.169.254')
    assert status == 400 and 'link-local' in error
    assert len(dialled) == 3


def test_a_re_configure_that_leaves_the_cluster_where_it_is_is_no_new_target(local_env, dialled):
    # the dialog comes back with the host it was opened with and a freshly typed credential
    assert _reconfigure(local_env.ops, host='127.0.0.1') == (400, 'Connection failed: stub refused')
    assert [c[:3] for c in dialled] == [('proxmox', '127.0.0.1', 8006)]
    # a different port on that address is a new target, and so is a different kind of cluster there
    for body in ({'host': '127.0.0.1', 'api_port': 25},
                 {'host': '127.0.0.1', 'cluster_type': 'xcpng'},
                 {'host': '127.0.0.1', 'fallback_hosts': ['127.0.0.2']}):
        status, error = _reconfigure(local_env.ops, **body)
        assert status == 400 and 'loopback' in error, (body, status, error)
    assert len(dialled) == 1


def test_the_kept_fallback_hosts_are_no_new_target(env, dialled):
    assert _reconfigure(env.ops, host=LAN_HOST) == (400, 'Connection failed: stub refused')
    assert dialled == [('proxmox', LAN_HOST, 8006, [LAN_FALLBACK])]


def test_a_name_that_does_not_resolve_is_left_to_the_connection(env, dialled, monkeypatch):
    def nope(*a, **kw):
        raise socket.gaierror('no such name')
    monkeypatch.setattr(url_security.socket, 'getaddrinfo', nope)
    assert _reconfigure(env.ops, host='pve-01.lab.internal') == (400, 'Connection failed: stub refused')
    assert [c[:2] for c in dialled] == [('proxmox', 'pve-01.lab.internal')]


def _add(client, **body):
    r = client.post('/api/clusters', json=dict({'name': 'new', 'user': 'root@pam', 'pass': 'typed'}, **body))
    return r.status_code, (r.get_json() or {}).get('error', '')


def test_an_add_refuses_before_it_dials(env, dialled):
    for body, word in [({'host': '127.0.0.1', 'api_port': 25}, 'loopback'),
                       ({'host': '169.254.169.254'}, 'link-local'),
                       ({'host': 'http://127.0.0.1:25/', 'cluster_type': 'xcpng'}, 'loopback'),
                       ({'host': '10.0.0.5', 'fallback_hosts': ['127.0.0.1']}, 'loopback'),
                       ({'host': '10.0.0.5', 'node_endpoints': {'pve1': {'host': '127.0.0.1'}}}, 'loopback'),
                       ({'host': '10.0.0.5/x'}, 'host must be')]:
        status, error = _add(env.ops, **body)
        assert status == 400 and word in error, (body, status, error)
    assert dialled == []
    assert _add(env.ops, host='10.0.0.5') == (400, 'Failed to connect: stub refused')
    assert _add(env.admin, host='127.0.0.1', api_port=8443) == (400, 'Failed to connect: stub refused')
    assert [c[:3] for c in dialled] == [('proxmox', '10.0.0.5', 8006), ('proxmox', '127.0.0.1', 8443)]


EDITS = [('put', '/api/clusters/c1', 'host'),
         ('patch', '/api/clusters/c1/config', 'host'),
         ('put', '/api/clusters/c1', 'fallback_hosts'),
         ('patch', '/api/clusters/c1/config', 'fallback_hosts'),
         ('put', '/api/clusters/c1/fallback-hosts', 'fallback_hosts'),
         ('put', '/api/clusters/c1', 'node_endpoints'),
         ('patch', '/api/clusters/c1/config', 'node_endpoints')]


def _edit(client, method, url, field, address):
    # the credential is sent along: an edit that moves the cluster asks for it
    value = {'host': address, 'fallback_hosts': [LAN_FALLBACK, address],
             'node_endpoints': {'pve1': {'host': address}}}[field]
    r = getattr(client, method)(url, json={field: value, 'pass': 'typed'})
    return r.status_code, (r.get_json() or {}).get('error', '')


def _addresses(mgr):
    cfg = mgr.config
    return [cfg.host] + list(cfg.fallback_hosts or []) + \
        [e.get('host') for e in (getattr(cfg, 'node_endpoints', None) or {}).values()]


@pytest.mark.parametrize('method,url,field', EDITS)
def test_an_edit_does_not_store_such_an_address_for_the_next_reconnect(env, method, url, field):
    for address, word in [('127.0.0.1', 'loopback'), ('localhost', 'loopback'), ('169.254.169.254', 'link-local')]:
        status, error = _edit(env.ops, method, url, field, address)
        assert status == 400 and word in error, (address, status, error)
    status, error = _edit(env.admin, method, url, field, '169.254.169.254')
    assert status == 400 and 'link-local' in error
    assert _addresses(env.mgr) == [LAN_HOST, LAN_FALLBACK]


@pytest.mark.parametrize('method,url,field', EDITS)
def test_an_edit_still_moves_a_cluster_within_the_lan_and_an_admin_to_the_loopback(env, method, url, field):
    status, error = _edit(env.ops, method, url, field, '10.40.0.9')
    assert status == 200, error
    assert '10.40.0.9' in _addresses(env.mgr)
    status, error = _edit(env.admin, method, url, field, '127.0.0.1')
    assert status == 200, error
    assert '127.0.0.1' in _addresses(env.mgr)


def test_an_edit_that_leaves_the_host_alone_is_not_asked(local_env):
    r = local_env.ops.put('/api/clusters/c1', json={'host': '127.0.0.1', 'name': 'lab (EU)'})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert local_env.mgr.config.name == 'lab (EU)' and local_env.mgr.config.host == '127.0.0.1'


def test_another_ssh_port_on_the_loopback_is_a_new_target(local_env):
    r = local_env.ops.put('/api/clusters/c1', json={'ssh_port': 25, 'pass': 'typed'})
    assert r.status_code == 400 and 'loopback' in r.get_json()['error'], r.get_data(as_text=True)
    assert int(local_env.mgr.config.ssh_port) == 22
    r = local_env.admin.put('/api/clusters/c1', json={'ssh_port': 2222, 'pass': 'typed'})
    assert r.status_code == 200, r.get_data(as_text=True)
