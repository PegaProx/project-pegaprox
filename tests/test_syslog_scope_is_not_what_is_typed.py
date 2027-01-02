"""What a cluster.config holder types is no host name of the cluster in the syslog scope.

/api/syslog/events holds a tenant's auditor to the host names of the tenant's clusters, and
those held the cluster's name and its configured host: text anyone with cluster.config on
the cluster sets through PUT /api/clusters/<id>. A cluster renamed pve9.beta.example read
the lines another tenant's node pve9 logged under its full name, and that tenant's own
auditor lost them. A name two clusters claim was compared as a word, though its match is
the word and everything beneath it (LIKE 'word.%'): a full name, a leading part of one or
a number (LIKE '10.%', every sender in 10/8) passed the check, typed as the cluster's name
or reported as a node's by a machine the cluster was pointed at.

The host names are the cluster's nodes and the address its credential logged in at now, a
name is weighed by what it matches, and an address is matched as a whole.

NS Jan 2027
"""
import time
import types

import pytest

import pegaprox.api.clusters as clusters_api
import pegaprox.api.reports as reports
import pegaprox.core.manager as mgrmod
from pegaprox.models.tasks import PegaProxConfig
from test_syslog_scope_has_no_wildcards import _cluster, _hosts

BETA = ['10.20.0.5', 'pve9', 'pve9.beta.example']
FOREIGN = BETA + ['10.20.0.77', 'sshd']


def _fresh():
    """A minute on: the node names another cluster was last read with are read again."""
    for m in list(reports.cluster_managers.values()):
        at = getattr(m, '_syslog_node_names', None)
        if isinstance(at, tuple):
            m._syslog_node_names = (at[0] - reports._SYSLOG_NAMES_MAX_AGE - 1, at[1])


@pytest.fixture
def lines(tmp_path, monkeypatch):
    """The syslog store, each line an error (the timeline takes err and worse only)."""
    import pegaprox.background.syslog_server as sl
    path = str(tmp_path / 'syslog.db')
    monkeypatch.setattr(sl, 'DB_FILE', path)
    monkeypatch.setattr(reports, 'DB_FILE', path)
    sl._init_db()
    conn = sl._open_db()
    when = time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(time.time() - 120))
    for h in ['pvea'] + FOREIGN:
        conn.execute('INSERT INTO logs (timestamp, source_ip, hostname, facility, severity, severity_text, '
                     'message, protocol) VALUES (?, ?, ?, 4, 3, ?, ?, ?)',
                     (when, '10.20.0.5', h, 'err', f'sshd[2211]: login on {h}', 'UDP'))
    conn.commit()
    conn.close()


@pytest.fixture
def lab(api, seed, lines, monkeypatch):
    """acme's cluster alpha (node pvea, logged in at 10.10.0.1) with an operator who holds
    cluster.config and admin.audit, initech's beta (node pve9, logged in at 10.20.0.5) with
    its auditor."""
    monkeypatch.setattr(clusters_api, 'save_config', lambda: True)
    seed.db.save_cluster('alpha', {'name': 'alpha', 'host': '10.10.0.1', 'user': 'root@pam', 'pass': 'pw',
                                   'ssl_verification': False, 'cluster_type': 'proxmox', 'api_port': 8006})
    m = mgrmod.PegaProxManager('alpha', PegaProxConfig(seed.db.get_cluster('alpha')))
    m.current_host = m._original_host = '10.10.0.1'
    m.is_connected = True
    m._ticket, m._csrf_token = 'PVE:root@pam:TICKET', 'csrf'
    nodes = {'pvea': {'status': 'online'}}
    m.get_node_status = lambda: dict(nodes)
    m._node_status_cache = (time.monotonic(), nodes)
    api.set_manager('alpha', m)
    _cluster(api, 'beta', 'beta', '10.20.0.5', 'pve9')
    seed.tenant('acme', clusters=['alpha'])
    seed.tenant('initech', clusters=['beta'])
    alice = seed.user('alice', role='viewer', tenant_id='acme', permissions=['admin.audit', 'cluster.config'])
    bob = seed.user('bob', role='viewer', tenant_id='initech', permissions=['admin.audit'])
    return types.SimpleNamespace(mgr=m, nodes=nodes, alice=api.as_user(alice), bob=api.as_user(bob), api=api,
                                 root=api.as_user(seed.user('root', role='admin')))


def _timeline(client, cid='alpha'):
    r = client.get(f'/api/timeline?cluster={cid}&kinds=syslog')
    assert r.status_code == 200, r.get_data(as_text=True)
    return sorted(e['params']['host'] for e in r.get_json()['events'] if e['kind'] == 'syslog')


def test_before_anything_each_tenant_reads_its_own(lab):
    assert _hosts(lab.alice) == ['pvea']
    assert _timeline(lab.alice) == ['pvea']
    assert _hosts(lab.bob) == BETA
    assert _hosts(lab.root) == sorted(['pvea'] + FOREIGN)


@pytest.mark.parametrize('name', ['pve9.beta.example', 'pve9.beta', 'pve9', '10', '10.20', 'sshd'])
def test_a_cluster_named_after_another_tenants_host_reads_none_of_its_lines(lab, name):
    r = lab.alice.put('/api/clusters/alpha', json={'name': name})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert lab.mgr.config.name == name
    _fresh()
    assert _hosts(lab.alice) == ['pvea'], f'a cluster named {name!r} read another tenant\'s syslog'
    assert _hosts(lab.bob) == BETA, f'a cluster named {name!r} took the lines of its owner'


def test_a_host_typed_with_any_password_is_no_host_name_of_the_cluster(lab):
    r = lab.alice.put('/api/clusters/alpha', json={'host': 'pve9.beta.example', 'pass': 'x'})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert lab.mgr.config.host == 'pve9.beta.example' and lab.mgr.current_host is None
    _fresh()
    assert _hosts(lab.alice) == ['pvea']
    assert _hosts(lab.bob) == BETA


@pytest.mark.parametrize('node', ['pve9.beta.example', 'pve9.beta', '10', '10.20.0'])
def test_a_node_named_like_another_tenants_host_reads_none_of_its_lines(lab, node):
    """The machine the cluster was pointed at names its nodes as it likes."""
    lab.nodes[node] = {'status': 'online'}
    _fresh()
    assert not set(_hosts(lab.alice)) & set(FOREIGN), node
    _fresh()
    assert not set(_timeline(lab.alice)) & set(FOREIGN), node


def test_a_login_address_keeps_its_own_lines_next_to_a_short_node_name(api, seed, lines):
    """Two clusters logged in at pve1.a.example and pve1.b.example, each with a node pve1:
    the bare pve1 is either's, the full names stay with the cluster that logged in there."""
    for cid, host in (('a', 'pve1.a.example'), ('b', 'pve1.b.example')):
        _cluster(api, cid, cid, host, 'pve1')
    params = []
    reports._syslog_host_clause(reports._syslog_cluster_hostnames('a'), params)
    assert 'pve1.a.example' in params and 'pve1' not in params and 'pve1.b.example' not in params


def test_a_cluster_added_meanwhile_is_weighed_at_the_next_read_not_a_minute_later(lab, seed):
    """The names two clusters share are worked out for every query: a cluster added with a
    node of the same name makes the name either's at once."""
    assert _hosts(lab.alice) == ['pvea']
    _cluster(lab.api, 'gamma', 'gamma', '10.30.0.1', 'pvea')
    seed.tenant('initech', clusters=['beta', 'gamma'])
    assert _hosts(lab.alice) == []


def test_a_new_login_address_is_weighed_at_the_next_read(lab):
    """Where each cluster logged in is taken as it stands for every query, the node lists of
    the others as read within the minute: a login moved to another tenant's address makes
    that address either's at once, with no node list read again for it."""
    from pegaprox.globals import cluster_managers
    beta = cluster_managers['beta']
    assert _hosts(lab.alice) == ['pvea']
    beta.get_node_status.reset_mock()
    lab.mgr.current_host = lab.mgr._original_host = '10.20.0.5'
    assert _hosts(lab.alice) == ['pvea'], "a login moved to beta's address read beta's lines"
    assert not beta.get_node_status.called
    assert _hosts(lab.bob) == ['pve9', 'pve9.beta.example']
