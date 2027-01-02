"""An ESXi host's syslog scope is its host, once the ESXi login there went through.

The syslog scope of a cluster is its node names and the address its stored credential
logged in at (current_host, set once that login went through). An ESXi host registered
for XHM keeps no such address, and the one node its manager lists is the host typed for it,
whether a login ever got there or not. Registered by address, it matched none of its own
lines: an address is no node name. Registered by a name, it matched that name's lines on
the word of whoever typed it.

Its host counts now as the address a login went through, while the login there holds, and
an address is matched as a whole. The host a login never reached counts for nothing.

NS Jan 2027
"""
import time
import types

import pytest

import pegaprox.api.reports as reports
from pegaprox.core.esxi_cluster import ESXiClusterManager
from test_syslog_scope_has_no_wildcards import _cluster, _hosts

LINES = ['10.30.0.9', '10.30.0.90', 'esx9.lab', 'pvea']


@pytest.fixture
def lines(tmp_path, monkeypatch):
    import pegaprox.background.syslog_server as sl
    path = str(tmp_path / 'syslog.db')
    monkeypatch.setattr(sl, 'DB_FILE', path)
    monkeypatch.setattr(reports, 'DB_FILE', path)
    sl._init_db()
    conn = sl._open_db()
    when = time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(time.time() - 120))
    for h in LINES:
        conn.execute('INSERT INTO logs (timestamp, source_ip, hostname, facility, severity, severity_text, '
                     'message, protocol) VALUES (?, ?, ?, 4, 3, ?, ?, ?)',
                     (when, '10.30.0.9', h, 'err', f'hostd: login on {h}', 'UDP'))
    conn.commit()
    conn.close()


def _esxi(api, vid, host, connected):
    vmw = types.SimpleNamespace(host=host, username='root', password='pw', ssl_verify=False, enabled=True,
                                name=vid, connected=connected, api_version='8.0.3', last_error=None)
    return api.set_manager(vid, ESXiClusterManager(vid, vmw))


@pytest.fixture
def lab(api, seed, lines):
    """acme's cluster alpha (node pvea) and its ESXi host esx-a at 10.30.0.9, initech's ESXi
    host esx-b typed as esx9.lab, an auditor of each."""
    _cluster(api, 'alpha', 'alpha', '10.10.0.1', 'pvea')
    a = _esxi(api, 'esx-a', '10.30.0.9', True)
    b = _esxi(api, 'esx-b', 'esx9.lab', False)
    seed.tenant('acme', clusters=['alpha', 'esx-a'])
    seed.tenant('initech', clusters=['esx-b'])
    alice = seed.user('alice', role='viewer', tenant_id='acme', permissions=['admin.audit'])
    bob = seed.user('bob', role='viewer', tenant_id='initech', permissions=['admin.audit'])
    return types.SimpleNamespace(a=a, b=b, alice=api.as_user(alice), bob=api.as_user(bob),
                                 root=api.as_user(seed.user('root', role='admin')))


def test_an_esxi_host_by_address_reads_its_lines_while_logged_in(lab):
    assert _hosts(lab.alice) == ['10.30.0.9', 'pvea'], \
        "an ESXi host registered by address lost the lines it logs under that address"


def test_its_address_is_matched_as_a_whole(lab):
    assert '10.30.0.90' not in _hosts(lab.alice)
    params = []
    clause = reports._syslog_host_clause(reports._syslog_cluster_hostnames('esx-a'), params, confined=False)
    assert 'LIKE' not in clause and params == ['10.30.0.9']


def test_a_host_no_login_reached_counts_for_nothing(lab):
    assert _hosts(lab.bob) == [], "the typed host of an ESXi host that never logged in read its lines"
    # a login there went through: it counts at the next read, no minute's wait
    lab.b._vmware.connected = True
    assert _hosts(lab.bob) == ['esx9.lab']
    lab.a._vmware.connected = False
    assert _hosts(lab.alice) == ['pvea']


def test_an_esxi_host_is_never_a_cluster_whose_nodes_are_unknown(lab):
    lab.a._vmware.connected = False
    assert not reports._syslog_claims()[1]
    assert _hosts(lab.alice) == ['pvea']
    assert _hosts(lab.root) == sorted(LINES)
