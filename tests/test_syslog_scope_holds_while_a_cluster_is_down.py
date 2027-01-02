"""A cluster that does not answer keeps its node names in the syslog scope.

A tenant's auditor may read the syslog of their own clusters' host names, less every name
another cluster claims as well. The claims were read live from each cluster's node list,
and a cluster that does not answer gets no exception from get_node_status(): it answers {}.
That cluster then claimed none of its node names, a name it shares with another tenant's
cluster (pve1) had one claimant left, and that tenant's auditor read the lines of the node
that was down, on /api/syslog/events and in the timeline.

An empty answer is no answer now: the names the manager still holds, else those its last
read found, stand in. A cluster with no node names known at all could have a node called
anything, and a tenant-confined read matches nothing until it has been read once.

NS Jan 2027
"""
import time
import types

import pytest

import pegaprox.api.reports as reports
from pegaprox.globals import cluster_managers
from test_syslog_scope_has_no_wildcards import _cluster, _hosts

OURS = ['pve1']
THEIRS = ['pve1.initech.example']


def _fresh():
    """A minute on: the node names another cluster was last read with are read again."""
    for m in list(reports.cluster_managers.values()):
        at = getattr(m, '_syslog_node_names', None)
        if isinstance(at, tuple):
            m._syslog_node_names = (at[0] - reports._SYSLOG_NAMES_MAX_AGE - 1, at[1])


@pytest.fixture
def lines(tmp_path, monkeypatch):
    import pegaprox.background.syslog_server as sl
    path = str(tmp_path / 'syslog.db')
    monkeypatch.setattr(sl, 'DB_FILE', path)
    monkeypatch.setattr(reports, 'DB_FILE', path)
    sl._init_db()
    conn = sl._open_db()
    when = time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(time.time() - 120))
    for h in OURS + THEIRS:
        conn.execute('INSERT INTO logs (timestamp, source_ip, hostname, facility, severity, severity_text, '
                     'message, protocol) VALUES (?, ?, ?, 4, 3, ?, ?, ?)',
                     (when, '127.0.0.3', h, 'err', f'sshd[1042]: login on {h}', 'UDP'))
    conn.commit()
    conn.close()


@pytest.fixture
def lab(api, seed, lines):
    """acme-dc and initech-dc of two tenants, both with a node pve1, added by address."""
    acme = _cluster(api, 'acme-dc', 'acme-dc', '127.0.0.2', 'pve1')
    acme._node_status_cache = (time.monotonic(), {'pve1': {'status': 'online'}})
    initech = _cluster(api, 'initech-dc', 'initech-dc', '127.0.0.3', 'pve1')
    initech._node_status_cache = None
    initech.ha_node_status = {}
    seed.tenant('acme', clusters=['acme-dc'])
    seed.tenant('initech', clusters=['initech-dc'])
    alice = seed.user('alice', role='viewer', tenant_id='acme', permissions=['admin.audit'])
    return types.SimpleNamespace(api=api, initech=initech, alice=api.as_user(alice),
                                 root=api.as_user(seed.user('root', role='admin')),
                                 dana=api.as_user(seed.user('dana', role='viewer', permissions=['admin.audit'])))


def _down(mgr):
    """A cluster that does not answer, as PegaProxManager.get_node_status has it."""
    mgr.get_node_status.return_value = {}
    mgr._node_status_cache = None


def _timeline(client, cid='acme-dc'):
    r = client.get(f'/api/timeline?cluster={cid}&kinds=syslog')
    assert r.status_code == 200, r.get_data(as_text=True)
    return sorted(e['params']['host'] for e in r.get_json()['events'] if e['kind'] == 'syslog')


def test_while_both_answer_the_shared_name_is_neithers(lab):
    assert _hosts(lab.alice) == []
    assert _hosts(lab.root) == sorted(OURS + THEIRS)


def test_a_cluster_that_went_down_keeps_the_names_it_had(lab):
    assert _hosts(lab.alice) == []          # read once while it answered
    _down(lab.initech)
    _fresh()
    assert _hosts(lab.alice) == [], "a cluster that went down handed its node's syslog to another tenant"
    _fresh()
    assert _timeline(lab.alice) == []
    assert _hosts(lab.root) == sorted(OURS + THEIRS)


def test_a_cluster_never_read_lets_a_confined_reader_match_nothing(lab, monkeypatch):
    _down(lab.initech)
    assert _hosts(lab.alice) == []
    _fresh()
    assert _timeline(lab.alice) == []
    # nothing confines these two anywhere: they read what they read before
    assert _hosts(lab.root) == sorted(OURS + THEIRS)
    assert _hosts(lab.dana) == sorted(OURS + THEIRS)
    assert _timeline(lab.root) == OURS + THEIRS
    # the cluster filter of an admin narrows the page, it is no confinement
    monkeypatch.setattr(reports, 'load_server_settings', lambda: {'syslog_filter_by_selected_cluster': True})
    r = lab.root.get('/api/syslog/events?cluster_id=acme-dc')
    assert r.status_code == 200 and sorted(i['hostname'] for i in r.get_json()['items']) == OURS + THEIRS


def test_once_read_the_cluster_counts_again(lab):
    _down(lab.initech)
    assert _hosts(lab.alice) == []
    # it answers again with another node: pve1 is acme's alone from then on
    lab.initech.get_node_status.return_value = {'pve7': {'status': 'online'}}
    _fresh()
    assert _hosts(lab.alice) == sorted(OURS + THEIRS)


def test_the_names_a_read_found_outlive_a_reconnect(lab):
    """connect_to_proxmox empties the node status cache at every attempt."""
    lab.initech._node_status_cache = (time.monotonic(), {'pve1': {'status': 'online'}})
    reports._syslog_cluster_hostnames('initech-dc', recent=True)
    _down(lab.initech)
    assert 'pve1' in reports._syslog_cluster_hostnames('initech-dc')
    assert 'pve1' in reports._syslog_cluster_hostnames('initech-dc', recent=True)
    _fresh()
    assert 'pve1' in reports._syslog_ambiguous_hostnames()


def test_a_cluster_the_ha_monitor_still_knows_keeps_those_names(lab):
    _down(lab.initech)
    lab.initech.ha_node_status = {'pve1': {'status': 'offline'}}
    assert _hosts(lab.alice) == []
    assert 'pve1' in reports._syslog_ambiguous_hostnames()
    assert cluster_managers['initech-dc']._syslog_node_names_seen == ['pve1']
