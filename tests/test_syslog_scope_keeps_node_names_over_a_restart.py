"""The node names of a cluster outlive a restart of PegaProx in the syslog scope.

A tenant's auditor reads the syslog of their clusters' host names, less every name another
cluster claims too. A cluster whose node names are not known could have a node called
anything, so a confined read matched nothing while one such cluster was there. Its names
were kept in memory only: after a restart a paused cluster is never read (its manager holds
and logs in no more), nor is one that does not answer, and every confined auditor of every
tenant read an empty syslog for as long as it stayed that way.

The names the last read found are kept in the database now and stand in after a restart.
Only a cluster never read at all leaves a confined read empty, and only for a caller who
does not see that cluster whole; the answer says why.

NS Jan 2027
"""
import time
import types

import pytest

import pegaprox.api.reports as reports
from pegaprox.core import ha
from test_syslog_scope_has_no_wildcards import _cluster, _hosts

ACME = ['acme2', 'pve1']
INITECH = ['pve1.initech.example', 'pve5']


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
    for h in ACME + INITECH:
        conn.execute('INSERT INTO logs (timestamp, source_ip, hostname, facility, severity, severity_text, '
                     'message, protocol) VALUES (?, ?, ?, 4, 3, ?, ?, ?)',
                     (when, '127.0.0.3', h, 'err', f'sshd[1042]: login on {h}', 'UDP'))
    conn.commit()
    conn.close()


@pytest.fixture
def lab(api, seed, lines):
    """acme-dc (nodes pve1, acme2) of acme, initech-dc (node pve1) and initech-b (node pve5)
    of initech, each with its auditor."""
    for cid, host, nodes in (('acme-dc', '127.0.0.2', ('pve1', 'acme2')), ('initech-dc', '127.0.0.3', ('pve1',)),
                             ('initech-b', '127.0.0.4', ('pve5',))):
        m = _cluster(api, cid, cid, host, *nodes)
        # what the timeline goes by, the node list as the manager last read it
        m._node_status_cache = (time.monotonic(), {n: {'status': 'online'} for n in nodes})
    seed.tenant('acme', clusters=['acme-dc'])
    seed.tenant('initech', clusters=['initech-dc', 'initech-b'])
    alice = seed.user('alice', role='viewer', tenant_id='acme', permissions=['admin.audit'])
    bob = seed.user('bob', role='viewer', tenant_id='initech', permissions=['admin.audit'])
    return types.SimpleNamespace(api=api, db=seed.db, alice=api.as_user(alice), bob=api.as_user(bob),
                                 root=api.as_user(seed.user('root', role='admin')))


def _restart_paused(lab, cid='initech-dc'):
    """The cluster after a restart of PegaProx, paused: a manager that was never read in
    this process, logs in nowhere and answers no node (PegaProxManager.hold)."""
    m = _cluster(lab.api, cid, cid, '127.0.0.3')
    m.get_node_status.return_value = {}
    m.current_host = m._original_host = None
    m._node_status_cache = None
    m.ha_node_status = {}
    _fresh()
    return m


def _events(client):
    r = client.get('/api/syslog/events')
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()


def _timeline(client, cid):
    r = client.get(f'/api/timeline?cluster={cid}&kinds=syslog')
    assert r.status_code == 200, r.get_data(as_text=True)
    body = r.get_json()
    return sorted(e['params']['host'] for e in body['events'] if e['kind'] == 'syslog'), body['sources'].get('syslog')


def test_a_read_keeps_the_node_names_of_each_cluster(lab):
    assert _hosts(lab.alice) == ['acme2']           # pve1 is two clusters'
    assert lab.db.node_names_seen('initech-dc') == ['pve1']
    assert lab.db.node_names_seen('acme-dc') == ['acme2', 'pve1']


def test_a_cluster_paused_over_a_restart_keeps_its_names(lab):
    _hosts(lab.alice)
    _restart_paused(lab)
    got = _events(lab.alice)
    assert sorted(i['hostname'] for i in got['items']) == ['acme2'], \
        "a paused cluster left every confined auditor of every tenant with an empty syslog"
    assert 'withheld' not in got
    # the name it shares with acme stays neither's: its kept names are claimed as read ones
    assert 'pve1' in reports._syslog_ambiguous_hostnames()
    _fresh()
    assert _timeline(lab.alice, 'acme-dc')[0] == ['acme2']
    assert _hosts(lab.bob) == ['pve5']
    assert _hosts(lab.root) == sorted(ACME + INITECH)


def test_a_cluster_never_read_empties_the_reads_of_those_who_do_not_see_it(lab):
    _restart_paused(lab)
    got = _events(lab.alice)
    assert got['items'] == []
    assert got['withheld'] == reports._SYSLOG_WITHHELD
    _fresh()
    events, note = _timeline(lab.alice, 'acme-dc')
    assert events == [] and note['shown'] is False and note['why'] == 'unread'
    # its own tenant sees it whole: whatever its nodes are called, the lines are theirs
    _fresh()
    got = _events(lab.bob)
    assert sorted(i['hostname'] for i in got['items']) == ['pve5'] and 'withheld' not in got
    _fresh()
    assert _timeline(lab.bob, 'initech-b')[0] == ['pve5']
    # nothing confines root
    assert 'withheld' not in _events(lab.root)
    assert _hosts(lab.root) == sorted(ACME + INITECH)


def test_once_read_a_cluster_that_was_never_read_counts_again(lab):
    m = _restart_paused(lab)
    assert _hosts(lab.alice) == []
    # it answers with another node: pve1 is acme's alone from then on, and what is beneath it
    m.get_node_status.return_value = {'pve7': {'status': 'online'}}
    _fresh()
    assert _hosts(lab.alice) == ['acme2', 'pve1', 'pve1.initech.example']
    assert lab.db.node_names_seen('initech-dc') == ['pve7']


def test_a_standby_writes_no_names(lab, monkeypatch):
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    _hosts(lab.alice)
    assert lab.db.node_names_seen('initech-dc') is None


def test_a_deleted_cluster_takes_its_names_along(lab):
    _hosts(lab.alice)
    lab.db.delete_cluster('initech-dc')
    assert lab.db.node_names_seen('initech-dc') is None
    assert lab.db.node_names_seen('acme-dc') == ['acme2', 'pve1']


def test_the_table_goes_to_a_standby():
    assert 'node_names_seen' in ha.SYNC_TABLES
