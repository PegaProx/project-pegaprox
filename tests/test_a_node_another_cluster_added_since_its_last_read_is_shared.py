"""A node another cluster added since PegaProx last read its nodes is a name two clusters share.

The syslog lines are kept by host name, and a name two clusters claim is dropped from the
scope of both. The names a query asks by are read for it; every other cluster counted with
the node names its manager held, however old. Nothing reads a cluster's nodes while no page
is open and the balancer and the node alerts are off, so a node the other tenant added
after that read was claimed by nobody else: renamed to it, a tenant's own node handed its
auditor that node's lines in /api/syslog/events and on the own cluster's timeline.

The names another cluster counts with are a minute old at most now, older ones are read
again. A cluster that does not answer is asked once in that minute and counts with the
names it held. MK Jan 2027
"""
import time
import types

import pegaprox.api.reports as reports
import pegaprox.globals as ppglobals
from tests.conftest import make_fake_manager
from test_p0_timeline_attack import _syslog_line
from test_timeline import CID, _local, _ns, env  # noqa: F401 (fixture)

TEN_MINUTES = 600
SECRET = 'sshd[901]: Accepted publickey for root from 198.51.100.7'
OWN = 'kernel: globex gx1 disk sdb failing'


def test_a_node_added_while_nothing_read_the_cluster_is_no_name_to_rename_to(env, monkeypatch):
    from pegaprox.background import syslog_server
    monkeypatch.setattr(reports, 'DB_FILE', syslog_server.DB_FILE)
    env.seed.tenant('acme', clusters=[CID])
    env.seed.tenant('globex', clusters=['other'])
    # acme's cluster was last read ten minutes ago and has a pve3 since
    env.mgr._node_status_cache = (time.monotonic() - TEN_MINUTES, _ns(pve1='online', pve2='online'))
    env.mgr.get_node_status.return_value = _ns(pve1='online', pve2='online', pve3='online')
    # globex renamed a node of its own to it, as PegaProx reads it on its next poll
    other = env.api.make_fake_manager('other', get_tasks=[])
    other.config = types.SimpleNamespace(name='globex-prod', host='10.9.9.9')
    other.get_node_status.return_value = _ns(pve3='online', gx1='online')
    other._node_status_cache = (time.monotonic(), _ns(pve3='online', gx1='online'))
    env.api.set_manager('other', other)
    _syslog_line(_local(4), '10.0.0.3', 'pve3', SECRET)
    _syslog_line(_local(3), '10.9.9.8', 'gx1', OWN)
    aud = env.api.as_user(env.seed.user('aud', role='user', tenant_id='globex', permissions=['admin.audit']))

    r = aud.get('/api/timeline?cluster=other&kinds=syslog')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert [e['title'] for e in r.get_json()['events']] == [OWN]
    r = aud.get('/api/syslog/events?per_page=50')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert [row['message'] for row in r.get_json()['items']] == [OWN], "globex read what acme's new pve3 logged"

    root = env.api.as_user(env.seed.user('root', role='admin'))
    assert SECRET in [row['message'] for row in root.get('/api/syslog/events?per_page=50').get_json()['items']]


def _cluster(cid, *nodes, read_ago=None):
    m = make_fake_manager(cid, get_node_status={n: {'status': 'online'} for n in nodes})
    m.host = m.config.host = f'10.0.0.{len(ppglobals.cluster_managers) + 1}'
    m.config.name = cid
    m.ha_node_status = {}
    if read_ago is not None:
        m._node_status_cache = (time.monotonic() - read_ago, {n: {'status': 'online'} for n in nodes})
    ppglobals.cluster_managers[cid] = m
    return m


def _estate(monkeypatch):
    monkeypatch.setattr(ppglobals, 'cluster_managers', {})
    monkeypatch.setattr(reports, 'cluster_managers', ppglobals.cluster_managers)


def test_names_read_within_the_minute_count_without_a_read(monkeypatch):
    _estate(monkeypatch)
    _cluster('cluster_a', 'pve1')
    b = _cluster('cluster_b', 'pve1', read_ago=30)

    assert 'pve1' in reports._syslog_ambiguous_hostnames()
    assert not b.get_node_status.called


def test_older_names_are_read_again(monkeypatch):
    _estate(monkeypatch)
    _cluster('cluster_a', 'pve1', 'pve3')
    b = _cluster('cluster_b', 'pve1', read_ago=61)
    b.get_node_status.return_value = {'pve1': {'status': 'online'}, 'pve3': {'status': 'online'}}

    assert 'pve3' in reports._syslog_ambiguous_hostnames()
    assert b.get_node_status.call_count == 1


def test_a_cluster_that_does_not_answer_is_asked_once_a_minute_and_keeps_its_names(monkeypatch):
    """Its names as last read still count, and one query a minute waits for it, not every one."""
    _estate(monkeypatch)
    _cluster('cluster_a', 'pve1')
    b = _cluster('cluster_b', 'pve1', read_ago=TEN_MINUTES)
    b.get_node_status.return_value = {}
    for _ in range(3):
        assert 'pve1' in reports._syslog_ambiguous_hostnames()
    assert b.get_node_status.call_count == 1

    b.get_node_status.side_effect = TimeoutError('no answer')
    b._syslog_node_names = (time.monotonic() - 61, ['pve1'])
    assert 'pve1' in reports._syslog_ambiguous_hostnames()
    assert b.get_node_status.call_count == 2


def test_a_read_without_a_node_status_cache_counts_for_the_minute(monkeypatch):
    """PEGAPROX_NODE_STATUS_TTL=0 leaves the node status cache empty: what the read found
    counts for the minute, and the cluster is read again after it."""
    _estate(monkeypatch)
    _cluster('cluster_a', 'pve1', 'pve3')
    b = _cluster('cluster_b', 'pve1')
    assert 'pve1' in reports._syslog_ambiguous_hostnames()
    b.get_node_status.return_value = {'pve3': {'status': 'online'}}
    assert 'pve1' in reports._syslog_ambiguous_hostnames() and b.get_node_status.call_count == 1

    b._syslog_node_names = (time.monotonic() - 61, b._syslog_node_names[1])
    shared = reports._syslog_ambiguous_hostnames()
    assert 'pve3' in shared and 'pve1' not in shared
