"""A node renamed to another tenant's node name reads none of that node's syslog.

The syslog lines are kept by host name, so a caller held to some clusters is shown the
lines under their clusters' names minus every name a second cluster claims too. Which
names two clusters share was worked out once a minute, while the names asked by were
read for each request. A node is called whatever its cluster's API says, and root on a
tenant's hypervisor says it: renamed to another tenant's node inside that minute, the
tenant's auditor read that node's lines on the own cluster's timeline and in
/api/syslog/events, until the minute was over.

The shared names are worked out for every query now. The names the caller asks by stand
as their cluster's claim, the other clusters count with the names their managers read
within the last minute. MK Jan 2027
"""
import time
import types

import pegaprox.api.reports as reports
import pegaprox.globals as ppglobals
from tests.conftest import make_fake_manager
from test_p0_timeline_attack import _syslog_line
from test_timeline import CID, _local, _ns, env  # noqa: F401 (fixture)


def _rename(mgr, node):
    """What the owner of the hypervisor does, as PegaProx reads it on its next poll."""
    mgr.get_node_status.return_value = _ns(**{node: 'online'})
    mgr._node_status_cache = (time.monotonic(), _ns(**{node: 'online'}))


def test_the_auditor_of_a_renamed_node_reads_nothing_of_the_other_tenant(env, monkeypatch):
    from pegaprox.background import syslog_server
    monkeypatch.setattr(reports, 'DB_FILE', syslog_server.DB_FILE)
    env.seed.tenant('acme', clusters=[CID])              # its nodes are pve1 and pve2
    env.seed.tenant('globex', clusters=['other'])
    env.mgr.get_node_status.return_value = _ns(pve1='online', pve2='online')
    other = env.api.make_fake_manager('other', get_tasks=[])
    other.config = types.SimpleNamespace(name='globex-prod', host='10.9.9.9')
    env.api.set_manager('other', other)
    _syslog_line(_local(3), '10.0.0.1', 'pve1', 'sshd[812]: error: PAM: Authentication failure for acme-root')
    c = env.api.as_user(env.seed.user('aud', role='user', tenant_id='globex', permissions=['admin.audit']))

    def read():
        r = c.get('/api/timeline?cluster=other&kinds=syslog')
        assert r.status_code == 200, r.get_data(as_text=True)
        lines = [e['title'] for e in r.get_json()['events']]
        r = c.get('/api/syslog/events?per_page=50')
        assert r.status_code == 200, r.get_data(as_text=True)
        return lines + [row['message'] for row in r.get_json()['items']]

    _rename(other, 'pve2')
    assert read() == []          # acme has a pve2 as well
    _rename(other, 'pve1')
    assert read() == [], "globex read what acme's pve1 logged"


def _cluster(cid, *nodes):
    m = make_fake_manager(cid, get_node_status={n: {'status': 'online'} for n in nodes})
    m.host = m.config.host = f'10.0.0.{len(ppglobals.cluster_managers) + 1}'
    m.config.name = cid
    ppglobals.cluster_managers[cid] = m
    return m


def _estate(monkeypatch):
    monkeypatch.setattr(ppglobals, 'cluster_managers', {})
    monkeypatch.setattr(reports, 'cluster_managers', ppglobals.cluster_managers)


def test_a_rename_is_shared_at_once(monkeypatch):
    """The query of the renamed cluster reads it, and from that read on every query counts
    the new name (the fake keeps no node status cache, as with PEGAPROX_NODE_STATUS_TTL=0)."""
    _estate(monkeypatch)
    _cluster('cluster_a', 'pve1', 'pve2')
    b = _cluster('cluster_b', 'pve2')
    assert 'pve1' not in reports._syslog_ambiguous_hostnames()

    b.get_node_status.return_value = {'pve1': {'status': 'online'}}

    params = []
    reports._syslog_host_clause(reports._syslog_cluster_hostnames('cluster_b'), params)
    assert 'pve1' not in params and 'pve1.%' not in params
    assert 'pve1' in reports._syslog_ambiguous_hostnames()


def test_the_names_asked_by_are_their_clusters_claim(monkeypatch):
    """Read a second time for the shared names, the cluster may say another name by then,
    and the name the query asks by would be left to the other tenant's cluster alone."""
    _estate(monkeypatch)
    _cluster('cluster_a', 'pve1', 'pve2')
    b = _cluster('cluster_b', 'pve1')
    asked = reports._syslog_cluster_hostnames('cluster_b')
    b.get_node_status.return_value = {'pve7': {'status': 'online'}}

    params = []
    reports._syslog_host_clause(asked, params, held={'cluster_b': asked})

    assert 'pve1' not in params and 'pve1.%' not in params


def test_the_other_clusters_count_with_the_names_their_managers_hold(monkeypatch):
    """Every query works the shared names out: a cluster whose manager read its node names
    within the minute is not asked again, so one that does not answer holds up no syslog read."""
    _estate(monkeypatch)
    a = _cluster('cluster_a', 'pve1')
    a._node_status_cache = (time.monotonic(), {'pve1': {'status': 'online'}})
    _cluster('cluster_b', 'pve1')

    assert 'pve1' in reports._syslog_ambiguous_hostnames()
    assert not a.get_node_status.called, 'the node list of cluster_a was read for the query'
