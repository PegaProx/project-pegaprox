"""What a confined account reads of the figures that are about the whole cluster: the API
latency panel, the cross-cluster balancing history of a group, the cluster's CPU and memory
in the report summaries and the timeline, and the node series of the long-term history.

These kept the whole cluster for a caller confined to some guests (a VM-ACL user of the
owning tenant, a pool user, an admin a tenant override lowers) on the grounds that /metrics
gave it every node too. /metrics gives it the nodes its own guests run on since Nov 2026, so
the same holds here:
- the API latency panel (every call made to the cluster, task logs and volumes of other
  guests in its paths) is refused, as the datacenter status is;
- the balancing history of a group is refused to a caller confined on one of its members,
  holds the rows of that group only and never who ran them nor from where;
- the report summaries and the timeline have no CPU or memory of the whole cluster for it,
  the live figures of the cluster summary are those of its nodes;
- the long-term history has the series of its nodes and no cluster figure.

An operator of the owning tenant and the admin get all of it, in the same test.
MK Dec 2026
"""
import time
from datetime import datetime, timedelta

import pytest

import pegaprox.utils.rbac as rbac
from test_node_and_storage_reads_confine_1218 import (  # noqa: F401  (fixtures)
    mgr, who, BASE, CID, CONFINED, WHOLE, THEIRS, ALL)

MARK = 'MARK-other-guest'
REFUSED_WHOLE = 'affects the whole cluster'
BLANK = dict.fromkeys(('avg', 'min', 'max', 'current'))


# --- the API latency panel -------------------------------------------------------------------

def _latency(mgr):
    now = time.time()
    mgr._api_latency = [
        {'ts': now - 5, 'duration_ms': 12.0, 'status': 200, 'method': 'GET',
         'endpoint': f'/nodes/{{node}}/tasks/UPID:n2:0001:{MARK}/log'},
        {'ts': now - 2, 'duration_ms': 30.0, 'status': 500, 'method': 'GET', 'endpoint': '/cluster/resources'}]


def test_the_api_latency_is_refused_to_a_confined_caller(who, mgr):
    _latency(mgr)
    for kind in CONFINED:
        r = who[kind].get(f'{BASE}/api-latency')
        body = r.get_data(as_text=True)
        assert r.status_code == 403 and REFUSED_WHOLE in body, (kind, r.status_code, body[:200])
        assert MARK not in body and 'p95' not in body, kind
    for kind in WHOLE:
        r = who[kind].get(f'{BASE}/api-latency')
        assert r.status_code == 200, (kind, r.data)
        got = r.get_json()
        assert got['samples'] == 2 and got['error_rate'] == 50.0, (kind, got)
        assert any(MARK in e['endpoint'] for e in got['by_endpoint']), kind


# --- the balancing history of a cluster group ------------------------------------------------

def _group(db, members=(CID,)):
    for cid in sorted(set(members) | {'other'}):
        db.execute("INSERT OR IGNORE INTO clusters (id, name, host, user, pass_encrypted) "
                   "VALUES (?, ?, '10.0.0.1', 'root@pam', 'x')", (cid, cid))
    for gid in ('g1', 'g10', 'g2'):
        db.execute("INSERT INTO cluster_groups (id, name, description, color, tenant_id, sort_order, "
                   "created_at, updated_at) VALUES (?, ?, '', '#fff', 'acme', 0, '2026-01-01', '2026-01-01')",
                   (gid, gid))
    for cid in members:
        db.execute("UPDATE clusters SET group_id = 'g1' WHERE id = ?", (cid,))
    rows = [
        ('2026-12-01T10:00:00', 'xclb.migrate',
         f'Cross-cluster LB: Migrated qemu/100 (portal-web) from {CID} to other (group:g1)'),
        ('2026-12-01T11:00:00', 'xclb.migrate',
         f'Cross-cluster LB: Migrated qemu/200 ({MARK}) from {CID} to other (group:g10)'),
        # a guest name with the id in it, of another group
        ('2026-12-01T12:00:00', 'xclb.migrate',
         'Cross-cluster LB: Migrated qemu/300 (web-g1) from other to x (group:g2)'),
        ('2026-12-01T13:00:00', 'vm.migrate', 'Migrated qemu/400 (group:g1)'),
    ]
    for ts, action, details in rows:
        db.execute('INSERT INTO audit_log (timestamp, user, action, details, ip_address) VALUES (?, ?, ?, ?, ?)',
                   (ts, 'system-' + MARK, action, details, '203.0.113.9'))


def _default_tenant_confined(api, seed):
    """Accounts of the default tenant, which the tenant check of the group routes passes:
    a VM ACL on guest 100, and a pool grant on the pool of 100 and 101."""
    seed.vm_acl(CID, 100, users=['portal', 'gx', 'dacl'])
    seed.pool(CID, 'pool1', 'dpool', ['vm.view'])
    return {'default_acl': api.as_user(seed.user('dacl', role='viewer')),
            'default_pool': api.as_user(seed.user('dpool', role='viewer'))}


def test_the_lb_history_of_a_group_is_refused_to_a_caller_confined_on_a_member(api, seed, who, mgr):
    from pegaprox.core.db import get_db
    _group(get_db())
    url = '/api/cluster-groups/g1/lb-history'
    callers = dict(who, **_default_tenant_confined(api, seed))
    # the callers the tenant check let through: the VM-ACL user of the owning tenant and
    # the two of the default tenant. A pool user of another tenant and the lowered admin
    # never reached this group (404, the tenant check), and still do not
    for kind in ('acl_user', 'default_acl', 'default_pool', 'pool_user', 'lowered_admin'):
        r = callers[kind].get(url)
        body = r.get_data(as_text=True)
        want = 404 if kind in ('pool_user', 'lowered_admin') else 403
        assert r.status_code == want, (kind, r.status_code, body[:200])
        assert 'Migrated' not in body and MARK not in body, kind
    for kind in WHOLE:
        r = callers[kind].get(url)
        assert r.status_code == 200, (kind, r.data)
        rows = r.get_json()
        # this group's migrations only, not another group's whose id or guest name has "g1"
        assert [e['details'] for e in rows] == [
            f'Cross-cluster LB: Migrated qemu/100 (portal-web) from {CID} to other (group:g1)'], (kind, rows)
        # when and what, never who ran it nor from where
        assert set(rows[0]) == {'timestamp', 'action', 'details'}, (kind, rows[0])
        assert MARK not in r.get_data(as_text=True) and '203.0.113.9' not in r.get_data(as_text=True)


def test_the_lb_history_is_refused_to_an_operator_confined_on_another_member(seed, who, mgr):
    from pegaprox.core.db import get_db
    _group(get_db(), members=(CID, 'other'))
    assert who['operator'].get('/api/cluster-groups/g1/lb-history').status_code == 200
    # whole on cluster_1, a VM ACL on one guest of the other member
    seed.vm_acl('other', 500, users=['ops'])
    rbac.invalidate_vm_acls_cache()
    r = who['operator'].get('/api/cluster-groups/g1/lb-history')
    assert r.status_code == 403 and REFUSED_WHOLE in r.get_data(as_text=True), r.data
    r = who['admin'].get('/api/cluster-groups/g1/lb-history')
    assert r.status_code == 200 and len(r.get_json()) == 1, r.data


def test_a_wildcard_in_the_group_id_matches_itself_only(api, seed, who, mgr):
    from pegaprox.core.db import get_db
    db = get_db()
    _group(db)
    db.execute("INSERT INTO cluster_groups (id, name, description, color, tenant_id, sort_order, created_at, "
               "updated_at) VALUES ('g%', 'w', '', '#fff', 'acme', 0, '2026-01-01', '2026-01-01')")
    assert who['admin'].get('/api/cluster-groups/g%25/lb-history').get_json() == []


# --- the report summaries and the timeline ---------------------------------------------------

# n2 holds no guest of the confined callers: its figures stand out
NODE_FIGURES = {'n1': (10.0, 10), 'n2': (90.0, 90), 'n3': (30.0, 30)}
SNAPS = 6


def _reports(mgr, monkeypatch):
    import pegaprox.api.reports as rep
    mgr.get_node_status.return_value = {
        n: {'status': 'online', 'cpu_percent': cpu, 'mem_total': 100, 'mem_used': mem}
        for n, (cpu, mem) in NODE_FIGURES.items()}
    for g in mgr.get_vm_resources.return_value:
        g['status'] = 'running'
    now = datetime.now()
    snaps = [{'timestamp': (now - timedelta(minutes=5 * i)).isoformat(),
              'clusters': {CID: {'name': CID, 'totals': {'cpu_total': 100, 'cpu_used': 60, 'mem_total': 1000,
                                                         'mem_used': 700, 'vms_running': 3, 'cts_running': 0}}}}
             for i in range(SNAPS, 0, -1)]
    monkeypatch.setattr(rep, 'load_metrics_history', lambda days=1, totals_only=True: {'snapshots': snaps})


def test_the_cluster_summary_of_a_confined_caller_has_the_figures_of_its_nodes_only(who, mgr, monkeypatch):
    _reports(mgr, monkeypatch)
    for kind in CONFINED:
        r = who[kind].get(f'{BASE}/reports/summary?period=day')
        assert r.status_code == 200, (kind, r.data)
        d = r.get_json()
        assert d.get('scoped') is True, kind
        # n1 and n3: CPU averaged over them, memory of their 200 bytes
        assert (d['live']['cpu_percent'], d['live']['mem_percent']) == (20.0, 20.0), (kind, d['live'])
        assert (d['live']['mem_total'], d['live']['mem_used']) == (200, 40), (kind, d['live'])
        assert d['cpu']['samples'] == [] and d['memory']['samples'] == [], kind
        assert d['cpu']['current'] == 20.0 and d['memory']['max'] == 20.0, kind
        assert (d['live']['vms_running'], d['vms_running']['samples']) == (2, []), kind
    for kind in WHOLE:
        d = who[kind].get(f'{BASE}/reports/summary?period=day').get_json()
        assert 'scoped' not in d, kind
        assert (d['live']['cpu_percent'], d['live']['mem_total'], d['live']['mem_used']) == (43.3, 300, 130), kind
        assert d['cpu']['samples'] == [60.0] * SNAPS and d['memory']['samples'] == [70.0] * SNAPS, kind
        assert d['live']['vms_running'] == 3, kind


def test_the_summary_of_all_clusters_and_the_timeline_have_no_cpu_or_memory_for_a_confined_caller(
        who, mgr, monkeypatch):
    _reports(mgr, monkeypatch)
    listed = set()
    for kind in CONFINED:
        # these two list the clusters of the caller's tenant: the pool user and the lowered
        # admin, whose tenants do not own cluster_1, may not see it in them at all
        c = who[kind].get('/api/reports/summary?period=day').get_json()['clusters'].get(CID)
        if c is not None:
            assert c.get('scoped') is True and c['cpu'] == BLANK and c['memory'] == BLANK, (kind, c)
            listed.add(kind)
        t = who[kind].get('/api/reports/timeline?period=day').get_json()['data'].get(CID)
        if t is not None:
            assert t.get('scoped') is True and t['cpu'] == t['memory'] == t['vms'] == [], (kind, t)
    assert 'acl_user' in listed
    for kind in WHOLE:
        c = who[kind].get('/api/reports/summary?period=day').get_json()['clusters'][CID]
        assert 'scoped' not in c and c['cpu']['current'] == 60.0 and c['memory']['avg'] == 70.0, (kind, c)
        t = who[kind].get('/api/reports/timeline?period=day').get_json()['data'][CID]
        assert t['cpu'] == [60.0] * SNAPS and t['memory'] == [70.0] * SNAPS and t['vms'] == [3] * SNAPS, kind


# --- the long-term history and the forecast --------------------------------------------------

def _long_history(n=4):
    return [(i * 300, {'name': CID, 'totals': {'cpu_total': 10, 'cpu_used': 5, 'mem_total': 100, 'mem_used': 25},
                       'nodes': {nd: {'cpu': cpu, 'mem_percent': float(mem)} for nd, (cpu, mem) in NODE_FIGURES.items()}})
            for i in range(n)]


@pytest.mark.parametrize('step', [0, 600])
def test_the_long_term_history_of_a_confined_caller_has_the_series_of_its_nodes(who, mgr, monkeypatch, step):
    import pegaprox.api.insights as insights
    monkeypatch.setattr(insights, '_load_history', lambda *a, **k: _long_history())
    url = f'{BASE}/insights/history?days=7&step={step}'
    for kind in CONFINED:
        r = who[kind].get(url)
        assert r.status_code == 200, (kind, r.data)
        d = r.get_json()
        assert d.get('scoped') is True and d['samples'], kind
        for s in d['samples']:
            assert set(s['nodes']) == THEIRS and 'cpu_pct' not in s and 'mem_pct' not in s, (kind, s)
    for kind in WHOLE:
        d = who[kind].get(url).get_json()
        assert 'scoped' not in d, kind
        for s in d['samples']:
            assert set(s['nodes']) == ALL and (s['cpu_pct'], s['mem_pct']) == (50.0, 25.0), (kind, s)


def test_a_forecast_without_enough_history_says_scoped_too(who, mgr, monkeypatch):
    import pegaprox.api.insights as insights
    monkeypatch.setattr(insights, '_load_history', lambda *a, **k: _long_history(3))
    for kind in CONFINED:
        d = who[kind].get(f'{BASE}/insights/forecast').get_json()
        assert d['enough_data'] is False and d['forecasts'] == [] and d.get('scoped') is True, (kind, d)
    for kind in WHOLE:
        d = who[kind].get(f'{BASE}/insights/forecast').get_json()
        assert d['enough_data'] is False and 'scoped' not in d, (kind, d)
