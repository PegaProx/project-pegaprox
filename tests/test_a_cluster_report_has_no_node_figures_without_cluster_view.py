"""The report of a cluster has no node, CPU or memory figure for a caller without cluster.view.

GET /api/clusters/<id>/reports/summary asked no permission and summed every node of the
cluster into its live part, with the cluster's CPU and memory of every stored snapshot next
to it. An account whose role lacks cluster.view (403 on /metrics, the shipped VM Operator and
Backup Operator) read there the node count, live CPU and memory use and capacity that
/api/global/summary no longer gives it; /api/reports/summary and /api/reports/timeline gave
the stored CPU and memory of every cluster of its tenant.

Without cluster.view these figures are left out now, live and stored: 'nodes' stays in
live.unread, the samples are empty and the all-cluster reads carry null. The running guests
are counted as before. A guest grant does not bring back the nodes of those guests, and a
token answers to its own role. MK Jan 2027
"""
import time
from datetime import datetime, timedelta

import pytest

import pegaprox.api.reports as reports
import pegaprox.utils.rbac as rbac

CID = 'cluster_1'
BASE = f'/api/clusters/{CID}'
GUESTS = [{'vmid': 100, 'node': 'n1', 'type': 'qemu', 'name': 'payroll-db', 'status': 'running'},
          {'vmid': 200, 'node': 'n2', 'type': 'qemu', 'name': 'payroll-web', 'status': 'running'}]
SNAPS = 4
BLANK = dict.fromkeys(('avg', 'min', 'max', 'current'))


@pytest.fixture
def mgr(api, seed, monkeypatch):
    seed.tenant('acme', clusters=[CID])
    m = api.make_fake_manager(CID, get_vm_resources=list(GUESTS))
    m.is_connected = True
    m.config.name = 'acme-prod'
    m.get_node_status.return_value = {
        'n1': {'status': 'online', 'cpu_percent': 91.0, 'mem_used': 250, 'mem_total': 256},
        'n2': {'status': 'online', 'cpu_percent': 11.0, 'mem_used': 6, 'mem_total': 256}}
    now = datetime.now()
    snaps = [{'timestamp': (now - timedelta(minutes=5 * i)).isoformat(),
              'clusters': {CID: {'name': 'acme-prod',
                                 'totals': {'cpu_total': 100, 'cpu_used': 60, 'mem_total': 1000,
                                            'mem_used': 700, 'vms_running': 2, 'cts_running': 0}}}}
             for i in range(SNAPS, 0, -1)]
    monkeypatch.setattr(reports, 'load_metrics_history', lambda days=1, totals_only=True: {'snapshots': snaps})
    return api.set_manager(CID, m)


def _blind(api, seed, how):
    """An account without cluster.view: denied it, held to a guest besides, or of a shipped role."""
    if how == 'acl':
        seed.vm_acl(CID, 100, users=['blind'])
    elif how == 'pool':
        seed.pool(CID, 'pool1', 'blind', ['pool.view', 'vm.view'])
        with rbac._pool_cache_lock:
            rbac._pool_membership_cache[CID] = {'data': {'100:qemu': 'pool1'}, 'timestamp': time.time(),
                                                'refreshing': False}
    if how in ('vm_operator', 'backup_operator'):
        root = api.as_user(seed.user('root', role='admin'))
        made = root.post(f'/api/roles/templates/{how}/apply', json={'tenant_id': 'acme'})
        assert made.status_code < 300, made.data
        return api.as_user(seed.user('blind', role=made.get_json()['role_id'], tenant_id='acme'))
    return api.as_user(seed.user('blind', role='viewer', tenant_id='acme', denied=['cluster.view']))


def _no_node_figures(d):
    live = d['live']
    assert 'nodes' in live.get('unread', []), live
    assert (live['cpu_percent'], live['mem_percent'], live['mem_total'], live['mem_used']) == (0, 0, 0, 0), live
    assert d['cpu']['samples'] == [] and d['memory']['samples'] == [], d
    assert d['cpu']['current'] is None and d['memory']['avg'] is None, d
    assert '91' not in str(d['cpu']) and '70.0' not in str(d['memory']), d


@pytest.mark.parametrize('how', ['denied', 'acl', 'pool', 'vm_operator', 'backup_operator'])
def test_the_cluster_report_has_no_node_figures_without_cluster_view(api, seed, mgr, how):
    blind = _blind(api, seed, how)
    assert blind.get(f'{BASE}/metrics').status_code == 403
    r = blind.get(f'{BASE}/reports/summary?period=day')
    assert r.status_code == 200, r.data
    d = r.get_json()
    _no_node_figures(d)
    # the running guests it may see are counted as before
    assert d['live']['vms_running'] == (1 if how in ('acl', 'pool') else 2), d['live']
    assert 'guests' not in d['live'].get('unread', []), d['live']


def test_a_range_of_the_cluster_report_has_no_cpu_or_memory_without_cluster_view(api, seed, mgr, monkeypatch):
    now = time.time()
    rows = [(datetime.fromtimestamp(now - 300 * i).isoformat(),
             {CID: {'totals': {'cpu_total': 100, 'cpu_used': 60, 'mem_total': 1000, 'mem_used': 700,
                               'vms_running': 2}}}) for i in range(3, 0, -1)]
    monkeypatch.setattr(reports, 'load_metrics_range',
                        lambda start, end, pick, **k: [(ts, pick(clusters)) for ts, clusters in rows])
    blind = _blind(api, seed, 'denied')
    r = blind.get(f'{BASE}/reports/summary?from={int(now) - 3600}&to={int(now)}')
    assert r.status_code == 200, r.data
    d = r.get_json()
    assert d['data_points'] == 3 and d['vms_running']['samples'] == [2, 2, 2], d
    _no_node_figures(d)


def test_the_reports_of_all_clusters_have_no_cpu_or_memory_without_cluster_view(api, seed, mgr):
    blind = _blind(api, seed, 'denied')
    c = blind.get('/api/reports/summary?period=day').get_json()['clusters'][CID]
    assert c['cpu'] == BLANK and c['memory'] == BLANK, c
    assert c['vms_running']['current'] == 2, c
    t = blind.get('/api/reports/timeline?period=day').get_json()['data'][CID]
    assert t['cpu'] == t['memory'] == [None] * SNAPS, t
    assert t['vms'] == [2] * SNAPS, t


def test_a_token_of_a_role_without_cluster_view_reads_no_node_figure_either(api, seed, mgr):
    """An administrator's token held to the tenant's VM Operator role: the role decides."""
    from pegaprox.utils.auth import create_api_token
    root = api.as_user(seed.user('root', role='admin'))
    made = root.post('/api/roles/templates/vm_operator/apply', json={'tenant_id': 'acme'})
    assert made.status_code < 300, made.data
    token = create_api_token('root', 'vm-script', role=made.get_json()['role_id'])
    assert token.get('token'), token
    headers = {'Authorization': f"Bearer {token['token']}"}
    bearer = api.anon()
    r = bearer.get(f'{BASE}/reports/summary?period=day', headers=headers)
    assert r.status_code == 200, r.data
    _no_node_figures(r.get_json())
    c = bearer.get('/api/reports/summary?period=day', headers=headers).get_json()['clusters'][CID]
    assert c['cpu'] == BLANK and c['memory'] == BLANK, c
    t = bearer.get('/api/reports/timeline?period=day', headers=headers).get_json()['data'][CID]
    assert t['cpu'] == t['memory'] == [None] * SNAPS, t


def test_with_cluster_view_the_reports_are_whole(api, seed, mgr):
    for client in (api.as_user(seed.user('ops', role='viewer', tenant_id='acme')),
                   api.as_user(seed.user('root', role='admin'))):
        d = client.get(f'{BASE}/reports/summary?period=day').get_json()
        assert 'unread' not in d['live'], d['live']
        assert (d['live']['cpu_percent'], d['live']['mem_total'], d['live']['mem_used']) == (51.0, 512, 256)
        assert d['cpu']['samples'] == [60.0] * SNAPS and d['memory']['samples'] == [70.0] * SNAPS
        c = client.get('/api/reports/summary?period=day').get_json()['clusters'][CID]
        assert c['cpu']['current'] == 60.0 and c['memory']['avg'] == 70.0, c
        t = client.get('/api/reports/timeline?period=day').get_json()['data'][CID]
        assert t['cpu'] == [60.0] * SNAPS and t['memory'] == [70.0] * SNAPS and t['vms'] == [2] * SNAPS
