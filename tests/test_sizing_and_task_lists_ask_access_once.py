"""The right-sizing report and the task lists read a confined caller's grants once per request.

right_sizing asked user_can_access_vm for every guest of the 30-day metrics history (about 10k
at scale) before it looked at the samples, and the cluster and node task lists asked it per
task row (up to 1000). For a non-admin that is four or five SQL statements a row on the hub.
They take user_vm_access now: the statements of a request do not grow with the rows.

MK Dec 2026
"""
import time

import pytest

import pegaprox.api.insights as insights
import pegaprox.utils.rbac as rbac


def _members(cluster_id, data):
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[cluster_id] = {'data': data, 'timestamp': time.time(),
                                                   'refreshing': False}


def _stats(n, start=100):
    # every guest idle with enough samples, so each visible one ends up a recommendation
    return {str(start + i): {'type': 'qemu', 'running': 50, 'samples': 50, 'cpu_avg': 0.5,
                             'cpu_p95': 1.0, 'has_mem': False, 'mem_avg': 0, 'mem_max': 0,
                             'maxcpu': 2, 'maxmem': 0}
            for i in range(n)}


def _tasks(n, start=100):
    return [{'upid': f'UPID:pve1:0000{i:04X}:00000000:00000000:qmstart:{start + i}:root@pam:',
             'type': 'qmstart', 'id': str(start + i), 'node': 'pve1', 'status': 'OK'}
            for i in range(n)]


def _estate(api, seed, monkeypatch, n):
    seed.user('carol', role='user')
    seed.user('pam', role='user')
    for vmid in (101, 104, 150):
        seed.vm_acl('c1', vmid, users=['carol'])
    for k in range(30):
        seed.vm_acl('c1', 1000 + k, users=[f'other{k}'])
    seed.pool('c1', 'p1', 'pam', ['vm.start'])
    _members('c1', {f'{start}:qemu': 'p1' for start in range(100, 100 + n) if start % 7 == 0})
    rbac.invalidate_vm_acls_cache()
    stats, tasks = _stats(n), _tasks(n)
    monkeypatch.setattr(insights, '_load_history', lambda cluster_id, days=30: [{'ts': 1}])
    monkeypatch.setattr(insights, 'history_version', lambda history: 1)
    monkeypatch.setattr(insights, 'history_report', lambda *a, **kw: (stats, {}))
    mgr = api.make_fake_manager(cluster_id='c1', get_vm_resources=[], get_tasks=tasks,
                                get_node_tasks=tasks)
    mgr.is_connected = True
    api.set_manager('c1', mgr)
    return stats, tasks


def _statements(db, call):
    seen = []
    db.conn.set_trace_callback(seen.append)
    try:
        out = call()
    finally:
        db.conn.set_trace_callback(None)
    return out, len(seen)


def _visible(user, vmids):
    return sorted(v for v in vmids if rbac.user_can_access_vm(user, 'c1', v, 'vm.view'))


ROUTES = {
    'right-sizing': ('/api/clusters/c1/insights/right-sizing',
                     lambda body: sorted(int(r['vmid']) for r in body['recommendations'])),
    'cluster-tasks': ('/api/clusters/c1/tasks?limit=1000',
                      lambda body: sorted(int(t['id']) for t in body)),
    'node-tasks': ('/api/clusters/c1/nodes/pve1/tasks?limit=1000',
                   lambda body: sorted(int(t['id']) for t in body)),
}


@pytest.mark.parametrize('route', sorted(ROUTES))
@pytest.mark.parametrize('who', ['carol', 'pam'])
def test_a_report_of_many_guests_reads_the_account_once(api, seed, db, monkeypatch, route, who):
    path, vmids_of = ROUTES[route]
    counts = {}
    for n in (40, 400):
        stats, _tasks_ = _estate(api, seed, monkeypatch, n)
        user = db.get_user(who)
        user['username'] = who
        client = api.as_user(user)
        client.get(path)        # warm the caches a first request fills
        resp, counts[n] = _statements(db, lambda: client.get(path))
        assert resp.status_code == 200, (route, who, resp.status_code, resp.get_data()[:200])
        assert vmids_of(resp.get_json()) == _visible(user, [int(v) for v in stats]), (route, who, n)
    assert counts[400] - counts[40] <= 2, (
        f'{route} for {who}: {counts[40]} statements at 40 rows, {counts[400]} at 400')
