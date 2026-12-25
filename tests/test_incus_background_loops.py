"""The loops and aggregates that walk every cluster manager, which the route gate does not
see (plan 1.2, "count the exits"): one cycle of each with a real IncusManager on the
protocol fake, next to nothing else. The live view, the 5-minute collector and the gap
check after it, the alert rules and the node watch, the scheduler, the guest index, the
global search and summary, the reports, the Prometheus exporter and the federation's own
list. Each one takes the cluster, none logs an error, none falls back on the PVE REST API
of a manager that has none, and what reads the cache asks Incus nothing.

MK Dec 2026 (#542)
"""
import logging
import threading
import types

import pytest

import pegaprox.globals as ppglobals
from _incus_env import manager_from_db, stop_incus_managers, store, trusted_identity
from _incus_fake import GIB, IncusFake
from pegaprox.core.config import save_config
from test_ha_api import _admin

CID = 'inc0loop'


class _Records(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)

    def worse_than(self, level):
        return [f'{r.name}: {r.getMessage()}' for r in self.records if r.levelno > level]

    def failures(self):
        return [r.getMessage() for r in self.records
                if any(w in r.getMessage().lower() for w in ('fail', 'raised', 'error', 'traceback'))]

    def saying(self, *words):
        return [r.getMessage() for r in self.records if all(w in r.getMessage() for w in words)]


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_member('incus2', memory=16 * GIB)
    f.add_project('tenant-a')
    f.add_instance('web1', location='incus1')
    f.add_instance('web1', project='tenant-a', location='incus2')
    f.add_instance('vm1', project='tenant-a', itype='virtual-machine', location='incus2', config={'limits.cpu': '2'})
    f.add_instance('off1', location='incus1', status='Stopped')
    yield f
    f.stop()


@pytest.fixture
def cluster(api, seed, db, fake):
    store(db, CID, fake, trusted_identity(fake))
    mgr = manager_from_db(db, CID)
    assert mgr.connect(), mgr.connection_error
    assert mgr.refresh_cache(force=True)
    api.set_manager(CID, mgr)
    save_config()
    logs = _Records()
    root = logging.getLogger()
    level = root.level
    # the loops say what failed at debug level and go on: those lines count too
    root.setLevel(logging.DEBUG)
    root.addHandler(logs)
    mgr.logger.addHandler(logs)
    try:
        yield api, _admin(api, seed), mgr, logs
    finally:
        root.removeHandler(logs)
        root.setLevel(level)
        mgr.logger.removeHandler(logs)
        stop_incus_managers(ppglobals.cluster_managers)
    assert logs.worse_than(logging.WARNING) == [], 'an error was logged'
    # nor did a loop say at a lower level that it failed and went on (the scheduler's own
    # refusals excepted, test_the_scheduler_refuses_its_tasks_and_sends_nothing wants them)
    assert [m for m in logs.failures() if 'scheduled task' not in m.lower()] == []


def _vmid(mgr, project, name):
    return next(r['vmid'] for r in mgr.get_vm_resources() if (r['project'], r['name']) == (project, name))


def test_one_pass_of_the_live_view(cluster, fake, monkeypatch):
    import pegaprox.background.broadcast as bc
    _api, _admin_client, mgr, logs = cluster
    upid = mgr.vm_action('incus1', _vmid(mgr, 'default', 'off1'), 'lxc', 'start')['data']
    sent = []
    monkeypatch.setattr(bc, 'sse_clients', {'x': object()})
    monkeypatch.setattr(bc, 'broadcast_sse', lambda kind, data, cid=None: sent.append((kind, data, cid)))
    monkeypatch.setattr(bc, '_watched_clusters', lambda: None)

    class _Done(BaseException):
        """Ends the loop after its first pass; the loop takes every Exception itself."""

    class _OnePass(threading.Thread):
        def join(self, timeout=None):
            super().join(timeout)
            raise _Done()
    monkeypatch.setattr(bc, 'threading', types.SimpleNamespace(Thread=_OnePass))
    fake.clear_calls()
    with pytest.raises(_Done):
        bc.broadcast_resources_loop()

    got = {kind: data for kind, data, cid in sent if cid == CID}
    assert set(got) == {'tasks', 'metrics', 'resources'}, [k for k, _d, _c in sent]
    assert [t['upid'] for t in got['tasks']] == [upid]
    assert set(got['metrics']) == {'incus1', 'incus2'}
    assert len(got['resources']) == 4
    # every second, from the cache: the loop asked Incus nothing
    assert fake.calls == []
    assert not logs.saying('[SSE]', 'failed'), logs.saying('[SSE]')


def test_the_collector_and_the_gap_check_after_it(cluster, fake):
    from pegaprox.background import metrics, metrics_gaps
    _api, _admin_client, mgr, _logs = cluster
    fake.clear_calls()
    snap = metrics.collect_metrics_snapshot()
    mine = snap['clusters'][CID]
    assert set(mine['nodes']) == {'incus1', 'incus2'} and len(mine['vms']) == 4
    assert mine['storage']['local']['total'] > 0
    assert metrics.save_metrics_snapshot(snap) is True
    # the RRD of Proxmox VE fills a gap; an Incus cluster has none to ask
    assert metrics_gaps.after_snapshot(snap) == []
    assert fake.calls == []


def test_the_storage_totals_tell_xcpng_srs_by_uuid_and_sum_incus_pools():
    """MK Dec 2026 - the branch of the collector for managers without the PVE REST API. An
    XCP-ng SR label is free text: two SRs of one label are two storages, not the first one
    twice. An Incus pool of a local driver is one row per member, summed; a shared one once."""
    from pegaprox.background import metrics
    G = GIB

    def rows_of(kind, rows):
        return types.SimpleNamespace(cluster_type=kind, get_storages=lambda: rows)

    out = {}
    metrics._nonpve_storage_totals(rows_of('xcpng', [
        {'storage': 'Local storage', 'uuid': 'aaaaaaaa-1111', 'total': 100 * G, 'used': 10 * G, 'shared': False},
        {'storage': 'Local storage', 'uuid': 'bbbbbbbb-2222', 'total': 200 * G, 'used': 150 * G, 'shared': False},
        {'storage': 'nfs-iso', 'uuid': 'cccccccc-3333', 'total': 50 * G, 'used': 5 * G, 'shared': True},
    ]), out)
    assert out == {'Local storage (aaaaaaaa)': {'used': 10 * G, 'total': 100 * G, 'pct': 10.0},
                   'Local storage (bbbbbbbb)': {'used': 150 * G, 'total': 200 * G, 'pct': 75.0},
                   'nfs-iso': {'used': 5 * G, 'total': 50 * G, 'pct': 10.0}}

    # a label that reads like the short form of another SR does not take its place
    out = {}
    metrics._nonpve_storage_totals(rows_of('xcpng', [
        {'storage': 'Data', 'uuid': '11111111-aaaa', 'total': 10 * G, 'used': 1 * G},
        {'storage': 'Data', 'uuid': '22222222-bbbb', 'total': 20 * G, 'used': 2 * G},
        {'storage': 'Data (11111111)', 'uuid': '33333333-cccc', 'total': 30 * G, 'used': 3 * G},
    ]), out)
    assert out == {'Data (11111111-aaaa)': {'used': 1 * G, 'total': 10 * G, 'pct': 10.0},
                   'Data (22222222)': {'used': 2 * G, 'total': 20 * G, 'pct': 10.0},
                   'Data (11111111)': {'used': 3 * G, 'total': 30 * G, 'pct': 10.0}}

    # and one that reads like the whole uuid as well: numbered on, no record lost
    out = {}
    metrics._nonpve_storage_totals(rows_of('xcpng', [
        {'storage': 'Data', 'uuid': '11111111-aaaa', 'total': 10 * G, 'used': 1 * G},
        {'storage': 'Data', 'uuid': '22222222-bbbb', 'total': 20 * G, 'used': 2 * G},
        {'storage': 'Data (11111111)', 'uuid': '33333333-cccc', 'total': 30 * G, 'used': 3 * G},
        {'storage': 'Data (11111111-aaaa)', 'uuid': '44444444-dddd', 'total': 40 * G, 'used': 4 * G},
    ]), out)
    assert len(out) == 4 and out['Data (11111111-aaaa) #2'] == {'used': 1 * G, 'total': 10 * G, 'pct': 10.0}, out

    out = {}
    metrics._nonpve_storage_totals(rows_of('incus', [
        {'storage': 'local', 'node': 'incus1', 'total': 100 * G, 'used': 10 * G, 'shared': False},
        {'storage': 'local', 'node': 'incus2', 'total': 100 * G, 'used': 30 * G, 'shared': False},
        {'storage': 'remote', 'node': None, 'total': 400 * G, 'used': 40 * G, 'shared': True},
        {'storage': 'remote', 'node': None, 'total': 400 * G, 'used': 40 * G, 'shared': True},
    ]), out)
    assert out == {'local': {'used': 40 * G, 'total': 200 * G, 'pct': 20.0},
                   'remote': {'used': 40 * G, 'total': 400 * G, 'pct': 10.0}}


def test_the_alert_rules_and_the_node_watch(cluster, fake, monkeypatch):
    from pegaprox.background import alerts
    _api, _admin_client, mgr, logs = cluster
    vm = _vmid(mgr, 'tenant-a', 'vm1')
    # a CPU rate takes two samples: one 16 s later (the first alone is not measured, see
    # tests/test_incus_read_path.py)
    real_mono = mgr._mono
    mgr._mono = lambda: real_mono() + 16
    assert mgr.refresh_cache(force=True)
    rules = [
        {'id': 'inc-a1', 'cluster_id': CID, 'metric': 'cpu', 'target_type': 'cluster', 'threshold': 101},
        {'id': 'inc-a2', 'cluster_id': CID, 'metric': 'memory', 'target_type': 'cluster', 'threshold': 101},
        {'id': 'inc-a3', 'cluster_id': CID, 'metric': 'memory', 'target_type': 'node', 'target_id': 'incus2',
         'threshold': 101},
        {'id': 'inc-a4', 'cluster_id': CID, 'metric': 'cpu', 'target_type': 'vm', 'target_id': str(vm),
         'threshold': 101},
        {'id': 'inc-a5', 'cluster_id': CID, 'metric': 'disk', 'target_type': 'node', 'target_id': 'incus2',
         'threshold': 101},
        # the root file system of the whole cluster, the sensors and the BMC of a member: none read
        {'id': 'inc-a6', 'cluster_id': CID, 'metric': 'disk', 'target_type': 'cluster', 'threshold': 101},
        {'id': 'inc-a7', 'cluster_id': CID, 'metric': 'temperature', 'target_type': 'node', 'target_id': 'incus2',
         'threshold': 90},
        {'id': 'inc-a8', 'cluster_id': CID, 'metric': 'hardware_health', 'target_type': 'node',
         'target_id': 'incus2', 'threshold': 0},
        {'id': 'inc-a9', 'cluster_id': CID, 'metric': 'temperature', 'target_type': 'cluster', 'threshold': 90},
    ]
    rules = [dict(r, operator='>', enabled=True, name=r['id']) for r in rules]
    monkeypatch.setattr(alerts, 'load_alerts_config', lambda: {'alerts': rules, 'enabled': True})
    fake.clear_calls()
    alerts.check_and_send_alerts()
    said = {r['id']: alerts._last_eval[r['id']]['reason'] for r in rules}
    for aid in ('inc-a1', 'inc-a2', 'inc-a3', 'inc-a4'):
        assert said[aid].startswith('below threshold'), (aid, said[aid])
    # Incus reports no root filesystem of a member: no value, which is no failure
    assert 'returned no value' in said['inc-a5']
    assert said['inc-a6'] == 'the nodes of this cluster report no root file system', said['inc-a6']
    assert said['inc-a7'] == 'temperature is not read on a incus cluster', said['inc-a7']
    assert said['inc-a8'] == 'hardware_health is not read on a incus cluster', said['inc-a8']
    assert 'returned no value' in said['inc-a9']
    assert not logs.saying('metric lookup raised')

    alerts.check_node_status_transitions()
    assert alerts._node_last_status.get((CID, 'incus2')) == 'online'
    # the summary of a member reads its GET /1.0 once in a while, nothing else went out
    assert {(c.method, c.path) for c in fake.calls} <= {('GET', '/1.0')}


def test_the_scheduler_refuses_its_tasks_and_sends_nothing(cluster, fake):
    """MK Dec 2026 - the power tasks run since phase 2 (tests/test_incus_scheduled_actions.py);
    what has no method of the manager yet is refused and sends nothing."""
    from pegaprox.background import scheduler
    _api, _admin_client, mgr, _logs = cluster
    vmid = _vmid(mgr, 'default', 'web1')
    fake.clear_calls()
    for action in [a for a, name in scheduler._ACTION_METHODS.items() if not hasattr(mgr, name)]:
        assert scheduler.task_refusal(CID, action), action
        status, why = scheduler.execute_scheduled_task({
            'cluster_id': CID, 'action': action, 'target_type': 'lxc', 'target_id': str(vmid),
            'target_node': 'incus1', 'name': f'nightly {action}'})
        assert status == 400 and 'not supported' in why, (action, why)
    assert fake.calls == []


def test_the_guest_index_leaves_it_out(cluster, fake):
    """The index reads Proxmox VE guest configs for MACs and notes; an Incus cluster is
    left out of it, and the search finds its guests by the rows."""
    from pegaprox.background import guest_index
    _api, _admin_client, _mgr, _logs = cluster
    fake.clear_calls()
    assert guest_index.refresh_pass() == 0
    assert guest_index.snapshot(CID) == {} and fake.calls == []


def test_the_global_search_and_summary(cluster, fake):
    _api, admin, mgr, _logs = cluster
    fake.clear_calls()
    r = admin.get('/api/global/search?q=web1&type=all')
    assert r.status_code == 200, r.data[:300]
    hits = [h for h in r.get_json()['results'] if h.get('cluster_id') == CID]
    assert sorted(h.get('vmid') for h in hits) == sorted(
        [_vmid(mgr, 'default', 'web1'), _vmid(mgr, 'tenant-a', 'web1')])
    r = admin.get('/api/global/search?q=incus2&type=node')
    assert r.status_code == 200 and [h for h in r.get_json()['results'] if h.get('cluster_id') == CID]
    r = admin.get('/api/global/summary')
    assert r.status_code == 200, r.data[:300]
    assert fake.calls == []


def test_the_reports_of_every_cluster(cluster, fake):
    from pegaprox.background import metrics
    _api, admin, mgr, _logs = cluster
    assert metrics.save_metrics_snapshot(metrics.collect_metrics_snapshot())
    fake.clear_calls()
    r = admin.get('/api/reports/summary?period=hour')
    assert r.status_code == 200, r.data[:300]
    assert CID in r.get_json()['clusters']
    r = admin.get('/api/reports/top-vms?metric=cpu&limit=10')
    assert r.status_code == 200, r.data[:300]
    r = admin.get('/api/reports/timeline')
    assert r.status_code in (200, 404), r.data[:300]
    assert fake.calls == []


def test_the_prometheus_exporter(cluster, fake, monkeypatch):
    import pegaprox.api.metrics_exporter as mx
    _api, _admin_client, mgr, _logs = cluster
    monkeypatch.setattr(mx, '_auth_ok', lambda: True)
    fake.clear_calls()
    r = _api.anon().get('/api/metrics')
    assert r.status_code == 200, r.data[:300]
    body = r.get_data(as_text=True)
    assert f'pegaprox_cluster_connected{{cluster_id="{CID}",cluster="lab"}} 1' in body
    assert f'pegaprox_cluster_nodes_online{{cluster_id="{CID}",cluster="lab"}} 2' in body
    assert f'pegaprox_cluster_vms_total{{cluster_id="{CID}",cluster="lab"}} 4' in body
    assert fake.calls == []


def test_the_federation_lists_it_with_its_counts(cluster, fake):
    from pegaprox.core import federation
    _api, _admin_client, mgr, _logs = cluster
    federation._runtime.pop('clusters_body', None)
    fake.clear_calls()
    rec = next(r for r in federation.own_clusters_body() if r['id'] == CID)
    assert rec == {'id': CID, 'name': 'lab', 'type': 'incus', 'enabled': True, 'enrolled': False,
                   'connected': True, 'nodes': 2, 'vms': 4}
    assert fake.calls == []
    federation._runtime.pop('clusters_body', None)


def test_the_pool_grants_of_the_rbac_cache(cluster, fake, seed):
    """MK Dec 2026 - phase 3b (B2): the pools of an Incus cluster are its projects
    (tests/test_incus_projects_as_pools.py). The cache of pool memberships builds from the
    guest list and keeps that, at the warm-up of a start and for every check of a user who
    holds a pool grant, without an error each time and without asking Incus."""
    from pegaprox.utils import rbac
    _api, _admin_client, mgr, logs = cluster
    vmid = _vmid(mgr, 'default', 'web1')
    seed.pool(CID, 'prod', 'bob', ['vm.view', 'vm.start'])
    bob = seed.user('bob', role='viewer')
    rbac.invalidate_pool_cache(CID)
    fake.clear_calls()
    assert rbac.get_pool_membership_cache(CID) == {f'{_vmid(mgr, p, n)}:{t}': p for p, n, t in (
        ('default', 'web1', 'lxc'), ('tenant-a', 'web1', 'lxc'), ('tenant-a', 'vm1', 'qemu'), ('default', 'off1', 'lxc'))}
    entry = rbac._pool_membership_cache[CID]
    assert entry['timestamp'] > 0 and entry['refreshing'] is False
    assert rbac.get_vm_pool_cached(CID, vmid) == 'default'
    for _ in range(3):
        rbac.user_can_access_vm(dict(bob, username='bob'), CID, vmid, 'vm.start')
    assert rbac._pool_membership_cache[CID]['timestamp'] == entry['timestamp'], 'read once, then from the cache'
    assert not logs.saying('POOL-CACHE', 'Error')
    assert fake.calls == []


def test_the_permissions_a_caller_holds_on_each_guest(cluster, seed):
    """The power buttons of a caller who holds start and stop through the ACL of one guest
    only: the route that tells the UI which guest that is answers on an Incus cluster too."""
    api, admin, mgr, _logs = cluster
    web = _vmid(mgr, 'default', 'web1')
    seed.tenant('tenant_iso', clusters=['cluster_other'])
    carol = seed.user('carol', role='viewer', tenant_id='tenant_iso')
    seed.vm_acl(CID, web, users=['carol'], inherit_role=False, permissions=['vm.view', 'vm.start', 'vm.stop'])
    r = api.as_user(carol).get(f'/api/clusters/{CID}/guest-permissions')
    assert r.status_code == 200, r.data
    got = r.get_json()
    assert sorted(got['guests'].get(str(web)) or []) == ['vm.start', 'vm.stop'], got
    assert set(got['guests']) == {str(web)}
    one = api.as_user(carol).get(f'/api/clusters/{CID}/guest-permissions?vmid={web}&type=lxc').get_json()
    assert sorted(one['permissions']) == ['vm.start', 'vm.stop'], one
    assert admin.get(f'/api/clusters/{CID}/guest-permissions').get_json()['all']
