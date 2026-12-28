"""The cost routes and the migration history of a guest on an Incus cluster (phase 4b):
api/costs.py cluster_summary and per_vm, api/history.py get_vm_migration_history.

  * a confined caller (a tenant with a grant on its project) gets the costs and the moves of
    its own guests only, never those of another tenant's guest of the same name
  * the guests are named, placed and sized from one read of the guest list; a list that did
    not answer is an error, not rows without a disk; a history that could not be read is a
    503, not "it never moved"
  * Proxmox VE keeps its answers: rows from a list that did not answer, the history as
    load_migration_history has it

Against the protocol fake; the 5-minute snapshots are handed in. MK Dec 2026 (#542)
"""
import json

import pytest

from _incus_env import GIB
from _incus_parity_env import CID, admin, app_lab, lab, listed, tenant, vmid  # noqa: F401
from pegaprox.api import costs, history
from pegaprox.core.manager import UnreadList, record_balance_move


def _snapshots(*guests):
    """Two snapshots of the cluster's guests (vmid, type): 50 % CPU, 25 % memory, running."""
    vms = {str(v): {'t': t, 'r': 1, 'cpu': 50.0, 'mem': 25.0, 'maxmem': 2 * GIB, 'maxcpu': 2} for v, t in guests}
    return [(1766700000 + i * 300, {'vms': dict(vms)}) for i in range(2)]


@pytest.fixture
def costed(app_lab, monkeypatch):
    api, mgr, fake = app_lab
    guests = [(vmid(mgr, 'web1'), 'lxc'), (vmid(mgr, 'web1', 'tenant-a'), 'lxc'), (vmid(mgr, 'vm1'), 'qemu'),
              (vmid(mgr, 'alp1'), 'lxc')]
    monkeypatch.setattr(costs, '_load_history', lambda cid, days=30: _snapshots(*guests) if cid == CID else [])
    return api, mgr, fake


def _rows(client, path='per-vm'):
    r = client.get(f'/api/clusters/{CID}/costs/{path}?days=7')
    assert r.status_code == 200, r.get_json()
    return r.get_json()


def test_the_costs_name_and_size_each_guest_from_the_guest_list(costed, seed):
    api, mgr, fake = costed
    live = {g['vmid']: g for g in mgr.get_vm_resources()}
    rows = {int(r['vmid']): r for r in _rows(admin(api, seed))['rows']}
    assert set(rows) == set(live)
    for v, r in rows.items():
        assert (r['name'], r['node']) == (live[v]['name'], live[v]['node'])
        assert r['disk_gb'] == round(live[v]['maxdisk'] / GIB, 2) and r['cost_total'] > 0
    summary = _rows(admin(api, seed), 'summary')
    assert summary['vm_count'] == 4 and set(summary['by_node']) == {'incus-1', 'incus-2', 'incus-3'}


def test_a_tenant_sees_the_costs_of_its_own_guests_only(costed, seed):
    api, mgr, fake = costed
    tina = tenant(api, seed, 'tina', {'tenant-a': ['vm.view']})
    mine = vmid(mgr, 'web1', 'tenant-a')
    rows = _rows(tina)['rows']
    assert [(int(r['vmid']), r['name']) for r in rows] == [(mine, 'web1')], rows
    summary = _rows(tina, 'summary')
    assert summary['vm_count'] == 1 and [int(r['vmid']) for r in summary['top_spenders']] == [mine]
    assert set(summary['by_node']) == {'incus-2'}


def test_a_guest_list_that_did_not_answer_is_an_error_not_rows_without_disks(costed, seed):
    api, mgr, fake = costed
    client = admin(api, seed)
    mgr._step_ok.pop('instances')
    for path in ('per-vm', 'summary'):
        r = client.get(f'/api/clusters/{CID}/costs/{path}?days=7')
        assert r.status_code == 502 and 'the guests of this cluster' in r.get_json()['error'], (path, r.get_json())
    mgr._step_ok['instances'] = mgr._mono()
    mgr.is_connected = False
    r = client.get(f'/api/clusters/{CID}/costs/per-vm?days=7')
    assert r.status_code == 503 and r.get_json()['offline'] is True


def test_a_window_without_snapshots_says_so_without_reading_the_guests(app_lab, seed, monkeypatch):
    api, mgr, fake = app_lab
    monkeypatch.setattr(costs, '_load_history', lambda cid, days=30: [])
    mgr._step_ok.pop('instances')
    assert _rows(admin(api, seed))['enough_data'] is False


def test_the_routes_are_listed_in_the_gate_and_refused_once_it_drops_them(api, seed, db, lab, monkeypatch):
    # phase 4b: the gate lists them (core/incus_routes.py); taken out, they answer NOT_ON_INCUS before they run
    from _incus_parity_env import connect
    from pegaprox.core import incus_routes
    m = connect(db, lab)
    api.set_manager(CID, m)
    paths = ('costs/per-vm', 'costs/summary', f"vms/{vmid(m, 'vm1')}/migration-history")
    try:
        for path in paths:
            r = admin(api, seed).get(f'/api/clusters/{CID}/{path}')
            assert r.status_code == 200, (path, r.get_json())
        monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS - {
            'costs.cluster_summary', 'costs.per_vm', 'history.get_vm_migration_history'})
        for path in paths:
            r = admin(api, seed).get(f'/api/clusters/{CID}/{path}')
            assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS', path
    finally:
        m.stop()


def test_proxmox_rows_are_as_before_with_a_list_that_did_not_answer(api, seed, monkeypatch):
    pve = api.make_fake_manager(cluster_id='cluster_1', get_vm_resources=UnreadList('timeout'))
    api.set_manager('cluster_1', pve)
    monkeypatch.setattr(costs, '_load_history', lambda cid, days=30: _snapshots((101, 'qemu')))
    r = admin(api, seed).get('/api/clusters/cluster_1/costs/per-vm?days=7')
    assert r.status_code == 200, r.get_json()
    (row,) = r.get_json()['rows']
    assert row['vmid'] == '101' and row['name'] == '101' and row['disk_gb'] == 0


# -- the chargeback of a tenant ---------------------------------------------------------------

def test_the_chargeback_of_a_tenant_says_which_incus_cluster_it_could_not_read(costed, seed):
    """/api/tenants/<id>/chargeback is outside the gate: an Incus cluster of the tenant whose
    guest list did not answer is a line that says so, none of its guests a row of 0 storage."""
    api, mgr, fake = costed
    seed.tenant('tenant_x', clusters=[CID])
    client = admin(api, seed)
    body = client.get('/api/tenants/tenant_x/chargeback?days=7').get_json()
    (line,) = body['by_cluster']
    assert line['enough_data'] is True and line['vm_count'] == 4 and 'unread' not in line, line
    whole = client.get('/api/tenants/tenant_x/chargeback?days=7&format=csv')
    assert 'X-Unread-Clusters' not in whole.headers and 'incomplete' not in whole.get_data(as_text=True)
    assert len(whole.get_data(as_text=True).splitlines()) == 5
    live = {g['vmid']: g for g in mgr.get_vm_resources()}
    assert 'complete' not in body and {int(r['vmid']): (r['name'], r['disk_gb']) for r in body['rows']} == \
        {v: (g['name'], round(g['maxdisk'] / GIB, 2)) for v, g in live.items()}
    mgr._step_ok.pop('instances')
    r = client.get('/api/tenants/tenant_x/chargeback?days=7')
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    (line,) = body['by_cluster']
    assert line['unread'] is True and line['enough_data'] is False and 'could not be read' in line['error'], line
    assert body['rows'] == [] and body['total'] == 0 and body['complete'] is False
    # the download says it as well: a last line names the cluster, a header its id
    r = client.get('/api/tenants/tenant_x/chargeback?days=7&format=csv')
    import csv
    lines = list(csv.reader(r.get_data(as_text=True).splitlines()))
    assert len(lines) == 2 and lines[0][:2] == ['cluster', 'vmid'], lines
    assert lines[1] == [f"incomplete: the guests of {line['cluster_name']} could not be read, their costs are not "
                        f"in this statement"], lines
    assert json.loads(r.headers['X-Unread-Clusters']) == [CID]


def test_the_chargeback_of_a_proxmox_cluster_reads_as_before(api, seed, monkeypatch):
    pve = api.make_fake_manager(cluster_id='cluster_1', get_vm_resources=UnreadList('timeout'))
    pve.config.name = 'pve-lab'
    api.set_manager('cluster_1', pve)
    monkeypatch.setattr(costs, '_load_history', lambda cid, days=30: _snapshots((101, 'qemu')))
    seed.tenant('tenant_y', clusters=['cluster_1'])
    body = admin(api, seed).get('/api/tenants/tenant_y/chargeback?days=7').get_json()
    (line,) = body['by_cluster']
    assert line['enough_data'] is True and line['vm_count'] == 1 and 'unread' not in line and 'complete' not in body
    (row,) = body['rows']
    assert row['vmid'] == '101' and row['name'] == '101' and row['disk_gb'] == 0


# -- the migration history of a guest -------------------------------------------------------

def _moved(mgr, name, project, src, dst):
    vm = {'vmid': vmid(mgr, name, project), 'name': name, 'node': src}
    record_balance_move(CID, vm, dst, {'trigger': 'balance', 'reason': f'incus-2 at 91 % memory, {name} moved'},
                        'success', duration=4.2)
    return vm['vmid']


def _history(client, v):
    return client.get(f'/api/clusters/{CID}/vms/{v}/migration-history')


def test_the_moves_the_incus_balancer_recorded_are_the_history_of_the_guest(app_lab, seed):
    api, mgr, fake = app_lab
    mine = _moved(mgr, 'web1', 'tenant-a', 'incus-2', 'incus-1')
    theirs = _moved(mgr, 'web1', 'default', 'incus-1', 'incus-3')
    r = _history(admin(api, seed), mine)
    assert r.status_code == 200, r.get_json()
    (row,) = r.get_json()
    assert (row['vmid'], row['source_node'], row['target_node'], row['status'], row['trigger']) == \
        (mine, 'incus-2', 'incus-1', 'success', 'balance')
    assert 'moved' in row['reason']
    assert [m['vmid'] for m in _history(admin(api, seed), theirs).get_json()] == [theirs]


def test_a_tenant_reads_the_moves_of_its_own_guest_without_why_and_none_of_another(app_lab, seed):
    api, mgr, fake = app_lab
    mine = _moved(mgr, 'web1', 'tenant-a', 'incus-2', 'incus-1')
    theirs = _moved(mgr, 'web1', 'default', 'incus-1', 'incus-3')
    tina = tenant(api, seed, 'tina', {'tenant-a': ['vm.view']})
    r = _history(tina, mine)
    assert r.status_code == 200 and [(m['vmid'], m['reason']) for m in r.get_json()] == [(mine, '')]
    r = _history(tina, theirs)
    assert r.status_code == 403, r.get_json()


def test_a_history_that_could_not_be_read_is_a_503(app_lab, seed, db, monkeypatch):
    api, mgr, fake = app_lab
    mine = _moved(mgr, 'web1', 'tenant-a', 'incus-2', 'incus-1')
    real = db.query

    def query(sql, params=()):
        if 'migration_history' in sql:
            raise RuntimeError('database disk image is malformed')
        return real(sql, params)
    monkeypatch.setattr(db, 'query', query)
    r = _history(admin(api, seed), mine)
    assert r.status_code == 503 and r.get_json()['code'] == 'HISTORY_UNREAD', r.get_json()


def test_the_proxmox_history_reads_as_before(api, seed, monkeypatch):
    api.set_manager('cluster_1', api.make_fake_manager(cluster_id='cluster_1'))
    seed.db.add_migration_event('cluster_1', 101, 'db1', 'pve1', 'pve2', 'success', reason='migrate by root')
    monkeypatch.setattr(history, '_guest_migration_rows', lambda *a: pytest.fail('the Incus read on Proxmox VE'))
    r = admin(api, seed).get('/api/clusters/cluster_1/vms/101/migration-history')
    assert r.status_code == 200
    assert [(m['vmid'], m['vm_name'], m['reason']) for m in r.get_json()] == [(101, 'db1', 'migrate by root')]
