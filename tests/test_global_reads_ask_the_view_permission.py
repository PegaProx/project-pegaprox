"""A read across clusters needs the view permission of the per-cluster route it mirrors.

Three routes carried a bare require_auth: GET /api/global/summary, the node part of
GET /api/global/search and GET /api/cluster-groups/<id>/status. They narrowed the clusters
to those of the caller's tenant and then let caller_guest_nodes pick the nodes. That helper
decides which nodes a caller gets, never whether it gets any: for a tenant account with no
guest grant it returns "all of them", and the role is not looked at. An account whose role
lacks cluster.view (empty cluster list, 403 on /metrics) could therefore read how many nodes
each cluster of its tenant has, their state and their CPU and memory.

The summary now counts nodes and load only with cluster.view (like /metrics), the search
returns node hits only with node.view (like /nodes), and the group status is refused without
cluster.view (like its lb-history). Guest counts in the summary remain a matter of vm.view.
The affinity rules, the power and cost rates and the live task log ask cluster.view as
their twins do. MK Jan 2027
"""
import json
import time

import pytest

import pegaprox.utils.rbac as rbac

CID = 'cluster_1'
GUESTS = [{'vmid': 100, 'node': 'n1', 'type': 'qemu', 'name': 'payroll-db', 'status': 'running'},
          {'vmid': 200, 'node': 'n2', 'type': 'qemu', 'name': 'payroll-web', 'status': 'running'}]


@pytest.fixture
def mgr(api, seed):
    seed.tenant('acme', clusters=[CID])
    m = api.make_fake_manager(CID, get_vm_resources=list(GUESTS))
    m.is_connected = True
    m.config.name = 'acme-prod'
    m.nodes = {'n1': {'node': 'n1', 'status': 'online', 'cpu': 0.91, 'maxcpu': 64, 'mem': 250, 'maxmem': 256},
               'n2': {'node': 'n2', 'status': 'offline'}}
    m.get_node_status.return_value = {
        'n1': {'status': 'online', 'cpu_percent': 91.0, 'mem_used': 250, 'mem_total': 256,
               'disk_used': 5, 'disk_total': 50},
        'n2': {'status': 'offline', 'offline': True}}
    return api.set_manager(CID, m)


def _summary(client):
    r = client.get('/api/global/summary')
    assert r.status_code == 200, r.data
    return r.get_json()


def _found(client, q='type:node'):
    r = client.get(f'/api/global/search?q={q}')
    assert r.status_code == 200, r.data
    return [(x['type'], x['name']) for x in r.get_json()['results']]


# --- /api/global/summary --------------------------------------------------------------------

def test_the_summary_counts_no_node_without_cluster_view(api, seed, mgr):
    auditor = api.as_user(seed.user('auditor', role='viewer', tenant_id='acme', denied=['cluster.view']))
    assert auditor.get('/api/clusters').get_json() == []
    assert auditor.get(f'/api/clusters/{CID}/metrics').status_code == 403
    s = _summary(auditor)
    assert s['nodes'] == {'total': 0, 'online': 0, 'offline': 0}, s['nodes']
    assert not any(s['resources'].values()), s['resources']
    assert [c['nodes'] for c in s['by_cluster']] == [0], s['by_cluster']
    # vm.view is still held, so both guests are counted
    assert s['vms']['total'] == 2


@pytest.mark.parametrize('template', ['vm_operator', 'backup_operator'])
def test_the_summary_of_a_shipped_role_without_cluster_view_has_no_nodes(api, seed, mgr, template):
    """Two shipped templates, VM Operator ("VMs only - no infra access") and Backup Operator,
    come with neither cluster.view nor node.view. The role is created from the template through
    the same route the role editor uses."""
    root = api.as_user(seed.user('root', role='admin'))
    made = root.post(f'/api/roles/templates/{template}/apply', json={'tenant_id': 'acme'})
    assert made.status_code < 300, made.data
    operator = api.as_user(seed.user('operator', role=made.get_json()['role_id'], tenant_id='acme'))
    assert operator.get('/api/clusters').get_json() == []
    assert operator.get(f'/api/clusters/{CID}/metrics').status_code == 403
    assert operator.get(f'/api/clusters/{CID}/nodes').status_code == 403
    s = _summary(operator)
    assert s['nodes']['total'] == 0 and not any(s['resources'].values()), s
    assert [c['nodes'] for c in s['by_cluster']] == [0], s['by_cluster']
    assert 'node' not in {kind for kind, _name in _found(operator)}


@pytest.mark.parametrize('how', ['acl', 'pool'])
def test_the_summary_of_a_guest_grant_without_cluster_view_has_its_guests_and_no_nodes(api, seed, mgr, how):
    """A guest grant does not bring back the nodes of those guests: /metrics answers 403 here too."""
    if how == 'acl':
        seed.vm_acl(CID, 100, users=['portal'])
    else:
        seed.pool(CID, 'pool1', 'portal', ['pool.view', 'vm.view'])
        with rbac._pool_cache_lock:
            rbac._pool_membership_cache[CID] = {'data': {'100:qemu': 'pool1'}, 'timestamp': time.time(),
                                                'refreshing': False}
    portal = api.as_user(seed.user('portal', role='viewer', tenant_id='acme', denied=['cluster.view']))
    assert [c['id'] for c in portal.get('/api/clusters').get_json()] == [CID]
    s = _summary(portal)
    assert s['by_cluster'] == [{'id': CID, 'name': 'acme-prod', 'online': True, 'nodes': 0,
                                'vms': 1, 'containers': 0}], s['by_cluster']
    assert s['nodes']['total'] == 0 and not any(s['resources'].values()), s


def test_the_summary_with_cluster_view_is_whole(api, seed, mgr):
    for client in (api.as_user(seed.user('ops', role='viewer', tenant_id='acme')),
                   api.as_user(seed.user('root', role='admin'))):
        s = _summary(client)
        assert [c['id'] for c in s['by_cluster']] == [CID] and s['by_cluster'][0]['nodes'] == 2
        assert s['nodes'] == {'total': 2, 'online': 1, 'offline': 1}
        assert s['resources']['cpu_total'] == 64 and s['resources']['mem_total'] == 256
        assert s['vms']['total'] == 2


# --- /api/global/search ---------------------------------------------------------------------

def test_the_search_lists_no_node_without_node_view(api, seed, mgr):
    blind = api.as_user(seed.user('blind', role='viewer', tenant_id='acme', denied=['node.view']))
    assert blind.get(f'/api/clusters/{CID}/nodes').status_code == 403
    for q in ('type:node', 'n1', 'node:n2', 'acme'):
        assert 'node' not in {kind for kind, _name in _found(blind, q)}, q
    # guest hits are untouched
    assert _found(blind, 'payroll') == [('vm', 'payroll-db'), ('vm', 'payroll-web')]


def test_the_search_with_node_view_lists_the_nodes(api, seed, mgr):
    ops = api.as_user(seed.user('ops', role='viewer', tenant_id='acme'))
    assert sorted(_found(ops)) == [('node', 'n1'), ('node', 'n2')]


# --- /api/cluster-groups/<id>/status --------------------------------------------------------

def _group(seed):
    seed.db.conn.execute("INSERT INTO cluster_groups (id, name, tenant_id) VALUES ('g1', 'acme-group', 'acme')")
    seed.db.conn.execute("INSERT INTO clusters (id, name, host, user, pass_encrypted, group_id) "
                         "VALUES (?, ?, 'h', 'u', 'x', 'g1')", (CID, CID))
    seed.db.conn.commit()


def test_the_group_status_asks_cluster_view(api, seed, mgr):
    _group(seed)
    auditor = api.as_user(seed.user('auditor', role='viewer', tenant_id='acme', denied=['cluster.view']))
    r = auditor.get('/api/cluster-groups/g1/status')
    assert r.status_code == 403 and r.get_json().get('required') == 'cluster.view', r.data
    # an unknown group id is refused the same way, so the answer confirms no id
    assert auditor.get('/api/cluster-groups/nope/status').status_code == 403
    ops = api.as_user(seed.user('ops', role='viewer', tenant_id='acme'))
    t = ops.get('/api/cluster-groups/g1/status').get_json()
    assert t['totals']['nodes_online'] == 1 and t['totals']['nodes_offline'] == 1 and t['totals']['mem_total'] == 256


# --- the reads beside the cluster whose twins ask cluster.view --------------------------------

READS = [f'/api/clusters/{CID}/affinity-rules', '/api/power/rates', f'/api/power/rates/{CID}',
         '/api/cost/rates', f'/api/cost/rates/{CID}']


def _rates(seed):
    seed.db.conn.execute("INSERT INTO power_rates (cluster_id, kwh_price, notes) VALUES (?, 0.21, 'resale 0.34')",
                         (CID,))
    seed.db.conn.execute("INSERT INTO cost_rates (cluster_id, cpu_per_core_h, notes) VALUES (?, 0.5, 'contract')",
                         (CID,))
    seed.db.conn.commit()


@pytest.mark.parametrize('path', READS)
def test_the_rules_and_the_rates_ask_cluster_view(api, seed, mgr, path):
    """The affinity rules (the handler in alerts.py answers the path, not the gated one in
    history.py) and the power and cost rates: /api/affinity-rules, /power/summary and
    /costs/summary ask cluster.view, these four reads asked nothing."""
    _rates(seed)
    auditor = api.as_user(seed.user('auditor', role='viewer', tenant_id='acme', denied=['cluster.view']))
    r = auditor.get(path)
    assert r.status_code == 403 and r.get_json().get('required') == 'cluster.view', r.data
    ops = api.as_user(seed.user('ops', role='viewer', tenant_id='acme'))
    assert ops.get(path).status_code == 200


def _tasks():
    return [{'upid': 'UPID:n1:0001:0002:00000003:aptupdate::root@pam:', 'node': 'n1', 'type': 'aptupdate',
             'status': 'OK', 'id': ''},
            {'upid': 'UPID:n1:0001:0002:00000004:qmstart:100:root@pam:', 'node': 'n1', 'type': 'qmstart',
             'status': 'OK', 'id': '100'}]


def test_the_task_frame_of_the_stream_is_empty_without_cluster_view(api, seed, mgr):
    """GET /clusters/<id>/tasks asks cluster.view before it hands out the log; its live twin,
    the 'tasks' frame, gave an account without it every task of the cluster as it came."""
    from pegaprox.utils import realtime as rt
    seed.user('auditor', role='viewer', tenant_id='acme', denied=['cluster.view'])
    seed.user('ops', role='viewer', tenant_id='acme')
    assert json.loads(rt._filtered_tasks_frame(_tasks(), CID, 'auditor', 'ts'))['data'] == []
    assert json.loads(rt._filtered_tasks_frame(_tasks(), CID, 'ops', 'ts'))['data'] == _tasks()


# --- an API token ---------------------------------------------------------------------------

def test_a_token_of_a_role_without_cluster_view_reads_no_node_either(api, seed, mgr):
    """An administrator's token held to the tenant's VM Operator role: the role decides, not
    the administrator behind it."""
    from pegaprox.utils.auth import create_api_token
    root = api.as_user(seed.user('root', role='admin'))
    made = root.post('/api/roles/templates/vm_operator/apply', json={'tenant_id': 'acme'})
    assert made.status_code < 300, made.data
    role = made.get_json()['role_id']
    token = create_api_token('root', 'vm-script', role=role)
    assert token.get('token'), token
    bearer = api.anon()
    headers = {'Authorization': f"Bearer {token['token']}"}
    r = bearer.get('/api/global/summary', headers=headers)
    assert r.status_code == 200 and r.get_json()['nodes']['total'] == 0, r.data
    r = bearer.get('/api/global/search?q=type:node', headers=headers)
    assert r.status_code == 200 and r.get_json()['results'] == [], r.data
    for path in READS:
        assert bearer.get(path, headers=headers).status_code == 403, path
    from pegaprox.utils import realtime as rt
    assert json.loads(rt._filtered_tasks_frame(_tasks(), CID, 'root', 'ts', role))['data'] == []
