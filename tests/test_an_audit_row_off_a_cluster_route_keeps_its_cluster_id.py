"""An audit row written outside a cluster route is filed under the cluster it is about.

Since #1121 a tenant's auditor gets a row by the cluster id stored with it. A call with no
cluster_id leaves log_audit to work the id out of the display name, or of the route's
cluster. A job thread, a plugin route, a route with no cluster in its path has no route
cluster, and a display name is no key: any cluster.config holder can give their cluster
the name of another tenant's. Then the row was stored with an empty id and no confined
auditor ever read it; a row that named no cluster never had one.

The writers that know the cluster pass its id now: the snapshot delete of the overview,
the HA resources of the proxmox-ha plugin, the create and teardown of the client portal,
the cross-cluster vNets (a row per member, under its id), the cross-cluster balancer and
the ESXi migration. Two clusters named "prod" stand in for the rename.
MK Jan 2027
"""
import ast
import json
import types

import pytest

from pegaprox.utils.audit import log_audit

A, B = 'cluster_a', 'cluster_b'


def _rows(seed, action):
    return [tuple(r) for r in seed.db.conn.execute(
        'SELECT cluster, cluster_id FROM audit_log WHERE action = ? ORDER BY id', (action,)).fetchall()]


def _reads(api, seed, tenant, action):
    aud = seed.user(f'aud_{tenant}', role='viewer', tenant_id=tenant, permissions=['admin.audit'])
    r = api.as_user(aud).get('/api/audit')
    assert r.status_code == 200, r.get_data(as_text=True)
    return [e['details'] for e in r.get_json() if e['action'] == action]


@pytest.fixture
def prod(api, seed):
    """Tenant ta owns cluster_a, tenant tb cluster_b, and both clusters are called "prod"."""
    seed.tenant('ta', clusters=[A])
    seed.tenant('tb', clusters=[B])
    out = {}
    for cid in (A, B):
        m = api.make_fake_manager(cluster_id=cid)
        m.is_connected = True
        m.host, m.api_port = f'{cid}.example', 8006
        m.config.name = 'prod'
        out[cid] = api.set_manager(cid, m)
    return out


def test_the_name_alone_is_no_key(prod, seed):
    # what every writer below did before: the row is nobody's
    log_audit('root', 'vm.start', 'Started VM 100', cluster='prod')
    assert _rows(seed, 'vm.start') == [('prod', '')]


# --- the snapshot delete of the overview ------------------------------------------------------

def test_a_snapshot_deleted_from_the_overview_is_filed_under_its_cluster(api, seed):
    from pegaprox.core.manager import PegaProxManager
    from test_names_outside_the_cluster_routes import _pve
    seed.tenant('ta', clusters=[A])
    seed.tenant('tb', clusters=[B])
    m = _pve(api, A)
    m.delete_snapshot = types.MethodType(PegaProxManager.delete_snapshot, m)
    m.config.name = 'prod'
    other = api.set_manager(B, api.make_fake_manager(cluster_id=B))
    other.config.name = 'prod'
    admin = api.as_user(seed.user('root', role='admin'))
    item = {'cluster_id': A, 'node': 'n1', 'vmid': 100, 'vm_type': 'qemu', 'snapshot_name': 's1'}
    r = admin.post('/api/snapshots/delete', json={'snapshots': [item]})
    assert r.get_json()['deleted'] == 1, r.get_data(as_text=True)
    assert _rows(seed, 'snapshot.deleted') == [('prod', A)]
    assert len(_reads(api, seed, 'ta', 'snapshot.deleted')) == 1
    assert _reads(api, seed, 'tb', 'snapshot.deleted') == []


# --- the proxmox-ha plugin --------------------------------------------------------------------

@pytest.fixture
def ha_plugin(api, monkeypatch):
    import pegaprox.api.plugins as plugins
    monkeypatch.setattr(plugins, '_loaded_plugins', dict(plugins._loaded_plugins))
    monkeypatch.setattr(plugins, '_plugin_routes', dict(plugins._plugin_routes))
    ok, err = plugins.load_plugin(api.app, 'proxmox-ha')
    assert ok, err
    return '/api/plugins/proxmox-ha/api/ha'


def test_an_ha_resource_of_the_plugin_is_filed_under_its_cluster(api, seed, prod, ha_plugin):
    prod[A]._api_post.return_value.status_code = 200
    prod[A]._api_put.return_value.status_code = 200
    prod[A]._api_delete.return_value.status_code = 200
    admin = api.as_user(seed.user('root', role='admin'))
    r = admin.post(ha_plugin, json={'cluster_id': A, 'sid': 'vm:100'})
    assert r.status_code == 200, r.get_data(as_text=True)
    r = admin.put(ha_plugin, json={'cluster_id': A, 'sid': 'vm:100', 'state': 'stopped'})
    assert r.status_code == 200, r.get_data(as_text=True)
    r = admin.delete(ha_plugin + f'?cluster_id={A}&sid=vm:100')
    assert r.status_code == 200, r.get_data(as_text=True)
    for action in ('ha.resource_added', 'ha.resource_updated', 'ha.resource_removed'):
        # the cluster's name, no longer its id in the name slot
        assert _rows(seed, action) == [('prod', A)], action
        assert len(_reads(api, seed, 'ta', action)) == 1
        assert _reads(api, seed, 'tb', action) == []


# --- the client portal ------------------------------------------------------------------------

@pytest.fixture
def portal(api, seed, prod, monkeypatch):
    import pegaprox.api.plugins as plugins
    from pegaprox.utils.auth import hash_password
    monkeypatch.setattr(plugins, '_loaded_plugins', dict(plugins._loaded_plugins))
    monkeypatch.setattr(plugins, '_plugin_routes', dict(plugins._plugin_routes))
    ok, err = plugins.load_plugin(api.app, 'client_portal')
    assert ok, err
    mod = plugins._loaded_plugins['client_portal']
    monkeypatch.setattr(mod, '_load_config', lambda: {'allowed_actions': ['vm.view', 'vm.start', 'vm.stop'],
                                                      'allow_destroy': True})
    m = prod[A]
    m.get_vm_resources.return_value = [{'vmid': 100, 'name': 'cust-web', 'type': 'qemu',
                                        'status': 'stopped', 'node': 'n1'}]
    m.delete_vm.return_value = {'success': True}
    seed.vm_acl(A, 100, ['cust'])
    salt, pw_hash = hash_password('C0rrect!horse9')
    seed.db.save_user('cust', {'password_salt': salt, 'password_hash': pw_hash, 'role': 'user',
                               'enabled': True, 'auth_source': 'local', 'language': 'en',
                               'layout_chosen': True, 'tenant_id': 'ta'})
    return api.as_user(dict(seed.db.get_user('cust'), username='cust')), m


def test_a_guest_the_portal_tears_down_is_filed_under_its_cluster(api, seed, portal):
    cust, m = portal
    r = cust.post('/api/plugins/client_portal/api/vm/destroy',
                  json={'cluster_id': A, 'vmid': 100, 'confirm_name': 'cust-web'})
    assert r.status_code == 200 and r.get_json().get('success') is True, r.get_data(as_text=True)
    assert _rows(seed, 'portal.guest_destroyed') == [('prod', A)]
    got = _reads(api, seed, 'ta', 'portal.guest_destroyed')
    assert len(got) == 1 and 'VM 100 (qemu "cust-web")' in got[0], got
    assert _reads(api, seed, 'tb', 'portal.guest_destroyed') == []
    # the audit of the guest finds it
    admin = api.as_user(seed.user('root', role='admin'))
    r = admin.get(f'/api/clusters/{A}/audit?vmid=100')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert [e['action'] for e in r.get_json()] == ['portal.guest_destroyed']


# --- the cross-cluster vNets ------------------------------------------------------------------

def _vnet(seed, members):
    seed.db.execute("INSERT INTO multi_cluster_vnets (id, name, zone, member_clusters, desired_state) "
                    "VALUES ('v1', 'payroll-net', 'evpn1', ?, ?)",
                    (json.dumps(members), json.dumps({'vnet': 'payroll-net'})))


def test_a_vnet_row_is_written_once_per_member_under_its_id(api, seed, prod):
    _vnet(seed, [A, B])
    admin = api.as_user(seed.user('root', role='admin'))
    r = admin.delete('/api/multi-sdn/vnets/v1')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _rows(seed, 'multi_sdn.vnet_deleted') == [('prod', A), ('prod', B)]
    for tenant in ('ta', 'tb'):
        got = _reads(api, seed, tenant, 'multi_sdn.vnet_deleted')
        # one row each, and it names no other member
        assert len(got) == 1 and got[0].startswith("Deleted cross-cluster vnet record 'payroll-net' (record only)"), got
        assert A not in got[0] and B not in got[0], got


def test_a_member_removed_from_a_vnet_is_filed_under_that_member(api, seed, prod, monkeypatch):
    import pegaprox.api.multi_sdn as msdn
    _vnet(seed, [A, B])
    monkeypatch.setattr(msdn, '_persist_members', lambda *a, **k: None)
    admin = api.as_user(seed.user('root', role='admin'))
    r = admin.delete(f'/api/multi-sdn/vnets/v1/members/{B}')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _rows(seed, 'multi_sdn.member_removed') == [('prod', B)]


# --- the cross-cluster balancer ---------------------------------------------------------------

def test_a_balancer_row_goes_to_both_clusters_it_is_about(seed, prod):
    from pegaprox.background import cross_cluster_lb as xclb
    xclb._audit_both('xclb.migrate', 'Cross-cluster LB: Migrated qemu/100 (web) from a to b',
                     (A, prod[A]), (B, prod[B]))
    assert _rows(seed, 'xclb.migrate') == [('prod', A), ('prod', B)]


# --- what holds for the writers as written ----------------------------------------------------

def _calls(path):
    tree = ast.parse(open(path, encoding='utf-8').read())
    out = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for node in ast.walk(fn):
            if isinstance(node, ast.Call) and getattr(node.func, 'id', getattr(node.func, 'attr', '')) == 'log_audit':
                out.append((fn.name, node.lineno, {k.arg for k in node.keywords}))
    return out


@pytest.mark.parametrize('path', ['plugins/proxmox-ha/__init__.py', 'pegaprox/api/multi_sdn.py',
                                  'pegaprox/background/cross_cluster_lb.py'])
def test_every_row_of_a_writer_with_no_cluster_route_carries_the_id(path):
    calls = _calls(path)
    assert calls
    missing = [(fn, line) for fn, line, kws in calls if 'cluster_id' not in kws]
    assert missing == [], f'{path}: log_audit without cluster_id at {missing}'


def test_every_portal_row_about_a_cluster_carries_its_id():
    calls = _calls('plugins/client_portal/__init__.py')
    named = [(fn, line) for fn, line, kws in calls if 'cluster' in kws and 'cluster_id' not in kws]
    assert named == [], named
    for fn in ('_create_ct', '_destroy_guest'):
        assert all('cluster_id' in kws for f, _, kws in calls if f == fn), fn


@pytest.mark.parametrize('path,fn', [('pegaprox/api/vms.py', 'cross_cluster_migrate_api'),
                                     ('pegaprox/api/vmware.py', 'start_vmware_migration'),
                                     ('pegaprox/api/vmware.py', '_bulk_start_item'),
                                     ('pegaprox/api/oci_catalog.py', '_run'),
                                     ('pegaprox/core/batch_restore.py', '_finish'),
                                     ('pegaprox/core/bulk_migrate.py', '_finish')])
def test_the_jobs_and_the_routes_without_a_cluster_pass_the_id(path, fn):
    calls = [kws for f, _, kws in _calls(path) if f == fn]
    assert calls, f'{fn} writes no audit row any more'
    assert all('cluster_id' in kws for kws in calls), fn
