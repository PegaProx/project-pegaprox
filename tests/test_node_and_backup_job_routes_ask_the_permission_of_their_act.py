"""Six write routes ask the permission permissions.py defines for what they do.

Their decorators named a related permission: deleting a backup job asked backup.delete (the
archives, which the plain user role holds) while creating and changing one ask
backup.schedule; the node certificate routes asked node.network, the node options
node.maintenance, and a node shutdown only node.reboot. An account the roles keep out got in,
and the holder of the defined permission was turned away. Each route now asks the one of its
act: backup.schedule, node.certificate, node.config, and node.power for a shutdown.
"""
import types

import pytest

from pegaprox.models.permissions import PERMISSIONS, ROLE_PERMISSIONS
from pegaprox.utils.rbac import ROLE_TEMPLATES

CID = 'cluster_1'
BASE = f'/api/clusters/{CID}'
CERT = 'PEM-CERT'
KEY = 'PEM-KEY'

# (method, path, body, what it asked, what it asks)
ROUTES = [
    ('delete', '/datacenter/backup/job-all', None, 'backup.delete', 'backup.schedule'),
    ('post', '/nodes/n1/certificates/renew', {}, 'node.network', 'node.certificate'),
    ('post', '/nodes/n1/certificates/custom', {'certificates': CERT, 'key': KEY}, 'node.network',
     'node.certificate'),
    ('delete', '/nodes/n1/certificates/custom', None, 'node.network', 'node.certificate'),
    ('put', '/nodes/n1/options', {'description': 'x'}, 'node.maintenance', 'node.config'),
]
ENDPOINTS = {
    ('DELETE', '/api/clusters/<cluster_id>/datacenter/backup/<job_id>'): ['backup.schedule'],
    ('POST', '/api/clusters/<cluster_id>/nodes/<node>/certificates/renew'): ['node.certificate'],
    ('POST', '/api/clusters/<cluster_id>/nodes/<node>/certificates/custom'): ['node.certificate'],
    ('DELETE', '/api/clusters/<cluster_id>/nodes/<node>/certificates/custom'): ['node.certificate'],
    ('PUT', '/api/clusters/<cluster_id>/nodes/<node>/options'): ['node.config'],
    ('POST', '/api/clusters/<cluster_id>/nodes/<node_name>/action/<action>'): ['node.reboot'],
}


@pytest.fixture
def mgr(api):
    m = api.make_fake_manager(CID)
    m.is_connected = True
    m.config.name = CID
    m.host, m.api_port = '192.0.2.10', 8006
    sess = m._create_session.return_value
    sess.get.return_value = types.SimpleNamespace(status_code=200, text='',
                                                  json=lambda: {'data': {'id': 'job-all', 'all': 1}})
    sess.delete.return_value = types.SimpleNamespace(status_code=200, text='', json=lambda: {'data': None})
    for meth in ('renew_node_certificate', 'upload_node_certificate', 'delete_node_certificate',
                 'update_node_options'):
        getattr(m, meth).return_value = {'success': True, 'message': 'done'}
    m.nodes_in_maintenance = {}
    return api.set_manager(CID, m)


def _operator(seed, name, perms, denied=None):
    # an unconfined account of the tenant that owns the cluster
    seed.tenant('acme', clusters=[CID])
    return seed.user(name, role='viewer', tenant_id='acme', permissions=['cluster.view', 'node.view'] + perms,
                     denied=denied)


def _call(client, method, path, body):
    kw = {'json': body} if body is not None else {}
    return getattr(client, method)(BASE + path, **kw)


@pytest.mark.parametrize('method,path,body,old,new', ROUTES)
def test_the_related_permission_alone_is_refused(api, seed, mgr, method, path, body, old, new):
    c = api.as_user(_operator(seed, 'olga', [old]))
    r = _call(c, method, path, body)
    assert r.status_code == 403, r.get_data(as_text=True)
    assert r.get_json().get('required') == new
    mgr._create_session.return_value.delete.assert_not_called()
    for meth in ('renew_node_certificate', 'upload_node_certificate', 'delete_node_certificate',
                 'update_node_options'):
        getattr(mgr, meth).assert_not_called()


@pytest.mark.parametrize('method,path,body,old,new', ROUTES)
def test_the_defined_permission_gets_through(api, seed, mgr, method, path, body, old, new):
    c = api.as_user(_operator(seed, 'nina', [new]))
    r = _call(c, method, path, body)
    assert r.status_code == 200, r.get_data(as_text=True)


def test_the_plain_user_role_no_longer_deletes_the_job_it_may_not_switch_off(api, seed, mgr):
    seed.tenant('acme', clusters=[CID])
    bob = api.as_user(seed.user('bob', role='user', tenant_id='acme'))
    r = bob.put(f'{BASE}/datacenter/backup/job-all', json={'enabled': 0})
    assert r.status_code == 403 and r.get_json().get('required') == 'backup.schedule'
    r = bob.delete(f'{BASE}/datacenter/backup/job-all')
    assert r.status_code == 403 and r.get_json().get('required') == 'backup.schedule'
    mgr._create_session.return_value.delete.assert_not_called()


def test_a_shutdown_asks_node_power_and_a_reboot_does_not(api, seed, mgr):
    rebooter = api.as_user(_operator(seed, 'rita', ['node.maintenance', 'node.reboot'], denied=['node.power']))
    r = rebooter.post(f'{BASE}/nodes/n1/action/shutdown')
    assert r.status_code == 403, r.get_data(as_text=True)
    assert r.get_json().get('required') == 'node.power'
    # a reboot goes on to its own checks: the node is not in maintenance here
    r = rebooter.post(f'{BASE}/nodes/n1/action/reboot')
    assert r.status_code == 400 and 'maintenance' in r.get_json()['error'], r.get_data(as_text=True)
    powered = api.as_user(_operator(seed, 'paul', ['node.maintenance', 'node.reboot', 'node.power']))
    r = powered.post(f'{BASE}/nodes/n1/action/shutdown')
    assert r.status_code == 400 and 'maintenance' in r.get_json()['error'], r.get_data(as_text=True)


def test_the_decorators_name_permissions_that_exist(api):
    seen = {}
    for rule in api.app.url_map.iter_rules():
        for m in rule.methods - {'HEAD', 'OPTIONS'}:
            if (m, rule.rule) in ENDPOINTS:
                seen[(m, rule.rule)] = api.app.view_functions[rule.endpoint]._pp_auth['perms']
    assert seen == ENDPOINTS
    assert all(p in PERMISSIONS for perms in ENDPOINTS.values() for p in perms)


def test_the_tenant_admin_template_keeps_certificates_and_shutdown():
    perms = ROLE_TEMPLATES['tenant_admin']['permissions']
    assert 'node.certificate' in perms and 'node.power' in perms
    # the roles that lose what their decorator let them have
    assert 'backup.schedule' not in ROLE_PERMISSIONS['user']
    assert 'node.config' not in ROLE_TEMPLATES['tenant_operator']['permissions']
    assert 'node.certificate' not in ROLE_TEMPLATES['network_admin']['permissions']
