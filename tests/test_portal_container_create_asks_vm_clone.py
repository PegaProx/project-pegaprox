"""The Client Portal's container create asks for vm.clone, as its VM create does.

POST /api/plugins/client_portal/api/ct/create made a container, with a root password of the
caller's choice, for anyone the plugin proxy let in once the hoster switched allow_ct_create
on: a viewer (plugins.view is in the viewer role), and an administrator's API token scoped to
viewer, while the dashboard's container create (vm.create) and the portal's VM create
(vm.clone) refused both. It asks vm.clone now, on the caller as the token's role caps it, and
the + Container button (ct/create-options) is offered only to whom the create lets through.

vm.clone and not vm.create: a portal customer has the user role (docs/client-portal.md), which
holds vm.clone and not vm.create, and that customer still creates containers. MK Dec 2026
"""
import json

import pytest

from pegaprox.core import target_vmid


PORTAL = '/api/plugins/client_portal/api'
CT_FORM = {'template': 'local:vztmpl/debian-13.tar.zst', 'cores': 1, 'memory': 512,
           'disk_gb': 8, 'hostname': 'web01', 'password': 'hunter2hunter2'}
VM_FORM = {'template': 9000, 'hostname': 'web01', 'cores': 1, 'memory': 1024, 'disk_gb': 8,
           'username': 'cust', 'password': 'hunter2hunter2'}
PORTAL_CFG = {
    'allowed_actions': ['vm.view', 'vm.start', 'vm.stop', 'vm.console'],
    'allow_ct_create': True,
    'ct_create': {'cluster_id': 'cluster_a', 'node': 'pve1', 'storage': 'local-lvm',
                  'bridge': 'vmbr0', 'templates': ['local:vztmpl/debian-13.tar.zst'],
                  'max_cores': 2, 'max_memory_mb': 2048, 'max_disk_gb': 16},
    'allow_vm_create': True,
    'vm_create': {'cluster_id': 'cluster_a', 'node': 'pve1', 'storage': 'local-lvm',
                  'templates': [9000], 'full_clone': True,
                  'max_cores': 2, 'max_memory_mb': 2048, 'max_disk_gb': 32},
}


def _answer(status=200, data=None):
    class A:
        status_code = status
        text = ''

        def json(self):
            return {'data': data}
    return A()


def _nextid(url, **kw):
    if '/cluster/nextid' not in url:
        return _answer(404)
    if '?vmid=' in url:
        return _answer(data=url.rsplit('=', 1)[1])
    return _answer(data='200')


@pytest.fixture
def cluster(api, seed, monkeypatch):
    seed.db.execute('''INSERT INTO clusters (id, name, host, user, pass_encrypted)
                       VALUES ('cluster_a', 'cluster_a', '10.0.0.1', 'root@pam', 'x')''')
    seed.tenant('t_cust', ['cluster_a'])
    m = api.make_fake_manager('cluster_a')
    m.is_connected = True
    m.host, m.api_port = '10.0.0.1', 8006
    m.get_vm_resources.return_value = []
    m._api_get.side_effect = _nextid
    m.create_container.return_value = {'success': True, 'vmid': 200, 'task': 'UPID:pve1:create'}
    m.clone_vm.return_value = {'success': True, 'data': 'UPID:pve1:clone'}
    api.set_manager('cluster_a', m)
    # the plugin, loaded into the app for this test only
    import pegaprox.api.plugins as plugins
    monkeypatch.setattr(plugins, '_loaded_plugins', dict(plugins._loaded_plugins))
    monkeypatch.setattr(plugins, '_plugin_routes', dict(plugins._plugin_routes))
    ok, err = plugins.load_plugin(api.app, 'client_portal')
    assert ok, err
    mod = plugins._loaded_plugins['client_portal']
    monkeypatch.setattr(mod, '_load_config', lambda: json.loads(json.dumps(PORTAL_CFG)))
    target_vmid.reset_for_tests()
    yield m
    target_vmid.reset_for_tests()


class _TokenClient:
    """A client that signs in with an API token, with the headers a write needs."""

    def __init__(self, api, token):
        self._c = api.app.test_client()
        self._h = {'Authorization': f'Bearer {token}'}

    def get(self, path, **kw):
        return self._c.get(path, base_url='http://localhost', headers=self._h, **kw)

    def post(self, path, **kw):
        return self._c.post(path, base_url='http://localhost', headers=dict(
            self._h, **{'X-Requested-With': 'XMLHttpRequest', 'Origin': 'http://localhost'}), **kw)


def _caller(api, seed, who):
    if who == 'viewer':
        return api.as_user(seed.user('view', role='viewer', tenant_id='t_cust'))
    seed.user('adm', role='admin')
    from pegaprox.utils.auth import create_api_token
    out = create_api_token('adm', 'ci', role='viewer')
    assert out.get('token', '').startswith('pgx_'), out
    return _TokenClient(api, out['token'])


@pytest.mark.parametrize('who', ['viewer', 'admin_token_as_viewer'])
def test_a_viewer_may_not_create_a_container_through_the_portal(api, seed, cluster, who):
    caller = _caller(api, seed, who)
    # the dashboard's container create and the portal's VM create refuse the same caller
    r = caller.post('/api/clusters/cluster_a/nodes/pve1/lxc', json=dict(CT_FORM, vmid=200))
    assert r.status_code == 403, (r.status_code, r.get_data(as_text=True)[:200])
    r = caller.post(f'{PORTAL}/vm/create', json=VM_FORM)
    assert (r.status_code, (r.get_json() or {}).get('error')) == (403, 'Permission denied'), \
        (r.status_code, r.get_data(as_text=True)[:200])

    r = caller.post(f'{PORTAL}/ct/create', json=CT_FORM)

    made = cluster.create_container.call_args
    assert (r.status_code, (r.get_json() or {}).get('error')) == (403, 'Permission denied') \
        and made is None, (
            f'a {who} created a container through the portal: HTTP {r.status_code} '
            f'{r.get_data(as_text=True)[:200]}; create_container called with '
            f'{made.args[1] if made else None}')


@pytest.mark.parametrize('who', ['viewer', 'admin_token_as_viewer'])
def test_a_viewer_is_not_offered_the_container_button(api, seed, cluster, who):
    out = _caller(api, seed, who).get(f'{PORTAL}/ct/create-options').get_json()
    assert out['enabled'] is False and out['target_cluster'] == '', out


@pytest.mark.parametrize('portal_only', [False, True])
def test_a_portal_customer_still_creates_a_container(api, seed, cluster, portal_only):
    cust = seed.user('cust', role='user', tenant_id='t_cust', portal_only=portal_only)
    client = api.as_user(cust)

    out = client.get(f'{PORTAL}/ct/create-options').get_json()
    assert out['enabled'] is True and out['target_cluster'] == 'cluster_a', out

    r = client.post(f'{PORTAL}/ct/create', json=CT_FORM)
    assert r.status_code == 200 and r.get_json().get('success') is True, r.get_data(as_text=True)
    assert cluster.create_container.called
