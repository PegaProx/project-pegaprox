"""Client Portal: a route that changes something answers POST and nothing else.

The plugin dispatcher (api/plugins.py) hands GET, POST, PUT and DELETE alike to a plugin's
handler, and the app's CSRF check looks at the writing methods only. A create, a power
action, a teardown, a snapshot rollback or delete, a password change and an ISO mount of
the portal answer 405 to any other method before their body runs; the reads stay as they
were, and POST still does what it did, on the API port the cluster answers on.

MK Dec 2026
"""
import json

import pytest

HOME = 'c-home'
PASSWORD = 'C0rrect!horse9'
PORTAL_CFG = {'allowed_actions': ['vm.view', 'vm.start', 'vm.stop', 'vm.console'],
              'show_resource_usage': True, 'show_ip_addresses': False}
WRITES = ('ct/create', 'vm/create', 'vm/destroy', 'vm/power', 'vm/snapshot-rollback',
          'vm/snapshot-delete', 'account/change-password', 'vm/iso-mount', 'vm/iso-unmount')
BASE = '/api/plugins/client_portal/api/'


@pytest.fixture
def portal(api, seed, monkeypatch):
    """The plugin loaded into the app for this test only, cust owning guest 100 on HOME."""
    import pegaprox.api.plugins as plugins
    from pegaprox.utils.auth import hash_password
    monkeypatch.setattr(plugins, '_loaded_plugins', dict(plugins._loaded_plugins))
    monkeypatch.setattr(plugins, '_plugin_routes', dict(plugins._plugin_routes))
    ok, err = plugins.load_plugin(api.app, 'client_portal')
    assert ok, err
    mod = plugins._loaded_plugins['client_portal']
    monkeypatch.setattr(mod, '_load_config', lambda: json.loads(json.dumps(PORTAL_CFG)))

    m = api.make_fake_manager(HOME)
    m.is_connected = True
    m.host = f'{HOME}.example'
    m.config.name = HOME
    m.get_vm_resources.return_value = [{'vmid': 100, 'name': 'cust-web', 'type': 'qemu',
                                        'status': 'stopped', 'node': 'n1'}]
    m._api_post.return_value.status_code = 200
    api.set_manager(HOME, m)
    seed.vm_acl(HOME, 100, ['cust'])

    salt, pw_hash = hash_password(PASSWORD)
    seed.db.save_user('cust', {'password_salt': salt, 'password_hash': pw_hash, 'role': 'user',
                               'enabled': True, 'auth_source': 'local', 'language': 'en',
                               'layout_chosen': True, 'tenant_id': 'default'})
    user = dict(seed.db.get_user('cust'), username='cust')
    return api.as_user(user), m


@pytest.mark.parametrize('method', ['get', 'put', 'delete'])
@pytest.mark.parametrize('route', WRITES)
def test_a_portal_route_that_changes_something_refuses_every_method_but_post(portal, route, method):
    cust, m = portal
    query = f'?cluster_id={HOME}&vmid=100&action=start&snapname=s1&confirm_name=cust-web'
    kw = {} if method == 'get' else {'json': {'cluster_id': HOME, 'vmid': 100, 'action': 'start'}}
    r = getattr(cust, method)(BASE + route + query, **kw)
    assert r.status_code == 405, (route, method, r.status_code, r.get_data(as_text=True)[:200])
    assert r.get_json().get('code') == 'METHOD_NOT_ALLOWED'
    assert r.headers.get('Allow') == 'POST'
    m._api_post.assert_not_called()
    m.delete_vm.assert_not_called()


def test_post_still_reaches_the_route_and_the_reads_answer_get(portal):
    cust, m = portal
    on = cust.post(BASE + 'vm/power', json={'cluster_id': HOME, 'vmid': 100, 'action': 'start'})
    assert on.status_code == 200 and on.get_json().get('success') is True, on.get_json()
    assert m._api_post.call_args.args[0].endswith('/qemu/100/status/start')
    vms = cust.get(BASE + 'my-vms')
    assert vms.status_code == 200 and [v['vmid'] for v in vms.get_json()['vms']] == [100]
    # the snapshot list is a read, and its create stays a POST of the same route
    assert cust.get(BASE + f'vm/snapshots?cluster_id={HOME}&vmid=100').status_code == 200


def test_a_power_action_goes_to_the_port_the_cluster_answers_on(portal):
    """A cluster whose API is not on 8006: the portal's own requests go where the manager
    reaches the cluster, not to a port written into the plugin."""
    cust, m = portal
    m.api_port = 8443
    assert cust.post(BASE + 'vm/power', json={'cluster_id': HOME, 'vmid': 100,
                                              'action': 'start'}).get_json().get('success') is True
    assert m._api_post.call_args.args[0] == f'https://{HOME}.example:8443/api2/json/nodes/n1/qemu/100/status/start'
