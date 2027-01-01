"""A plugin route answers only the HTTP methods it names, and a writing one no GET.

Every plugin call goes through one proxy route that takes GET, POST, PUT and DELETE and
handed each of them to the same handler. The CSRF check in app.py looks at the writing
methods only, so a handler that changes something without reading a body ran for a plain
GET: generate-key of the status page threw away the key of the published page, test of
notifications sent its message. `![](/api/plugins/status_page/api/generate-key)` in the
description of a VM an admin opened was enough, or an <img> on a page of another origin
of the same site.

register_plugin_route takes the methods of a route now, as Flask's route() does, and any
other method is answered 405 before the handler runs. The bundled plugins name them for
every route that writes. A route registered without methods answers all of them as
before, so a plugin from elsewhere keeps loading and working.
"""
import ast
import importlib.util
import json
import pathlib
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASE = 'http://localhost'

# the routes of the bundled plugins a GET reaches: the reads, and the two handlers that
# branch on the method themselves (vm/snapshots, ha). A new route either names methods
# without GET, or goes in here once a GET of it is known to change nothing
ANSWER_A_GET = {
    'client_portal': {'config', 'my-vms', 'vm/details', 'vm/rrd', 'ct/create-options', 'vm/create-options',
                      'vm/destroy-options', 'vm/console', 'vm/snapshots', 'vm/isos', 'snapshot-policies'},
    'hello_world': {'status', 'info'},
    'notifications': {'config', 'status'},
    'proxmox-ha': {'ha'},
    'status_page': {'config', 'incidents', 'public', 'uptime-history', 'badge'},
}


@pytest.fixture
def registry(monkeypatch):
    """The plugins module with copies of its registries, put back when the test ends."""
    import pegaprox.api.plugins as plugins
    monkeypatch.setattr(plugins, '_loaded_plugins', dict(plugins._loaded_plugins))
    monkeypatch.setattr(plugins, '_plugin_routes', dict(plugins._plugin_routes))
    return plugins


@pytest.fixture
def probe(registry):
    """A loaded plugin whose routes record the method of every call they get."""
    hits = []

    def handler():
        from flask import request
        hits.append(request.method)
        return {'success': True}
    registry._loaded_plugins['probe'] = types.SimpleNamespace()
    registry.register_plugin_route('probe', 'write', handler, methods=['POST'])
    registry.register_plugin_route('probe', 'writes', handler, methods=registry.WRITE_METHODS)
    registry.register_plugin_route('probe', 'read', handler, methods=['GET'])
    registry.register_plugin_route('probe', 'both', handler, methods=('get', 'post'))
    registry.register_plugin_route('probe', 'one', handler, methods='POST')
    registry.register_plugin_route('probe', 'any', handler)
    return hits


def _browser(api, client):
    """A browser with the client's session cookie and none of the headers our UI adds."""
    browser = api.app.test_client()
    browser.set_cookie('session_id', client.session_id, domain='localhost')
    return browser


def _as_an_image(api, client, path, referer=BASE + '/'):
    """What a browser sends for <img src=path>: the cookie and a Referer, no Origin and no
    X-Requested-With."""
    return _browser(api, client).get(path, base_url=BASE, headers={'Referer': referer})


def _head(api, client, path):
    return api.app.test_client().head(path, base_url=BASE, headers={'X-Session-ID': client.session_id})


def test_a_route_that_names_post_is_not_run_for_a_get(api, seed, probe):
    admin = api.as_user(seed.user('root', role='admin'))
    path = '/api/plugins/probe/api/write'
    for r in (_as_an_image(api, admin, path), _as_an_image(api, admin, path, 'https://localhost:8443/'),
              admin.get(path), admin.put(path, json={}), admin.delete(path), _head(api, admin, path)):
        assert r.status_code == 405, (r.request.method, r.status_code, r.data)
        assert r.headers['Allow'] == 'POST'
    assert probe == []
    assert admin.post(path).status_code == 200
    assert probe == ['POST']


def test_the_writing_methods_are_every_method_but_a_get(api, seed, probe):
    admin = api.as_user(seed.user('root', role='admin'))
    path = '/api/plugins/probe/api/writes'
    assert admin.get(path).status_code == 405 and _head(api, admin, path).status_code == 405
    r = _as_an_image(api, admin, path)
    assert (r.status_code, r.headers['Allow']) == (405, 'DELETE, POST, PUT')
    for method in ('post', 'put', 'delete'):
        assert getattr(admin, method)(path, json={}).status_code == 200, method
    assert probe == ['POST', 'PUT', 'DELETE']


def test_the_refusal_says_what_the_route_takes(api, seed, probe):
    admin = api.as_user(seed.user('root', role='admin'))
    r = admin.get('/api/plugins/probe/api/write')
    assert r.get_json() == {'error': 'Method not allowed', 'code': 'METHOD_NOT_ALLOWED'}
    r = admin.delete('/api/plugins/probe/api/both')
    assert (r.status_code, r.headers['Allow']) == (405, 'GET, HEAD, POST')


def test_a_route_that_names_get_answers_a_head_as_well_and_no_write(api, seed, probe):
    admin = api.as_user(seed.user('root', role='admin'))
    assert admin.get('/api/plugins/probe/api/read').status_code == 200
    assert _head(api, admin, '/api/plugins/probe/api/read').status_code == 200
    for method in ('post', 'put', 'delete'):
        assert getattr(admin, method)('/api/plugins/probe/api/read').status_code == 405, method
    assert probe == ['GET', 'HEAD']


def test_methods_are_taken_in_any_case_and_as_one_name(api, seed, probe):
    admin = api.as_user(seed.user('root', role='admin'))
    assert admin.get('/api/plugins/probe/api/both').status_code == 200
    assert admin.post('/api/plugins/probe/api/both').status_code == 200
    assert admin.put('/api/plugins/probe/api/both', json={}).status_code == 405
    # a bare 'POST' is the one method, not the four letters it is spelt with
    assert admin.post('/api/plugins/probe/api/one').status_code == 200
    assert admin.get('/api/plugins/probe/api/one').status_code == 405
    assert probe == ['GET', 'POST', 'POST']


def test_a_route_without_methods_gets_every_method_as_before(api, seed, probe):
    admin = api.as_user(seed.user('root', role='admin'))
    for method in ('get', 'post', 'put', 'delete'):
        assert getattr(admin, method)('/api/plugins/probe/api/any').status_code == 200, method
    assert probe == ['GET', 'POST', 'PUT', 'DELETE']


def test_a_route_registered_again_without_methods_drops_the_old_ones(api, seed, probe, registry):
    admin = api.as_user(seed.user('root', role='admin'))
    assert admin.get('/api/plugins/probe/api/write').status_code == 405
    registry.register_plugin_route('probe', 'write', lambda: {'success': True})
    assert admin.get('/api/plugins/probe/api/write').status_code == 200


def test_a_missing_route_is_still_a_404_and_no_session_a_401(api, seed, probe):
    admin = api.as_user(seed.user('root', role='admin'))
    assert admin.get('/api/plugins/probe/api/nothing').status_code == 404
    # the sign-in comes first: a caller without a session learns nothing of a route's methods
    assert api.anon().get('/api/plugins/probe/api/write').status_code == 401
    assert probe == []


def test_the_plugin_list_names_the_methods_of_the_routes_that_have_them(api, seed, probe, registry, monkeypatch):
    monkeypatch.setattr(registry, '_discover_plugins', lambda: [{'_id': 'probe', 'name': 'probe'}])
    monkeypatch.setattr(registry, '_get_plugin_states', lambda: {'probe': {'enabled': 1}})
    listed, = api.as_user(seed.user('root', role='admin')).get('/api/plugins').get_json()
    assert set(listed['routes']) == {'write', 'writes', 'read', 'both', 'one', 'any'}
    assert listed['route_methods'] == {'write': ['POST'], 'writes': ['DELETE', 'POST', 'PUT'],
                                       'read': ['GET', 'HEAD'], 'both': ['GET', 'HEAD', 'POST'],
                                       'one': ['POST']}


# -- the bundled plugins -----------------------------------------------------------------------

def _bundled(registry, monkeypatch, tmp_path, name, config):
    """A bundled plugin loaded through its own register(), its config.json in tmp_path."""
    src = ROOT / 'plugins' / name / '__init__.py'
    spec = importlib.util.spec_from_file_location(f'_pp_methods_test_{name}', src)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, 'PLUGIN_DIR', str(tmp_path))
    (tmp_path / 'config.json').write_text(json.dumps(config))
    mod.register(None)
    registry._loaded_plugins[name] = mod
    return mod


def _key(tmp_path):
    return json.loads((tmp_path / 'config.json').read_text())['auth_key']


def test_an_image_does_not_replace_the_status_page_key(api, seed, registry, monkeypatch, tmp_path):
    _bundled(registry, monkeypatch, tmp_path, 'status_page', {'auth_key': 'published-key'})
    admin = api.as_user(seed.user('root', role='admin'))
    path = '/api/plugins/status_page/api/generate-key'
    # the image in a VM description the admin opens, then the one on a page of another origin
    for referer in (BASE + '/', 'https://localhost:8443/'):
        r = _as_an_image(api, admin, path, referer)
        assert r.status_code == 405, (referer, r.status_code, r.data)
        assert _key(tmp_path) == 'published-key'
    assert _head(api, admin, path).status_code == 405
    # a form on that other page was always stopped by the CSRF check
    r = _browser(api, admin).post(path, base_url=BASE, headers={
        'Origin': 'https://localhost:8443', 'Content-Type': 'application/x-www-form-urlencoded'})
    assert r.status_code == 403, r.data
    assert _key(tmp_path) == 'published-key'
    # a POST of the admin still gives the page a new key, and the config reads as before
    r = admin.post(path)
    assert r.status_code == 200, r.data
    assert r.get_json()['auth_key'] == _key(tmp_path) != 'published-key'
    assert admin.get('/api/plugins/status_page/api/config').status_code == 200


def test_an_image_does_not_send_a_test_notification(api, seed, registry, monkeypatch, tmp_path):
    # register() appends to the list of alert handlers: the test hands it a copy
    import pegaprox.globals as ppglobals
    monkeypatch.setattr(ppglobals, '_notification_handlers', list(ppglobals._notification_handlers))
    mod = _bundled(registry, monkeypatch, tmp_path, 'notifications', {
        'ntfy_enabled': True, 'ntfy_url': 'https://ntfy.example', 'ntfy_topic': 'ops-7f3c'})
    sent = []
    monkeypatch.setattr(mod, '_ntfy_ready', lambda cfg: True)
    monkeypatch.setattr(mod, '_send_ntfy', lambda alert, cfg: sent.append(alert['alert_name']) or (True, ''))
    admin = api.as_user(seed.user('root', role='admin'))
    path = '/api/plugins/notifications/api/test'
    assert _as_an_image(api, admin, path).status_code == 405
    assert _head(api, admin, path).status_code == 405
    assert sent == []
    r = admin.post(path)
    assert r.status_code == 200, r.data
    assert sent == ['Test Notification']


def _registered(name):
    """{path: methods, or None for every method} of the register_plugin_route calls of a
    bundled plugin. The portal's _post_only wrapper is a POST of its own."""
    tree = ast.parse((ROOT / 'plugins' / name / '__init__.py').read_text(encoding='utf-8'))
    out = {}
    for call in ast.walk(tree):
        if not (isinstance(call, ast.Call) and getattr(call.func, 'id', '') == 'register_plugin_route'):
            continue
        path, handler = call.args[1], call.args[2]
        assert isinstance(path, ast.Constant), ast.dump(call)
        kw = next((k.value for k in call.keywords if k.arg == 'methods'), None)
        if kw is None:
            methods = None
        elif isinstance(kw, ast.Name) and kw.id == 'WRITE_METHODS':
            methods = {'POST', 'PUT', 'DELETE'}
        else:
            methods = {m.upper() for m in ast.literal_eval(kw)}
        if isinstance(handler, ast.Call) and getattr(handler.func, 'id', '') == '_post_only':
            methods = {'POST'}
        out[path.value] = methods
    return out


def test_the_scan_finds_every_bundled_plugin():
    found = {d.parent.name for d in (ROOT / 'plugins').glob('*/__init__.py')}
    assert found == set(ANSWER_A_GET)


@pytest.mark.parametrize('name', sorted(ANSWER_A_GET))
def test_only_the_reading_routes_of_a_bundled_plugin_answer_a_get(name):
    routes = _registered(name)
    assert routes, name
    answer = {path for path, methods in routes.items() if methods is None or 'GET' in methods}
    assert answer == ANSWER_A_GET[name]
