"""An administrator limited to a tenant reaches none of the routes that act on the whole
installation, nor the reads of what belongs to all of it.

Each of these asked one permission, and an account that is admin only inside its own tenant
(role user with a tenant override admin) holds every permission there, as does a custom role
on an account confined to some clusters:

  * the plugins: reload, enable, disable, rescan, delete, the cluster scope and the
    config.json of a plugin. One plugin folder serves every tenant, and a plugin runs with
    the rights of the whole process;
  * the certificate of PegaProx itself through ACME: its status (the installation's
    certificate and ACME account), a request (which also stores the domain) and the end of
    a DNS-01 challenge;
  * the support bundle, which collects every cluster and every account;
  * the reads of the security page whose writes already refuse such a caller: the IP allow
    and block lists and the test against them, the field key, the compliance check, the
    CORS origins, the encryption status, and the integrity walk over every tenant's audit
    trail;
  * the Incus image remotes every Incus cluster pulls from.

They answer such a caller the 403 of the server settings now, before anything is read or
done. A global administrator, and an account that holds the permission without being
limited (the default tenant with no cluster list), still get to the route's own answer.

MK Dec 2026
"""
import json

import pytest

import pegaprox.api.plugins as plugins_api
import pegaprox.api.settings as settings_api
from tests.test_a_tenant_limited_admin_changes_no_server_settings import (  # noqa: F401
    REFUSED, tadmin)

PERMS = ['plugins.view', 'plugins.manage', 'node.certificate', 'admin.settings',
         'security.settings.manage', 'admin.audit']
CONFIG = {'title': 'Hello', 'refresh_interval': 30}


@pytest.fixture
def delegate(seed):
    """A custom grant of the same permissions on an account limited to one cluster."""
    seed.tenant('acme', ['cluster_1'])
    return seed.user('delegate', role='user', tenant_id='acme', permissions=PERMS)


@pytest.fixture
def confined(request, tadmin, delegate):
    return {'tadmin': tadmin, 'delegate': delegate}[request.param]


@pytest.fixture
def plugin_dir(tmp_path, monkeypatch):
    """One plugin on disk, and what a load, an unload or a state write would do, recorded."""
    monkeypatch.setattr(plugins_api, 'PLUGINS_DIR', str(tmp_path))
    (tmp_path / 'hello').mkdir()
    (tmp_path / 'hello' / 'manifest.json').write_text(json.dumps({'name': 'Hello', 'version': '1.0'}))
    (tmp_path / 'hello' / 'config.json').write_text(json.dumps(CONFIG))
    done = []
    monkeypatch.setattr(plugins_api, 'load_plugin', lambda app, pid: done.append(('load', pid)) or (False, 'stub'))
    monkeypatch.setattr(plugins_api, 'unload_plugin', lambda pid: done.append(('unload', pid)))
    monkeypatch.setattr(plugins_api, '_set_plugin_state', lambda *a, **kw: done.append(('state', a[0])))
    return tmp_path, done


@pytest.fixture
def acme(monkeypatch):
    done = []
    import pegaprox.core.acme as acme_core
    monkeypatch.setattr(acme_core, 'request_certificate',
                        lambda *a, **kw: done.append('request') or {'success': False, 'error': 'stub'})
    monkeypatch.setattr(acme_core, 'complete_dns01_challenge',
                        lambda *a, **kw: done.append('complete') or {'success': False, 'error': 'stub'})
    return done


PLUGIN_ROUTES = [
    ('post', '/api/plugins/hello/reload', None),
    ('post', '/api/plugins/hello/enable', None),
    ('post', '/api/plugins/hello/disable', None),
    ('post', '/api/plugins/rescan', None),
    ('delete', '/api/plugins/hello', None),
    ('put', '/api/plugins/hello/clusters', {'clusters': ['cluster_2']}),
    ('get', '/api/plugins/hello/config', None),
    ('put', '/api/plugins/hello/config', {'config': json.dumps({'title': 'Mine'})}),
]
ACME_ROUTES = [
    ('get', '/api/settings/acme/status', None),
    ('post', '/api/settings/acme/request', {'domain': 'pp.elsewhere.invalid', 'email': 'x@elsewhere.invalid'}),
    ('post', '/api/settings/acme/dns/complete', {'challenge_id': 'c-1'}),
]
READS = [
    ('get', '/api/support-bundle', None),
    ('get', '/api/security/ip-whitelist', None),
    ('post', '/api/security/ip-whitelist/test', {'ip': '192.0.2.7'}),
    ('get', '/api/security/key-info', None),
    ('get', '/api/security/compliance', None),
    ('get', '/api/security/cors', None),
    ('get', '/api/pegaprox/security/status', None),
    ('get', '/api/audit/integrity', None),
    ('get', '/api/incus/image-remotes', None),
]


def _call(client, method, path, body):
    kw = {'json': body} if body is not None else {}
    return getattr(client, method)(path, **kw)


def _refused(r):
    return r.status_code == 403 and REFUSED in ((r.get_json(silent=True) or {}).get('error') or '')


def _stored(*keys):
    from pegaprox.api.helpers import load_server_settings
    current = load_server_settings()
    return {k: current.get(k) for k in keys}


def test_the_callers_are_limited_and_hold_the_permissions(api, tadmin, delegate):
    from pegaprox.utils.rbac import get_user_clusters, has_permission
    for user, clusters in ((tadmin, ['cluster_2']), (delegate, ['cluster_1'])):
        assert get_user_clusters(user, include_pools=False) == clusters
        assert all(has_permission(user, p) for p in PERMS), user['username']


# --- the plugins ---------------------------------------------------------------------------

@pytest.mark.parametrize('confined', ['tadmin', 'delegate'], indirect=True)
@pytest.mark.parametrize('method,path,body', PLUGIN_ROUTES, ids=[f'{m} {p}' for m, p, _ in PLUGIN_ROUTES])
def test_a_limited_caller_manages_no_plugin(api, confined, plugin_dir, method, path, body):
    root, done = plugin_dir
    from pegaprox.core.db import get_db
    before = get_db().query('SELECT * FROM plugin_state') or []

    r = _call(api.as_user(confined), method, path, body)

    assert _refused(r), f'{path} let a limited caller through: {r.status_code} {r.get_data(as_text=True)[:160]}'
    assert done == [], f'{path} did {done}'
    assert (root / 'hello' / 'manifest.json').exists(), 'the plugin was deleted'
    assert json.loads((root / 'hello' / 'config.json').read_text()) == CONFIG
    assert 'refresh_interval' not in r.get_data(as_text=True), 'the config of the plugin was shown'
    assert (get_db().query('SELECT * FROM plugin_state') or []) == before


@pytest.mark.parametrize('who', ['admin', 'unconfined'])
@pytest.mark.parametrize('method,path,body', PLUGIN_ROUTES, ids=[f'{m} {p}' for m, p, _ in PLUGIN_ROUTES])
def test_an_admin_and_an_unlimited_holder_still_manage_them(api, seed, plugin_dir, who, method, path, body):
    user = (seed.user('root', role='admin') if who == 'admin'
            else seed.user('ops', role='user', permissions=PERMS))
    r = _call(api.as_user(user), method, path, body)
    assert not _refused(r) and r.status_code in (200, 500), (path, r.status_code, r.get_data(as_text=True)[:160])


# --- the certificate of PegaProx ---------------------------------------------------------------

@pytest.mark.parametrize('confined', ['tadmin', 'delegate'], indirect=True)
@pytest.mark.parametrize('method,path,body', ACME_ROUTES, ids=[p for _, p, _ in ACME_ROUTES])
def test_a_limited_caller_neither_reads_nor_requests_the_certificate(api, confined, acme, method, path, body):
    before = _stored('domain', 'acme_email', 'acme_enabled')

    r = _call(api.as_user(confined), method, path, body)

    assert _refused(r), f'{path} let a limited caller through: {r.status_code} {r.get_data(as_text=True)[:160]}'
    assert acme == [], f'{path} did {acme}'
    assert _stored('domain', 'acme_email', 'acme_enabled') == before, 'the ACME request stored the domain'
    assert 'acme_email' not in r.get_data(as_text=True)


@pytest.mark.parametrize('who', ['admin', 'unconfined'])
def test_an_admin_and_an_unlimited_holder_still_get_the_certificate_routes(api, seed, acme, who):
    user = (seed.user('root', role='admin') if who == 'admin'
            else seed.user('ops', role='user', permissions=PERMS))
    c = api.as_user(user)
    r = c.get('/api/settings/acme/status')
    assert r.status_code == 200 and 'acme_email' in r.get_json(), r.get_data(as_text=True)[:200]
    r = c.post('/api/settings/acme/request', json={'domain': 'pp.example.org', 'email': 'ops@example.org'})
    assert not _refused(r) and acme == ['request'], (r.status_code, r.get_data(as_text=True)[:200])
    r = c.post('/api/settings/acme/dns/complete', json={'challenge_id': 'c-1'})
    assert not _refused(r) and acme == ['request', 'complete'], (r.status_code, r.get_data(as_text=True)[:200])


# --- the support bundle and the reads of the security page -------------------------------------

@pytest.mark.parametrize('confined', ['tadmin', 'delegate'], indirect=True)
@pytest.mark.parametrize('method,path,body', READS, ids=[p for _, p, _ in READS])
def test_a_limited_caller_reads_nothing_of_the_installation(api, confined, method, path, body):
    r = _call(api.as_user(confined), method, path, body)
    assert _refused(r), (f'{path} answered a limited caller with installation data: {r.status_code} '
                         f'{r.headers.get("Content-Type")} {r.get_data()[:160]!r}')


def test_the_support_bundle_is_refused_before_it_is_collected(api, tadmin, monkeypatch):
    """Nothing is collected or audited for the refused caller: the refusal is the first step."""
    seen = []
    monkeypatch.setattr(settings_api, 'log_audit', lambda *a, **kw: seen.append(a[1]))
    r = api.as_user(tadmin).get('/api/support-bundle')
    assert _refused(r), (r.status_code, r.headers.get('Content-Type'))
    assert 'support.bundle_generated' not in seen


@pytest.mark.parametrize('who', ['admin', 'unconfined'])
@pytest.mark.parametrize('method,path,body', READS, ids=[p for _, p, _ in READS])
def test_an_admin_and_an_unlimited_holder_still_read_them(api, seed, who, method, path, body):
    user = (seed.user('root', role='admin') if who == 'admin'
            else seed.user('ops', role='user', permissions=PERMS))
    r = _call(api.as_user(user), method, path, body)
    assert r.status_code == 200, (path, r.status_code, r.get_data(as_text=True)[:200])


def test_the_scope_is_what_refuses(api, tadmin, monkeypatch):
    """Take only the scope out of the picture: the same caller reads the list."""
    import pegaprox.api.ha as ha_api
    monkeypatch.setattr(ha_api, '_unconfined', lambda user: True)
    for path in ('/api/security/ip-whitelist', '/api/settings/acme/status', '/api/incus/image-remotes'):
        r = api.as_user(tadmin).get(path)
        assert r.status_code == 200, (path, r.status_code, r.get_data(as_text=True)[:200])


def test_a_scope_that_cannot_be_read_refuses(api, seed, monkeypatch):
    """Fails closed: an error while the scope is worked out is a refusal, for an admin too."""
    import pegaprox.api.ha as ha_api

    def _boom(user):
        raise RuntimeError('tenant store unreadable')
    monkeypatch.setattr(ha_api, '_unconfined', _boom)
    r = api.as_user(seed.user('ops', role='user', permissions=PERMS)).post('/api/plugins/rescan')
    assert _refused(r), (r.status_code, r.get_data(as_text=True)[:200])
