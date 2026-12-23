"""An administrator limited to a tenant switches nothing that holds for the whole installation.

The server settings form refuses such an administrator (a tenant override admin, or an
account limited to some clusters) since tests/test_a_tenant_limited_admin_changes_no_server_settings.py.
The routes next to it act on the same installation and asked admin.settings or
security.settings.manage only, which that administrator holds in its tenant:

  * restarting the server, for every tenant on it;
  * the IP allow list and block list, which can lock every other tenant out;
  * rotating the encryption key and re-encrypting every cluster's credentials;
  * the CORS origins the API answers to;
  * removing the login background of the sign-in page;
  * trying a directory server or a mail server with the installation's saved secrets.

They refuse it the same way now, before they do anything. A global administrator, and an
account that holds the permission without being limited, still get to the route's own
answer.

MK Dec 2026
"""
import threading
import types

import pytest

import pegaprox.api.realtime as realtime_api
import pegaprox.api.settings as settings_api
from tests.test_a_tenant_limited_admin_changes_no_server_settings import (  # noqa: F401
    REFUSED, tadmin)


@pytest.fixture
def no_side_effects(monkeypatch):
    """What the routes would do, recorded instead: the restart thread, the key rotation,
    a directory or mail server reached."""
    done = []

    class _Thread:
        def __init__(self, target=None, *a, **kw):
            self.target = target
            self.daemon = False

        def start(self):
            done.append('restart')

    fake_threading = types.SimpleNamespace(
        **{k: getattr(threading, k) for k in dir(threading) if not k.startswith('__')})
    fake_threading.Thread = _Thread
    monkeypatch.setattr(settings_api, 'threading', fake_threading)
    from pegaprox.core.db import get_db
    monkeypatch.setattr(get_db(), 'rotate_encryption_key',
                        lambda *a, **kw: done.append('key-rotate') or {'success': True})
    monkeypatch.setattr(realtime_api, 'send_email',
                        lambda *a, **kw: done.append('mail') or (True, ''))
    try:
        import ldap3

        class _Connection:
            def __init__(self, *a, **kw):
                done.append('ldap')
                raise ldap3.core.exceptions.LDAPSocketOpenError('not in a test')
        monkeypatch.setattr(ldap3, 'Connection', _Connection)
    except ImportError:
        pass
    return done


ROUTES = [
    ('post', '/api/settings/server/restart', {}),
    ('post', '/api/security/ip-whitelist', {'enabled': True, 'whitelist': ['192.0.2.7'],
                                            'blacklist': []}),
    ('post', '/api/security/key-rotate', {}),
    ('post', '/api/pegaprox/security/migrate-all', {}),
    ('post', '/api/security/cors', {'origin': 'https://elsewhere.invalid'}),
    ('delete', '/api/settings/login-background', None),
    ('post', '/api/settings/ldap/test', {'ldap_server': 'ldap.elsewhere.invalid',
                                         'ldap_base_dn': 'dc=elsewhere,dc=invalid'}),
    ('post', '/api/settings/smtp/test', {'to': 'someone@elsewhere.invalid',
                                         'smtp_host': 'mail.elsewhere.invalid'}),
]
_IDS = [p for _, p, _ in ROUTES]


def _call(client, method, path, body):
    kw = {'json': body} if body is not None else {}
    return getattr(client, method)(path, **kw)


def _stored():
    from pegaprox.api.helpers import load_server_settings
    return dict(load_server_settings())


@pytest.mark.parametrize('method,path,body', ROUTES, ids=_IDS)
def test_a_tenant_limited_admin_is_refused_before_anything_happens(api, tadmin, no_side_effects,
                                                                     method, path, body):
    before = _stored()

    r = _call(api.as_user(tadmin), method, path, body)

    assert r.status_code == 403 and REFUSED in (r.get_json() or {}).get('error', ''), (
        f'{path} let a tenant-limited admin through: {r.status_code} {r.get_data(as_text=True)[:160]}')
    assert no_side_effects == [], f'{path} did {no_side_effects}'
    assert _stored() == before, f'{path} changed the server settings'


def test_the_cors_origin_of_a_tenant_limited_admin_is_not_answered_to(api, seed, tadmin, no_side_effects):
    api.as_user(tadmin).post('/api/security/cors', json={'origin': 'https://elsewhere.invalid'})

    listed = api.as_user(seed.user('boss', role='admin')).get('/api/security/cors').get_data(as_text=True)

    assert 'elsewhere.invalid' not in listed


@pytest.mark.parametrize('method,path,body', ROUTES, ids=_IDS)
def test_a_global_admin_gets_to_the_route(api, seed, no_side_effects, method, path, body):
    r = _call(api.as_user(seed.user('boss', role='admin')), method, path, body)

    assert REFUSED not in r.get_data(as_text=True), (path, r.status_code, r.get_data(as_text=True)[:160])
