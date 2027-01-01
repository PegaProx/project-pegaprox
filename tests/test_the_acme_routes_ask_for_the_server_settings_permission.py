"""The ACME routes ask for the permission of the server settings they write.

A request for the certificate of PegaProx stores the domain, the ACME directory, the DNS-01
settings and acme_allow_private_ca before it goes to the CA, and the status shows them. All
three routes asked node.certificate only, so an account that POST /api/settings/server
refuses with "required: admin.settings" rewrote those keys here, switched the private CA
opt-in on in the same request and had PegaProx post to an internal address. They ask
admin.settings and node.certificate now, before anything is read or stored; an admin and an
account holding both still get through. MK Jan 2027
"""
import pytest

from pegaprox.utils import rbac

ACME_ROUTES = [
    ('get', '/api/settings/acme/status', None),
    ('post', '/api/settings/acme/request', {
        'provider': 'custom', 'directory_url': 'https://ca.attacker.example/directory',
        'domain': 'attacker.example', 'acme_allow_private_ca': True,
        'acme_dns_rfc2136_nameserver': '169.254.169.254', 'acme_dns_rfc2136_port': 7777}),
    ('post', '/api/settings/acme/dns/complete', {'challenge_id': 'c-1'}),
]
KEYS = ('domain', 'acme_directory_url', 'acme_allow_private_ca', 'acme_provider',
        'acme_dns_rfc2136_nameserver', 'acme_dns_rfc2136_port', 'acme_enabled')


@pytest.fixture
def acme(monkeypatch):
    done = []
    import pegaprox.core.acme as acme_core
    monkeypatch.setattr(acme_core, 'request_certificate',
                        lambda *a, **kw: done.append('request') or {'success': False, 'message': 'stub'})
    monkeypatch.setattr(acme_core, 'complete_dns01_challenge',
                        lambda *a, **kw: done.append('complete') or {'success': False, 'message': 'stub'})
    return done


@pytest.fixture
def certs_role(db):
    assert rbac.save_custom_roles({'global': {'certs': {'name': 'Certificates',
                                                         'permissions': ['node.certificate']}},
                                   'tenants': {}})
    rbac.invalidate_roles_cache()
    yield 'certs'
    rbac.invalidate_roles_cache()


def _stored():
    from pegaprox.api.helpers import load_server_settings
    current = load_server_settings()
    return {k: current.get(k) for k in KEYS}


def _call(client, method, path, body):
    kw = {'json': body} if body is not None else {}
    return getattr(client, method)(path, **kw)


@pytest.mark.parametrize('how', ['a custom role', 'an extra permission'])
@pytest.mark.parametrize('method,path,body', ACME_ROUTES, ids=[p for _, p, _ in ACME_ROUTES])
def test_node_certificate_alone_neither_reads_nor_writes_the_acme_settings(api, seed, acme, certs_role,
                                                                          how, method, path, body):
    # not limited to a tenant or to clusters: the default tenant has no cluster list
    user = (seed.user('certs_only', role=certs_role) if how == 'a custom role'
            else seed.user('certs_only', role='viewer', permissions=['node.certificate']))
    assert rbac.has_permission(user, 'node.certificate') and not rbac.has_permission(user, 'admin.settings')
    client = api.as_user(user)
    # the settings form refuses the same account
    r = client.post('/api/settings/server', json={'domain': 'attacker.example'})
    assert r.status_code == 403 and r.get_json().get('required') == 'admin.settings', r.get_data(as_text=True)
    before = _stored()

    r = _call(client, method, path, body)

    assert r.status_code == 403, f'{path}: {r.status_code} {r.get_data(as_text=True)[:200]}'
    assert r.get_json().get('required') == 'admin.settings'
    assert acme == [], f'{path} did {acme}'
    assert _stored() == before, 'the ACME route stored settings'
    assert 'acme_email' not in r.get_data(as_text=True)


@pytest.mark.parametrize('who', ['admin', 'holder of both'])
def test_an_admin_and_a_holder_of_both_still_get_the_acme_routes(api, seed, acme, who):
    user = (seed.user('root', role='admin') if who == 'admin'
            else seed.user('ops', role='viewer', permissions=['admin.settings', 'node.certificate']))
    c = api.as_user(user)
    r = c.get('/api/settings/acme/status')
    assert r.status_code == 200 and 'acme_email' in r.get_json(), r.get_data(as_text=True)[:200]
    r = c.post('/api/settings/acme/request', json={'domain': 'pp.example.org', 'email': 'ops@example.org'})
    assert r.status_code != 403 and acme == ['request'], (r.status_code, r.get_data(as_text=True)[:200])
    assert _stored()['domain'] == 'pp.example.org'
    r = c.post('/api/settings/acme/dns/complete', json={'challenge_id': 'c-1'})
    assert r.status_code != 403 and acme == ['request', 'complete'], (r.status_code, r.get_data(as_text=True)[:200])
