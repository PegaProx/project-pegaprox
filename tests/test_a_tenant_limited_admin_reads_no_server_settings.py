"""An administrator limited to a tenant reads none of the server settings.

GET /api/settings/server asked admin.settings only, which an account that is admin inside
its own tenant holds, as does a custom role on an account confined to some clusters. It
returned the whole form of the installation: the directory and single sign-on servers and
accounts, the mail server, the allow and block lists, the listener and its certificate, the
alert recipients. The save of the same form refuses such a caller since
tests/test_a_tenant_limited_admin_changes_no_server_settings.py.

The UI reads the route in one place outside that form: the cross-cluster EVPN view shows
the drift switch (multi_sdn_drift_reconcile) to a holder of admin.settings. A limited caller
gets that key and nothing else now; the security page and the tabs of the form show their
defaults to it, and their saves were refused already. A global administrator, and an
account that holds admin.settings without being limited, read the whole form as before.

MK Dec 2026
"""
import pytest

from tests.test_a_tenant_limited_admin_changes_no_server_settings import tadmin  # noqa: F401

INSTALLATION = {'ldap_enabled': True, 'ldap_server': 'ldap.corp.invalid', 'ldap_bind_dn': 'cn=svc,dc=corp',
                'oidc_authority': 'https://idp.corp.invalid', 'smtp_host': 'mail.corp.invalid',
                'smtp_user': 'relay-svc', 'ip_whitelist': '10.1.0.0/16', 'domain': 'pp.corp.invalid',
                'alert_email_recipients': ['oncall@corp.invalid'], 'multi_sdn_drift_reconcile': True}
SHOWN_TO_A_LIMITED_CALLER = {'multi_sdn_drift_reconcile': True}


@pytest.fixture
def stored(api, seed):
    from pegaprox.api.helpers import load_server_settings, save_server_settings
    settings = load_server_settings()
    settings.update(INSTALLATION)
    save_server_settings(settings)
    return settings


@pytest.fixture
def delegate(seed):
    seed.tenant('acme', ['cluster_1'])
    return seed.user('delegate', role='user', tenant_id='acme', permissions=['admin.settings'])


@pytest.mark.parametrize('who', ['tadmin', 'delegate'])
def test_a_limited_caller_reads_only_the_drift_switch(api, stored, tadmin, delegate, who):
    r = api.as_user({'tadmin': tadmin, 'delegate': delegate}[who]).get('/api/settings/server')
    text = r.get_data(as_text=True)
    assert r.status_code == 200, text[:200]
    leaked = [v for v in ('ldap.corp.invalid', 'idp.corp.invalid', 'mail.corp.invalid', 'relay-svc',
                          '10.1.0.0/16', 'pp.corp.invalid', 'oncall@corp.invalid', 'cert_info', 'key_exchange')
              if v in text]
    assert not leaked, f'the server settings went to a limited caller: {leaked}'
    assert r.get_json() == SHOWN_TO_A_LIMITED_CALLER


@pytest.mark.parametrize('who', ['admin', 'unconfined'])
def test_an_admin_and_an_unlimited_holder_read_the_whole_form(api, seed, stored, who):
    user = (seed.user('root', role='admin') if who == 'admin'
            else seed.user('ops', role='user', permissions=['admin.settings']))
    got = api.as_user(user).get('/api/settings/server').get_json()
    assert {k: got.get(k) for k in INSTALLATION} == INSTALLATION
    assert 'cert_info' in got and 'ui_layout_lock' in got


def test_the_scope_is_what_cuts_the_answer(api, stored, tadmin, monkeypatch):
    import pegaprox.api.ha as ha_api
    monkeypatch.setattr(ha_api, '_unconfined', lambda user: True)
    got = api.as_user(tadmin).get('/api/settings/server').get_json()
    assert got.get('ldap_server') == 'ldap.corp.invalid'


def test_a_scope_that_cannot_be_read_cuts_it_too(api, seed, stored, monkeypatch):
    import pegaprox.api.ha as ha_api

    def _boom(user):
        raise RuntimeError('tenant store unreadable')
    monkeypatch.setattr(ha_api, '_unconfined', _boom)
    got = api.as_user(seed.user('ops', role='user', permissions=['admin.settings'])).get('/api/settings/server')
    assert got.get_json() == SHOWN_TO_A_LIMITED_CALLER
