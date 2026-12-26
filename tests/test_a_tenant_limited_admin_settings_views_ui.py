"""The views of an administrator limited to a tenant render with what the server answers it now.

The server settings read gives such a caller the drift switch of the cross-cluster EVPN view
alone, and the reads of the security page, the certificate of PegaProx, the Incus image
remotes, the plugin config and the alert channels in clear answer it the 403 of the server
settings (tests/test_a_tenant_limited_admin_reads_no_server_settings.py,
tests/test_a_tenant_limited_admin_reaches_no_installation_wide_route.py). Those answers are
taken from the real routes for such an account and handed to the built bundle in headless
Chromium (the fake server of tests/test_ha_ui.py): the settings tabs it can open render
without a page error and keep their own controls, and the EVPN view shows the switch as
stored. Skips where Playwright is not installed.

LW Dec 2026
"""
import pytest

from test_ha_ui import CLUSTER, SSE_TOKEN, _labels, browser, open_app  # noqa: F401
from tests.test_a_tenant_limited_admin_changes_no_server_settings import tadmin  # noqa: F401

READS = ['/api/settings/server', '/api/security/ip-whitelist', '/api/security/compliance',
         '/api/security/key-info', '/api/security/cors', '/api/settings/acme/status',
         '/api/incus/image-remotes', '/api/pegaprox/security/status', '/api/audit/integrity',
         '/api/alert-channels']


@pytest.fixture
def answers(api, tadmin):
    """What the real routes answer the tenant-limited admin."""
    from pegaprox.api.helpers import load_server_settings, save_server_settings
    settings = load_server_settings()
    settings.update({'multi_sdn_drift_reconcile': True, 'ldap_server': 'ldap.corp.invalid'})
    save_server_settings(settings)
    c = api.as_user(tadmin)
    out = {}
    for path in READS:
        r = c.get(path)
        out[('GET', path)] = (r.status_code, r.get_json())
    assert out[('GET', '/api/settings/server')] == (200, {'multi_sdn_drift_reconcile': True})
    assert out[('GET', '/api/security/ip-whitelist')][0] == 403
    assert out[('GET', '/api/alert-channels')][0] == 200
    return out


def _perms():
    from pegaprox.utils.rbac import get_user_permissions
    return sorted(get_user_permissions({'username': 'x', 'role': 'admin'}))


def _tab(app, name):
    app.page.get_by_role('button', name=name, exact=True).first.click()
    app.page.wait_for_timeout(400)


def test_the_settings_tabs_render_for_a_tenant_limited_admin(open_app, answers):
    app = open_app(role='standalone', layout='modern', admin=False, permissions=_perms(),
                   clusters=[CLUSTER], extra={**answers, **SSE_TOKEN})
    app.open_settings()
    for tab in ('Server', 'LDAP / AD', 'OIDC / Entra ID', 'Syslog Server', 'Security Settings', 'Compliance'):
        _tab(app, tab)
        assert app.page.get_by_text('PegaProx Settings').first.is_visible(), tab
    _tab(app, 'Server')
    assert 'Save Settings' in _labels(app.page)
    # what the tenant admin was shown of the installation before: nothing of it is on the page now
    assert 'ldap.corp.invalid' not in app.page.content()
    assert not app.errors, app.errors


def test_the_evpn_view_shows_the_drift_switch_as_stored(open_app, answers):
    remote = dict(CLUSTER, id='c2', name='Remote', display_name='Remote', host='10.0.0.2')
    app = open_app(role='standalone', layout='modern', admin=False, permissions=_perms(),
                   clusters=[CLUSTER, remote],
                   extra={**answers, **SSE_TOKEN, ('GET', '/api/multi-sdn/vnets'): (200, []),
                          ('GET', '/api/site-recovery/plans'): (200, []),
                          ('GET', '/api/cross-cluster-replications'): (200, [])})
    page = app.page
    page.get_by_text('Testi').first.click()
    page.locator('button', has_text='Site Recovery').first.click()
    page.wait_for_timeout(400)
    page.locator('button', has_text='Multi-Cluster EVPN').first.click()
    page.get_by_text('Auto-reconcile').first.wait_for(timeout=5000)
    assert page.get_by_text('Auto-reconcile').first.inner_text().strip() == 'Auto-reconcile: Enabled'
    assert not app.errors, app.errors
