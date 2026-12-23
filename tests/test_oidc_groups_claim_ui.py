"""The groups claim field in Settings > OIDC / Entra ID, rendered (#1199).

It shows the stored claim, the label belongs to the field and the hint describes it in
words, not as a raw key (the two keys were missing in every language), and the save sends
what was typed.

MK Dec 2026
"""
import pytest

from test_ha_ui import SSE_TOKEN, _App, _FakeServer, _settings_tab, browser  # noqa: F401

SETTINGS = {'domain': 'pegaprox.example', 'port': 5000, 'oidc_enabled': True,
            'oidc_provider': 'okta', 'oidc_authority': 'https://corp.okta.example',
            'oidc_client_id': 'pegaprox', 'oidc_groups_claim': 'groups_proxmox'}


@pytest.fixture
def app(browser):
    extra = dict(SSE_TOKEN)
    extra.update({('GET', '/api/settings/server'): (200, SETTINGS),
                  ('POST', '/api/settings/server'): (200, {'success': True})})
    a = _App(browser, _FakeServer(extra=extra, role='standalone', layout='modern'))
    yield a
    a.ctx.close()


def test_runtime_the_groups_claim_shows_is_explained_and_saved(app):
    page = app.page
    app.open_settings()
    _settings_tab(app, 'OIDC / Entra ID')
    field = page.locator('input[data-oidc="groups-claim"]')
    field.wait_for(timeout=5000)
    assert field.input_value() == 'groups_proxmox'
    label = page.locator('label[for="oidc-groups-claim"]')
    hint = page.locator('#oidc-groups-claim-hint').inner_text().strip()
    assert label.inner_text().strip() == 'Groups claim'
    assert field.get_attribute('aria-describedby') == 'oidc-groups-claim-hint'
    assert 'oidcGroupsClaim' not in hint and 'refused' in hint and 'preferred_username' in hint, hint
    # the label is the field's: a click on it puts the cursor there
    label.click()
    assert page.evaluate("() => document.activeElement && document.activeElement.id") == 'oidc-groups-claim'
    field.fill('https://corp.example/groups')
    page.get_by_role('button', name='Save OIDC Settings').click()
    page.wait_for_timeout(600)
    assert app.server.bodies['/api/settings/server'][-1]['oidc_groups_claim'] == 'https://corp.example/groups'
