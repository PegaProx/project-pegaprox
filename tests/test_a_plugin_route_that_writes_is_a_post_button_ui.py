"""The Plugins tab shows a route that answers no GET as a POST button, not as a link.

The routes of a loaded plugin were listed as links, and opening /generate-key of the status
page in a new tab was how an admin got a new key: by a GET. Such a route answers a GET with
405 now (it writes, and an image could send the GET). The list gets the methods of the
routes that named them (route_methods), shows a reading route as the link it was, and a
writing one as a button that sends a POST and shows the answer. Runs against the fake server
of tests/test_ha_ui.py and skips without Playwright. LW Jan 2027
"""
import pytest

from test_corp_redesigned_dashboard_ui import CLUSTERS, _DashServer
from test_corp_redesigned_guard_ui import DETERMINISTIC, _GuardApp

LAYOUT = 'corporate-redesigned'
PLUGIN = {'id': 'status_page', 'name': 'Public Status Page', 'version': '1.0', 'enabled': True, 'loaded': True,
          'routes': ['config', 'generate-key', 'public'],
          'route_methods': {'generate-key': ['DELETE', 'POST', 'PUT']}}
KEY = '31e5be19e84c4567937140b9'
EXTRA = {('GET', '/api/plugins'): (200, [PLUGIN]),
         ('POST', '/api/plugins/status_page/api/generate-key'): (200, {'success': True, 'auth_key': KEY})}


@pytest.fixture(scope='module')
def browser():
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        pytest.skip('Playwright is not installed')
    try:
        pw = sync_playwright().start()
    except Exception as e:
        pytest.skip(f'Playwright does not start here: {e}')
    try:
        br = pw.chromium.launch(headless=True, args=DETERMINISTIC)
    except Exception as e:
        pw.stop()
        pytest.skip(f'no Chromium for Playwright: {e}')
    yield br
    br.close()
    pw.stop()


@pytest.fixture
def app(browser):
    a = _GuardApp(browser, _DashServer(layout=LAYOUT, clusters=CLUSTERS, extra=EXTRA))
    yield a
    a.close()


def test_runtime_a_writing_route_is_a_post_button_and_a_reading_one_a_link(app):
    page = app.page
    page.locator('.corp-tree-item', has_text='Testi').first.click()
    page.locator('[data-cr-tab="plugins"]').click()
    page.get_by_text('Public Status Page').first.wait_for(timeout=8000)
    base = '/api/plugins/status_page/api/'
    assert page.locator(f'a[href="{base}config"]').count() == 1
    assert page.locator(f'a[href="{base}public"]').count() == 1
    # no link a browser would open with a GET
    assert page.locator(f'a[href="{base}generate-key"]').count() == 0
    button = page.locator('button', has_text='POST /generate-key')
    assert button.count() == 1
    assert ('POST', base + 'generate-key') not in app.server.calls
    button.click()
    page.get_by_text(KEY, exact=False).first.wait_for(timeout=5000)
    assert ('POST', base + 'generate-key') in app.server.calls
    assert ('GET', base + 'generate-key') not in app.server.calls
    assert app.errors == []
