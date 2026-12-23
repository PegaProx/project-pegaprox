"""The client portal says what came of a power action whose answer is no 2xx.

A refusal of the plugin comes as 200 with an error and was always shown. An answer of the
server itself (the plugin not loaded, an error on its side) left the customer with nothing
after the confirm. Drives the real portal.html in headless Chromium with the fake PegaProx of
test_portal_quote_escaping_ui. Skips where Playwright is not installed.
MK Dec 2026
"""
import json

from test_portal_quote_escaping_ui import API, _vm, portal  # noqa: F401  (portal is a fixture)
from test_ha_ui import browser  # noqa: F401  (browser is a fixture)


def _answer_power_with(p, status, body):
    def handle(route):
        req = route.request
        if req.method == 'POST' and req.url.split('?')[0].endswith(API + '/vm/power'):
            p.posts.append(('/vm/power', req.post_data_json))
            return route.fulfill(status=status, body=json.dumps(body), headers={'Content-Type': 'application/json'})
        return p._handle(route)
    p.page.unroute('**/*')
    p.page.route('**/*', handle)


def _start(p):
    p.page.locator('.vm-actions button', has_text='Start').click()
    p.page.click('#confirm-ok')


def test_runtime_a_power_answer_of_the_server_that_is_no_2xx_is_said(portal):
    p = portal(vms=[_vm('web01')])
    _answer_power_with(p, 500, {'error': 'Plugin request failed'})
    _start(p)
    toast = p.page.locator('.toast', has_text='Plugin request failed')
    toast.wait_for(timeout=5000)
    assert toast.get_attribute('role') == 'alert'


def test_runtime_a_power_answer_without_a_body_still_says_it_failed(portal):
    p = portal(vms=[_vm('web01')])
    _answer_power_with(p, 404, None)
    _start(p)
    p.page.locator('.toast', has_text='Starting web01 failed').wait_for(timeout=5000)


def test_runtime_a_refusal_of_the_plugin_reads_as_before(portal):
    p = portal(vms=[_vm('web01')])
    _answer_power_with(p, 200, {'error': 'Permission denied'})
    _start(p)
    p.page.locator('.toast', has_text='Permission denied').wait_for(timeout=5000)
