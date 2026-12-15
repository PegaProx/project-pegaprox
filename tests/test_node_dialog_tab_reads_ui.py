"""The reads of the tabs of the node dialog land on the state as it is when they come back.

The classic node dialog (NodeModal of web/src/node_modals.js) reads each tab when it opens. A
tab's answer used to be written over a copy of the state taken when its request left: a System
read that left before a newer Network read and came back after it put the older counters back,
and with them the link speed of each card. Now each tab's answer is merged into the state as it
stands, and a read of a tab that a newer read of the same tab overtook is dropped.

Driven in headless Chromium against the node network fake of the link speed tests; skips
without Playwright.
"""
import json

from test_corp_redesigned_guard_ui import NODE_DNS
from test_corp_redesigned_node_net_ui import _no_errors, browser, playwright  # noqa: F401
from test_node_link_speed_1222_ui import NETSTATS, NODE, _answer, _dialog_network, _exact, open_app  # noqa: F401

DNS = NODE + '/dns'


def _speed(page, name):
    return page.locator(f'[data-nic-speed="{name}"]').inner_text().strip()


def test_runtime_a_system_read_that_comes_back_late_keeps_the_newer_network_read(open_app):
    app = open_app(layout='modern')
    page = app.page
    _dialog_network(page)
    page.wait_for_timeout(300)
    assert _speed(page, 'eno1') == '10 Gbit/s'
    # System leaves and waits on its DNS read
    app.server.routes[('GET', DNS)] = 'hold'
    page.locator('button', has_text=_exact('System')).last.click()
    deadline = 30
    while not app.server.held and deadline:
        page.wait_for_timeout(100)
        deadline -= 1
    assert app.server.held, 'the System tab did not read'
    # back on Network, which reads again: the link went down to 1 Gbit/s
    app.server.routes[('GET', NETSTATS)] = (200, _answer(eno1=1000))
    page.locator('button', has_text=_exact('Network')).last.click()
    page.wait_for_function("() => document.querySelector('[data-nic-speed=\"eno1\"]')"
                           "?.textContent.trim() === '1 Gbit/s'", timeout=8000)
    # the System read comes back now
    for route in app.server.held:
        route.fulfill(status=200, body=json.dumps(NODE_DNS), headers={'Content-Type': 'application/json'})
    app.server.held = []
    page.wait_for_timeout(800)
    assert _speed(page, 'eno1') == '1 Gbit/s', 'the late System read put the older counters back'
    _no_errors(app)
