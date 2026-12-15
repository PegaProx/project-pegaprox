"""The Client Portal page in Chromium: what the detail panel and the server page ask the
plugin for, and what they show.

  - a list of three guests asks vm/details for the guest on screen only,
  - each range of the graphs asks vm/rrd with its own timeframe (hour, day, week, month),
  - an address the list reports shows even when the details read before had none (a guest
    whose agent answered only after its details were read),
  - without show_resource_usage the server page offers no Graphs tab and asks no vm/rrd,
  - Refresh is there on a phone and with an empty list, not only in the desktop list.

A fake same-origin PegaProx behind page.route answers the portal's API and records every
GET, as in test_portal_quote_escaping_ui.py. Skips where Playwright is not installed.
MK Dec 2026
"""
import json
import os
from urllib.parse import parse_qs, urlsplit

import pytest

from test_ha_ui import ROOT, browser  # noqa: F401  (browser is a fixture)

ORIGIN = 'https://portal.test'
API = '/api/plugins/client_portal/api'
PORTAL = os.path.join(ROOT, 'plugins', 'client_portal', 'portal.html')
TAILWIND = os.path.join(ROOT, 'static', 'css', 'tailwind.min.css')

CFG = {'allowed_actions': ['vm.view', 'vm.start', 'vm.stop', 'vm.restart', 'vm.console'],
       'allow_snapshots': False, 'allow_iso_mount': False, 'show_resource_usage': True,
       'show_ip_addresses': True, 'portal_title': 'Portal', 'custom_logo_url': ''}


def _vm(vmid, name, ips=None):
    v = {'vmid': vmid, 'name': name, 'type': 'qemu', 'status': 'running', 'node': 'n1',
         'cluster_id': 'c1', 'cluster_name': 'c1', 'uptime': 60, 'os_family': 'linux', 'os_label': 'Linux'}
    if ips is not None:
        v['ips'] = ips
    return v


def _details(vmid, ipv4=()):
    return {'vmid': vmid, 'type': 'qemu', 'ostype': 'l26', 'os_family': 'linux', 'os_label': 'Linux',
            'cores': 2, 'sockets': 1, 'memory_mb': 2048, 'cdrom': None, 'ipv4': list(ipv4), 'ipv6': [],
            'disks': [{'id': 'scsi0', 'size_gb': 32, 'storage': 'local-lvm'}]}


class _Portal:
    def __init__(self, browser, vms, cfg=None, details=None, phone=False):
        self.gets = []
        self.details = details or {}
        self.answers = {
            '/api/auth/oidc/config': {'enabled': False},
            '/api/auth/check': {'authenticated': True, 'session_id': 'sid-1',
                                'user': {'username': 'cust', 'role': 'user', 'portal_only': True,
                                         'totp_enabled': True}},
            API + '/config': dict(CFG, **(cfg or {})),
            API + '/ct/create-options': {'enabled': False},
            API + '/vm/create-options': {'enabled': False},
            API + '/vm/destroy-options': {'enabled': False},
            API + '/my-vms': {'vms': vms, 'user': 'cust'},
            API + '/snapshot-policies': {'policies': []},
        }
        with open(PORTAL, encoding='utf-8') as fh:
            self.html = fh.read()
        size = {'width': 390, 'height': 844} if phone else {'width': 1400, 'height': 900}
        self.ctx = browser.new_context(viewport=size, is_mobile=phone, has_touch=phone)
        self.page = self.ctx.new_page()
        self.page.route('**/*', self._handle)
        self.page.goto(ORIGIN + '/portal')
        self.page.wait_for_selector('#br', timeout=10000)

    def _handle(self, route):
        req = route.request
        if not req.url.startswith(ORIGIN + '/'):
            return route.fulfill(status=404, body='')
        path = req.url[len(ORIGIN):].split('?')[0]
        if path == '/portal':
            return route.fulfill(status=200, body=self.html, headers={'Content-Type': 'text/html'})
        if path == '/static/css/tailwind.min.css':
            return route.fulfill(status=200, path=TAILWIND, headers={'Content-Type': 'text/css'})
        query = {k: v[0] for k, v in parse_qs(urlsplit(req.url).query).items()}
        if req.method == 'GET' and path.startswith(API + '/'):
            self.gets.append((path[len(API):], query))
        body = self.answers.get(path)
        if path == API + '/vm/details':
            vmid = int(query.get('vmid', 0))
            body = self.details.get(vmid) or _details(vmid)
        elif path == API + '/vm/rrd':
            body = {'timeframe': query.get('timeframe'), 'points': []}
        if body is not None:
            return route.fulfill(status=200, body=json.dumps(body), headers={'Content-Type': 'application/json'})
        return route.fulfill(status=404, body='{}', headers={'Content-Type': 'application/json'})

    def asked(self, path):
        return [q for p, q in self.gets if p == path]

    def until(self, check, what, timeout=5000):
        waited = 0
        while waited < timeout:
            if check():
                return
            self.page.wait_for_timeout(100)
            waited += 100
        raise AssertionError(f'{what}; the page asked {self.gets}')

    def open_server_page(self):
        self.page.locator('#detail button', has_text='Server page').click()
        self.page.wait_for_selector('[role=tab]', timeout=5000)


@pytest.fixture
def portal(browser):
    opened = []

    def open_(*a, **kw):
        p = _Portal(browser, *a, **kw)
        opened.append(p)
        return p
    yield open_
    for p in opened:
        p.ctx.close()


def test_three_guests_cost_one_details_request(portal):
    p = portal([_vm(100, 'alpha'), _vm(101, 'beta'), _vm(102, 'gamma')])
    p.until(lambda: p.asked('/vm/details'), 'the guest on screen was never asked for')
    p.page.wait_for_timeout(500)

    asked = p.asked('/vm/details')
    assert len(asked) == 1, asked
    shown = p.page.locator('#detail .vm-title').inner_text()
    assert {'100': 'alpha', '101': 'beta', '102': 'gamma'}[asked[0]['vmid']] == shown


def test_each_range_of_the_graphs_asks_its_own_timeframe(portal):
    p = portal([_vm(100, 'alpha')])
    p.open_server_page()
    p.page.locator('[role=tab]', has_text='Graphs').click()
    buttons = p.page.locator('.seg[aria-label="Time range"] button')
    for i in range(buttons.count()):
        buttons.nth(i).click()

    want = {'hour', 'day', 'week', 'month'}
    p.until(lambda: {q.get('timeframe') for q in p.asked('/vm/rrd')} == want, f'not every timeframe of {want} was asked')
    assert all(q.get('vmid') == '100' and q.get('cluster_id') == 'c1' for q in p.asked('/vm/rrd'))


def test_an_address_the_list_reports_shows_although_the_details_had_none(portal):
    # the details were read before the agent answered, the next list has the address
    p = portal([_vm(100, 'alpha', ips=['192.0.2.9'])], details={100: _details(100, ipv4=())})
    p.page.wait_for_selector('#detail .kv', timeout=5000)

    assert '192.0.2.9' in p.page.locator('#detail .kv').inner_text()
    assert '192.0.2.9' in p.page.locator('#detail').inner_text().split('ssh', 1)[-1]


@pytest.mark.parametrize('usage,graphs', [(False, False), (True, True)])
def test_the_graphs_tab_follows_show_resource_usage(portal, usage, graphs):
    p = portal([_vm(100, 'alpha')], cfg={'show_resource_usage': usage})
    p.open_server_page()

    tabs = [t.strip() for t in p.page.locator('[role=tab]').all_inner_texts()]
    assert ('Graphs' in tabs) is graphs, tabs
    if not graphs:
        p.page.wait_for_timeout(300)
        assert p.asked('/vm/rrd') == []


@pytest.mark.parametrize('vms,phone', [([_vm(100, 'alpha')], True), ([], False)], ids=['phone', 'empty'])
def test_refresh_is_there_on_a_phone_and_with_an_empty_list(portal, vms, phone):
    p = portal(vms, phone=phone)
    before = len(p.asked('/my-vms'))

    p.page.locator('#br').click()

    p.until(lambda: len(p.asked('/my-vms')) > before, 'Refresh did not load the list again')
