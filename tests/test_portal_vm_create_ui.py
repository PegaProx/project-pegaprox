"""The client portal's create dialogs in Chromium (#1386).

Drives the real plugins/client_portal/portal.html in headless Chromium against a fake
same-origin PegaProx (page.route). Checks what the customer reads:
  - both quota lines show the disk quota next to the other three, with a plain hyphen,
  - the VM dialog offers a template's boot disk only up to what its other disks leave of
    max_disk_gb, and follows the template picked,
  - a 429 with the VM_CREATES_BUSY code (two creates of the account already running) says so
    and keeps the dialog; the API rate limit's 429 shows its own reason,
  - no answer from PegaProx (a proxy that gave up waiting, a dropped connection) is not
    "Create failed": the VM may still come, and the dialog closes so no second one starts,
  - a refusal PegaProx explains is shown as it says it.
Skips where Playwright is not installed.
LW Dec 2026
"""
import json
import os

import pytest

from test_ha_ui import ROOT, browser  # noqa: F401  (browser is a fixture)

ORIGIN = 'https://portal.test'
API = '/api/plugins/client_portal/api'
PORTAL = os.path.join(ROOT, 'plugins', 'client_portal', 'portal.html')
TAILWIND = os.path.join(ROOT, 'static', 'css', 'tailwind.min.css')

QUOTA = {'vms': 5, 'cores': 8, 'memory_gb': 16, 'disk_gb': 100}
USAGE = {'vms': 1, 'cores': 2, 'memory_gb': 2, 'disk_gb': 10}
VM_OPTS = {'enabled': True, 'max_cores': 4, 'max_memory_mb': 4096, 'max_disk_gb': 32,
           'templates': [{'vmid': 9000, 'name': 'debian-13', 'disk_gb': 3, 'disk_max_gb': 22,
                          'other_disks_gb': 10, 'sockets': 1},
                         {'vmid': 9001, 'name': 'alma-10', 'disk_gb': 8, 'disk_max_gb': 32,
                          'other_disks_gb': 0, 'sockets': 1}],
           'quota': QUOTA, 'usage': USAGE}
CT_OPTS = {'enabled': True, 'templates': ['local:vztmpl/debian-13.tar.zst'], 'max_cores': 2,
           'max_memory_mb': 2048, 'max_disk_gb': 16, 'quota': QUOTA, 'usage': USAGE}
TIMED_OUT = 'No answer in time, but your VM may still be created and added to your list.'


class _Portal:
    def __init__(self, browser, create):
        """create: what POST vm/create answers, (status, body text, content type) or 'abort'"""
        self.create = create
        self.posts = []
        self.answers = {
            '/api/auth/oidc/config': {'enabled': False},
            '/api/auth/check': {'authenticated': True, 'session_id': 'sid-1',
                                'user': {'username': 'cust', 'role': 'user', 'portal_only': True,
                                         'totp_enabled': True}},
            API + '/config': {'allowed_actions': ['vm.view'], 'portal_title': 'Portal',
                              'show_resource_usage': False, 'show_ip_addresses': False},
            API + '/ct/create-options': CT_OPTS,
            API + '/vm/create-options': VM_OPTS,
            API + '/vm/destroy-options': {'enabled': False},
            API + '/my-vms': {'vms': [], 'user': 'cust'},
        }
        with open(PORTAL, encoding='utf-8') as fh:
            self.html = fh.read()
        self.errors = []
        self.ctx = browser.new_context(viewport={'width': 1400, 'height': 900})
        self.page = self.ctx.new_page()
        self.page.on('pageerror', lambda e: self.errors.append(str(e)))
        self.page.route('**/*', self._handle)
        self.page.goto(ORIGIN + '/portal')
        self.page.wait_for_selector('button[title="Create VM"]', timeout=10000)

    def _handle(self, route):
        req = route.request
        if not req.url.startswith(ORIGIN + '/'):
            return route.fulfill(status=404, body='')
        path = req.url[len(ORIGIN):].split('?')[0]
        if path == '/portal':
            return route.fulfill(status=200, body=self.html, headers={'Content-Type': 'text/html'})
        if path == '/static/css/tailwind.min.css':
            return route.fulfill(status=200, path=TAILWIND, headers={'Content-Type': 'text/css'})
        if req.method == 'POST' and path == API + '/vm/create':
            self.posts.append(req.post_data_json)
            if self.create == 'abort':
                return route.abort('connectionreset')
            status, body, ctype = self.create
            return route.fulfill(status=status, body=body, headers={'Content-Type': ctype})
        if path in self.answers:
            return route.fulfill(status=200, body=json.dumps(self.answers[path]),
                                 headers={'Content-Type': 'application/json'})
        return route.fulfill(status=404, body='{}', headers={'Content-Type': 'application/json'})

    def open_vm_dialog(self):
        self.page.click('button[title="Create VM"]')
        self.page.wait_for_selector('#vmT', timeout=5000)

    def fill_and_send(self):
        p = self.page
        p.fill('#vmH', 'web01')
        p.fill('#vmU', 'cust')
        p.fill('#vmP', 'hunter2hunter2')
        p.click('#vmBtn')

    def toast(self, timeout=5000):
        loc = self.page.locator('.toast').last
        loc.wait_for(timeout=timeout)
        return loc.inner_text()


@pytest.fixture
def portal(browser):
    opened = []

    def open_(create=(200, json.dumps({'success': True, 'vmid': 105, 'hostname': 'web01',
                                       'cluster_id': 'c1'}), 'application/json')):
        p = _Portal(browser, create)
        opened.append(p)
        return p
    yield open_
    for p in opened:
        p.ctx.close()


def test_runtime_both_quota_lines_show_the_disk_quota(portal):
    p = portal()
    p.open_vm_dialog()
    vm_line = p.page.locator('text=Quota - VMs').inner_text()
    p.page.mouse.click(5, 5)       # the backdrop closes the dialog
    p.page.wait_for_selector('#vmT', state='detached', timeout=5000)
    p.page.click('button[title="Create Container"]')
    ct_line = p.page.locator('text=Quota - VMs').inner_text()

    want = 'Quota - VMs 1/5 · Cores 2/8 · Mem 2/16 GB · Disk 10/100 GB'
    assert vm_line == want and ct_line == want, (vm_line, ct_line)
    assert p.errors == []


def test_runtime_the_disk_field_leaves_room_for_the_other_disks(portal):
    p = portal()
    p.open_vm_dialog()
    page = p.page

    assert page.locator('#vmT option').first.inner_text() == 'debian-13 (3 GB + 10 GB on other disks)'
    assert page.locator('#vmDL').inner_text() == 'Disk GB (3-22)'
    assert page.get_attribute('#vmD', 'max') == '22'
    page.fill('#vmD', '22')
    page.select_option('#vmT', '9001')
    assert page.locator('#vmDL').inner_text() == 'Disk GB (8-32)'
    assert page.get_attribute('#vmD', 'max') == '32' and page.input_value('#vmD') == '22'
    page.fill('#vmD', '30')
    page.select_option('#vmT', '9000')
    # back on the template with other disks: what was typed is brought down to what fits
    assert page.locator('#vmDL').inner_text() == 'Disk GB (3-22)' and page.input_value('#vmD') == '22'
    assert p.errors == []


def test_runtime_two_creates_running_is_said_and_the_dialog_stays(portal):
    p = portal(create=(429, json.dumps({'error': '2 VMs are already being created for your account - wait until '
                                                 'one of them is done', 'code': 'VM_CREATES_BUSY'}),
                       'application/json'))
    p.open_vm_dialog()
    p.fill_and_send()

    assert p.toast() == ('Two VMs are already being created for your account. Wait until one of them is done, '
                         'then try again.')
    assert p.page.locator('#vmBtn').is_enabled() and p.page.locator('#vmBtn').inner_text() == 'Create VM'
    assert len(p.posts) == 1 and p.errors == []


@pytest.mark.parametrize('create', [
    (504, '<html><body><h1>504 Gateway Time-out</h1></body></html>', 'text/html'),
    (502, '<html><body>Bad Gateway</body></html>', 'text/html'),
    (504, json.dumps({'message': 'upstream timed out'}), 'application/json'),
    'abort'], ids=['proxy_504', 'proxy_502', 'proxy_json_without_error', 'connection_dropped'])
def test_runtime_no_answer_says_the_vm_may_still_come_and_closes_the_dialog(portal, create):
    p = portal(create=create)
    p.open_vm_dialog()
    p.fill_and_send()

    said = p.toast()
    assert said.startswith(TIMED_OUT) and 'check your VM list before you try again' in said, said
    assert 'Create failed' not in said
    assert p.page.locator('#vmT').count() == 0, 'the dialog is still open'
    assert p.errors == []


def test_runtime_the_api_rate_limit_is_not_read_as_two_creates_running(portal):
    """PegaProx's API rate limit answers 429 too, without the VM_CREATES_BUSY code: its own
    reason is what the customer has to read."""
    p = portal(create=(429, json.dumps({'error': 'Rate limit exceeded. Please slow down.', 'retry_after': 60}),
                       'application/json'))
    p.open_vm_dialog()
    p.fill_and_send()

    assert p.toast() == 'Rate limit exceeded. Please slow down.'
    assert p.page.locator('#vmBtn').is_enabled() and p.page.locator('#vmBtn').inner_text() == 'Create VM'
    assert len(p.posts) == 1 and p.errors == []


def test_runtime_a_refusal_pegaprox_explains_is_shown_as_it_says(portal):
    p = portal(create=(403, json.dumps({'error': 'Quota exceeded (vms)'}), 'application/json'))
    p.open_vm_dialog()
    p.fill_and_send()

    assert p.toast() == 'Quota exceeded (vms)'
    assert p.page.locator('#vmBtn').is_enabled()
    assert p.errors == []
