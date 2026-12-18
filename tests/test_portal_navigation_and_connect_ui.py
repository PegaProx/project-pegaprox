"""The Client Portal page in Chromium: browser history, dialogs, the connect line, the CD
drive and the quota.

  - Back leaves the server page, Forward brings it back,
  - Tab stays inside an open dialog,
  - an IPv6-only guest gets its connect line (ssh, or mstsc with the address in brackets),
  - an address or a Cloud-Init user that is no plain address or user name never reaches the
    copied command,
  - Eject names the drive the ISO is in, and a drive the portal does not write offers none,
  - a quota the list leaves out is not shown from what the create dialogs read at sign-in.

Same fake PegaProx as test_portal_detail_panel_ui.py, here also answering POSTs. Skips where
Playwright is not installed.
MK Dec 2026
"""
import json

import pytest

from test_ha_ui import browser  # noqa: F401  (browser is a fixture)
from test_portal_detail_panel_ui import API, _details, _Portal, _vm


class _Posting(_Portal):
    def __init__(self, *a, extra=None, **kw):
        self.posts = []
        self._extra = extra or {}
        super().__init__(*a, **kw)

    def _handle(self, route):
        req = route.request
        path = req.url.split('://', 1)[-1].split('/', 1)[-1].split('?')[0]
        path = '/' + path
        if req.method == 'POST' and path.startswith(API + '/'):
            self.posts.append((path[len(API):], req.post_data_json))
            return route.fulfill(status=200, body=json.dumps({'success': True}),
                                 headers={'Content-Type': 'application/json'})
        if path in self._extra:
            return route.fulfill(status=200, body=json.dumps(self._extra[path]),
                                 headers={'Content-Type': 'application/json'})
        return super()._handle(route)


@pytest.fixture
def portal(browser):
    opened = []

    def open_(*a, **kw):
        p = _Posting(browser, *a, **kw)
        opened.append(p)
        return p
    yield open_
    for p in opened:
        p.ctx.close()


def test_forward_brings_the_server_page_back(portal):
    p = portal([_vm(100, 'alpha')])
    p.open_server_page()

    p.page.go_back()
    p.page.wait_for_selector('#detail', timeout=5000)
    assert p.page.locator('[role=tab]').count() == 0

    p.page.go_forward()
    p.page.wait_for_selector('[role=tab]', timeout=5000)
    assert 'alpha' in p.page.locator('main').inner_text()


def test_tab_stays_inside_an_open_dialog(portal):
    p = portal([_vm(100, 'alpha')])
    p.page.locator('#detail button', has_text='Reboot').click()
    p.page.wait_for_selector('[aria-modal="true"]', timeout=5000)

    for _ in range(12):
        p.page.keyboard.press('Tab')
        assert p.page.evaluate('!!document.activeElement.closest(\'[aria-modal="true"]\')'), \
            p.page.evaluate('document.activeElement.outerHTML')
    for _ in range(6):
        p.page.keyboard.press('Shift+Tab')
        assert p.page.evaluate('!!document.activeElement.closest(\'[aria-modal="true"]\')')


@pytest.mark.parametrize('family,command', [('linux', 'ssh 2001:db8::5'), ('windows', 'mstsc /v:[2001:db8::5]')])
def test_an_ipv6_only_guest_gets_its_connect_line(portal, family, command):
    vm = dict(_vm(100, 'alpha', ips=['2001:db8::5']), os_family=family)
    det = dict(_details(100), os_family=family, ipv4=[], ipv6=['2001:db8::5'])
    p = portal([vm], details={100: det})
    p.page.wait_for_selector('#detail .cmd', timeout=5000)

    assert p.page.locator('#detail .cmd .mono').inner_text() == command
    assert p.page.locator('#detail .cmd button').get_attribute('data-copy') == command


def test_only_plain_addresses_and_user_names_reach_the_command(portal):
    vm = _vm(100, 'alpha', ips=['1.2.3.4;rm -rf /', '$(id)', '192.0.2.7'])
    det = dict(_details(100, ipv4=['10.0.0.1 && reboot']), ciuser='root;reboot')
    p = portal([vm], details={100: det})
    # the disk row comes from the details only: the user name has reached the page by then
    p.page.wait_for_selector('#detail >> text=scsi0', timeout=5000)
    p.page.wait_for_selector('#detail .cmd', timeout=5000)

    cmd = p.page.locator('#detail .cmd button').get_attribute('data-copy')
    assert cmd == 'ssh 192.0.2.7', cmd
    text = p.page.locator('#detail').inner_text()
    assert not any(bad in text for bad in ('rm -rf', '$(id)', 'reboot', '&&'))


@pytest.mark.parametrize('drive,offered', [('sata0', True), (None, False)])
def test_eject_names_the_drive_the_iso_is_in(portal, drive, offered):
    det = dict(_details(100), cdrom='local:iso/rescue.iso', cdrom_drive=drive)
    p = portal([_vm(100, 'alpha')], cfg={'allow_iso_mount': True}, details={100: det},
               extra={API + '/vm/isos': {'isos': []}})
    p.open_server_page()
    p.page.locator('[role=tab]', has_text='Disks').click()
    p.page.wait_for_selector('text=rescue.iso', timeout=5000)

    eject = p.page.locator('button', has_text='Eject')
    assert (eject.count() > 0) is offered
    if offered:
        eject.first.click()
        p.until(lambda: p.posts, 'the eject was never sent')
        assert p.posts[-1] == ('/vm/iso-unmount', {'cluster_id': 'c1', 'vmid': 100, 'drive': 'sata0'})


def test_a_quota_the_list_leaves_out_is_not_shown(portal):
    # the create dialogs read a quota at sign-in; the list says there is none to show now
    opts = {'enabled': True, 'templates': [], 'quota': {'vms': 6, 'cores': 20, 'memory_gb': 32, 'disk_gb': 800},
            'usage': {'vms': 5, 'cores': 14, 'memory_gb': 22, 'disk_gb': 556}}
    p = portal([_vm(100, 'alpha')], extra={API + '/vm/create-options': opts})
    p.page.wait_for_selector('#detail', timeout=5000)

    assert p.page.locator('.quota-line').count() == 0
    assert 'Quota:' not in p.page.locator('header').inner_text()


def test_back_and_forward_keep_the_tab(portal):
    p = portal([_vm(100, 'alpha')], cfg={'allow_snapshots': True},
               extra={API + '/vm/snapshots': {'snapshots': [], 'max': 5}})
    p.open_server_page()
    p.page.locator('[role=tab]', has_text='Snapshots').click()
    p.page.wait_for_selector('[role=tab][aria-selected="true"]:has-text("Snapshots")', timeout=5000)

    p.page.go_back()
    p.page.wait_for_selector('#detail', timeout=5000)
    p.page.go_forward()

    p.page.wait_for_selector('[role=tab][aria-selected="true"]:has-text("Snapshots")', timeout=5000)


class _HeldDetails(_Posting):
    """The details answer only when the test lets them, as on a busy cluster; everything
    else answers at once"""

    def __init__(self, *a, **kw):
        self.held = []
        super().__init__(*a, **kw)

    def _handle(self, route):
        if '/vm/details' in route.request.url:
            self.held.append(route)
            return None
        return super()._handle(route)

    def release(self):
        while self.held:
            super()._handle(self.held.pop(0))


def test_the_iso_dialog_waits_for_the_drive_it_ejects(browser):
    det = dict(_details(100), cdrom='local:iso/rescue.iso', cdrom_drive='ide2')
    p = _HeldDetails(browser, [_vm(100, 'alpha')], cfg={'allow_iso_mount': True}, details={100: det},
                     extra={API + '/vm/isos': {'isos': [{'volid': 'local:iso/other.iso', 'name': 'other.iso', 'size': 1}]}})
    try:
        p.page.locator('#detail button', has_text='Choose ISO').click()
        p.page.wait_for_timeout(600)          # the ISO list is in, the details are not
        p.release()
        p.page.wait_for_selector('.modal-card', timeout=8000)
        p.page.wait_for_timeout(600)
        p.release()

        assert p.page.locator('.modal-card button', has_text='Eject').count() == 1
    finally:
        p.ctx.close()


@pytest.mark.parametrize('rights,shown', [([], set()), (['vm.console'], {'Open console'}),
                                          (['vm.start', 'vm.stop', 'vm.restart', 'vm.console'],
                                           {'Open console', 'Reboot', 'Shut down'})],
                         ids=['viewer', 'console-only', 'all'])
def test_the_panel_offers_only_what_the_account_may_do(portal, rights, shown):
    # MK Dec 2026 - a viewer saw Reboot and Shut down, which the server then refused
    p = portal([dict(_vm(100, 'alpha'), actions=rights)])
    p.page.wait_for_selector('#detail', timeout=5000)

    texts = p.page.locator('#detail').inner_text()
    for label in ('Open console', 'Reboot', 'Shut down'):
        assert (label in texts) is (label in shown), (label, rights, texts[:300])
