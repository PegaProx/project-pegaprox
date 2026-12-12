"""The guest menu and the guest summary offer what the account may do on that guest.

A grant on a guest is enough on its routes since Dec 2026 (an ACL row or a pool grant, as in
Proxmox VE), and a denial of the account wins over it. The context menu of a guest and, in
Corporate Redesigned, the hardware groups and the migration check of the summary still asked
the account's global list: they hid what a grant allows and offered what a denial takes
away. They ask GET /api/clusters/<id>/guest-permissions now, the whole cluster for the menu
and the one guest for the summary, and the account's own list only until that is answered
(or where it cannot be). Cross-Cluster reaches past the guest and keeps the account's list.

Runtime tests drive the built bundle in headless Chromium with the guest fake of
test_corp_redesigned_vm_ui.py; PEGAPROX_CR_BUNDLE=<file> serves another bundle (the
counterproof against the build before this). Skip without Playwright. LW Dec 2026
"""
import json
import re
from urllib.parse import parse_qs, urlparse

import pytest

from test_corp_redesigned_guard_ui import _GuardApp
from test_corp_redesigned_vm_ui import (  # noqa: F401  (browser and playwright are fixtures)
    BUNDLE, LAYOUT, _VmServer, _no_errors, _open_guest, _settled_health, _wait, browser, playwright)

READ_ONLY = ['vm.view', 'cluster.view', 'node.view', 'ha.view', 'backup.view']
OPERATOR = READ_ONLY + ['vm.start', 'vm.stop', 'vm.restart', 'vm.console', 'vm.config', 'vm.migrate',
                        'vm.clone', 'vm.snapshot', 'vm.backup']


class _PermServer(_VmServer):
    """The guest fake plus GET /api/clusters/c1/guest-permissions: `every` holds on every guest,
    `guests` {vmid: [...]} on one; None answers 404, as an instance without the route did."""

    def __init__(self, every=(), guests=None, **kw):
        self.every = list(every) if every is not None else None
        self.per_guest = {str(k): list(v) for k, v in (guests or {}).items()}
        self.perm_reads = []
        super().__init__(**kw)

    def handle(self, route):
        url = urlparse(route.request.url)
        if url.path != '/api/clusters/c1/guest-permissions':
            return super().handle(route)
        q = parse_qs(url.query)
        self.perm_reads.append(q.get('vmid', [''])[0])
        if self.every is None:
            return route.fulfill(status=404, body='{"error": "not found"}', headers={'Content-Type': 'application/json'})
        if 'vmid' in q:
            vmid = q['vmid'][0]
            body = {'vmid': int(vmid), 'permissions': sorted(set(self.every) | set(self.per_guest.get(vmid, [])))}
        else:
            body = {'all': self.every, 'guests': self.per_guest}
        return route.fulfill(status=200, body=json.dumps(body), headers={'Content-Type': 'application/json'})


@pytest.fixture
def open_app(browser):  # noqa: F811
    apps = []

    def _open(**kw):
        app = _GuardApp(browser, _PermServer(layout=LAYOUT, bundle=BUNDLE, admin=False, **kw))
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.close()


# --- the summary of one guest ------------------------------------------------------------------

def _summary(app):
    page = app.page
    _open_guest(page, 'web01')
    page.locator('[data-cr-vm-hw="ok"]').wait_for(timeout=8000)
    _wait(page, lambda: '100' in app.server.perm_reads, 5)
    page.wait_for_timeout(300)
    return page


def test_runtime_a_grant_on_the_guest_opens_its_hardware_and_its_migration_check(open_app):
    app = open_app(perms=READ_ONLY, guests={100: ['vm.config', 'vm.migrate', 'vm.start']})
    page = _summary(app)
    assert _wait(page, lambda: page.locator('[data-cr-vm-hwopen]').count() > 0)
    assert 'Needs the vm.config permission.' not in page.locator('[data-cr-vm-hw]').inner_text()
    h = _settled_health(page)
    assert h['migrate'][1] == 'Not checked' and 'vm.migrate' not in h['migrate'][2], h['migrate']
    assert page.locator('[data-cr-vm-pf]').count() == 1
    _no_errors(app)


def test_runtime_what_the_guest_denies_is_not_offered_though_the_account_holds_it(open_app):
    app = open_app(perms=OPERATOR, every=['vm.start', 'vm.console'])
    page = _summary(app)
    assert _wait(page, lambda: page.locator('[data-cr-vm-hwopen]').count() == 0)
    assert 'Needs the vm.config permission.' in page.locator('[data-cr-vm-hw]').inner_text()
    h = _settled_health(page)
    assert h['migrate'][2] == 'Needs the vm.migrate permission.', h['migrate']
    assert page.locator('[data-cr-vm-pf]').count() == 0
    _no_errors(app)


def test_runtime_without_an_answer_the_account_decides_as_before(open_app):
    app = open_app(perms=OPERATOR, every=None)
    page = _summary(app)
    assert _wait(page, lambda: page.locator('[data-cr-vm-hwopen]').count() > 0)
    assert page.locator('[data-cr-vm-pf]').count() == 1
    _no_errors(app)


# --- the menu of a guest -----------------------------------------------------------------------

def _menu(app, name):
    page = app.page
    page.keyboard.press('Escape')
    page.locator('.corp-tree-item', has_text='Testi').first.click()
    _wait(page, lambda: '' in app.server.perm_reads, 5)
    row = page.locator('.corp-tree-child', has_text=name).first
    row.click(button='right')
    menu = page.locator('.corp-context-menu').first
    menu.wait_for(timeout=3000)
    page.wait_for_timeout(400)
    return [re.sub(r'\s+', ' ', b).strip() for b in menu.locator('button').all_inner_texts()]


def test_runtime_the_menu_of_a_guest_offers_what_its_grant_carries(open_app):
    app = open_app(perms=READ_ONLY, every=['vm.console'],
                   guests={100: ['vm.snapshot', 'vm.delete', 'vm.clone', 'vm.config', 'vm.migrate']})
    granted = _menu(app, 'web01')
    for entry in ('Snapshot', 'Delete', 'Clone', 'Settings', 'Migrate'):
        assert any(e.startswith(entry) for e in granted), (entry, granted)
    # Cross-Cluster reaches past the guest and QEMU args are root@pam's: the account's list,
    # which has neither vm.migrate nor vm.config
    assert not any(e.startswith(('Cross-Cluster', 'Fix QEMU args')) for e in granted), granted

    other = _menu(app, 'db01')
    for entry in ('Snapshot', 'Delete', 'Clone', 'Settings', 'Migrate'):
        assert not any(e.startswith(entry) for e in other), (entry, other)
    assert any(e.startswith('Console') for e in other), other
    _no_errors(app)


def test_runtime_the_menu_leaves_out_what_the_guest_denies(open_app):
    app = open_app(perms=OPERATOR, every=['vm.console'], guests={102: ['vm.snapshot']})
    entries = _menu(app, 'web01')
    for entry in ('Snapshot', 'Delete', 'Clone', 'Settings', 'Migrate'):
        assert not any(e.startswith(entry) for e in entries), (entry, entries)
    assert any(e.startswith('Snapshot') for e in _menu(app, 'db01'))
    _no_errors(app)


def test_runtime_without_an_answer_the_menu_asks_the_account(open_app):
    app = open_app(perms=OPERATOR, every=None)
    entries = _menu(app, 'web01')
    for entry in ('Snapshot', 'Clone', 'Settings', 'Migrate'):
        assert any(e.startswith(entry) for e in entries), (entry, entries)
    # the account holds no vm.delete
    assert not any(e.startswith('Delete') for e in entries), entries
    _no_errors(app)
