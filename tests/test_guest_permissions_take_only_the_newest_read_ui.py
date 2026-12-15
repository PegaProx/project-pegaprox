"""Per cluster only the newest read of the guest permissions counts in the guest menu.

The menu of a guest asks GET /api/clusters/<id>/guest-permissions: on a cluster picked, and
again when it opens on a read older than half a minute. A read that is slow comes back after
the one that followed it, and its answer was taken all the same: what a grant carried before
an admin took it away was offered again in the menu.

Driven in headless Chromium with the guest fake of test_guest_actions_follow_the_guest_
permissions_ui.py; the first read of the cluster is held back until the test lets it answer.
MK Dec 2026
"""
import datetime
import json
import re
from urllib.parse import parse_qs, urlparse

import pytest

from test_corp_redesigned_guard_ui import FIXED, _GuardApp
from test_corp_redesigned_vm_ui import BUNDLE, LAYOUT, _no_errors, _wait, browser, playwright  # noqa: F401
from test_guest_actions_follow_the_guest_permissions_ui import READ_ONLY, _PermServer

PATH = '/api/clusters/c1/guest-permissions'
# what the grant on web01 carried before an admin took it away
BEFORE = {'all': ['vm.console'], 'guests': {'100': ['vm.snapshot', 'vm.clone']}}


class _LateServer(_PermServer):
    """The first read of the whole cluster is held; it answers `before` once let go. The
    reads after it answer what holds now."""

    def __init__(self, before=BEFORE, **kw):
        super().__init__(**kw)
        self.before = before
        self.late = []

    def handle(self, route):
        url = urlparse(route.request.url)
        if url.path == PATH and 'vmid' not in parse_qs(url.query) and not self.perm_reads:
            self.perm_reads.append('')
            self.late.append(route)
            return None
        return super().handle(route)

    def let_go(self):
        held, self.late = self.late, []
        for route in held:
            route.fulfill(status=200, body=json.dumps(self.before), headers={'Content-Type': 'application/json'})


@pytest.fixture
def open_app(browser):  # noqa: F811
    apps = []

    def _open(**kw):
        app = _GuardApp(browser, _LateServer(layout=LAYOUT, bundle=BUNDLE, admin=False, **kw))
        apps.append(app)
        return app
    yield _open
    for app in apps:
        try:
            app.server.let_go()
        except Exception:
            pass
        app.close()


def _entries(page, name):
    page.keyboard.press('Escape')
    page.wait_for_timeout(200)
    page.locator('.corp-tree-child', has_text=name).first.click(button='right')
    menu = page.locator('.corp-context-menu').first
    menu.wait_for(timeout=3000)
    page.wait_for_timeout(400)
    return [re.sub(r'\s+', ' ', b).strip() for b in menu.locator('button').all_inner_texts()]


def test_runtime_a_slow_older_read_does_not_bring_back_a_grant_taken_away(open_app):
    app = open_app(perms=READ_ONLY, every=['vm.console'], guests={})
    page = app.page
    page.locator('.corp-tree-item', has_text='Testi').first.click()
    assert _wait(page, lambda: len(app.server.late) == 1, 8), 'the first read of the cluster did not go out'
    # half a minute on, the menu asks again; that read answers at once with the grant gone
    page.clock.set_fixed_time(datetime.datetime.fromtimestamp(FIXED + 120, tz=datetime.timezone.utc))
    _entries(page, 'web01')
    assert _wait(page, lambda: len(app.server.perm_reads) >= 2, 5), app.server.perm_reads
    page.wait_for_timeout(400)
    now = _entries(page, 'web01')
    assert not any(e.startswith(('Snapshot', 'Clone')) for e in now), now
    # the first read answers last, with the grant of before
    app.server.let_go()
    page.wait_for_timeout(800)
    after = _entries(page, 'web01')
    assert not any(e.startswith(('Snapshot', 'Clone')) for e in after), (
        f'the answer of the older read came back last and was taken: {after}')
    assert any(e.startswith('Console') for e in after), after
    _no_errors(app)
