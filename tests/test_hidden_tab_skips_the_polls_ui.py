"""A hidden tab skips the cluster polls and catches up once when it is shown.

The cluster list polls every 30 s and reads the datacenter status and the whole guest list of
every connected cluster; the selected cluster polls its figures, guests, pools and datastores
every 15 s, its tasks every 5 s and its migration log every 30 s. None of them looked at
whether anyone sees the tab, so a tab left in the background cost the server as much as one in
front. They skip their rounds while the tab is hidden now and run one round when it is shown
again; the event stream stays as it is.

In Chromium against the fake of tests/test_ha_ui.py: the poll intervals of the page are held and
fired by the test (no waiting 30 s), and the visibility of the page is the test's to set.
PEGAPROX_CR_BUNDLE=<file> serves another bundle. Skips without Playwright. LW Dec 2026
"""
import os
import re
from collections import Counter

import pytest

from test_corp_redesigned_guard_ui import DETERMINISTIC, NODE_METRICS, VM, _GuardServer
from test_ha_ui import BASE

_BUNDLE_FILE = os.environ.get('PEGAPROX_CR_BUNDLE')
BUNDLE = open(_BUNDLE_FILE, encoding='utf-8').read() if _BUNDLE_FILE else None

GUESTS = [dict(VM, vmid=100 + i, name=f'web{i:02d}') for i in range(5)]

# the page's visibility, to set it; and the intervals of the polls (5, 15 and 30 s), which run
# only when the test fires them, so no round of the real clock falls into a count
HOOKS = """(() => {
    const beats = [];
    let next = 1e6;
    const set = window.setInterval, clear = window.clearInterval;
    window.setInterval = function (fn, ms, ...a) {
        if (typeof fn !== 'function' || ![5000, 15000, 30000].includes(ms)) return set.call(window, fn, ms, ...a);
        const id = next++;
        beats.push({ id, fn, ms, live: true });
        return id;
    };
    window.clearInterval = function (id) {
        beats.forEach(b => { if (b.id === id) b.live = false; });
        return clear.call(window, id);
    };
    window.__fire = (ms) => beats.filter(b => b.live && b.ms === ms).forEach(b => b.fn());
    let hidden = false;
    Object.defineProperty(Document.prototype, 'hidden', { configurable: true, get: () => hidden });
    Object.defineProperty(Document.prototype, 'visibilityState', { configurable: true, get: () => (hidden ? 'hidden' : 'visible') });
    window.__hide = (h) => { hidden = h; document.dispatchEvent(new Event('visibilitychange')); };
})();"""

# the reads of the polls: the cluster list round and the selected cluster's rounds
POLLED = ('/api/clusters', '/api/clusters/c1/datacenter/status', '/api/clusters/c1/resources',
          '/api/clusters/c1/metrics', '/api/clusters/c1/pools', '/api/clusters/c1/datastores',
          '/api/clusters/c1/tasks')


class _App:
    """The bundle in a page of its own: no frozen clock, whose timers would come in before the
    intervals here are recorded."""

    def __init__(self, browser, server):
        self.server = server
        self.ctx = browser.new_context(viewport={'width': 1600, 'height': 1000})
        self.ctx.add_init_script("""(() => {
            localStorage.setItem('pegaprox-shortcuts-hint-shown', '1');
            for (const u of ['admin', 'viewer']) localStorage.setItem('pegaprox_sponsor_v2:' + u, String(Date.now() + 1e10));
        })();""")
        self.ctx.add_init_script(HOOKS)
        self.page = self.ctx.new_page()
        self.errors = []
        self.page.on('pageerror', lambda e: self.errors.append(f'pageerror: {e}'))
        self.page.on('console', lambda m: m.type == 'error' and 'Failed to load resource' not in m.text
                     and self.errors.append(f'console: {m.text[:300]}'))
        self.page.route('**/*', server.handle)
        self.page.goto(BASE + '/', wait_until='load')
        self.page.wait_for_function('() => document.querySelector("header")', timeout=30000)

    def close(self):
        self.ctx.close()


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
    server = _GuardServer(layout='corporate-redesigned', bundle=BUNDLE, resources=GUESTS,
                          metrics={'pve1': dict(NODE_METRICS['pve1'])})
    a = _App(browser, server)
    a.reads = Counter()

    def seen(req):
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        if req.method == 'GET' and path in POLLED:
            a.reads[path] += 1
    a.page.on('request', seen)
    page = a.page
    page.locator('.corp-tree-item', has_text='Testi').first.click()
    page.locator('.cr-sidebar [data-vmid="100"]').wait_for(timeout=15000)
    page.wait_for_timeout(1000)
    yield a
    a.close()


def _rounds(app, times=2):
    for _ in range(times):
        app.page.evaluate('() => { window.__fire(30000); window.__fire(15000); window.__fire(5000); }')
    app.page.wait_for_timeout(800)


def test_runtime_a_hidden_tab_polls_nothing_and_catches_up_once(app):
    page = app.page
    page.evaluate('() => window.__hide(true)')
    app.reads.clear()
    _rounds(app)
    assert sum(app.reads.values()) == 0, dict(app.reads)
    # shown again: one round of each poll that missed one, not one per round missed
    page.evaluate('() => window.__hide(false)')
    page.wait_for_timeout(800)
    assert app.reads['/api/clusters'] == 1, dict(app.reads)
    assert app.reads['/api/clusters/c1/datacenter/status'] == 1, dict(app.reads)
    for path in ('/api/clusters/c1/metrics', '/api/clusters/c1/pools', '/api/clusters/c1/datastores'):
        assert app.reads[path] == 1, (path, dict(app.reads))
    # the guest list: the cluster list round and the selected cluster's round
    assert app.reads['/api/clusters/c1/resources'] == 2, dict(app.reads)
    assert not app.errors, app.errors


def test_runtime_a_tab_in_front_polls_as_before(app):
    app.reads.clear()
    _rounds(app)
    for path in ('/api/clusters', '/api/clusters/c1/datacenter/status', '/api/clusters/c1/metrics',
                 '/api/clusters/c1/pools', '/api/clusters/c1/datastores'):
        assert app.reads[path] == 2, (path, dict(app.reads))
    assert app.reads['/api/clusters/c1/resources'] == 4, dict(app.reads)
    assert not app.errors, app.errors
