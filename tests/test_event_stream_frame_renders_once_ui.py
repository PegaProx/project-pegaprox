"""A frame of the event stream renders the page once.

The page is mounted with ReactDOM.render, where state set outside a React event is not batched:
every set of a frame rendered the whole page on its own. A resources frame of the selected
cluster (the guest list and the time of the update) rendered it twice, a metrics frame (the
node figures, the time, the known nodes) three times, and both come about once a second. The
handler of the stream runs a frame in one batch now.

In Chromium against the fake of tests/test_ha_ui.py with an event stream the test speaks for,
React's commits counted through the hook React reports them to (the one its developer tools
use). PEGAPROX_CR_BUNDLE=<file> serves another bundle. Skips without Playwright. LW Dec 2026
"""
import os

import pytest

from test_corp_redesigned_guard_ui import DETERMINISTIC, NODE_METRICS, VM, _GuardApp, _GuardServer

_BUNDLE_FILE = os.environ.get('PEGAPROX_CR_BUNDLE')
BUNDLE = open(_BUNDLE_FILE, encoding='utf-8').read() if _BUNDLE_FILE else None

GUESTS = [dict(VM, vmid=100 + i, name=f'web{i:02d}', node='pve1' if i % 2 else 'pve2') for i in range(20)]
METRICS = {'pve1': dict(NODE_METRICS['pve1']), 'pve2': dict(NODE_METRICS['pve1'])}

SSE = """(() => {
    const made = [];
    class Live {
        constructor(url) {
            this.url = String(url); this.readyState = 0;
            this.onopen = this.onmessage = this.onerror = null;
            made.push(this);
            setTimeout(() => { this.readyState = 1; this.onopen && this.onopen({}); }, 10);
        }
        addEventListener() {}
        removeEventListener() {}
        close() { this.readyState = 2; }
    }
    window.EventSource = Live;
    window.__sse = {
        made,
        say: (o) => made.filter(s => s.readyState === 1).forEach(s => s.onmessage && s.onmessage({ data: JSON.stringify(o) })),
    };
})();"""

# React reports every commit to this hook when it is there before React loads
COMMITS = """(() => {
    window.__commits = 0;
    window.__REACT_DEVTOOLS_GLOBAL_HOOK__ = {
        supportsFiber: true, isDisabled: false, renderers: new Map(),
        inject() { return 1; }, checkDCE() {}, onScheduleFiberRoot() {}, onCommitFiberUnmount() {},
        onPostCommitFiberRoot() {}, onCommitFiberRoot() { window.__commits++; },
    };
})();"""


class _Browser:
    def __init__(self, browser, scripts):
        self._browser, self._scripts = browser, scripts

    def new_context(self, **kw):
        ctx = self._browser.new_context(**kw)
        for s in self._scripts:
            ctx.add_init_script(s)
        return ctx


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
    extra = {('POST', '/api/sse/token'): (200, {'token': 'tok', 'expires_in': 600}),
             ('POST', '/api/sse/subscribe'): (200, {'success': True})}
    server = _GuardServer(layout='corporate-redesigned', bundle=BUNDLE, resources=GUESTS, metrics=METRICS, extra=extra)
    a = _GuardApp(_Browser(browser, [COMMITS, SSE]), server)
    page = a.page
    page.locator('.corp-tree-item', has_text='Testi').first.click()
    page.locator('.cr-sidebar [data-vmid="100"]').wait_for(timeout=15000)
    page.wait_for_function('() => window.__sse.made.some(s => s.readyState === 1)', timeout=10000)
    page.wait_for_timeout(500)
    yield a
    a.close()


def _commits(page, frame):
    return page.evaluate('''(frame) => {
        const before = window.__commits;
        window.__sse.say(frame);
        return window.__commits - before;
    }''', frame)


def test_runtime_a_resources_frame_renders_once(app):
    page = app.page
    assert page.evaluate('window.__commits') > 0, 'the hook saw no commit at all'
    rows = [dict(g) for g in GUESTS]
    rows[3]['cpu_percent'] = 77
    rows[3]['status'] = 'stopped'
    assert _commits(page, {'type': 'resources', 'cluster_id': 'c1', 'data': rows}) == 1
    # and it was taken: the guest is drawn stopped
    page.wait_for_function('''() => { const r = document.querySelector('.cr-sidebar [data-vmid="103"] .rounded-full');
        return r === null; }''', timeout=5000)
    assert not app.errors, app.errors


def test_runtime_a_metrics_frame_renders_once(app):
    page = app.page
    figures = {name: dict(m, cpu_percent=61.0) for name, m in METRICS.items()}
    assert _commits(page, {'type': 'metrics', 'cluster_id': 'c1', 'data': figures}) == 1
    assert not app.errors, app.errors
