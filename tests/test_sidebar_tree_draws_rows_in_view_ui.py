"""A long guest list of the sidebar tree draws the rows in view, not every guest.

At 10k guests the inline tree of Corporate Redesigned drew a row per guest, about 60k elements,
sorted the list again on every render and built every row again with each frame of the event
stream: up to a second of the main thread per frame. A list of more than 200 guests draws the
rows in view and a margin now, with a spacer above and below that stand in for the rest, and
the sorted list is kept until the guests, the filter or the search change.

In Chromium against the fake of tests/test_ha_ui.py: what is drawn at 10k guests and how high
the tree is, a row in the middle at the place and position the whole list gives it, End, Home
and the arrow keys past the edge of what is drawn, what one frame of the event stream builds
and sorts, and a short list that is drawn whole as before. PEGAPROX_CR_BUNDLE=<file> serves
another bundle. Skips without Playwright. LW Dec 2026
"""
import os

import pytest

from test_corp_redesigned_guard_ui import DETERMINISTIC, NODE_METRICS, VM, _GuardApp, _GuardServer

LAYOUT = 'corporate-redesigned'
_BUNDLE_FILE = os.environ.get('PEGAPROX_CR_BUNDLE')
BUNDLE = open(_BUNDLE_FILE, encoding='utf-8').read() if _BUNDLE_FILE else None

NODES = 20
BIG = 10000
STEP = 7919  # coprime to BIG: guest i is named g{i * STEP % BIG}, so sorted by name the order is shuffled


def _guests(n):
    return [dict(VM, vmid=1000 + i, name=f'g{(i * STEP) % n:05d}', node=f'pve{1 + i % NODES}',
                 type='qemu' if i % 4 else 'lxc') for i in range(n)]


def _vmid_of(k, n=BIG):
    """The vmid of the guest that is k-th by name."""
    return 1000 + (k * pow(STEP, -1, n)) % n


METRICS = {f'pve{i}': dict(NODE_METRICS['pve1']) for i in range(1, NODES + 1)}

# an event stream the test speaks for (as in test_corp_redesigned_tasks_ui.py)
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

# what the group of the cluster holds: the guest rows drawn, the rows the spacers stand for, its height
GROUP = """() => {
    const g = document.querySelector('.cr-sidebar .corp-inline-tree');
    if (!g) return null;
    const rest = Array.from(g.querySelectorAll('[data-tree-rest]')).map(e => Number(e.getAttribute('data-tree-rest')));
    const guests = g.querySelectorAll('[role=treeitem][data-vmid]');
    const lead = g.querySelectorAll('[role=treeitem]:not([data-vmid])').length;
    return { drawn: guests.length, rest, lead, height: g.getBoundingClientRect().height,
             row: guests.length ? guests[0].getBoundingClientRect().height : 0,
             sidebar: document.querySelector('.pp-sidebar.cr-sidebar').getElementsByTagName('*').length };
}"""

BOX = """() => {
    let p = document.querySelector('.cr-sidebar .corp-inline-tree');
    while (p && !['auto', 'scroll'].includes(getComputedStyle(p).overflowY)) p = p.parentElement;
    return p;
}"""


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


class _Browser:
    """The browser with init scripts in every context it opens (the event stream fake)."""

    def __init__(self, browser, scripts):
        self._browser, self._scripts = browser, scripts

    def new_context(self, **kw):
        ctx = self._browser.new_context(**kw)
        for s in self._scripts:
            ctx.add_init_script(s)
        return ctx


@pytest.fixture
def open_app(browser):
    apps = []

    def _open(n, sse=False):
        extra = {('POST', '/api/sse/token'): (200, {'token': 'tok', 'expires_in': 600}),
                 ('POST', '/api/sse/subscribe'): (200, {'success': True})} if sse else {}
        server = _GuardServer(layout=LAYOUT, bundle=BUNDLE, resources=_guests(n), metrics=METRICS, extra=extra)
        app = _GuardApp(_Browser(browser, [SSE] if sse else []), server)
        apps.append(app)
        page = app.page
        page.locator('.corp-tree-item', has_text='Testi').first.click()
        page.wait_for_function(f'''() => {{
            const g = document.querySelector('.cr-sidebar .corp-inline-tree');
            if (!g) return false;
            const held = Array.from(g.querySelectorAll('[data-tree-rest]')).reduce((n, e) => n + Number(e.getAttribute('data-tree-rest')), 0);
            return g.querySelectorAll('[role=treeitem][data-vmid]').length + held === {n};
        }}''', timeout=30000)
        return app
    yield _open
    for app in apps:
        app.close()


def _active(page):
    return page.evaluate('''() => { const a = document.activeElement;
        return a ? { vmid: a.getAttribute('data-vmid'), level: a.getAttribute('aria-level'), text: a.innerText.trim() } : null; }''')


def _in_view(page, vmid):
    return page.evaluate('''([box, vmid]) => {
        const b = (new Function('return (' + box + ')()'))();
        const r = document.querySelector(`.cr-sidebar [data-vmid="${vmid}"]`);
        if (!b || !r) return false;
        const vb = b.getBoundingClientRect(), vr = r.getBoundingClientRect();
        return vr.top >= vb.top - 1 && vr.bottom <= vb.bottom + 1;
    }''', [BOX, str(vmid)])


def _no_errors(app):
    assert not app.errors, app.errors


def test_runtime_10k_guests_draw_the_rows_in_view_at_the_height_of_all(open_app):
    app = open_app(BIG)
    page = app.page
    g = page.evaluate(GROUP)
    # the rows in view and a margin, not ten thousand; the spacers stand for the rest
    assert 0 < g['drawn'] <= 150, g
    assert g['drawn'] + sum(g['rest']) == BIG, g
    assert g['sidebar'] < 3000, g
    # the tree is as high as with every row drawn, so the scrollbar says what it said
    assert g['row'] > 0
    assert abs(g['height'] - (g['lead'] + BIG) * g['row']) <= 2, g
    _no_errors(app)


def test_runtime_a_row_in_the_middle_comes_in_at_its_place(open_app):
    app = open_app(BIG)
    page = app.page
    g = page.evaluate(GROUP)
    k = 5000
    vmid = _vmid_of(k)
    assert page.locator(f'.cr-sidebar [data-vmid="{vmid}"]').count() == 0
    # scroll the sidebar to where the whole list has guest k
    page.evaluate('''([box, at]) => {
        const b = (new Function('return (' + box + ')()'))();
        const g = document.querySelector('.cr-sidebar .corp-inline-tree');
        b.scrollTop += g.getBoundingClientRect().top + at - b.getBoundingClientRect().top - 200;
    }''', [BOX, (g['lead'] + k) * g['row']])
    page.wait_for_selector(f'.cr-sidebar [data-vmid="{vmid}"]', timeout=5000)
    row = page.evaluate('''(vmid) => {
        const g = document.querySelector('.cr-sidebar .corp-inline-tree');
        const r = document.querySelector(`.cr-sidebar [data-vmid="${vmid}"]`);
        return { off: r.getBoundingClientRect().top - g.getBoundingClientRect().top, text: r.innerText.trim(),
                 pos: r.getAttribute('aria-posinset'), size: r.getAttribute('aria-setsize') };
    }''', str(vmid))
    assert row['text'] == f'g{k:05d}', row
    assert abs(row['off'] - (g['lead'] + k) * g['row']) <= 1, row
    # its place in the group, which the rows drawn alone would not tell
    assert row['pos'] == str(g['lead'] + k + 1) and row['size'] == str(g['lead'] + BIG), row
    assert _in_view(page, vmid)
    assert page.evaluate(GROUP)['drawn'] <= 150
    _no_errors(app)


def test_runtime_end_home_and_the_arrows_reach_rows_not_drawn_yet(open_app):
    app = open_app(BIG)
    page = app.page
    last = _vmid_of(BIG - 1)
    assert page.locator(f'.cr-sidebar [data-vmid="{last}"]').count() == 0
    page.locator('.cr-sidebar [role=treeitem][aria-level="1"]', has_text='Testi').first.focus()
    page.keyboard.press('End')
    assert _active(page)['vmid'] == str(last)
    assert _in_view(page, last)
    page.keyboard.press('ArrowUp')
    assert _active(page)['vmid'] == str(_vmid_of(BIG - 2))
    page.keyboard.press('Home')
    assert _active(page)['level'] == '1'
    # down from the first guest past the margin drawn below the view, row by row
    first = _vmid_of(0)
    page.locator(f'.cr-sidebar [data-vmid="{first}"]').focus()
    for k in range(1, 81):
        page.keyboard.press('ArrowDown')
        assert _active(page)['vmid'] == str(_vmid_of(k)), k
    assert _in_view(page, _vmid_of(80))
    _no_errors(app)


def test_runtime_a_frame_of_the_stream_builds_the_rows_in_view_and_sorts_nothing(open_app):
    app = open_app(BIG, sse=True)
    page = app.page
    page.wait_for_function('() => window.__sse.made.some(s => s.readyState === 1)', timeout=10000)
    # a metrics frame of the selected cluster: the guests stay as they are
    frame = {'type': 'metrics', 'cluster_id': 'c1', 'data': METRICS}
    built = page.evaluate('''(frame) => {
        const ce = React.createElement, lc = String.prototype.localeCompare;
        let made = 0, compared = 0;
        React.createElement = function () { made++; return ce.apply(this, arguments); };
        String.prototype.localeCompare = function () { compared++; return lc.apply(this, arguments); };
        try { window.__sse.say(frame); } finally { React.createElement = ce; String.prototype.localeCompare = lc; }
        return { made, compared };
    }''', frame)
    # every row of the list was built again (six elements and more each) and the list sorted
    # again (some 120k comparisons per render); now the rows in view and no sort of the guests
    assert built['made'] < BIG, built
    assert built['compared'] < BIG, built
    _no_errors(app)


def test_runtime_a_short_list_is_drawn_whole_as_before(open_app):
    app = open_app(150)
    page = app.page
    g = page.evaluate(GROUP)
    assert g['drawn'] == 150 and g['rest'] == [], g
    assert page.locator('.cr-sidebar [role=treeitem][data-vmid][aria-posinset]').count() == 0
    _no_errors(app)
