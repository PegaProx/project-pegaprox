"""A session that ended leaves nothing of the app in the page.

On one of PegaProx's own 401s the dashboard showed the "Session expired" prompt as an overlay
over the app, and the app stayed as it was behind it: the clusters and guests it had loaded
were in the page, readable once the overlay was taken out (dev tools, a script), and its
buttons still took clicks. The server refused every call, so nothing reached a cluster, but an
unattended browser still showed the inventory to whoever sat down at it. The Cloud layout
returns its own shell before that overlay, so there it was never shown at all.

Now the prompt is all the dashboard draws once the session is gone: the app's tree is
unmounted, and Log in signs off as before. The runtime tests drive the built bundle in
headless Chromium against the fake server of tests/test_ha_ui.py, in the three layouts, with
Playwright's clock so a poll comes round at once. They skip where Playwright is not installed.
"""
import os

import pytest

from test_ha_ui import CLUSTER, VM, _App, _FakeServer, browser  # noqa: F401

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OURS = (401, {'error': 'Unauthorized', 'code': 'AUTH_REQUIRED'})
LAYOUTS = ['modern', 'corporate-redesigned', 'cloud']
# names no text of the app contains ("Testi" is in "Testing..."), and the page text runs
# its elements together, so a name is looked for as it is
NAMES = ('qx-lab-cluster', 'qx-guest-01')
MY_CLUSTER = dict(CLUSTER, name=NAMES[0], display_name=NAMES[0])
MY_VM = dict(VM, name=NAMES[1])

# the text of the page, shown or hidden, without the text of its scripts and styles
PAGE_TEXT_JS = """() => { const page = document.body.cloneNode(true);
    page.querySelectorAll('script, style, template').forEach(n => n.remove());
    return page.textContent; }"""

# what is left in the page, shown or hidden, or to click once the prompt is taken out of it
LEFT_JS = """() => {
    const prompt = document.querySelector('[data-session-expired]');
    if (prompt) prompt.remove();
    const clickable = document.querySelectorAll('button, a[href], input, select, textarea, [role="button"], [onclick]');
    // the page's own scripts are text too, and the bundle carries sample names of its own
    const page = document.body.cloneNode(true);
    page.querySelectorAll('script, style, template').forEach(n => n.remove());
    return { text: page.textContent, clickable: clickable.length,
             shell: document.querySelectorAll('header, .cloud-shell, nav, aside').length };
}"""


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


@pytest.fixture
def signed_in(browser):
    apps = []

    def _open(layout):
        server = _FakeServer(role='standalone', layout=layout, clusters=[MY_CLUSTER], resources=[MY_VM])
        app = _App(browser, server, clock=True)
        apps.append(app)
        # in the page, seen or not (Cloud keeps the cluster in a select)
        app.page.wait_for_function(f"() => ({PAGE_TEXT_JS})().includes('{NAMES[0]}')", timeout=10000)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def _end_session(app):
    """The server restarted: every read the page made so far, the next time round, answers
    our own 401. Which poll comes first differs by layout, so it is every one of them."""
    for method, path in set(app.server.calls):
        if method == 'GET' and not path.startswith('/api/auth/'):
            app.server.extra[(method, path)] = OURS
    app.server.extra[('POST', '/api/sse/token')] = OURS
    for _ in range(60):
        if app.page.locator('[data-session-expired]').count():
            break
        app.page.clock.run_for(2000)
        app.page.wait_for_timeout(50)
    app.page.locator('[data-session-expired]').wait_for(timeout=5000)
    app.page.wait_for_timeout(300)


def _errors(app):
    # the stream is not mocked here and fails, and the refused reads say so on the console
    return [e for e in app.errors if not e.startswith('console: SSE error') and '401' not in e
            and 'Unauthorized' not in e]


# --- source --------------------------------------------------------------------------------

def test_the_prompt_is_returned_instead_of_the_app():
    dash = _read('web', 'src', 'dashboard.js')
    start = dash.index('function PegaProxDashboard() {')
    body = dash[start:dash.index('\n        }\n', dash.index('{showTaskBar && (', start))]
    early = body.index('if (sessionExpired) return ReactDOM.createPortal(')
    main = body.index("return (\n                <div className={`min-h-screen bg-proxmox-darker")
    cloud = body.index('if (isCloud) {')
    assert early < cloud < main
    # the prompt exists once, and no longer inside the app's own tree
    assert body.count('data-session-expired') == 1
    assert body[main:].count('sessionExpired') == 0


def test_the_bundle_was_rebuilt():
    bundle = _read('web', 'index.html').replace(' ', '')
    assert 'if(sessionExpired)returnReactDOM.createPortal(' in bundle


# --- runtime -------------------------------------------------------------------------------

@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_nothing_of_the_app_is_left_behind_the_prompt(signed_in, layout):
    app = signed_in(layout)
    before = app.page.evaluate(PAGE_TEXT_JS)
    assert NAMES[0] in before
    _end_session(app)
    prompt = app.page.locator('[data-session-expired]')
    assert prompt.count() == 1
    assert 'Session expired' in prompt.inner_text()
    left = app.page.evaluate(LEFT_JS)
    for name in NAMES:
        at = left['text'].find(name)
        assert at < 0, f"{name} is still in the page: ...{left['text'][max(0, at - 200):at + 200]}..."
    assert left['clickable'] == 0, left
    assert left['shell'] == 0, left
    assert not _errors(app), _errors(app)


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_log_in_still_signs_off(signed_in, layout):
    app = signed_in(layout)
    _end_session(app)
    app.page.locator('[data-session-expired] button').click()
    deadline = 40
    while deadline and ('POST', '/api/auth/logout') not in app.server.calls:
        app.page.wait_for_timeout(100)
        deadline -= 1
    assert ('POST', '/api/auth/logout') in app.server.calls
    app.page.wait_for_timeout(500)
    assert app.page.locator('[data-session-expired]').count() == 0
