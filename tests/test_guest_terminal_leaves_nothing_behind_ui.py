"""A closed guest terminal leaves nothing behind.

The terminal of a guest (PveTermProxyTerminal: the LXC shell and the xterm mode of the console)
put a resize listener on the window and never took it off. Every terminal opened and closed kept
its listener, and through it the disposed xterm with its scrollback, the fit addon and the
socket, until the page was reloaded: about 2 MB per closed terminal that had shown 2000 lines.
And a terminal closed while it still connected went on after its close: once the ticket and
the token came back it opened the socket to the guest's shell, which nothing closed any more.

The component is compiled from web/src/node_modals.js with the Babel the repo ships and drawn
with the bundled React, xterm and fit addon in headless Chromium; fetch and WebSocket are stand-ins
the test holds. Skips without Playwright.
"""
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = 'http://harness.test'


def _component():
    with open(os.path.join(ROOT, 'web', 'src', 'node_modals.js'), encoding='utf-8') as fh:
        src = fh.read()
    start = src.index('        function PveTermProxyTerminal(')
    return src[start:src.index('        function LxcShellModal(', start)]


# what the component reads from the rest of the bundle, the window's resize listeners counted,
# and fetch and WebSocket played by the test: hold('termproxy') keeps that answer back
HARNESS = """<!DOCTYPE html><html><head>
<script src="/static/js/react.production.min.js"></script>
<script src="/static/js/react-dom.production.min.js"></script>
<script src="/static/js/babel.min.js"></script>
</head><body><div id="root" style="width:900px;height:500px"></div>
<script>
const { useState, useEffect, useRef } = React;
const API_URL = '/api';
const SRI_HASHES = {};
const fedConsoleUrl = () => null;
const useTranslation = () => ({ t: k => k });
const useAuth = () => ({ sessionId: 'sid' });
const resize = new Set();
const add = window.addEventListener, remove = window.removeEventListener;
window.addEventListener = function (type, fn, o) { if (type === 'resize') resize.add(fn); return add.call(this, type, fn, o); };
window.removeEventListener = function (type, fn, o) { if (type === 'resize') resize.delete(fn); return remove.call(this, type, fn, o); };
window.__resizeListeners = () => resize.size;
const held = {}, holding = new Set();
window.__hold = (what) => holding.add(what);
window.__release = (what) => { holding.delete(what); (held[what] || []).forEach(go => go()); held[what] = []; };
const answers = { termproxy: { success: true, ticket: 'PVEVNC:x', port: 5900, host: 'pve1', user: 'root@pam' }, 'ws/token': { token: 'tok' } };
window.fetch = (url) => {
    const what = String(url).endsWith('/termproxy') ? 'termproxy' : String(url).endsWith('/ws/token') ? 'ws/token' : null;
    const reply = () => new Response(JSON.stringify(what ? answers[what] : {}), { status: what ? 200 : 404 });
    if (what && holding.has(what)) return new Promise(res => (held[what] = held[what] || []).push(() => res(reply())));
    return Promise.resolve(reply());
};
window.__sockets = [];
class Sock {
    constructor(url) {
        this.url = url; this.readyState = 0; this.closed = false; window.__sockets.push(this);
        setTimeout(() => {
            if (this.closed) return;
            this.readyState = 1; this.onopen && this.onopen();
            this.onmessage && this.onmessage({ data: JSON.stringify({ status: 'connected' }) });
            let s = ''; for (let i = 0; i < 300; i++) s += 'line ' + i + '\\r\\n';
            this.onmessage && this.onmessage({ data: s });
        }, 10);
    }
    send() {}
    close() { this.closed = true; this.readyState = 3; }
}
Sock.OPEN = 1; Sock.CLOSED = 3;
window.WebSocket = Sock;
</script>
<script type="text/babel" data-presets="react">
%s
window.__mount = (key) => ReactDOM.render(<PveTermProxyTerminal key={key} vm={{ vmid: 100 + key, node: 'pve1', type: 'lxc' }} clusterId="c1" addToast={() => {}} />, document.getElementById('root'));
window.__unmount = () => ReactDOM.unmountComponentAtNode(document.getElementById('root'));
window.__ready = true;
</script></body></html>"""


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
        br = pw.chromium.launch(headless=True)
    except Exception as e:
        pw.stop()
        pytest.skip(f'no Chromium for Playwright: {e}')
    yield br
    br.close()
    pw.stop()


@pytest.fixture
def page(browser):
    html = HARNESS % _component()

    def serve(route):
        path = re.sub(r'^https?://[^/]+', '', route.request.url).split('?')[0]
        if path in ('/', '/index.html'):
            return route.fulfill(status=200, body=html, headers={'Content-Type': 'text/html; charset=utf-8'})
        fp = os.path.join(ROOT, path.lstrip('/'))
        if path.startswith('/static/') and os.path.isfile(fp):
            with open(fp, 'rb') as fh:
                ctype = 'text/css' if fp.endswith('.css') else 'application/javascript'
                return route.fulfill(status=200, body=fh.read(), headers={'Content-Type': ctype})
        return route.fulfill(status=404, body='')

    ctx = browser.new_context(viewport={'width': 1200, 'height': 800})
    p = ctx.new_page()
    p.errors = []
    p.on('pageerror', lambda e: p.errors.append(str(e)))
    p.route('**/*', serve)
    p.goto(BASE + '/', wait_until='load')
    p.wait_for_function('window.__ready === true', timeout=60000)
    yield p
    ctx.close()


def test_runtime_closed_terminals_keep_no_resize_listener(page):
    base = page.evaluate('window.__resizeListeners()')
    for i in range(5):
        page.evaluate(f'window.__mount({i})')
        page.wait_for_function(f'''() => window.__sockets.length === {i + 1} && window.__sockets[{i}].readyState === 1
            && document.querySelector('.xterm-rows') && document.querySelector('.xterm-rows').innerText.includes('line 299')''',
                               timeout=15000)
        # an open terminal follows the window
        assert page.evaluate('window.__resizeListeners()') >= base + 1
        page.evaluate('window.__unmount()')
    assert page.evaluate('window.__resizeListeners()') == base
    assert page.evaluate('window.__sockets.every(s => s.closed)')
    # a resize after all of them were closed touches none
    page.evaluate('window.dispatchEvent(new Event("resize"))')
    assert not page.errors, page.errors


@pytest.mark.parametrize('held', ['termproxy', 'ws/token'])
def test_runtime_a_terminal_closed_while_connecting_opens_no_socket(page, held):
    base = page.evaluate('window.__resizeListeners()')
    page.evaluate(f'window.__hold({held!r})')
    page.evaluate('window.__mount(0)')
    page.wait_for_function('() => !!document.querySelector(".xterm")', timeout=15000)
    page.wait_for_timeout(200)
    assert page.evaluate('window.__sockets.length') == 0
    page.evaluate('window.__unmount()')
    # the answer comes in after the close
    page.evaluate(f'window.__release({held!r})')
    page.wait_for_timeout(500)
    assert page.evaluate('window.__sockets.length') == 0, 'a socket was opened for a closed terminal'
    assert page.evaluate('window.__resizeListeners()') == base
    assert not page.errors, page.errors
