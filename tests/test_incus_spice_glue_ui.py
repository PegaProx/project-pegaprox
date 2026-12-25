"""The glue of the SPICE console page (static/js/pegaprox-spice.js) around the vendored
spice-html5, in headless Chromium: it opens the session's socket at the path the session
route answered, spice-html5 links its main channel there, the close code the relay ends a
socket with reaches the page (4409: another client holds the console), and the address of
the socket, which spice-html5 writes into the browser console and its message element on
errors, never gets there.

The files come from the checkout, the relay is played by Playwright's WebSocket routing.
LW Dec 2026 (#542)
"""
import mimetypes
import os
import re

import pytest

from test_ha_ui import browser  # noqa: F401

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORIGIN = 'http://spice.test'
SID = 'Zq3xV9-kT1mB7wQ2nR5sY8uA0cE4gI6oP_LdHfJjKlM'
PATH = f'/api/clusters/inc0spice/incus/spice/{SID}/ws'

PAGE = """<!doctype html><html><head><meta charset="utf-8"></head><body>
<div id="screen"></div><div id="msg"></div>
<script type="module" src="/static/js/pegaprox-spice.js"></script>
</body></html>"""


def _serve(route):
    path = route.request.url[len(ORIGIN):].split('?', 1)[0]
    if path == '/':
        return route.fulfill(status=200, content_type='text/html', body=PAGE)
    full = os.path.realpath(os.path.join(ROOT, path.lstrip('/')))
    static = os.path.join(ROOT, 'static') + os.sep
    if not full.startswith(static) or not os.path.isfile(full):
        return route.fulfill(status=404, body='')
    ctype = 'text/javascript' if full.endswith('.js') else (mimetypes.guess_type(full)[0] or 'text/plain')
    with open(full, 'rb') as f:
        return route.fulfill(status=200, content_type=ctype, body=f.read())


@pytest.fixture
def page(browser):
    ctx = browser.new_context()
    pg = ctx.new_page()
    pg.console_lines = []
    pg.on('console', lambda m: pg.console_lines.append(m.text))
    pg.route(f'{ORIGIN}/**', _serve)
    yield pg
    ctx.close()


def _open(page):
    page.goto(f'{ORIGIN}/')
    page.wait_for_function('() => !!window.PegaproxSpice', timeout=10000)
    page.evaluate("""(path) => {
        window.__closed = null; window.__errors = [];
        window.__handle = window.PegaproxSpice.open({path, screenId: 'screen', messageId: 'msg',
            onclose: (ev) => { window.__closed = ev; },
            onerror: (e) => { window.__errors.push(e.message); }});
    }""", PATH)


def _seen(page):
    """Everything spice-html5 and the glue showed: the console and the message element. Not
    the line Chromium itself prints for a socket that did not connect ("WebSocket
    connection to '<url>' failed"), as for every console: no script can change it, and the
    address in it holds the session id only."""
    own = [t for t in page.console_lines if not t.startswith('WebSocket connection to ')]
    return '\n'.join(own) + '\n' + page.evaluate("() => document.getElementById('msg').innerText")


def test_runtime_the_main_channel_links_at_the_session_path_and_the_close_code_reaches_the_page(page):
    sockets = []

    def relay(ws):
        rec = {'url': ws.url, 'sent': []}
        sockets.append(rec)

        def got(message):
            rec['sent'].append(message)
            # the main channel's link message: the relay finds the console busy
            ws.close(code=4409, reason='Another client holds the console of VM 101')
        ws.on_message(got)
    page.route_web_socket(re.compile(r'.*/incus/spice/.*'), relay)
    _open(page)
    page.wait_for_function('() => window.__closed !== null', timeout=10000)
    assert [s['url'] for s in sockets] == [f'ws://spice.test{PATH}']
    link = sockets[0]['sent'][0]
    assert isinstance(link, (bytes, bytearray)) and link[:4] == b'REDQ' and link[20] == 1, link[:24]
    assert page.evaluate('() => window.__closed') == {'code': 4409,
                                                       'reason': 'Another client holds the console of VM 101'}
    assert page.evaluate('() => window.__errors.length') >= 1
    assert SID not in _seen(page)


def test_runtime_the_address_of_the_socket_never_reaches_the_console_or_the_message_element(page):
    """No relay behind the path (spice.test does not resolve): spice-html5 says it cannot
    connect, with the URL, in the console and the message element; the glue takes the
    address out of both."""
    _open(page)
    page.wait_for_function('() => window.__closed !== null || window.__errors.length > 0', timeout=10000)
    page.wait_for_timeout(300)
    seen = _seen(page)
    # what spice-html5 said is there, without the address
    assert "Can't connect to websocket on URL: [console socket]" in seen, seen
    assert SID not in seen and '/incus/spice/' not in seen
    assert page.evaluate('() => window.__errors.length') >= 1


def test_runtime_a_path_that_is_no_spice_socket_is_refused_before_anything_connects(page):
    sockets = []
    page.route_web_socket(re.compile(r'.*'), lambda ws: sockets.append(ws.url))
    page.goto(f'{ORIGIN}/')
    page.wait_for_function('() => !!window.PegaproxSpice', timeout=10000)
    for bad in ('/api/ws/updates', 'wss://elsewhere.example/x', PATH + '?token=x', '/api/clusters/a/b/../incus/spice/x/ws'):
        msg = page.evaluate("""(p) => { try { window.PegaproxSpice.open({path: p, screenId: 'screen'}); return 'opened'; }
                                         catch (e) { return e.message; } }""", bad)
        assert msg == 'Not the socket of a SPICE console', bad
    assert sockets == []


def test_runtime_redact_takes_out_the_socket_address_in_any_form(page):
    page.goto(f'{ORIGIN}/')
    page.wait_for_function('() => !!window.PegaproxSpice', timeout=10000)
    text = page.evaluate("""(sid) => window.PegaproxSpice.redact(
        "Can't connect to websocket on URL: wss://pegaprox.example:5000/api/clusters/c1/incus/spice/" + sid +
        "/ws; Connected to ws://h/api/clusters/c1/incus/spice/" + sid + "/ws and /api/clusters/c1/incus/spice/" + sid + "/ws")""",
                         SID)
    assert SID not in text and text.count('[console socket]') == 3
