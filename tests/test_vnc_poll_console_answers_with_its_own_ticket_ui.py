"""The polling console answers RFB with the ticket of its own vncproxy session.

In Stable Mode the console asks GET .../console?stable=1 for its ticket and opens the WebSocket.
Where that socket cannot get through, the polling fallback asks for a second handle, whose
vncproxy session is another one with another ticket, and the poll socket reaches that session.
RFB was still given the first ticket: the guest's VNC refused it and the console never opened.

Driven in headless Chromium against the fake server of test_ha_ui, with the real Stable Mode
sockets (vnc_secure_socket.js): the WebSocket mocked open, or polling forced and its routes
answered here. The page is served on the https address of the fake (the sockets need
crypto.subtle, which only a secure page has). noVNC is a stand-in that notes the password it is
constructed with and the one it is sent when it asks for credentials.
MK Dec 2026
"""
import base64
import json
import re

import pytest

from test_ha_ui import BASE, CLUSTER, SSE_TOKEN, VM, _App, _FakeServer, browser  # noqa: F401

SECURE = BASE.replace('http://', 'https://', 1)
GUEST = '/api/clusters/c1/vms/pve1/qemu/100'
KEY = base64.b64encode(bytes(range(32))).decode()
# noVNC as far as the console uses it: the password it was given, and the one it is sent
RFB_STAND_IN = """
window.__rfb = [];
window.RFB = class {
    constructor(target, sock, opts) {
        this.l = {};
        window.__rfb.push({ given: opts && opts.credentials ? opts.credentials.password : null, sent: null });
        this.n = window.__rfb.length - 1;
        setTimeout(() => this.l.credentialsrequired && this.l.credentialsrequired({ detail: { types: ['password'] } }), 50);
    }
    addEventListener(type, fn) { this.l[type] = fn; }
    removeEventListener() {}
    sendCredentials(c) { window.__rfb[this.n].sent = c && c.password; }
    disconnect() {}
    focus() {}
    blur() {}
};
"""


class _Request:
    """The request as the fake server reads it: on its http address."""

    def __init__(self, request):
        self._request = request

    @property
    def url(self):
        return self._request.url.replace(SECURE, BASE, 1)

    def __getattr__(self, name):
        return getattr(self._request, name)


class _Route:
    def __init__(self, route):
        self._route = route
        self.request = _Request(route.request)

    def __getattr__(self, name):
        return getattr(self._route, name)


class _SecureServer(_FakeServer):
    """The fake server, on its https address as well."""

    def handle(self, route):
        return super().handle(_Route(route))


@pytest.fixture
def console(browser):  # noqa: F811
    apps = []

    def _open(transport):
        server = _SecureServer(role='active', layout='modern', clusters=[CLUSTER], resources=[VM],
                               extra={**SSE_TOKEN, ('POST', '/api/ws/token'): (200, {'token': 'ws-token'})})
        app = _App(browser, server)
        apps.append(app)
        app.tickets, app.polls, app.held = [], [], []
        page = app.page

        def ticket(route, request):
            n = len(app.tickets) + 1
            app.tickets.append(request.url)
            body = {'success': True, 'ticket': f'PVEVNC:TICKET-{n}', 'port': 5900 + n, 'keymap': '',
                    'stable': {'session_id': f'enc-{n}', 'key_b64': KEY}}
            route.fulfill(status=200, body=json.dumps(body), headers={'Content-Type': 'application/json'})

        def poll(route, request):
            body = json.loads(request.post_data or '{}')
            app.polls.append(body)
            if body.get('action') == 'recv':
                # nothing comes from the guest: the read stays out, as a long poll does
                app.held.append(route)
                return
            answer = {'ok': True, 'poll_id': 'poll-1', 'transport': 'http-polling'} if body.get('action') == 'open' \
                else {'ok': True}
            route.fulfill(status=200, body=json.dumps(answer), headers={'Content-Type': 'application/json'})
        page.route(re.compile(r'.*' + re.escape(GUEST) + r'/console(\?.*)?$'), ticket)
        page.route(re.compile(r'.*' + re.escape(GUEST) + r'/vnc-poll$'), poll)
        # the WebSocket of the console, open and quiet
        page.route_web_socket(re.compile(r'.*/vncwebsocket.*'), lambda ws: None)
        seed = {'pegaprox-vnc-stable-mode': '1', 'pegaprox_sponsor_v2:admin': '99999999999999',
                'pegaprox-shortcuts-hint-shown': '1'}
        if transport == 'poll':
            seed['pegaprox-vnc-force-polling'] = '1'
        app.ctx.add_init_script('(() => { try { const s = %s; for (const k of Object.keys(s)) localStorage.setItem(k, s[k]); } '
                                'catch (e) {} })();' % json.dumps(seed) + RFB_STAND_IN)
        page.goto(SECURE + '/?console=c1:qemu:100:pve1', wait_until='load')
        assert page.evaluate('() => window.isSecureContext && !!(window.crypto && window.crypto.subtle)')
        return app
    yield _open
    for app in apps:
        for route in getattr(app, 'held', []):
            try:
                route.abort()
            except Exception:
                pass
        app.ctx.close()


def _rfb(app):
    page = app.page
    for _ in range(100):
        got = page.evaluate('() => window.__rfb || []')
        if got and got[-1]['sent']:
            return got
        page.wait_for_timeout(100)
    return page.evaluate('() => window.__rfb || []')


def test_runtime_the_polling_console_answers_with_the_ticket_of_the_session_it_reaches(console):
    app = console('poll')
    got = _rfb(app)
    assert len(app.tickets) == 2 and all('stable=1' in u for u in app.tickets), app.tickets
    opened = [p for p in app.polls if p.get('action') == 'open']
    # the poll socket reaches the session of the second ticket
    assert opened and opened[0]['pve_ticket'] == 'PVEVNC:TICKET-2' and opened[0]['enc_session'] == 'enc-2', opened
    assert got == [{'given': 'PVEVNC:TICKET-2', 'sent': 'PVEVNC:TICKET-2'}], got
    assert not [e for e in app.errors if 'pageerror' in e], app.errors


def test_runtime_the_websocket_console_keeps_the_first_ticket(console):
    app = console('ws')
    got = _rfb(app)
    assert len(app.tickets) == 1, app.tickets
    assert app.polls == []
    assert got == [{'given': 'PVEVNC:TICKET-1', 'sent': 'PVEVNC:TICKET-1'}], got
    assert not [e for e in app.errors if 'pageerror' in e], app.errors
