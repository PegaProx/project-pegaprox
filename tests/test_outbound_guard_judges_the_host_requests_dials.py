"""The outbound URL guard judges the host that requests connects to.

is_safe_outbound_url and resolve_and_pin_url take the host from urllib.parse.urlparse(),
which reads it after the LAST '@' of the netloc. requests (urllib3) ends the authority at
the first backslash and connects to what stands before it. So

    http://127.0.0.1:<port>\\@93.184.216.34/hook

was judged as the public 93.184.216.34 (an IP literal, no DNS needed) and requests sent
the POST to 127.0.0.1:<port>. An admin's alert webhook and the failover webhook of an
operator holding only the delegable site_recovery.manage both reached loopback that way.

The guard now refuses a backslash in the authority. No real host carries one, and a
backslash after the first '/' is path, which both parsers agree on, so it stays allowed.

Real requests: a listener on loopback counts what arrives, and every connection to
anything that is not loopback is refused, so nothing leaves the machine.
"""
import http.server
import threading

import pytest
import urllib3.util.connection as u3conn
from urllib3.util import parse_url

from pegaprox.utils.url_security import SsrfError, is_safe_outbound_url, resolve_and_pin_url


class _Hits(http.server.BaseHTTPRequestHandler):
    hits = []

    def do_POST(self):
        n = int(self.headers.get('Content-Length') or 0)
        _Hits.hits.append((self.path, self.rfile.read(n)))
        self.send_response(200)
        self.send_header('Content-Length', '0')
        self.end_headers()

    def log_message(self, *a):
        pass


@pytest.fixture
def loopback_listener(monkeypatch):
    for var in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv('NO_PROXY', '*')
    real = u3conn.create_connection

    def only_loopback(address, *a, **k):
        host = address[0]
        if host not in ('127.0.0.1', 'localhost', '::1'):
            raise OSError(f'test refuses a connection to {host!r}: nothing may leave the machine')
        return real(address, *a, **k)
    monkeypatch.setattr(u3conn, 'create_connection', only_loopback)
    import urllib3.connection as u3c
    monkeypatch.setattr(u3c.connection, 'create_connection', only_loopback, raising=False)

    _Hits.hits = []
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Hits)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize('url', [
    'http://127.0.0.1:8080\\@93.184.216.34/hook',
    'http://169.254.169.254\\@93.184.216.34/latest/meta-data/',
    'https://10.0.0.5\\@93.184.216.34/',
    'http://user:pw@127.0.0.1\\@93.184.216.34/',
])
def test_a_backslash_in_the_authority_is_refused(url):
    ok, why = is_safe_outbound_url(url, allowed_schemes=('https', 'http'), allow_private=False)
    assert ok is False, f'guard said {why!r} for a URL requests sends to {parse_url(url).host}'
    with pytest.raises(SsrfError):
        resolve_and_pin_url(url, allowed_schemes=('https', 'http'))


def test_a_backslash_in_the_authority_is_refused_where_the_lan_is_allowed():
    """The private-LAN sites keep this host's loopback closed; the same trick must not open it."""
    url = 'http://127.0.0.1:8080\\@192.168.1.10/x'
    ok, why = is_safe_outbound_url(url, allowed_schemes=('http',), allow_private=True,
                                   allow_loopback=False)
    assert ok is False, why


@pytest.mark.parametrize('url', [
    'https://93.184.216.34/hook',
    'https://93.184.216.34/a\\b@127.0.0.1',
    'http://user:pw@93.184.216.34:8443/hook?x=1',
])
def test_a_url_the_guard_lets_through_names_the_host_requests_dials(url):
    """Control: plain public URLs, and a backslash in the path, still pass, and the host
    the guard judged is the one urllib3 connects to."""
    ok, why = is_safe_outbound_url(url, allowed_schemes=('https', 'http'), allow_private=False)
    assert ok is True, why
    assert parse_url(url).host == '93.184.216.34'


def test_an_alert_webhook_does_not_reach_the_loopback_of_the_instance(api, seed, loopback_listener):
    """An admin-set webhook the guard must keep off loopback (alert_webhook_allow_private is
    off) is not delivered, and the test button says so."""
    port = loopback_listener
    admin = api.as_user(seed.user('root', role='admin'))
    r = admin.post('/api/alert-channels', json={
        'name': 'x', 'type': 'generic', 'url': f'http://127.0.0.1:{port}\\@93.184.216.34/hook'})
    assert r.status_code == 200, r.get_json()
    cid = r.get_json()['channel']['id']

    t = admin.post(f'/api/alert-channels/{cid}/test')

    assert t.get_json()['success'] is False, t.get_json()
    assert _Hits.hits == [], f'the webhook was POSTed to 127.0.0.1:{port}: {_Hits.hits[0][0]!r}'

    # the plain loopback URL was refused before and still is
    r_plain = admin.post('/api/alert-channels', json={
        'name': 'y', 'type': 'generic', 'url': f'http://127.0.0.1:{port}/hook'})
    t_plain = admin.post(f'/api/alert-channels/{r_plain.get_json()["channel"]["id"]}/test')
    assert t_plain.get_json()['success'] is False
    assert _Hits.hits == []


def test_an_operator_allowed_internal_webhook_is_still_delivered(api, seed, loopback_listener,
                                                                  monkeypatch):
    """Control: with alert_webhook_allow_private on, a plain loopback webhook still arrives."""
    import pegaprox.api.helpers as helpers
    real = helpers.load_server_settings
    monkeypatch.setattr(helpers, 'load_server_settings',
                        lambda: {**(real() or {}), 'alert_webhook_allow_private': True})
    port = loopback_listener
    admin = api.as_user(seed.user('root', role='admin'))
    r = admin.post('/api/alert-channels', json={
        'name': 'ntfy', 'type': 'generic', 'url': f'http://127.0.0.1:{port}/hook'})
    cid = r.get_json()['channel']['id']

    t = admin.post(f'/api/alert-channels/{cid}/test')

    assert t.get_json()['success'] is True, t.get_json()
    assert [p for p, _ in _Hits.hits] == ['/hook']


def _plan_webhook(api, seed, url):
    """A plain operator with the delegable site_recovery.manage stores a failover webhook
    through the route; returns what the failover run reads back for it."""
    for cid in ('cluster_1', 'cluster_2'):
        api.set_manager(cid, api.make_fake_manager(cid))
    op = api.as_user(seed.user('drop', role='user', permissions=['site_recovery.manage']))
    r = op.post('/api/site-recovery/plans', json={
        'name': 'p', 'source_cluster': 'cluster_1', 'target_cluster': 'cluster_2',
        'pre_failover_webhook': url})
    assert r.status_code == 201, r.get_json()
    from pegaprox.core.db import get_db
    row = get_db().conn.execute('SELECT pre_failover_webhook FROM site_recovery_plans WHERE id = ?',
                                (r.get_json()['id'],)).fetchone()
    return row[0]


def test_the_failover_webhook_of_a_delegate_does_not_reach_the_loopback(api, seed, loopback_listener):
    """An operator holding site_recovery.manage sets the pre-failover webhook; the failover
    run (_fire_webhook, what run_failover calls first) does not POST it to loopback."""
    from pegaprox.background import site_recovery as sr
    port = loopback_listener

    stored = _plan_webhook(api, seed, f'http://127.0.0.1:{port}\\@93.184.216.34/pre')
    sr._fire_webhook(stored)
    assert _Hits.hits == [], f'the failover webhook was POSTed to 127.0.0.1:{port}: {_Hits.hits[0][0]!r}'

    plain = _plan_webhook(api, seed, f'http://127.0.0.1:{port}/pre')
    sr._fire_webhook(plain)
    assert _Hits.hits == [], 'the plain loopback webhook must not be fired'
