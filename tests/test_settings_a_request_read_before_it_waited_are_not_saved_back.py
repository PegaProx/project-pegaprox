"""Server settings a request read before it waited are not the ones it stores afterwards.

save_server_settings() stores each key of the dict it gets. The ACME request loaded every
setting, waited for its body, and stored every setting again, so a change another admin
saved in that gap was put back without a word, and it is the client that decides how long
its body is on the way. A second factor just made mandatory went off again, a password
policy just tightened was loose again. The save after the CA exchange did the same across a
longer wait. The ACME routes read their body first now and store their own keys (domain,
acme_*, ssl_enabled) and no other; the settings save and the alert channels read their body
first as well, and the update mail stores the one key it changes.
"""
import flask
import pytest

import pegaprox.api.helpers as helpers
import pegaprox.background.alerts as alerts
import pegaprox.core.acme as acme

ACME_REQUEST = {'domain': 'pegaprox.example', 'email': 'ops@example.org'}
HARDENED = {'force_2fa': True, 'password_min_length': 14}


def _stored(*keys):
    settings = helpers.load_server_settings()
    return {k: settings.get(k) for k in keys}


def _saved_while_the_body_arrives(monkeypatch, change):
    """The body of the next request is slow, and `change` is stored before it has come in."""
    read = flask.Request.get_json
    pending = [change]

    def get_json(self, *args, **kwargs):
        if pending:
            assert helpers.save_server_settings(pending.pop())
        return read(self, *args, **kwargs)
    monkeypatch.setattr(flask.Request, 'get_json', get_json)


@pytest.fixture
def admin(api, seed):
    client = api.as_user(seed.user('root', role='admin'))
    # force_2fa has no default; the Security page sends it along with every save
    assert client.post('/api/settings/server', json={'force_2fa': False}).status_code == 200
    return client


@pytest.fixture
def certificates(api, seed, admin):
    """Whoever the ACME routes let in: admin.settings and node.certificate, unconfined."""
    return api.as_user(seed.user('certs', role='viewer', permissions=['admin.settings', 'node.certificate']))


def test_an_acme_request_keeps_what_was_saved_while_its_body_arrived(certificates, monkeypatch):
    monkeypatch.setattr(acme, 'request_certificate', lambda *a, **k: {'success': False, 'message': 'refused'})
    _saved_while_the_body_arrives(monkeypatch, HARDENED)
    r = certificates.post('/api/settings/acme/request', json=ACME_REQUEST)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _stored(*HARDENED) == HARDENED
    assert _stored('domain', 'acme_email', 'acme_enabled') == {
        'domain': 'pegaprox.example', 'acme_email': 'ops@example.org', 'acme_enabled': True}


def test_an_acme_request_keeps_what_was_saved_during_the_exchange(certificates, monkeypatch):
    def request_certificate(*args, **kwargs):
        assert helpers.save_server_settings(HARDENED)
        return {'success': True, 'expires': '2099-01-01'}
    monkeypatch.setattr(acme, 'request_certificate', request_certificate)
    r = certificates.post('/api/settings/acme/request', json=ACME_REQUEST)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _stored(*HARDENED) == HARDENED
    assert _stored('ssl_enabled') == {'ssl_enabled': True}


def test_the_acme_routes_save_their_own_keys_only(certificates, monkeypatch):
    import pegaprox.api.settings as settings_api
    saved = []
    monkeypatch.setattr(settings_api, 'save_server_settings', lambda s: saved.extend(s) or True)
    monkeypatch.setattr(acme, 'request_certificate', lambda *a, **k: {'success': True})
    monkeypatch.setattr(acme, 'complete_dns01_challenge', lambda *a, **k: {'success': True})
    assert certificates.post('/api/settings/acme/request', json=ACME_REQUEST).status_code == 200
    assert 'domain' in saved and 'acme_email' in saved and 'ssl_enabled' in saved
    assert [k for k in saved if k not in ('domain', 'ssl_enabled') and not k.startswith('acme_')] == []
    del saved[:]
    assert certificates.post('/api/settings/acme/dns/complete', json={'challenge_id': 'c1'}).status_code == 200
    assert saved == ['ssl_enabled']


def test_a_settings_save_keeps_what_was_saved_while_its_body_arrived(admin, monkeypatch):
    _saved_while_the_body_arrives(monkeypatch, HARDENED)
    r = admin.post('/api/settings/server', json={'strict_session_ip': True})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _stored(*HARDENED, 'strict_session_ip') == dict(HARDENED, strict_session_ip=True)


def test_alert_channels_keep_what_was_saved_while_their_body_arrived(admin, monkeypatch):
    _saved_while_the_body_arrives(monkeypatch, HARDENED)
    r = admin.post('/api/alert-channels', json={'name': 'ops', 'url': 'https://hooks.example/T0/SECRET'})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _stored(*HARDENED) == HARDENED
    relaxed = {'force_2fa': False, 'password_min_length': 8}
    _saved_while_the_body_arrives(monkeypatch, relaxed)
    r = admin.put('/api/alert-channels/' + r.get_json()['channel']['id'], json={'name': 'ops-2'})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _stored(*relaxed) == relaxed
    assert [c['name'] for c in helpers.load_server_settings()['alert_webhooks']] == ['ops-2']


def test_the_update_mail_saves_the_version_it_told_and_nothing_else(monkeypatch):
    saved = []
    monkeypatch.setattr(alerts, '_last_update_check_at', 1.0)
    monkeypatch.setattr(alerts, 'load_server_settings', lambda: {
        'alert_update_available': True, 'alert_email_recipients': ['ops@example.org'], 'force_2fa': False})
    monkeypatch.setattr(alerts, 'save_server_settings', saved.append)
    monkeypatch.setattr(alerts, 'send_email', lambda *a: (True, None))

    class _Raw:
        def read(self, n, decode_content=False):
            return b'{"version": "99.0"}'

    class _Resp:
        status_code = 200
        raw = _Raw()
    import requests
    monkeypatch.setattr(requests, 'get', lambda *a, **k: _Resp())
    alerts.check_update_available_alert()
    assert saved == [{'alert_last_notified_version': '99.0'}]
