"""The alert channels are one list for the whole installation, and so is the bar to change it.

Create, edit, delete and the test notification asked admin.settings, as does the read of the
list in clear (?full=1, with every webhook url and token). An administrator limited to its
tenant holds admin.settings there, and so does a custom role on an account confined to some
clusters: either could point another tenant's channel at its own endpoint, delete it, ring it
on demand, or read its bearer url. They take the bar of the server settings now: admin.settings
and not limited to a tenant or to specific clusters.

The masked list stays open to alert.manage: the rolling update dialog offers its channels to
whoever runs an update on their own cluster, and the list shows no url or token in clear.

MK Dec 2026
"""
import pytest

from tests.test_a_tenant_limited_admin_changes_no_server_settings import (  # noqa: F401
    REFUSED, tadmin)

SECRET = 'https://hooks.example/services/T0/B0/SECRETSECRET'


@pytest.fixture
def store(monkeypatch):
    data = {'alert_webhooks': [{'id': 'slack1', 'name': 'ops', 'type': 'slack', 'url': SECRET,
                                'enabled': True}]}
    import pegaprox.api.helpers as helpers_mod
    monkeypatch.setattr(helpers_mod, 'load_server_settings', lambda: data)
    monkeypatch.setattr(helpers_mod, 'save_server_settings', lambda s: data.update(s))
    return data


@pytest.fixture
def sent(monkeypatch):
    calls = []
    import pegaprox.utils.webhooks as wh
    monkeypatch.setattr(wh, 'send_to_channel', lambda ch, alert: (calls.append(ch['id']), (True, 'ok'))[1])
    return calls


@pytest.fixture
def delegate(seed):
    seed.tenant('acme', ['cluster_1'])
    return seed.user('delegate', role='user', tenant_id='acme',
                     permissions=['alert.manage', 'admin.settings'])


@pytest.fixture
def confined(request, tadmin, delegate):
    return {'tadmin': tadmin, 'delegate': delegate}[request.param]


WRITES = [
    ('post', '/api/alert-channels', {'name': 'mine', 'type': 'generic', 'url': 'https://elsewhere.invalid/x'}),
    ('put', '/api/alert-channels/slack1', {'url': 'https://elsewhere.invalid/steal'}),
    ('delete', '/api/alert-channels/slack1', None),
    ('post', '/api/alert-channels/slack1/test', None),
    ('get', '/api/alert-channels?full=1', None),
]


def _call(client, method, path, body):
    return getattr(client, method)(path, **({'json': body} if body is not None else {}))


@pytest.mark.parametrize('confined', ['tadmin', 'delegate'], indirect=True)
@pytest.mark.parametrize('method,path,body', WRITES, ids=[f'{m} {p}' for m, p, _ in WRITES])
def test_a_limited_settings_admin_neither_changes_nor_rings_nor_reads_the_list(api, confined, store, sent,
                                                                                method, path, body):
    before = [dict(ch) for ch in store['alert_webhooks']]

    r = _call(api.as_user(confined), method, path, body)

    assert r.status_code == 403 and REFUSED in (r.get_json() or {}).get('error', ''), (
        f'{path} let a limited caller through: {r.status_code} {r.get_data(as_text=True)[:160]}')
    assert store['alert_webhooks'] == before, 'the installation-wide list changed'
    assert sent == [], 'a channel was rung'
    assert 'SECRETSECRET' not in r.get_data(as_text=True), 'the webhook url came back in clear'


@pytest.mark.parametrize('confined', ['tadmin', 'delegate'], indirect=True)
def test_the_masked_list_stays_for_the_rolling_update_dialog(api, confined, store):
    r = api.as_user(confined).get('/api/alert-channels')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert [c['id'] for c in r.get_json()] == ['slack1']
    assert 'SECRETSECRET' not in r.get_data(as_text=True)


@pytest.mark.parametrize('who', ['admin', 'unconfined'])
def test_an_admin_and_an_unlimited_settings_admin_still_manage_the_list(api, seed, store, sent, who):
    user = (seed.user('root', role='admin') if who == 'admin'
            else seed.user('ops', role='user', permissions=['alert.manage', 'admin.settings']))
    c = api.as_user(user)
    full = c.get('/api/alert-channels?full=1')
    assert full.status_code == 200 and full.get_json()[0]['url'] == SECRET, full.get_data(as_text=True)
    assert c.post('/api/alert-channels/slack1/test').status_code == 200 and sent == ['slack1']
    r = c.put('/api/alert-channels/slack1', json={'name': 'ops 2'})
    assert r.status_code == 200 and store['alert_webhooks'][0]['name'] == 'ops 2', r.get_data(as_text=True)
    r = c.post('/api/alert-channels', json={'name': 'pager', 'type': 'generic', 'url': 'https://example.org/h'})
    assert r.status_code == 200 and len(store['alert_webhooks']) == 2, r.get_data(as_text=True)
    assert c.delete('/api/alert-channels/slack1').status_code == 200
    assert [ch['name'] for ch in store['alert_webhooks']] == ['pager']


def test_without_admin_settings_the_answer_stays_the_permission(api, seed, store):
    """An unlimited alert.manage holder without admin.settings is refused as before."""
    r = api.as_user(seed.user('plain', role='user', permissions=['alert.manage'])).post(
        '/api/alert-channels/slack1/test')
    assert r.status_code == 403 and 'admin.settings' in r.get_json()['error'], r.get_data(as_text=True)
