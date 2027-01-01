"""Every place in a plugin config has a path of its own.

Saving a plugin config keeps a masked secret only while no address in its object
changes, and it compares the addresses by their path. The key "" got the path of the
object it sits in and "a.url" the path of the url of a, so an old address repeated
after the changed one under such a key took its place in the comparison: an account
holding plugins.manage saved ntfy_url pointing at its own server, with
{"": {"ntfy_url": <old>}} behind it, and the stored ntfy_token went along to the next
alert. A key that is empty or holds . [ ] or " is written as a JSON string in its path
now, every other key as before. MK Jan 2027
"""
import json

import pytest

import pegaprox.api.plugins as plugins_api

TOKEN = 'tk_company_3f9a1c'
NOTIFY = {'ntfy_enabled': True, 'ntfy_url': 'https://ntfy.example', 'ntfy_topic': 'ops', 'ntfy_token': TOKEN}


def _client(api, seed, tmp_path, monkeypatch, user):
    monkeypatch.setattr(plugins_api, 'PLUGINS_DIR', str(tmp_path))
    (tmp_path / 'notifications').mkdir(exist_ok=True)
    path = tmp_path / 'notifications' / 'config.json'
    path.write_text(json.dumps(NOTIFY))
    client = api.as_user(user)
    client.path = path
    return client


@pytest.fixture
def admin(api, seed, tmp_path, monkeypatch):
    return _client(api, seed, tmp_path, monkeypatch, seed.user('root', role='admin'))


@pytest.fixture
def manager(api, seed, tmp_path, monkeypatch):
    # a viewer who was handed the right to edit plugin configs, not a global admin
    return _client(api, seed, tmp_path, monkeypatch,
                   seed.user('mallory', role='viewer', permissions=['plugins.manage']))


def _shown(client):
    r = client.get('/api/plugins/notifications/config')
    assert r.status_code == 200, r.get_data(as_text=True)
    return json.loads(r.get_json()['config'])


def _save(client, cfg):
    return client.put('/api/plugins/notifications/config', json={'config': json.dumps(cfg)})


def test_an_old_server_under_the_empty_key_takes_no_token_to_a_new_one(manager):
    shown = _shown(manager)
    assert shown['ntfy_token'] == '********'
    moved = dict(shown, ntfy_url='https://ntfy.attacker.example')
    r = _save(manager, moved)
    assert r.status_code == 400 and r.get_json()['code'] == 'CREDENTIAL_REQUIRED', r.get_data(as_text=True)
    # the same save with the shown address repeated behind it under ""
    moved[''] = {'ntfy_url': shown['ntfy_url']}
    r = _save(manager, moved)
    assert r.status_code == 400, r.get_data(as_text=True)
    assert r.get_json()['code'] == 'CREDENTIAL_REQUIRED' and r.get_json()['fields'] == ['ntfy_token']
    assert json.loads(manager.path.read_text()) == NOTIFY


@pytest.mark.parametrize('cfg, change, moved', [
    ({'url': 'https://a.example', 'token': 'tk-one'},
     {'url': 'https://elsewhere.example', '': {'url': 'https://a.example'}}, 'url'),
    ({'smtp': {'host': 'mx.example', 'password': 'pw-two'}},
     {'smtp': {'host': 'elsewhere.example', 'password': '********', '': {'host': 'mx.example'}}}, 'smtp.host'),
    ({'token': 'tk-three', 'a': {'url': 'https://a.example'}},
     {'a': {'url': 'https://elsewhere.example'}, 'a.url': 'https://a.example'}, 'a.url'),
    ({'token': 'tk-four', 'a': {'targets': ['https://a.example']}, 'a.targets': ['https://b.example']},
     {'a': {'targets': ['https://a.example', 'https://b.example']}}, 'a.targets[]'),
    ({'token': 'tk-five', 'a': [{'url': 'https://a.example'}], 'a[]': [{'url': 'https://b.example'}]},
     {'a[]': [{'url': 'https://b.example'}, {'url': 'https://a.example'}]}, '"a[]"[].url'),
    ({'targets': [{'name': 'ops', 'host': 'ops.example', 'password': 'pw-six'}]},
     {'targets': [{'name': 'ops', 'host': 'elsewhere.example', 'password': '********',
                   '': {'host': 'ops.example'}}]}, 'targets[0].host'),
], ids=['an empty key', 'an empty key in an object', 'a key with a dot', 'a list under a key with a dot',
        'a key that reads as a list', 'an empty key in a list entry'])
def test_an_address_under_a_key_of_the_same_path_hides_no_moved_one(admin, cfg, change, moved):
    # the decoy comes last: of two addresses on one path the later was the one compared
    admin.path.write_text(json.dumps(cfg))
    shown = _shown(admin)
    shown.update(change)
    r = _save(admin, shown)
    assert r.status_code == 400 and r.get_json()['code'] == 'CREDENTIAL_REQUIRED', r.get_data(as_text=True)
    assert moved in r.get_json()['error'].split(' to change ')[1]
    assert json.loads(admin.path.read_text()) == cfg


def test_a_handle_finds_no_entry_of_a_list_under_another_key_of_its_path(admin):
    cfg = {'tokens': ['tk-seven'], '': {'tokens': ['tk-eight']}}
    admin.path.write_text(json.dumps(cfg))
    shown = _shown(admin)
    shown['']['tokens'] = list(shown['tokens'])
    r = _save(admin, shown)
    assert r.status_code == 400 and r.get_json()['fields'] == ['"".tokens[0]'], r.get_data(as_text=True)
    assert json.loads(admin.path.read_text()) == cfg


def test_a_config_with_such_keys_saves_as_any_other(admin):
    cfg = {'token': 'tk-nine', 'mail.example': {'host': 'mx.example', 'keys': ['k-ten']},
           '': {'url': 'https://a.example', 'note': 'x'}}
    admin.path.write_text(json.dumps(cfg))
    shown = _shown(admin)
    assert shown['token'] == '********' and 'k-ten' not in json.dumps(shown)
    shown['']['note'] = 'y'
    assert _save(admin, shown).status_code == 200
    assert json.loads(admin.path.read_text()) == dict(cfg, **{'': {'url': 'https://a.example', 'note': 'y'}})


def test_a_plain_key_keeps_its_path():
    assert plugins_api._key_path('', 'ntfy_url') == 'ntfy_url'
    assert plugins_api._key_path('smtp', 'host') == 'smtp.host'
    assert plugins_api._key_path('targets[0]', 'password') == 'targets[0].password'
    assert plugins_api._key_path('', '') == '""'
    assert plugins_api._key_path('', 'a.url') == '"a.url"'
