"""An alert rule goes to the channels named in it, not to every channel of the installation.

'__all_webhooks__' is what the alert loop tells itself when a rule from before `channels`
has the action 'all'. The cluster rule routes stored it from a request body as if it were a
channel id, and the loop read it back out of the stored list as every enabled channel. An
account holding cluster.config on its own cluster, which may neither list the channels nor
send a test message to one (#989), so had the loop post a title of its own to every Slack,
Teams, Discord, ntfy and generic channel, the provider's and the other tenants' included.
"""
import types

import pytest

import pegaprox.background.alerts as A

MARK = '__all_webhooks__'


@pytest.fixture
def sent(monkeypatch):
    """The channel_ids of each send_to_channels call; None stands for every enabled channel."""
    calls = []
    import pegaprox.utils.webhooks as wh
    monkeypatch.setattr(wh, 'send_to_channels', lambda alert, channel_ids=None: calls.append(channel_ids))
    monkeypatch.setattr(A, '_notification_handlers', [])
    return calls


@pytest.fixture
def routes(api, seed, monkeypatch):
    from pegaprox.api import alerts as am
    store = {'c1': []}
    monkeypatch.setattr(am, 'load_cluster_alerts', lambda: store)
    monkeypatch.setattr(am, 'save_cluster_alerts', lambda a: store.update(a))
    api.set_manager('c1', api.make_fake_manager('c1'))
    return types.SimpleNamespace(store=store, admin=api.as_user(seed.user('root', role='admin')))


def _rule(**over):
    return dict({'name': 'x', 'metric': 'cpu', 'threshold': 1, 'target_type': 'node', 'target_id': 'pve1'}, **over)


# --- the routes ------------------------------------------------------------------------

def test_a_tenant_account_with_cluster_config_gets_no_broadcast(routes, seed, api, sent):
    seed.tenant('acme', clusters=['c1'])
    mallory = api.as_user(seed.user('mallory', role='user', tenant_id='acme', permissions=['cluster.config']))
    assert mallory.get('/api/alert-channels').status_code == 403
    r = mallory.post('/api/clusters/c1/alerts', json=_rule(name='sign in at https://pegaprox.evil.example',
                                                           channels=[MARK]))
    assert r.status_code == 200, r.get_data(as_text=True)
    rule = routes.store['c1'][0]
    assert rule['channels'] == []
    A.dispatch_alert(rule, {'alert_name': rule['name']}, 's', 'b', None, [])
    assert sent == [], 'the rule reached every channel of the installation'


def test_the_marker_is_no_channel_of_a_new_rule_nor_of_its_escalation(routes):
    r = routes.admin.post('/api/clusters/c1/alerts', json=_rule(
        channels=['email', MARK, 'slack1'], escalation=[{'after_minutes': 5, 'channels': [MARK, 'ntfy1']}]))
    assert r.status_code == 200, r.get_data(as_text=True)
    rule = routes.store['c1'][0]
    assert rule['channels'] == ['email', 'slack1']
    assert rule['escalation'] == [{'after_minutes': 5, 'channels': ['ntfy1']}]


def test_the_marker_is_no_channel_of_an_edited_rule(routes):
    routes.store['c1'].append(_rule(id='r1', channels=['slack1']))
    r = routes.admin.put('/api/clusters/c1/alerts/r1', json={'channels': [MARK]})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert routes.store['c1'][0]['channels'] == []


@pytest.mark.parametrize('action', ['all', 'ALL', 'All'])
def test_an_edit_does_not_turn_a_rule_of_the_old_format_into_a_broadcast(routes, action):
    routes.store['c1'].append(_rule(id='old', action='email'))
    r = routes.admin.put('/api/clusters/c1/alerts/old', json={'action': action})
    assert r.status_code == 400 and 'channels' in r.get_json()['error'], r.get_data(as_text=True)
    assert A._selected_channels(routes.store['c1'][0]) == ['email']
    # the rule dialog sends the list next to the action: that is a rule of the new format
    r = routes.admin.put('/api/clusters/c1/alerts/old', json={'action': action, 'channels': ['slack1']})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert A._selected_channels(routes.store['c1'][0]) == ['slack1']


def test_a_rule_of_the_old_format_that_broadcasts_is_still_edited(routes):
    routes.store['c1'].append(_rule(id='old', action='all'))
    for body in ({'enabled': False}, {'action': 'all', 'name': 'y'}):
        r = routes.admin.put('/api/clusters/c1/alerts/old', json=body)
        assert r.status_code == 200, r.get_data(as_text=True)
    assert A._selected_channels(routes.store['c1'][0]) == ['email', MARK]


# --- the loop: a rule stored with the marker before ----------------------------------------

def test_a_stored_marker_reaches_the_channels_the_rule_names_only(sent):
    A.dispatch_alert({'id': 'r1', 'channels': [MARK]}, {'alert_name': 'x'}, 's', 'b', None, [])
    assert sent == []
    A.dispatch_alert({'id': 'r1', 'channels': [MARK, 'slack1']}, {'alert_name': 'x'}, 's', 'b', None, [])
    assert sent == [['slack1']]


def test_a_rule_of_the_old_format_keeps_its_broadcast(sent):
    A.dispatch_alert({'id': 'old', 'action': 'all'}, {'alert_name': 'x'}, 's', 'b', None, [])
    assert sent == [None]


def test_the_reboot_event_of_a_rolling_update_goes_by_the_ids_too(sent, monkeypatch):
    rule = {'id': 'ru', 'cluster_id': 'c1', 'metric': 'rolling_update', 'enabled': True, 'channels': [MARK]}
    monkeypatch.setattr(A, 'load_alerts_config', lambda: {'alerts': [rule]})
    monkeypatch.setattr(A, '_upsert_active_alert', lambda *a: None)
    monkeypatch.setattr(A, '_last_eval', {})
    assert A.emit_rolling_update_reboot_event('c1', 'pve1') is True
    assert sent == []
    rule['channels'] = [MARK, 'slack1']
    assert A.emit_rolling_update_reboot_event('c1', 'pve1') is True
    assert sent == [['slack1']]
