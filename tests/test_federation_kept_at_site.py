"""What a site keeps for its own clusters only, asked for another site's cluster.

- A schedule of another site's cluster (its id carries the site, pve1~<site>) is refused
  here with FED_KEPT_THERE: stored here it was never run, while the list showed it.
- The channels an alert rule of a cluster may name come from a cluster route, so for another
  site's cluster the relay asks that site, which stores and fires the rule.
- The disaster recovery between sites cannot be switched on any more; one that is on from an
  earlier release still switches off.

MK Dec 2026
"""
import pytest

from pegaprox.core import federation

REMOTE = 'pve1~' + 'b' * 32
SCHEDULE = {'vmid': 100, 'vm_type': 'qemu', 'action': 'snapshot', 'schedule_type': 'daily',
            'time': '02:00'}


@pytest.mark.parametrize('role', ['admin', 'user'])
def test_a_schedule_of_another_sites_cluster_is_refused(api, seed, role):
    c = api.as_user(seed.user('ops', role=role))
    r = c.post('/api/schedules', json=dict(SCHEDULE, cluster_id=REMOTE))
    assert r.status_code == 409 and r.get_json()['code'] == 'FED_KEPT_THERE', r.data
    rows = c.get('/api/schedules').get_json()
    listed = rows.get('actions', rows) if isinstance(rows, dict) else rows
    assert not [s for s in listed if s.get('cluster_id') == REMOTE]


def test_a_schedule_stored_before_is_not_edited_here(api, seed, monkeypatch):
    from pegaprox.api import schedules as sched
    held = {'actions': [dict(SCHEDULE, id=7, cluster_id=REMOTE, enabled=True)]}
    monkeypatch.setattr(sched, 'load_schedules', lambda: held)
    r = api.as_user(seed.user('root', role='admin')).put('/api/schedules/7', json={'time': '03:00'})
    assert r.status_code == 409 and r.get_json()['code'] == 'FED_KEPT_THERE', r.data


def test_the_helper_leaves_this_sites_ids_alone(api):
    from pegaprox.api.helpers import kept_at_its_site
    for cid in ('pve1', 'cluster_globex', '', None, 7):
        assert kept_at_its_site(cid) is None
    # a '~' is in no cluster id of this instance
    with api.app.test_request_context():
        assert kept_at_its_site('pve1~not-a-site')[1] == 409


def test_the_alert_channels_of_a_cluster_are_a_cluster_route(api, seed, monkeypatch):
    from pegaprox.api import alerts
    from pegaprox.core import federation_relay as relay
    monkeypatch.setattr(alerts, '_mask_channel', lambda ch: {'id': ch['id'], 'name': ch['name']})
    import pegaprox.api.helpers as helpers
    monkeypatch.setattr(helpers, 'load_server_settings',
                        lambda: {'alert_webhooks': [{'id': 'slack1', 'name': 'Ops'}, 'junk']})
    monkeypatch.setattr('pegaprox.api.alerts.check_cluster_access', lambda cid: (True, None))
    r = api.as_user(seed.user('root', role='admin')).get('/api/clusters/pve1/alert-channels')
    assert r.status_code == 200 and r.get_json() == [{'id': 'slack1', 'name': 'Ops'}]
    # it crosses: for another site's cluster the relay asks that site for its channels
    app = api.app
    rule = next(r for r in app.url_map.iter_rules()
                if r.rule == '/api/clusters/<cluster_id>/alert-channels')
    assert relay.rule_verdict(app, 'GET', rule) is None


def test_the_alert_channels_want_alert_manage(api, seed):
    r = api.as_user(seed.user('vic', role='viewer')).get('/api/clusters/pve1/alert-channels')
    assert r.status_code == 403


# --- the disaster recovery between sites ---------------------------------------------------

@pytest.fixture
def fed_on(api, monkeypatch):
    monkeypatch.setenv(federation.ENV_SWITCH, '1')
    monkeypatch.delenv(federation.DR_ENV_SWITCH, raising=False)
    yield api
    federation.stop_workers()


def test_disaster_recovery_cannot_be_switched_on(fed_on, seed):
    c = fed_on.as_user(seed.user('root', role='admin'))
    r = c.post('/api/federation/dr', json={'enabled': True})
    assert r.status_code == 409 and r.get_json()['code'] == 'FED_DR_RETIRED', r.data
    assert seed.db.get_server_setting(federation.DR_SETTING_KEY, 'unset') == 'unset'
    assert c.get('/api/federation/status').get_json()['dr']['enabled'] is False


def test_one_that_is_on_from_before_still_switches_off(fed_on, seed):
    seed.db.save_server_setting(federation.DR_SETTING_KEY, True)
    federation._runtime.pop('dr', None)
    c = fed_on.as_user(seed.user('root', role='admin'))
    assert c.get('/api/federation/status').get_json()['dr']['enabled'] is True
    r = c.post('/api/federation/dr', json={'enabled': False})
    assert r.status_code == 200 and r.get_json()['enabled'] is False, r.data
    r = c.post('/api/federation/dr', json={'enabled': True})
    assert r.get_json()['code'] == 'FED_DR_RETIRED'


# --- the guide and the switch texts ---------------------------------------------------------

def _guide():
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, 'docs', 'federation.md'), encoding='utf-8') as fh:
        return fh.read()


def test_the_codes_a_user_meets_are_in_the_troubleshooting_table():
    guide = _guide()
    table = guide[guide.index('## Troubleshooting'):]
    for code in ('FED_SITE_OFF', 'FED_SITE_SWITCHING', 'FED_RELAY_TOO_LARGE', 'FED_RELAY_REFUSED',
                 'FED_RELAY_REDIRECT', 'FED_RELAY_TYPE', 'FED_REMOVED', 'FED_UNKNOWN_SITE',
                 'FED_RELAY_CHAIN', 'FED_NO_KEY', 'FED_SIGN_IN_REFUSED', 'FED_KEPT_THERE',
                 'FED_REMOVED_THERE', 'FED_DR_RETIRED'):
        assert f'`{code}`' in table, code


def test_switching_on_promises_no_lease_rounds():
    """The lease loop idles while the disaster recovery is off, which it always is now."""
    import re
    guide = _guide()
    on = guide[guide.index('## Switch it on'):guide.index('## Pair two sites')]
    assert 'the lease rounds, every 10 seconds' not in on and 'idles' in on
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, 'web', 'src', 'translations.js'), encoding='utf-8') as fh:
        tr = fh.read()
    notes = re.findall(r"^ {16}fedSwitchConfirmNote: '(.*)',$", tr, re.M)
    assert len(notes) == 10
    assert not any(re.search(r'lease|Lease|租约|dzierżaw|bail|concesi|concess|리스|аренд', n)
                   for n in notes), notes


def test_what_nothing_called_is_gone():
    from pegaprox.core import federation_relay as relay
    assert not hasattr(relay, 'forget_lists') and not hasattr(federation, 'identity_map')
