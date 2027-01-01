"""What the diagnostics and the force-check show of a rule's last evaluation: the reading and
the decision for whoever may see the rule, how the alert went out only for a settings admin
of the whole installation.

A rule's last evaluation carries the mail result beside the reading. When the relay refuses,
send_email's error is written for the operator who set the mail up: every refused recipient,
the sender, the relay. The recipients are one list for the whole installation, in the server
settings, and the diagnostics do not even tell a tenant's alert.manage holder how many there
are, yet it read them from a rule of its own that mails. So did an alert.manage holder of the
default tenant, which sees every cluster but not the server settings. The reason of a rule on
a cluster that is not loaded named every cluster that is.
"""
import types

import pytest

import pegaprox.background.alerts as alerts

CID = 'cluster_1'
RECIPIENTS = ['noc@provider.example', 'dba@globex.example']
REFUSED = 'Recipients refused: ' + '; '.join(f'{a}: 450 4.2.0 greylisted' for a in RECIPIENTS)


@pytest.fixture
def world(api, seed, monkeypatch):
    """Two tenants: acme with cluster_1, globex with cluster_2. mallory is a viewer of acme who
    may manage alerts, dora one of the default tenant, sam one of the default tenant who holds
    admin.settings too, root the administrator. acme has a rule that fires and mails while the
    relay turns every recipient down, and one whose cluster has no manager."""
    seed.tenant('acme', clusters=[CID, 'cluster_gone'])
    seed.tenant('globex', clusters=['cluster_2'])
    clients = {
        'mallory': api.as_user(seed.user('mallory', role='viewer', tenant_id='acme',
                                         permissions=['alert.manage'])),
        'dora': api.as_user(seed.user('dora', role='viewer', permissions=['alert.manage'])),
        'sam': api.as_user(seed.user('sam', role='viewer', permissions=['alert.manage', 'admin.settings'])),
        'root': api.as_user(seed.user('root', role='admin')),
    }
    for cid in (CID, 'cluster_2'):
        mgr = api.make_fake_manager(cluster_id=cid, get_node_summary={'cpu': 0.99})
        mgr.config = types.SimpleNamespace(name=cid, check_interval=300, host='h', enabled=True)
        api.set_manager(cid, mgr)
    real = alerts.load_server_settings
    monkeypatch.setattr(alerts, 'load_server_settings',
                        lambda: dict(real() or {}, alert_email_recipients=list(RECIPIENTS)))
    monkeypatch.setattr(alerts, 'send_email', lambda *a, **k: (False, REFUSED))
    monkeypatch.setattr(alerts, '_alert_last_sent', {})
    monkeypatch.setattr(alerts, '_last_eval', {})
    monkeypatch.setattr(alerts, 'load_alerts_config', lambda: {'enabled': True, 'alerts': [
        {'id': 'mails', 'name': 'mine', 'cluster_id': CID, 'metric': 'cpu', 'operator': '>',
         'threshold': 1, 'target_type': 'node', 'target_id': 'pve1', 'channels': ['email']},
        {'id': 'gone', 'name': 'gone', 'cluster_id': 'cluster_gone', 'metric': 'cpu', 'operator': '>',
         'threshold': 1, 'target_type': 'cluster', 'target_id': '', 'channels': []},
    ]})
    alerts.check_and_send_alerts()
    return clients


def _read(client, route):
    if route == 'diagnostics':
        r = client.get('/api/alerts/diagnostics')
        assert r.status_code == 200, r.get_data(as_text=True)
        return r.get_data(as_text=True), {a['id']: a['last_evaluation'] for a in r.get_json()['alerts']}
    r = client.post('/api/alerts/force-check')
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_data(as_text=True), r.get_json()['evaluations']


@pytest.mark.parametrize('route', ['diagnostics', 'force-check'])
@pytest.mark.parametrize('who', ['mallory', 'dora'])
def test_an_alert_manager_reads_what_the_loop_read_not_the_delivery(world, route, who):
    text, evals = _read(world[who], route)
    assert [a for a in RECIPIENTS if a in text] == [], 'the refused recipients were read'
    assert 'email' not in evals['mails'] and 'webhooks' not in evals['mails']
    # the reading and the decision of the rule are still there
    assert evals['mails']['triggered'] is True and evals['mails']['sent'] is False
    assert evals['mails']['current_value'] == pytest.approx(99.0)


@pytest.mark.parametrize('route', ['diagnostics', 'force-check'])
def test_a_rule_on_a_cluster_not_loaded_names_no_other_cluster(world, route):
    text, evals = _read(world['mallory'], route)
    assert 'cluster_2' not in text
    assert evals['gone']['reason'] == "cluster 'cluster_gone' not loaded"
    assert 'loaded_clusters' not in evals['gone']


@pytest.mark.parametrize('route', ['diagnostics', 'force-check'])
@pytest.mark.parametrize('who', ['sam', 'root'])
def test_a_settings_admin_of_the_installation_keeps_the_whole_record(world, route, who):
    _, evals = _read(world[who], route)
    assert evals['mails']['email'] == f'failed: {REFUSED}'
    assert evals['mails']['webhooks'] == 'no webhook channels selected'
    assert evals['gone']['loaded_clusters'] == [CID, 'cluster_2']
