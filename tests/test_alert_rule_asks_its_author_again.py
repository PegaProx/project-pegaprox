"""A stored alert rule acts only for as long as its author could still set it up.

Making a rule (POST /api/clusters/<id>/alerts) takes cluster.config, access to the cluster
and not being confined in it. Those three were checked at the request and never after:
the rule was stored without its author, and the loops kept reading its guest, node or
cluster with the cluster's credentials and posting names and values to the rule's
channels. So when the operator moved a cluster from one tenant to another, the rules the
first tenant's administrator had left behind kept reporting the second tenant's guests
into the first tenant's channel. Now the rule records who made it (created_by) and each
loop that acts on stored rules puts the route's gates to that account again
(helpers.alert_rule_in_force, alerts.rules_in_force), like a scheduled action does with
its creator. MK Jan 2027
"""
import types
from datetime import datetime, timedelta

import pytest

import pegaprox.background.alerts as A
import pegaprox.utils.rbac as rbac
from pegaprox.background import alert_events
from pegaprox.api.helpers import alert_rule_in_force

CID = 'cluster_1'
RULES = f'/api/clusters/{CID}/alerts'
CONFIG = ['cluster.view', 'cluster.config']


@pytest.fixture
def sent(monkeypatch):
    """Every post to the webhook channels, as (message, channels)."""
    posts = []
    import pegaprox.utils.webhooks as wh
    monkeypatch.setattr(wh, 'send_to_channels',
                        lambda alert, channel_ids=None: posts.append((alert.get('message'), channel_ids)))
    monkeypatch.setattr(A, '_notification_handlers', [])
    monkeypatch.setattr(A, '_alert_last_sent', {})
    monkeypatch.setattr(A, '_last_eval', {})
    return posts


@pytest.fixture
def mallory(api, seed, sent):
    """mallory runs tenant acme, which holds cluster_1; bob runs globex, which holds nothing so far."""
    seed.tenant('acme', clusters=[CID])
    seed.tenant('globex', clusters=[])
    seed.user('bob', role='user', tenant_id='globex', permissions=CONFIG)
    mgr = api.make_fake_manager(cluster_id=CID, get_vm_resources=[
        {'vmid': 100, 'name': 'payroll', 'type': 'qemu', 'node': 'pve1', 'status': 'running',
         'cpu': 0.5, 'mem': 3, 'maxmem': 4, 'disk': 1, 'maxdisk': 2}])
    mgr.config = types.SimpleNamespace(name=CID, check_interval=300, host='h', enabled=True)
    api.set_manager(CID, mgr)
    return api.as_user(seed.user('mallory', role='user', tenant_id='acme', permissions=CONFIG))


def _create(client, **body):
    r = client.post(RULES, json=dict({'name': 'mem', 'metric': 'memory', 'operator': '>', 'threshold': 0,
                                      'target_type': 'vm', 'target_id': '100', 'channels': ['acme-chat']},
                                     **body))
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()['alert']


def _stored(rule_id):
    return next(a for a in A.load_alerts_config()['alerts'] if a['id'] == rule_id)


def _owners(seed, **clusters):
    for tenant, theirs in clusters.items():
        seed.tenant(tenant, clusters=theirs)
    rbac.tenants_db = {}    # seeding writes the table only; the operator's routes also drop this cache


def _to_globex(seed):
    _owners(seed, acme=[], globex=[CID])


def _tick():
    A._alert_last_sent.clear()
    A.check_and_send_alerts()


def test_the_rule_keeps_the_account_that_made_it(mallory):
    rule = _create(mallory)
    assert rule['created_by'] == 'mallory'
    assert _stored(rule['id'])['created_by'] == 'mallory'


def test_the_author_is_not_the_callers_to_name(mallory):
    rule = _create(mallory, created_by='root')
    assert _stored(rule['id'])['created_by'] == 'mallory'
    assert mallory.put(f"{RULES}/{rule['id']}", json={'created_by': 'root', 'name': 'x'}).status_code == 200
    assert _stored(rule['id'])['created_by'] == 'mallory'


def test_the_rule_sends_while_its_author_holds_the_cluster(mallory, sent):
    rule = _create(mallory)
    assert alert_rule_in_force(_stored(rule['id']))
    _tick()
    assert sent == [('Vm payroll: memory is 75.0% (threshold: > 0%)', ['acme-chat'])]


def test_the_rule_is_silent_once_the_cluster_went_to_another_tenant(mallory, seed, sent):
    rule = _create(mallory)
    _to_globex(seed)
    assert mallory.get(RULES).status_code == 403
    assert not alert_rule_in_force(_stored(rule['id']))
    _tick()
    assert sent == []
    assert 'may no longer' in A._last_eval[rule['id']]['reason']
    # the cluster comes back to acme: the rule was never switched off, it is asked on every tick
    _owners(seed, acme=[CID])
    _tick()
    assert [channels for _, channels in sent] == [['acme-chat']]


@pytest.mark.parametrize('change', ['disabled', 'removed', 'demoted', 'confined'])
def test_a_rule_of_an_account_that_may_no_longer_make_it_is_silent(mallory, seed, sent, change):
    rule = _create(mallory)
    if change == 'disabled':
        seed.user('mallory', role='user', tenant_id='acme', permissions=CONFIG, enabled=False)
    elif change == 'removed':
        seed.db.delete_user('mallory')
    elif change == 'demoted':
        seed.user('mallory', role='user', tenant_id='acme', permissions=['cluster.view'])
    else:
        seed.vm_acl(CID, 100, ['mallory'])
        rbac._vm_acls_cache = None
        assert mallory.post(RULES, json={'name': 'x', 'metric': 'cpu'}).status_code == 403
    assert not alert_rule_in_force(_stored(rule['id']))
    _tick()
    assert sent == []


def test_a_rule_without_an_author_on_record_acts_as_before(mallory, seed, sent):
    from pegaprox.api.alerts import save_cluster_alerts
    save_cluster_alerts({CID: [{'id': 'old', 'name': 'old', 'cluster_id': CID, 'metric': 'memory',
                                'operator': '>', 'threshold': 0, 'target_type': 'vm', 'target_id': '100',
                                'channels': ['ops-chat'], 'enabled': True}]})
    _to_globex(seed)
    _tick()
    assert [channels for _, channels in sent] == [['ops-chat']]


def test_who_picks_another_target_or_other_channels_becomes_the_author(api, mallory, seed):
    # mallory gives the guest as a number, and leaves a target on a cluster rule, where none is read
    rule = _create(mallory, target_id=100)
    whole = _create(mallory, target_type='cluster', target_id='x')
    url = f"{RULES}/{rule['id']}"
    _to_globex(seed)
    bob = api.as_user(seed.db.get_user('bob') | {'username': 'bob'})
    # bob flips the switch, renames, or saves the dialog untouched (it sends the guest as text
    # and null as a cluster's target): none of it makes the rule bob's, and it stays silent
    for body in ({'enabled': True}, {'name': 'renamed', 'threshold': 5},
                 {'metric': 'memory', 'target_type': 'vm', 'target_id': '100', 'channels': ['acme-chat'],
                  'escalation': [], 'action': 'all'}):
        assert bob.put(url, json=body).status_code == 200
        assert _stored(rule['id'])['created_by'] == 'mallory'
    assert bob.put(f"{RULES}/{whole['id']}", json={'target_type': 'cluster', 'target_id': None,
                                                   'channels': ['acme-chat']}).status_code == 200
    assert _stored(whole['id'])['created_by'] == 'mallory'
    assert not alert_rule_in_force(_stored(rule['id']))
    assert bob.put(url, json={'channels': ['globex-chat']}).status_code == 200
    assert _stored(rule['id'])['created_by'] == 'bob'
    assert alert_rule_in_force(_stored(rule['id']))
    assert bob.put(f"{RULES}/{whole['id']}", json={'target_type': 'vm', 'target_id': '100'}).status_code == 200
    assert _stored(whole['id'])['created_by'] == 'bob'


def test_an_event_rule_is_silent_and_what_it_had_open_closes(mallory, seed, monkeypatch):
    """Closed on the second tick the rule is left out, see the test below for the first."""
    rule = _create(mallory, metric='task_failed', target_type='cluster', target_id=None)
    monkeypatch.setattr(alert_events, '_left_out', set(), raising=False)
    kept = []
    monkeypatch.setattr(alert_events, '_close_orphans', lambda rules: kept.append([r['id'] for r in rules]))
    alert_events.check_event_alerts()
    _to_globex(seed)
    alert_events.check_event_alerts()
    alert_events.check_event_alerts()
    assert kept == [[rule['id']], [rule['id']], []]


def test_an_author_read_that_fails_on_one_tick_closes_nothing_of_the_event_rule(mallory, monkeypatch):
    """The rule is left out for that tick, as on any answer short of yes. What it had open
    stays so: closed then, it was raised again on the next tick with a new notice."""
    import pegaprox.utils.auth as auth
    rule = _create(mallory, metric='task_failed', target_type='cluster', target_id=None)
    monkeypatch.setattr(alert_events, '_left_out', set(), raising=False)
    kept = []
    monkeypatch.setattr(alert_events, '_close_orphans', lambda rules: kept.append([r['id'] for r in rules]))
    real, fails = auth.resolve_authz_user, []

    def read(session):
        if fails and session.get('user') == 'mallory':
            fails.pop()
            raise OSError('database is locked')
        return real(session)
    monkeypatch.setattr(auth, 'resolve_authz_user', read)

    alert_events.check_event_alerts()
    fails.append(1)
    alert_events.check_event_alerts()
    assert fails == [], 'the author was not read on the second tick'
    alert_events.check_event_alerts()

    assert kept == [[rule['id']]] * 3


def test_a_rolling_update_reboot_is_not_told_to_the_lost_cluster(mallory, seed, sent):
    _create(mallory, metric='rolling_update', target_type='cluster', target_id=None)
    assert A.emit_rolling_update_reboot_event(CID, 'pve1') is True
    assert [channels for _, channels in sent] == [['acme-chat']]
    _to_globex(seed)
    assert A.emit_rolling_update_reboot_event(CID, 'pve1') is False
    assert len(sent) == 1


def test_an_open_incident_is_not_escalated_to_the_lost_cluster(mallory, seed, sent):
    _create(mallory, escalation=[{'after_minutes': 0, 'channels': ['acme-oncall']}])
    _tick()
    del sent[:]
    A.process_alert_lifecycle()
    assert [channels for _, channels in sent] == [['acme-oncall']]
    cur = seed.db.conn.cursor()
    cur.execute("UPDATE active_alerts SET escalation_step = 0")
    seed.db.conn.commit()
    _to_globex(seed)
    del sent[:]
    A.process_alert_lifecycle()
    assert sent == []


def test_no_resolved_note_goes_to_the_lost_cluster(mallory, seed, sent):
    rule = _create(mallory, notify_resolved=True)
    _tick()
    long_ago = (datetime.now() - timedelta(hours=2)).isoformat()
    cur = seed.db.conn.cursor()
    cur.execute("UPDATE active_alerts SET last_fired_at = ?", (long_ago,))
    seed.db.conn.commit()
    _to_globex(seed)
    del sent[:]
    A.process_alert_lifecycle()
    assert sent == []
    row = cur.execute("SELECT resolved_at FROM active_alerts WHERE alert_id = ?", (rule['id'],)).fetchone()
    assert row['resolved_at']


def test_the_ocfs2_notices_leave_out_the_rule_of_the_lost_cluster(mallory, seed):
    """The notice that a disk was taken off io_uring goes where the ocfs2_health rules send."""
    from pegaprox.background import ocfs2_aio
    _create(mallory, metric='ocfs2_health', target_type='cluster', target_id=None)
    assert ocfs2_aio._channels(CID) == ['acme-chat']
    _to_globex(seed)
    assert ocfs2_aio._channels(CID) == []
