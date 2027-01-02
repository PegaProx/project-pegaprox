"""An RPO alert tells of a tunnel refusal without the node, the cluster or the version installed there.

A cross-cluster replication run that Proxmox VE would refuse for the migration tunnel stores
why in last_error: the node the copy lands on, its cluster and the qemu-server version
installed there. The replication lists word that without them for a reader who does not see
every node of both clusters, but the replication_rpo alert copied it into its message, and
active-alerts, the timeline and the push inbox hand that message to every reader of the
source cluster's guest alerts: a viewer whose tenant holds the source only, a viewer
confined to the guest. The incident is worded without them now, in full before the message
is cut to its length, and an incident stored before is read the same way.
"""
import pytest

from pegaprox.api.helpers import caller_is_scoped, user_reaches_cluster
from pegaprox.background import alert_events as E
from pegaprox.core import migration_tunnel as mt

from test_a_move_into_an_older_migration_tunnel_is_refused_up_front import NEW, OLD, _Pve
from test_alert_events import NOW, _open, _rule, _rules, cluster, sent  # noqa: F401 (fixtures)
from test_alert_osd_rpo import H, _job, dr  # noqa: F401 (dr is a fixture)

NAMED = ('s1 of primary', 't1 of dr', '9.1.19')
HEAD = 'Replication job j1 (web01 (101) from Testi to DR) last ran successfully 14 h ago; the RPO is 12 h'


@pytest.fixture(autouse=True)
def _state(monkeypatch):
    monkeypatch.setattr(E, '_own_repl', {})


def _refusal(node='t1', name='dr'):
    return mt.refusal(_Pve('a', {'s1': NEW}, local='s1', name='primary'), 's1', 'qemu',
                      _Pve('b', {node: OLD}, local=node, name=name))


def _fired(monkeypatch, db, error):
    _rules(monkeypatch, _rule('replication_rpo'))
    _job(db, ok_ago=14 * H, run_ago=600, status='error', error=error)
    E.check_event_alerts(NOW)


def _readers(api, seed):
    """A viewer of a tenant that holds the source cluster only, one held to the guest by a
    VM-ACL row, and an admin."""
    seed.tenant('acme', ['c1'])
    sam = seed.user('sam', role='viewer', tenant_id='acme')
    carol = seed.user('carol', role='viewer', tenant_id='acme')
    seed.vm_acl('c1', 101, ['carol'], inherit_role=False, permissions=['vm.view'])
    # what the replication lists go by: sam does not reach the target, carol is confined
    assert not user_reaches_cluster(sam, 'c2') and not caller_is_scoped(sam, 'c1')
    assert caller_is_scoped(carol, 'c1')
    return {u['username']: api.as_user(u) for u in (sam, carol, seed.user('root', role='admin'))}


def _active(client):
    r = client.get('/api/clusters/c1/active-alerts')
    assert r.status_code == 200, r.get_data(as_text=True)
    return [i['message'] for i in r.get_json()['active_alerts']]


# --- the incident as it is written -------------------------------------------------------------

def test_a_run_refused_for_the_tunnel_is_told_without_the_node_at_every_exit(cluster, dr, sent, monkeypatch, db):
    why = _refusal()
    assert 't1 of dr (qemu-server 9.1.19)' in why

    _fired(monkeypatch, db, why)

    (row,) = _open(db)
    (hook, _ids), = sent.hooks
    (_to, _subject, body, html), = sent.mail
    for text in (row['message'], sent.push[0]['message'], hook['message'], body, html):
        for gone in NAMED:
            assert gone not in text, text
    assert row['message'].startswith(f"{HEAD}. The last run failed: Proxmox VE refuses this move: the source node "
                                     f"runs migration tunnel version 3, the target cluster only 2")
    assert 'Last error: Proxmox VE refuses this move: the source node runs' in body


def test_names_long_enough_to_pass_the_cut_are_left_out_before_it(cluster, dr, sent, monkeypatch, db):
    node, name = 'dr-' + 'x' * 40, 'recovery-site-' + 'y' * 40
    why = _refusal(node, name)
    # cut first, the part the wording is told by would be gone
    assert why.index("('Remote tunnel endpoint too old") > E.SUBJECT_MAX

    _fired(monkeypatch, db, why)

    (row,) = _open(db)
    for text in (row['message'], sent.mail[0][2]):
        assert node not in text and name not in text and '9.1.19' not in text, text
        assert 'the target cluster only 2' in text


def test_any_other_failure_is_told_as_it_was(cluster, dr, sent, monkeypatch, db):
    _fired(monkeypatch, db, 'Clone failed: no space left on device.')
    (row,) = _open(db)
    assert row['message'] == f"{HEAD}. The last run failed: Clone failed: no space left on device."


# --- who reads it ------------------------------------------------------------------------------

def test_the_source_tenant_and_the_guests_viewer_read_the_incident_without_the_node(
        api, seed, cluster, dr, sent, monkeypatch, db):
    _fired(monkeypatch, db, _refusal())

    for who, client in _readers(api, seed).items():
        (message,) = _active(client)
        for gone in NAMED:
            assert gone not in message, (who, message)
        assert 'the target cluster only 2' in message, who


# --- an incident stored before -----------------------------------------------------------------

def _stored(db, iid, message, resolved=None):
    db.conn.execute(
        "INSERT INTO active_alerts (id, alert_key, alert_id, cluster_id, metric, target_type, target_id, "
        "target_name, message, object_key, triggered_at, resolved_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (iid, f'r1:c1:xcrepl:101:{iid}', 'r1', 'c1', 'replication_rpo', 'vm', '101', 'web01 (101)', message,
         f'xcrepl:101:{iid}', '2026-10-09T00:00:00', resolved))
    db.conn.commit()


def test_an_incident_stored_with_the_node_is_read_without_it(api, seed, cluster, dr, db):
    why = _refusal().rstrip('.')
    _stored(db, 'open', f"{HEAD}. The last run failed: {why[:E.SUBJECT_MAX]}.")
    _stored(db, 'gone', f"{HEAD}. The last run failed: {why[:E.SUBJECT_MAX]}.", resolved='2026-10-09T06:00:00')
    readers = _readers(api, seed)

    for who, client in readers.items():
        (message,) = _active(client)
        assert not any(gone in message for gone in NAMED), (who, message)
        assert 'the target cluster only 2' in message, who
    r = readers['carol'].get('/api/timeline?cluster=c1&kinds=alert&from=2026-10-08T00:00:00&to=2026-10-10T00:00:00')
    assert r.status_code == 200, r.get_data(as_text=True)
    titles = [e['title'] for e in r.get_json()['events']]
    assert len(titles) == 3, titles        # fired twice, cleared once
    for title in titles:
        assert not any(gone in title for gone in NAMED) and 'the target cluster only 2' in title, title


def test_a_stored_refusal_cut_before_it_could_be_worded_is_left_out(api, seed, cluster, dr, db):
    node, name = 'dr-' + 'x' * 40, 'recovery-site-' + 'y' * 40
    why = _refusal(node, name).rstrip('.')
    _stored(db, 'open', f"{HEAD}. The last run failed: {why[:E.SUBJECT_MAX]}.")

    (message,) = _active(_readers(api, seed)['carol'])

    assert message == f"{HEAD}. The last run failed."


def test_the_stored_message_of_any_other_incident_is_read_as_it_is():
    why = _refusal()
    assert E.incident_message('replication', f"x. The last run failed: {why}") == f"x. The last run failed: {why}"
    for message in (f"{HEAD}.", f"{HEAD}. The last run failed: Clone failed.", '', None):
        assert E.incident_message('replication_rpo', message) == message
