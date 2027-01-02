"""A request, and a round of a background loop, ends with no transaction open.

A connection belongs to a greenlet, and one greenlet serves every request a client sends
over one socket. When a statement fails after its BEGIN (a value with no form a statement
can bind, a constraint, a lock) the transaction stays open until somebody rolls it back.
The change plans never did: a title holding "\\ud800" was answered with 500, and that socket
then saw the database of that moment for as long as it lived. A role or a grant withdrawn
later still worked there, an account deleted later still signed in, and none of it got an
audit row; where the failed transaction had written already it held the write lock, and
every other writer waited its 30 s with the hub. The change plans refuse such text and roll
back a failed write, a net below all routes rolls back what a route left open, and the
background writes that failed this way roll back themselves.
NS Jan 2027
"""
import threading

import pytest

from pegaprox.api import changes as changes_api
from pegaprox.core.db import end_open_transaction

from test_change_plans import _make, _plan_body, _status, estate  # noqa: F401

_ROW = ("INSERT INTO change_plans (id, cluster_id, title, requested_by, created_at, updated_at) "
        "VALUES ('p1', 'cluster_1', ?, 'alice', '2026-11-02T10:00:00Z', '2026-11-02T10:00:00Z')")


def test_a_request_that_ends_inside_a_transaction_is_rolled_back(api, db):
    with api.app.test_request_context('/api/changes', method='POST'):
        db.conn.execute(_ROW, ('half written',))
        assert db.conn.in_transaction
    assert not db.conn.in_transaction
    assert db.query('SELECT id FROM change_plans') == []


def test_a_request_that_committed_keeps_what_it_wrote(api, db):
    with api.app.test_request_context('/api/changes', method='POST'):
        db.conn.execute(_ROW, ('written',))
        db.conn.commit()
    assert [r['id'] for r in db.query('SELECT id FROM change_plans')] == ['p1']


def test_a_route_that_answers_a_failed_write_without_a_rollback(estate, db, monkeypatch):
    """The change plans the way they used to answer: a 500, the transaction left alone."""
    left_open = []

    def as_it_was():
        left_open.append(db.conn.in_transaction)
        return changes_api._json_error('internal error', 500)

    monkeypatch.setattr(changes_api, '_not_stored', as_it_was)
    # each write puts a stamp on the row; this one has no form the database can bind
    monkeypatch.setattr(changes_api, '_stamp', lambda: '\ud800')
    r = estate.admin('alice').post('/api/changes', json=_plan_body())
    assert r.status_code == 500, r.get_data(as_text=True)
    assert left_open == [True]
    assert not db.conn.in_transaction


def test_no_connection_is_opened_to_look_for_a_transaction(db):
    seen = []

    def elsewhere():
        seen.append(end_open_transaction())
        seen.append(getattr(db._local, 'conn', None))

    t = threading.Thread(target=elsewhere)
    t.start()
    t.join()
    assert seen == [False, None]


def test_the_fast_path_of_the_lease_calls_knows_the_hook(api):
    """A hook the fast path does not stand in for switches it off, and then each renewal of
    an automatic group takes the way through Flask again."""
    import pegaprox.app as app_mod
    assert 'end_a_transaction_left_open' in app_mod._STOOD_IN_FOR['teardown']
    assert app_mod._hooks_known(api.app)


# --- the change plans ---------------------------------------------------------------------

@pytest.mark.parametrize('field', ['title', 'description'])
def test_half_a_surrogate_pair_is_a_400_not_a_500(estate, db, field):
    """JSON lets a client send "\\ud800"; the str it becomes cannot be bound to a statement."""
    alice = estate.admin('alice')
    r = alice.post('/api/changes', json=_plan_body(**{field: 'Patch the web tier \ud800'}))
    assert r.status_code == 400, r.get_data(as_text=True)
    assert r.get_json()['error'] == f'{field} is not valid text'
    assert db.query('SELECT id FROM change_plans') == []
    pid = _make(alice)
    assert alice.put(f'/api/changes/{pid}', json={field: 'kernel \udfff update'}).status_code == 400
    assert not db.conn.in_transaction


def test_half_a_surrogate_pair_in_the_reason_of_a_rejection_is_a_400(estate, db):
    pid = _make(estate.admin('alice'), 'submitted')
    r = estate.admin('bob').post(f'/api/changes/{pid}/reject', json={'reason': 'not this week \ud800'})
    assert r.status_code == 400, r.get_data(as_text=True)
    assert _status(db, pid) == 'submitted' and not db.conn.in_transaction


def test_a_write_that_fails_leaves_no_transaction_open(estate, db, monkeypatch):
    """The routes end a failed write themselves, the net aside: each is asked right when it
    answers, before the end of the request."""
    alice, bob = estate.admin('alice'), estate.admin('bob')
    draft, sent = _make(alice), _make(alice, 'submitted')
    monkeypatch.setattr(changes_api, '_stamp', lambda: '\ud800')
    left_open = []
    real = changes_api._json_error

    def answered(message, status, **kw):
        if status == 500:
            left_open.append(db.conn.in_transaction)
        return real(message, status, **kw)
    monkeypatch.setattr(changes_api, '_json_error', answered)
    for client, method, path, body in (
            (alice, 'post', '/api/changes', _plan_body()),
            (alice, 'put', f'/api/changes/{draft}', {'title': 'Renamed'}),
            (alice, 'post', f'/api/changes/{draft}/submit', None),
            (bob, 'post', f'/api/changes/{sent}/approve', None),
            (bob, 'post', f'/api/changes/{sent}/reject', {'reason': 'not this week'}),
            (alice, 'post', f'/api/changes/{sent}/cancel', None)):
        r = getattr(client, method)(path, json=body)
        assert r.status_code == 500, (path, r.get_data(as_text=True))
        assert not db.conn.in_transaction, path
    assert left_open == [False] * 6
    assert (_status(db, draft), _status(db, sent)) == ('draft', 'submitted')


def test_a_demoted_account_is_read_as_demoted_on_the_same_connection(estate, db, seed, api):
    """What the kept-alive socket did: a plan that failed, then a read, then the demotion on
    another connection. The next request on the first one sees the account as it is now."""
    import pegaprox.core.db as dbmod
    user = seed.user('mallory', role='admin')
    mallory = api.as_user(user)
    r = mallory.post('/api/changes', json=_plan_body(title='Patch the web tier \ud800'))
    assert r.status_code == 400
    assert mallory.get('/api/users').status_code == 200
    assert not db.conn.in_transaction

    def demote():
        other = dbmod.get_db()
        row = other.get_user('mallory')
        row['role'] = 'viewer'
        other.save_user('mallory', row)
        other.conn.close()
        other._local.conn = None
    t = threading.Thread(target=demote)
    t.start()
    t.join()
    assert mallory.get('/api/users').status_code == 403


# --- outside a request ----------------------------------------------------------------------

def test_a_node_state_that_does_not_bind_leaves_no_lock(db):
    with pytest.raises(Exception):
        db.add_node_states('cluster_1', [('pve1', 'offline', 'online', '2027-01-02T10:00:00Z', ''),
                                         ('\ud800', 'offline', 'online', '2027-01-02T10:00:00Z', '')])
    assert not db.conn.in_transaction
    db.add_node_states('cluster_1', [('pve1', 'offline', 'online', '2027-01-02T10:00:00Z', '')])
    assert [r['node'] for r in db.query('SELECT node FROM node_state_history')] == ['pve1']


@pytest.mark.parametrize('threshold, sev, name', [(10 ** 20, 'warning', 'web1'), (80, {'x': 1}, 'web1'),
                                                  (80, 'warning', 'web\ud800')],
                         ids=['threshold', 'severity', 'guest name'])
def test_an_active_alert_that_does_not_bind_leaves_no_transaction(db, threshold, sev, name):
    from pegaprox.background import alerts
    data = {'severity': sev, 'message': 'cpu high', 'cluster_id': 'cluster_1', 'metric': 'cpu',
            'target_type': 'vm', 'target_name': name}
    with pytest.raises(Exception):
        alerts._upsert_active_alert('k1', 'a1', data, 95.0, threshold, '>', 101)
    assert not db.conn.in_transaction
    alerts._upsert_active_alert('k1', 'a1', dict(data, severity='warning', target_name='web1'), 95.0, 80, '>', 101)
    assert [r['alert_key'] for r in db.query('SELECT alert_key FROM active_alerts')] == ['k1']


def test_an_answer_file_fetch_that_fails_after_its_claim_leaves_the_write_lock(api, seed, db):
    """An install token and no session: the claimed use was written, the run was not (the
    inventory named its maker with half a surrogate pair), and every other writer waited."""
    from pegaprox.core import dbcrypto
    from test_automated_installations import FETCH_BODY, _admin, _create, _fetch
    token = _create(_admin(api, seed), max_uses=1)['token']
    info = dict(FETCH_BODY, dmi={'system': dict(FETCH_BODY['dmi']['system'], name='\ud800',
                                                manufacturer='\ud800', serial='\ud800')})
    _fetch(api, token, info=info)
    assert not db.conn.in_transaction
    other = dbcrypto.connect(db.db_path, timeout=1)
    try:
        other.execute('BEGIN IMMEDIATE')
        other.rollback()
    finally:
        other.close()
