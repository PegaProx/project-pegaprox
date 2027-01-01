"""A drift event is acknowledged once, and who did it stays.

The plain acknowledge (no promote) matched its UPDATE on the event id alone. An event an
operator had acknowledged or promoted could be acknowledged again by an auditor, whose
name and time then replaced the operator's; a superseded or a resolved event was turned
into an acknowledged one the same way. Only an open event is acknowledged now. Any other
answers 409 DRIFT_EVENT_NOT_OPEN, as a promote of it already did, and keeps its row.
"""
import json

import pytest

from pegaprox.api import drift

CL = 'cluster_1'
LIVE = [('storage', 'local', {'type': 'dir', 'content': 'iso'})]
FIRST = ('op', '2026-12-30T10:00:00')


@pytest.fixture
def estate(api, seed, db, monkeypatch):
    seed.db.execute('''INSERT INTO clusters (id, name, host, user, pass_encrypted)
                       VALUES (?, ?, '10.0.0.1', 'root@pam', 'x')''', (CL, CL))
    seed.tenant('t', [CL])
    m = api.make_fake_manager(CL)
    m.is_connected = True
    api.set_manager(CL, m)
    monkeypatch.setattr(drift, '_fetch_state', lambda mgr, cid: list(LIVE))
    db.conn.execute("INSERT INTO drift_baselines (id, cluster_id, kind, scope, snapshot, created_at, created_by) "
                    "VALUES ('b1', ?, 'storage', 'local', ?, '2026-10-01T00:00:00', 'root')",
                    (CL, json.dumps({'type': 'dir', 'content': 'iso,backup'})))
    db.conn.commit()
    return seed


def _event(db, eid, status, by=None, at=None):
    db.conn.execute("INSERT INTO drift_events (id, cluster_id, kind, scope, severity, summary, diff, detected_at, "
                    "status, acknowledged_by, acknowledged_at) "
                    "VALUES (?, ?, 'storage', 'local', 'warning', 'content changed', '[]', "
                    "'2026-12-29T00:00:00', ?, ?, ?)", (eid, CL, status, by, at))
    db.conn.commit()


def _row(db, eid):
    db.conn.commit()
    r = db.conn.execute('SELECT status, acknowledged_by, acknowledged_at FROM drift_events WHERE id=?',
                        (eid,)).fetchone()
    return (r['status'], r['acknowledged_by'], r['acknowledged_at'])


def _acks(db):
    return [r for r in db.get_audit_log(limit=50) if r.get('action') == 'drift.acknowledged']


@pytest.fixture
def auditor(api, estate):
    """The Auditor template's grant: read-only plus admin.audit, cluster-wide, unconfined."""
    return api.as_user(estate.user('aud', role='viewer', tenant_id='t', permissions=['admin.audit']))


@pytest.mark.parametrize('status,by,at', [
    ('acknowledged',) + FIRST,
    ('superseded', None, None),
    ('resolved', None, None),
], ids=['acknowledged', 'superseded', 'resolved'])
def test_an_event_that_is_not_open_is_not_acknowledged_again(auditor, db, status, by, at):
    _event(db, 7, status, by, at)
    r = auditor.post('/api/drift/events/7/acknowledge', json={'promote': False})
    assert r.status_code == 409, r.get_data(as_text=True)
    body = r.get_json()
    assert body['code'] == 'DRIFT_EVENT_NOT_OPEN' and status in body['error'] and 'promoted' not in body['error']
    assert _row(db, 7) == (status, by, at)
    assert _acks(db) == []


def test_a_promoted_event_keeps_the_name_of_who_promoted_it(api, estate, auditor, db):
    _event(db, 7, 'open')
    operator = api.as_user(estate.user('op', role='viewer', tenant_id='t',
                                       permissions=['admin.audit', 'cluster.config']))
    assert operator.post('/api/drift/events/7/acknowledge', json={'promote': True}).status_code == 200
    promoted = _row(db, 7)
    assert promoted[:2] == ('acknowledged', 'op')
    r = auditor.post('/api/drift/events/7/acknowledge', json={})
    assert r.status_code == 409, r.get_data(as_text=True)
    assert _row(db, 7) == promoted


def test_an_open_event_is_acknowledged_as_before(auditor, db):
    _event(db, 7, 'open')
    r = auditor.post('/api/drift/events/7/acknowledge', json={})
    assert r.status_code == 200 and r.get_json() == {'ok': True, 'rebased': False}, r.get_data(as_text=True)
    status, by, at = _row(db, 7)
    assert (status, by) == ('acknowledged', 'aud') and at
    rows = _acks(db)
    assert len(rows) == 1 and rows[0]['user'] == 'aud' and 'Drift event 7 acknowledged' in rows[0]['details']


def test_an_unknown_event_is_still_not_found(auditor, db):
    assert auditor.post('/api/drift/events/99/acknowledge', json={}).status_code == 404
