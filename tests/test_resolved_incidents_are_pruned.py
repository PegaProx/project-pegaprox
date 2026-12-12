"""Incidents that ended before the audit retention leave active_alerts with the daily cleanup.

Every fired alert is a row of active_alerts, and resolving it only set resolved_at: nothing
ever deleted one, so every flap of a rule added a row and five index entries (about 520 B)
to the main database and its backups for the life of the install. The open incidents are what
the alert views read, the timeline reads the ended ones of the last 30 days at most. The daily
audit cleanup now removes the incidents that ended before the audit retention (30 days at the
least), in slices off the hub; an open incident stays however old it is.

MK Dec 2026
"""
from datetime import datetime, timedelta

import pytest

import pegaprox.background.alerts as A


def _incident(db, iid, triggered_days, resolved_days=None):
    now = datetime.now()
    db.conn.execute(
        "INSERT INTO active_alerts (id, alert_key, alert_id, cluster_id, metric, triggered_at, resolved_at) "
        "VALUES (?, ?, 'r1', 'c1', 'cpu', ?, ?)",
        (iid, f'k-{iid}', (now - timedelta(days=triggered_days)).isoformat(),
         None if resolved_days is None else (now - timedelta(days=resolved_days)).isoformat()))
    db.conn.commit()


def _ids(db):
    return sorted(r[0] for r in db.conn.execute('SELECT id FROM active_alerts'))


def test_the_daily_cleanup_removes_what_ended_before_the_retention(db, monkeypatch):
    monkeypatch.setattr(A, '_INCIDENT_SLICE', 2, raising=False)
    monkeypatch.setattr(A, '_last_audit_cleanup_at', 0.0)
    monkeypatch.setattr(A.time, 'sleep', lambda s: None)
    db.save_server_setting('audit_retention_days', 60)
    for k in range(5):
        _incident(db, f'old{k}', triggered_days=100, resolved_days=90)     # ended 90 days ago
    _incident(db, 'recent', triggered_days=20, resolved_days=10)
    _incident(db, 'open', triggered_days=400)                           # still firing

    A._periodic_audit_cleanup()

    assert _ids(db) == ['open', 'recent']


def test_the_retention_is_thirty_days_at_the_least(db):
    _incident(db, 'a', triggered_days=40, resolved_days=35)
    _incident(db, 'b', triggered_days=30, resolved_days=20)
    assert A.prune_resolved_incidents(1) == 1
    assert _ids(db) == ['b']
