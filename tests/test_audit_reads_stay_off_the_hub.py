"""The filtered and scoped reads of the audit log run on a connection of their own, off the hub.

A search term, a severity, an IP filter, the OR of a tenant scope: each makes SQLite scan or
sort much of audit_log, 1-3 s at 500k rows, and on the main connection that ran on the gevent
hub and stopped every other request, stream and console for as long. The facets were worse:
the planner walked the GROUP BY column's index over the whole table and looked up every row
for its time, 9-10 s a query, where only the last few days were asked about.

They read through PegaProxDB._audit_read now, on a fresh connection in the threadpool, and the
facets walk the time window first. An unfiltered page of the newest rows stays where it was,
it reads the timestamp index from the top and stops at the limit.

MK Dec 2026
"""
import threading
from datetime import datetime, timedelta

import pytest

import pegaprox.core.dbcrypto as dbcrypto


def _rows(db, n_old, n_new):
    """n_old rows of half a year ago and n_new of the last hour, written as plain rows (the
    reads do not look at the chain)."""
    now = datetime.now()
    old = (now - timedelta(days=180)).isoformat()
    conn = db.conn
    conn.executemany(
        "INSERT INTO audit_log (timestamp, user, action, details, ip_address, cluster, cluster_id, severity) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [(old, f'u{i % 40}', f'act.{i % 30}', f'old row {i}', '10.0.0.1', f'cl{i % 7 + 2}', f'c{i % 7 + 2}',
          'info')
         for i in range(n_old)] +
        [((now - timedelta(minutes=i)).isoformat(), 'fresh', 'vm.start', f'new row {i}', '10.9.9.9',
          'cl1', 'c1', 'warning') for i in range(n_new)])
    conn.commit()


@pytest.fixture
def main_conn_statements(db):
    """The audit_log statements the main (hub) connection ran while the test body did."""
    seen = []
    db.conn.set_trace_callback(lambda sql: seen.append(sql) if 'audit_log' in sql else None)
    try:
        yield seen
    finally:
        db.conn.set_trace_callback(None)


READS = {
    'search q': lambda db: db.search_audit_log(q='new row'),
    'search severity': lambda db: db.search_audit_log(severity='warning'),
    'search ip': lambda db: db.search_audit_log(ip='10.9.9'),
    'search scoped': lambda db: db.search_audit_log(scope=(['c1'], 'fresh')),
    'facets': lambda db: db.audit_facets(days=7),
    'facets scoped': lambda db: db.audit_facets(days=7, scope=(['c1'], 'fresh')),
    'log scoped': lambda db: db.get_audit_log(limit=25, scope=(['c1'], 'fresh')),
    'log filtered': lambda db: db.get_audit_log(limit=25, user='fresh'),
}


@pytest.mark.parametrize('read', sorted(READS))
def test_a_filtered_audit_read_runs_off_the_main_connection(db, main_conn_statements, read):
    _rows(db, 300, 20)
    main_conn_statements.clear()
    threads = []
    real_connect = dbcrypto.connect

    def connect(*a, **kw):
        threads.append(threading.get_ident())
        return real_connect(*a, **kw)
    dbcrypto.connect, saved = connect, dbcrypto.connect
    try:
        out = READS[read](db)
    finally:
        dbcrypto.connect = saved
    assert main_conn_statements == [], f'{read} ran on the hub connection: {main_conn_statements}'
    assert threads and threading.get_ident() not in threads, (read, threads)
    # and found what it was asked for
    if read.startswith('search'):
        rows, total = out
        assert total == 20 and len(rows) == 20 and {r['user'] for r in rows} == {'fresh'}, read
    elif read.startswith('facets'):
        assert out['users'] == [{'user': 'fresh', 'count': 20}], read
        assert out['actions'] == [{'action': 'vm.start', 'count': 20}], read
        assert out['clusters'] == [{'cluster': 'cl1', 'count': 20}], read
    else:
        assert len(out) == 20 and {r['user'] for r in out} == {'fresh'}, read


def test_the_newest_page_without_a_filter_stays_on_the_main_connection(db, main_conn_statements):
    _rows(db, 50, 20)
    main_conn_statements.clear()
    out = db.get_audit_log(limit=5)
    assert [r['details'] for r in out] == [f'new row {i}' for i in range(5)]
    assert len(main_conn_statements) == 1


def test_the_facets_walk_the_window_not_the_table(db):
    """5000 old rows and 20 in the window: the facets visit the window. Before, each of the
    three queries walked the user, action or cluster index over all 5020 rows."""
    _rows(db, 5000, 20)
    steps = []
    real_connect = dbcrypto.connect

    def connect(*a, **kw):
        conn = real_connect(*a, **kw)
        conn.set_progress_handler(lambda: steps.append(1) and 0, 100)
        return conn
    db.conn.set_progress_handler(lambda: steps.append(1) and 0, 100)
    dbcrypto.connect, saved = connect, dbcrypto.connect
    try:
        out = db.audit_facets(days=7)
    finally:
        dbcrypto.connect = saved
        db.conn.set_progress_handler(None, 0)
    assert out['users'] == [{'user': 'fresh', 'count': 20}]
    # a walk over 5000 rows is several hundred hundreds of VM steps, the window a few
    assert len(steps) < 60, f'{len(steps) * 100} VM steps for 20 rows in the window'


def test_a_search_term_still_matches_only_the_text_handed_out(db):
    """The term is held against the masked details on the worker connection as well: an
    older row with a cloud-init password in clear is not found by that password."""
    db.conn.execute(
        "INSERT INTO audit_log (timestamp, user, action, details, cluster) VALUES (?, ?, ?, ?, ?)",
        (datetime.now().isoformat(), 'root', 'vm.config',
         'QEMU 100 config updated: ciuser=deploy, cipassword=hunter2secret, cores=9 [lab]', 'lab'))
    db.conn.commit()
    assert db.search_audit_log(q='hunter2secret') == ([], 0)
    rows, total = db.search_audit_log(q='ciuser=deploy')
    assert total == 1 and 'hunter2secret' in rows[0]['details']
