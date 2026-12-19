"""The SMART history of every disk, stage 1 of #1132: the table, the read API and the settings.

The collector (background/smart_history.py, tests/test_smart_history_1132.py) stores one
sample per disk and pass in smart_history, a table of this host like the metrics history.
Before every pass the old samples are pruned: older than RETENTION_DAYS they go, and older
than RAW_HOURS a disk keeps its first sample of every hour.

GET /api/clusters/<c>/nodes/<n>/disks/smart-history answers the samples of one disk of the
last N hours, oldest first: asked for by its key or by a device path. It has the gates of
the disk reads it sits beside (node.view, the cluster in the caller's reach, no confined
caller). An unknown disk is an empty list; hours and limit out of range are clamped.

The switch (smart_history_enabled, off by default) and the interval (smart_history_interval,
whole minutes, 5 to 120) are server settings, validated in both branches of the save.

MK Dec 2026
"""
import inspect
import json
import os
import types

import pytest

from pegaprox.api.helpers import load_server_settings
from pegaprox.core import ha

from test_node_and_storage_reads_confine_1218 import CID, BASE, CONFINED, WHOLE, mgr, who  # noqa: F401

try:
    from pegaprox.background import smart_history
except ImportError:
    # a tree without the collector: every test then fails at what it checks
    smart_history = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOW = 1_800_000_000          # an exact hour
DAY = 86400
PATH = '/api/clusters/{cid}/nodes/{node}/disks/smart-history'
ANSWER_KEYS = {'cluster_id', 'node', 'disk', 'devpath', 'hours', 'count', 'samples'}
SAMPLE_KEYS = {'ts', 'health', 'wearout', 'reallocated', 'pending', 'media_errors', 'temperature', 'hours'}
DASHES = '\u2010\u2011\u2012\u2013\u2014\u2015\u2212'
# a row as add_smart_samples takes it, and the columns of the table it lands in
ROW = ['disk', 'devpath', 'ts', 'health', 'wearout', 'reallocated', 'pending', 'media_errors',
       'temperature', 'hours']
COLUMNS = ['id', 'cluster_id', 'node'] + ROW


def _mod():
    assert smart_history is not None, 'pegaprox/background/smart_history.py is missing'
    return smart_history


def _cluster(db, cid):
    """The row of a cluster: a sample lands in the table only while the row of its cluster
    is there, so that no history of a removed one waits for a cluster of the same id."""
    if db.query_one('SELECT 1 FROM clusters WHERE id = ?', (cid,)) is None:
        db.execute("INSERT OR IGNORE INTO clusters (id, name, host, user, pass_encrypted) "
                   "VALUES (?, ?, '10.0.0.1', 'root@pam', 'x')", (cid, cid))


def _add(db):
    """db.add_smart_samples, with the row of every cluster it is asked for: a sample lands in
    the table only while the row of its cluster is there."""
    add = getattr(db, 'add_smart_samples', None)
    assert add, 'the database has no add_smart_samples()'

    def storing(cluster_id, node, rows):
        _cluster(db, cluster_id)
        return add(cluster_id, node, rows)
    return storing


def _history(db):
    history = getattr(db, 'smart_history', None)
    assert history, 'the database has no smart_history()'
    return history


def _prune(db):
    prune = getattr(db, 'prune_smart_history', None)
    assert prune, 'the database has no prune_smart_history()'
    return prune


def _row(disk, ts, devpath='/dev/sda', **values):
    row = [disk, devpath, ts, 'PASSED', 97, 0, 0, None, 31, 1234]
    for name, value in values.items():
        row[ROW.index(name)] = value
    return tuple(row)


# --- the table --------------------------------------------------------------------------

def test_the_module_and_its_doc_have_no_unicode_dashes():
    for rel in ('pegaprox/background/smart_history.py', 'docs/smart-history.md'):
        path = os.path.join(ROOT, rel)
        assert os.path.exists(path), f'{rel} is missing'
        with open(path, encoding='utf-8') as fh:
            text = fh.read()
        assert not [c for c in text if c in DASHES], rel


def test_the_row_estimate_of_the_module_says_it_is_for_the_defaults():
    """The docstring counted 1.3 million rows 'for the 30 days', while
    PEGAPROX_SMART_HISTORY_RETENTION_DAYS keeps them anything from 7 to 365 days. The figures
    are those of the default interval and retention, and the sentence says so."""
    mod = _mod()
    doc = ' '.join((mod.__doc__ or '').split())
    said = [s for s in doc.split('. ') if 'million rows' in s]
    assert len(said) == 1, said
    said = said[0]
    assert 'default interval' in said and 'default retention' in said, said
    assert f'{mod.RETENTION_DAYS} days' in said, said
    disks = 200 * 8
    first_day = disks * 24 * 60 // mod.INTERVAL_DEFAULT
    each_after = disks * 24
    total = first_day + (mod.RETENTION_DAYS - 1) * each_after
    # about: the docstring rounds them
    assert '150,000' in said and abs(first_day - 150_000) < 0.05 * first_day, first_day
    assert '38,000' in said and abs(each_after - 38_000) < 0.05 * each_after, each_after
    assert '1.3 million' in said and round(total / 1e6, 1) == 1.3, total


def test_the_table_has_its_columns_and_its_indexes(db):
    columns = [r['name'] for r in db.query('PRAGMA table_info(smart_history)')]
    assert columns == COLUMNS, 'the table smart_history has not the columns of the design'
    info = {r['name']: (r['type'], r['notnull'], r['dflt_value']) for r in db.query('PRAGMA table_info(smart_history)')}
    assert info['ts'] == ('INTEGER', 1, None) and info['cluster_id'] == ('TEXT', 1, None)
    assert info['devpath'] == ('TEXT', 1, "''") and info['health'] == ('TEXT', 1, "''")
    assert info['wearout'] == ('INTEGER', 0, None) and info['hours'] == ('INTEGER', 0, None)
    indexes = {r['name']: tuple(c['name'] for c in db.query(f'PRAGMA index_info({r["name"]})'))
               for r in db.query('PRAGMA index_list(smart_history)')}
    assert {'idx_smart_history_disk', 'idx_smart_history_ts', 'idx_smart_history_path'} <= set(indexes), indexes
    assert indexes['idx_smart_history_disk'] == ('cluster_id', 'node', 'disk', 'ts')
    # the lookup of a disk asked for by its device path
    assert indexes['idx_smart_history_path'] == ('cluster_id', 'node', 'devpath', 'ts')
    assert indexes['idx_smart_history_ts'] == ('ts',)


def test_samples_are_stored_and_read_oldest_first(db):
    add, history = _add(db), _history(db)
    assert add('c1', 'n1', [_row('serial:d2', 50, '/dev/sdb', wearout=None, reallocated=1, pending=2,
                                 media_errors=3, temperature=40, hours=9),
                            _row('serial:d1', 300), _row('serial:d1', 100), _row('serial:d1', 200)]) == 4
    add('c1', 'n2', [_row('serial:d1', 150)])
    add('c2', 'n1', [_row('serial:d1', 160)])
    # nothing to store is no statement, and nothing stored
    assert add('c1', 'n1', []) == 0

    rows = history('c1', 'n1', 'serial:d1', 0)
    assert [r['ts'] for r in rows] == [100, 200, 300]
    assert set(rows[0]) == SAMPLE_KEYS and dict(rows[0]) == {
        'ts': 100, 'health': 'PASSED', 'wearout': 97, 'reallocated': 0, 'pending': 0, 'media_errors': None,
        'temperature': 31, 'hours': 1234}
    assert dict(history('c1', 'n1', 'serial:d2', 0)[0]) == {
        'ts': 50, 'health': 'PASSED', 'wearout': None, 'reallocated': 1, 'pending': 2, 'media_errors': 3,
        'temperature': 40, 'hours': 9}
    # since cuts, limit keeps the newest (the oldest of them first), and another disk, node
    # or cluster is not in it
    assert [r['ts'] for r in history('c1', 'n1', 'serial:d1', 150)] == [200, 300]
    assert [r['ts'] for r in history('c1', 'n1', 'serial:d1', 150, limit=1)] == [300]
    assert [r['ts'] for r in history('c1', 'n1', 'serial:d1', 150, limit=2)] == [200, 300]
    assert history('c1', 'n1', 'serial:d1', 300, limit=0) == []
    assert [r['ts'] for r in history('c1', 'n2', 'serial:d1', 0)] == [150]
    assert history('c1', 'n3', 'serial:d1', 0) == [] and history('c3', 'n1', 'serial:d1', 0) == []
    # no health text is stored as an empty string: the column takes no NULL
    add('c1', 'n1', [_row('serial:d3', 10, health=None)])
    assert history('c1', 'n1', 'serial:d3', 0)[0]['health'] == ''


def test_the_newest_sample_of_a_device_path_names_the_disk(db):
    newest = getattr(db, 'smart_history_disk_of', None)
    assert newest, 'the database has no smart_history_disk_of()'
    add = _add(db)
    assert newest('c1', 'n1', '/dev/sda') == (None, None)
    add('c1', 'n1', [_row('serial:old', 100, '/dev/sda'), _row('serial:new', 200, '/dev/sda'),
                     _row('serial:other', 300, '/dev/sdb')])
    assert newest('c1', 'n1', '/dev/sda') == ('serial:new', '/dev/sda')
    assert newest('c1', 'n2', '/dev/sda') == (None, None) and newest('c2', 'n1', '/dev/sda') == (None, None)


def test_after_a_day_a_disk_keeps_one_sample_an_hour(db):
    """Four days as the collector stores them: the pruning before every pass, then the
    samples of the pass. Disk b is stored on the half hour only, so that sample is the first
    of its hour and stays."""
    add, prune, history = _add(db), _prune(db), _history(db)
    for i in range(4 * 24 * 4 + 1):
        ts = NOW - 4 * DAY + 900 * i
        prune(ts)
        rows = [_row('serial:a', ts)]
        if ts % 3600 == 1800:
            rows.append(_row('serial:b', ts, '/dev/sdb'))
        add('c1', 'n1', rows)

    a = [r['ts'] for r in history('c1', 'n1', 'serial:a', 0)]
    assert [ts for ts in a if ts > NOW - DAY] == list(range(NOW - DAY + 900, NOW + 1, 900))
    assert [ts for ts in a if ts <= NOW - DAY] == [NOW - DAY - 3600 * k for k in range(72, -1, -1)]
    b = [r['ts'] for r in history('c1', 'n1', 'serial:b', 0)]
    assert b == list(range(NOW - 4 * DAY + 1800, NOW + 1, 3600))


def test_after_a_pause_the_thinning_catches_up(db):
    """Four quarter-hour passes, three days without one, then the next pass: its pruning
    thins what crossed the day line meanwhile, from the newest stored sample on."""
    add, prune, history = _add(db), _prune(db), _history(db)
    first = NOW - 5 * DAY
    for ts in (first, first + 900, first + 1800, first + 2700):
        prune(ts)
        add('c1', 'n1', [_row('serial:a', ts)])
    assert len(history('c1', 'n1', 'serial:a', 0)) == 4
    prune(NOW)
    assert [r['ts'] for r in history('c1', 'n1', 'serial:a', 0)] == [first]


def test_samples_older_than_the_retention_are_deleted(db):
    assert getattr(_mod(), 'RETENTION_DAYS', None) == 30, 'RETENTION_DAYS'
    add, prune, history = _add(db), _prune(db), _history(db)
    stamps = [NOW - 31 * DAY, NOW - 30 * DAY - 1, NOW - 30 * DAY, NOW - 29 * DAY, NOW - 3600, NOW]
    add('c1', 'n1', [_row('serial:a', ts) for ts in stamps])
    add('c2', 'n2', [_row('serial:b', NOW - 40 * DAY, '/dev/sdb')])
    prune(NOW)
    assert [r['ts'] for r in history('c1', 'n1', 'serial:a', 0)] == stamps[2:]
    assert history('c2', 'n2', 'serial:b', 0) == []
    # an empty table is no error
    assert prune(NOW + DAY) is None


def _breaths(monkeypatch):
    """Count the yields between the statements of a pruning."""
    import pegaprox.core.db as dbmod
    breaths = []
    monkeypatch.setattr(dbmod, '_let_the_hub_breathe', lambda: breaths.append(1))
    return breaths


def test_a_breath_yields_to_the_hub_and_swallows_what_it_cannot(monkeypatch):
    """_let_the_hub_breathe gives the other greenlets their turn through the project's
    yield_to_hub, which comes back after the hub looked at its sockets; a bare sleep(0)
    comes back before that, and the hub stands still all the same."""
    import pegaprox.core.db as dbmod
    import pegaprox.utils.concurrent as concurrent
    breathe = getattr(dbmod, '_let_the_hub_breathe', None)
    assert breathe, 'the database does not let the hub breathe between two statements'
    gave = []
    monkeypatch.setattr(concurrent, 'yield_to_hub', lambda: gave.append(1))
    breathe()
    assert gave == [1], 'a breath does not yield to the hub'

    def broken():
        raise RuntimeError('no hub here')
    monkeypatch.setattr(concurrent, 'yield_to_hub', broken)
    assert breathe() is None


def test_the_thinning_goes_one_pass_at_a_time_and_yields_between_the_statements(db, monkeypatch):
    """A day of quarter-hour samples no pass thinned (they waited through a pause): one
    statement per pass of them, each committed, and between two the other greenlets run. In
    one statement that was a second and more on the one thread of PegaProx."""
    add, history, prune = _add(db), _history(db), _prune(db)
    breaths = _breaths(monkeypatch)
    for i in range(96):                       # NOW - DAY to NOW - 900
        add('c1', 'n1', [_row('serial:a', NOW - DAY + 900 * i), _row('serial:b', NOW - DAY + 900 * i, '/dev/sdb')])
    prune(NOW + 3 * DAY)
    assert [r['ts'] for r in history('c1', 'n1', 'serial:a', 0)] == [NOW - DAY + 3600 * k for k in range(24)]
    assert len(history('c1', 'n1', 'serial:b', 0)) == 24
    assert len(breaths) == 96
    # a pass right after: nothing older than a day that was not thinned, no statement
    breaths.clear()
    add('c1', 'n1', [_row('serial:a', NOW + 3 * DAY)])
    prune(NOW + 3 * DAY)
    assert len(breaths) == 0
    # and one statement per pass of samples once they are older than a day
    for i in range(1, 5):
        add('c1', 'n1', [_row('serial:a', NOW + 3 * DAY + 900 * i)])
    prune(NOW + 4 * DAY + 3600)
    assert len(breaths) == 4
    # the :00 sample stays, and so does the next one: it starts the next hour
    assert [r['ts'] for r in history('c1', 'n1', 'serial:a', NOW + 3 * DAY, 2000)] == [
        NOW + 3 * DAY, NOW + 3 * DAY + 3600]


def test_a_deleted_cluster_drops_its_history_in_batches(db, monkeypatch):
    """Half a million rows are a second and more of SQLite on the one thread of PegaProx:
    the history of a deleted cluster goes in batches, each committed on its own and with a
    breath between two. Only its own rows: the history of every other cluster stays."""
    import pegaprox.core.db as dbmod
    add = _add(db)
    for day in (3, 2, 1):
        add('c1', 'n1', [_row('serial:a', NOW - day * DAY + 3600 * k) for k in range(24)])
    # rows of another cluster before and after those of the first, some in its hours
    add('c2', 'n1', [_row('serial:b', NOW - 5 * DAY + 1800), _row('serial:b', NOW - 2 * DAY + 1800, '/dev/sdb'),
                     _row('serial:b', NOW + 3600)])
    batch = getattr(dbmod, '_SMART_DELETE_BATCH', None)
    assert batch, 'the history of a cluster is not deleted in batches'
    breaths = _breaths(monkeypatch)
    monkeypatch.setattr(dbmod, '_SMART_DELETE_BATCH', 30)
    assert db.delete_cluster('c1') is None
    assert _history(db)('c1', 'n1', 'serial:a', 0) == []
    assert len(_history(db)('c2', 'n1', 'serial:b', 0)) == 3
    assert len(breaths) == 3, 'two thousand rows a statement make three of 72: 30, 30 and 12'
    # nothing left of the cluster: one statement, no breath
    breaths.clear()
    db.delete_cluster('c1')
    assert breaths == []


def test_the_retention_deletes_an_hour_at_a_time(db, monkeypatch):
    """A statement holds the thread for as long as its rows take: an hour of samples is
    a few, a day of them was a quarter of a second and more."""
    add, history, prune = _add(db), _history(db), _prune(db)
    breaths = _breaths(monkeypatch)
    for day in (33, 32, 31):                  # three days beyond the retention, a sample an hour
        add('c1', 'n1', [_row('serial:a', NOW - day * DAY + 3600 * k) for k in range(24)])
    add('c1', 'n1', [_row('serial:a', NOW - 30 * DAY), _row('serial:a', NOW - 3600)])
    prune(NOW)
    assert [r['ts'] for r in history('c1', 'n1', 'serial:a', 0)] == [NOW - 30 * DAY, NOW - 3600]
    assert len(breaths) == 72


def test_a_sample_lands_only_while_its_cluster_is_there(db):
    """The row of the cluster is looked at in the statement that stores, where no read of
    the collector can lie between the look and the insert: a cluster removed while its nodes
    were being read keeps no history, which a cluster added later under the same id would
    inherit. What was stored is the answer, so that nobody counts what landed nowhere."""
    add, history = db.add_smart_samples, _history(db)
    rows = [_row('serial:d1', NOW), _row('serial:d2', NOW, '/dev/sdb')]
    assert add('gone', 'n1', rows) == 0 and history('gone', 'n1', 'serial:d1', 0) == []
    _cluster(db, 'c1')
    assert add('c1', 'n1', rows) == 2
    assert len(history('c1', 'n1', 'serial:d1', 0)) == 1 and len(history('c1', 'n1', 'serial:d2', 0)) == 1
    # gone in between: the next sample lands nowhere, the ones before stay
    db.execute("DELETE FROM clusters WHERE id = 'c1'")
    assert add('c1', 'n1', [_row('serial:d1', NOW + 60)]) == 0
    assert [r['ts'] for r in history('c1', 'n1', 'serial:d1', 0)] == [NOW]


def test_a_database_without_the_table_still_loses_its_cluster(db):
    """The table is made at the start of PegaProx, and a database that could not make it logs
    that and runs on. A cluster of it can be deleted all the same."""
    _cluster(db, 'c1')
    _cluster(db, 'c2')
    db.execute('DROP TABLE smart_history')
    try:
        gone = db.delete_cluster('c1')
    except Exception as e:                 # noqa: BLE001 - the failure is said by the assertion
        gone = e
    assert gone is None, f'a cluster cannot be deleted without the table: {gone!r}'
    assert db.query_one("SELECT id FROM clusters WHERE id = 'c1'") is None
    assert db.query_one("SELECT id FROM clusters WHERE id = 'c2'") is not None


# --- what the table refuses and what it looks at --------------------------------------------

def _lands(db, node, row):
    """Whether the table took the row: one row stored, and no error. A call that returns 0
    without one stored nothing all the same, as the schema may refuse a row silently."""
    _cluster(db, 'c1')
    try:
        stored = db.add_smart_samples('c1', node, [row])
    except Exception as e:
        assert type(e).__name__ == 'IntegrityError', e
        return False
    return stored == 1


def test_the_table_takes_no_name_longer_than_it_keeps(db):
    """The columns are the limit, and the table itself holds them: a host that answers with
    a longer name than a column keeps is refused, not cut into a name that may be another
    disk's."""
    assert _lands(db, 'n1', _row('k' * 255, NOW)) and _lands(db, 'n1', _row('serial:d', NOW, '/dev/' + 'p' * 250))
    assert _lands(db, 'n1', _row('serial:h', NOW, health='x' * 40))
    for node, row in (('n1', _row('k' * 256, NOW)), ('n1', _row('', NOW)),
                      ('n1', _row('serial:d', NOW, '/dev/' + 'p' * 251)),
                      ('n1', _row('serial:h', NOW, health='x' * 41)),
                      ('n' * 64, _row('serial:d', NOW)), ('', _row('serial:d', NOW))):
        assert not _lands(db, node, row), (len(node), len(row[0]), len(row[1]), len(row[3]))
    assert len(_history(db)('c1', 'n1', 'k' * 255, 0)) == 1


def test_a_sample_dated_in_the_future_does_not_hold_the_thinning_up(db):
    """A row ahead of now, from a clock that jumped and came back, must not keep a day of
    samples from being thinned: the thinning starts from the newest sample that is not
    ahead, and the row ahead stays."""
    add, history, prune = _add(db), _history(db), _prune(db)
    for i in range(96):                       # NOW - 2 days to NOW - a day and a quarter hour
        add('c1', 'n1', [_row('serial:a', NOW - 2 * DAY + 900 * i)])
    add('c1', 'n1', [_row('serial:ahead', NOW + 7 * DAY, '/dev/sdb')])
    prune(NOW)
    assert [r['ts'] for r in history('c1', 'n1', 'serial:a', 0)] == [NOW - 2 * DAY + 3600 * k for k in range(24)]
    assert [r['ts'] for r in history('c1', 'n1', 'serial:ahead', 0)] == [NOW + 7 * DAY]
    # nothing else stored: no thinning, and no error
    prune(NOW)
    assert len(history('c1', 'n1', 'serial:a', 0)) == 24


def test_the_lookup_of_a_device_path_runs_over_its_index(db, monkeypatch):
    """The read API names the disk of a device path with one lookup over
    idx_smart_history_path, not through every sample of every disk."""
    lookup = getattr(db, 'smart_history_disk_of', None)
    assert lookup, 'the database has no smart_history_disk_of()'
    asked, real = [], db.query_one
    monkeypatch.setattr(db, 'query_one', lambda sql, params=(): asked.append((sql, params)) or real(sql, params))
    lookup('c1', 'n1', devpath='/dev/sda')
    assert len(asked) == 1, asked
    sql, params = asked[0]
    assert 'devpath = ?' in sql and 'ORDER BY ts DESC' in sql and params == ('c1', 'n1', '/dev/sda'), (sql, params)
    plan = ' '.join(r['detail'] for r in db.query('EXPLAIN QUERY PLAN ' + sql, params))
    assert 'idx_smart_history_path' in plan, plan


# --- the read API -----------------------------------------------------------------------

@pytest.fixture
def estate(api, seed, db, monkeypatch):
    """An admin and two clusters with a manager, on a clock that stands: the route counts
    its window on the clock of the collector, which the samples are stamped with. The
    samples are stored by _sampled(), in the test, so that a tree without the table fails
    there and not at the setup."""
    if smart_history is not None:
        monkeypatch.setattr(smart_history, '_now', lambda: float(NOW))
    admin = api.as_user(seed.user('root', role='admin'))
    c1 = api.set_manager('c1', api.make_fake_manager('c1'))
    api.set_manager('c2', api.make_fake_manager('c2'))
    return types.SimpleNamespace(api=api, seed=seed, db=db, admin=admin, now=NOW, c1=c1)


def _sampled(es):
    """Three samples of one disk, two of another under a device path that changed its key,
    one on another node, one on another cluster."""
    add = _add(es.db)
    now = es.now
    add('c1', 'n1', [_row('serial:d1', now - 3599), _row('serial:d1', now - 1800), _row('serial:d1', now - 60)])
    add('c1', 'n1', [_row('serial:old', now - 7200, '/dev/nvme0n1'), _row('serial:new', now - 300, '/dev/nvme0n1')])
    add('c1', 'n2', [_row('serial:d1', now - 60)])
    add('c2', 'n1', [_row('serial:d1', now - 60)])
    return es


def _get(client, cid='c1', node='n1', query=''):
    return client.get(PATH.format(cid=cid, node=node) + ('?' + query if query else ''))


def _body(client, cid='c1', node='n1', query=''):
    """The answer of a request that has to succeed."""
    r = _get(client, cid=cid, node=node, query=query)
    assert r.status_code == 200, (query, r.status_code, r.data[:300])
    return r.get_json()


def test_the_history_of_a_disk_asked_for_by_its_key(estate):
    stored = _sampled(estate)
    r = _get(stored.admin, query='key=serial:d1')
    assert r.status_code == 200, r.data
    body = r.get_json()
    assert set(body) == ANSWER_KEYS
    assert (body['cluster_id'], body['node'], body['disk'], body['devpath'], body['hours']) == (
        'c1', 'n1', 'serial:d1', '/dev/sda', 24)
    assert body['count'] == 3
    assert [s['ts'] for s in body['samples']] == [stored.now - 3599, stored.now - 1800, stored.now - 60]
    assert set(body['samples'][0]) == SAMPLE_KEYS
    assert body['samples'][0] == {'ts': stored.now - 3599, 'health': 'PASSED', 'wearout': 97, 'reallocated': 0,
                                  'pending': 0, 'media_errors': None, 'temperature': 31, 'hours': 1234}
    # the same key on another node is another disk
    body = _body(stored.admin, node='n2', query='key=serial:d1')
    assert (body['node'], body['count']) == ('n2', 1)
    # Proxmox VE is asked for nothing: the history is this host's own
    assert stored.c1.method_calls == []


def test_a_device_path_names_the_disk_of_its_newest_sample(estate):
    stored = _sampled(estate)
    body = _body(stored.admin, query='disk=nvme0n1')
    # the samples of the key the path goes by now; the older sample went by another key
    assert (body['disk'], body['devpath'], body['count']) == ('serial:new', '/dev/nvme0n1', 1)
    assert [s['ts'] for s in body['samples']] == [stored.now - 300]
    # with the /dev/ in front and with slashes to spare
    for asked in ('/dev/nvme0n1', '//dev/nvme0n1', 'nvme0n1'):
        assert _body(stored.admin, query='disk=' + asked.replace('/', '%2F'))['disk'] == 'serial:new'
    # on a node where nothing was stored under it there is no disk to name
    body = _body(stored.admin, node='n2', query='disk=nvme0n1')
    assert (body['disk'], body['devpath'], body['count'], body['samples']) == ('', '', 0, [])
    # the key wins when both are asked for
    assert _body(stored.admin, query='key=serial:d1&disk=nvme0n1')['disk'] == 'serial:d1'


def test_an_unknown_disk_is_an_empty_list_not_an_error(estate):
    stored = _sampled(estate)
    for query in ('key=serial:nobody', 'disk=/dev/sdz', 'disk=sdz'):
        r = _get(stored.admin, query=query)
        assert r.status_code == 200, (query, r.data)
        body = r.get_json()
        assert set(body) == ANSWER_KEYS
        assert (body['count'], body['samples']) == (0, []), query
    assert _body(stored.admin, query='key=serial:nobody')['disk'] == 'serial:nobody'
    assert _body(stored.admin, query='key=serial:nobody')['devpath'] == ''
    assert _body(stored.admin, query='key=serial:nobody')['hours'] == 24


def test_a_call_without_a_disk_is_refused_and_an_unknown_cluster_is_not_found(estate):
    stored = _sampled(estate)
    r = _get(stored.admin)
    assert r.status_code == 400 and 'key' in r.get_json()['error']
    for query in ('hours=2', 'key=', 'disk=', 'key=&disk='):
        assert _get(stored.admin, query=query).status_code == 400, query
    assert _get(stored.admin, cid='nope', query='key=serial:d1').status_code == 404


def test_an_anonymous_caller_is_refused(estate):
    stored = _sampled(estate)
    assert stored.api.anon().get(PATH.format(cid='c1', node='n1') + '?key=serial:d1').status_code == 401


def test_hours_are_clamped_between_one_and_thirty_days(estate):
    stored = _sampled(estate)
    add = _add(stored.db)
    add('c1', 'n1', [_row('serial:d1', stored.now - 3700),              # an hour and a bit ago
                     _row('serial:f', stored.now - 700 * 3600), _row('serial:f', stored.now - 800 * 3600)])
    day = [stored.now - 3700, stored.now - 3599, stored.now - 1800, stored.now - 60]
    hour = day[1:]

    # below one hour is one hour, and the sample of an hour and a bit ago is out
    got = _body(stored.admin, query='key=serial:d1&hours=0')
    assert (got['hours'], [s['ts'] for s in got['samples']]) == (1, hour)
    got = _body(stored.admin, query='key=serial:d1&hours=-5')
    assert (got['hours'], got['count']) == (1, 3)
    # above thirty days is thirty days
    got = _body(stored.admin, query='key=serial:f&hours=99999')
    assert (got['hours'], [s['ts'] for s in got['samples']]) == (720, [stored.now - 700 * 3600])
    assert _body(stored.admin, query='key=serial:f&hours=720')['count'] == 1
    # what is no whole number is the default, never an error
    for junk in ('abc', '', '2.9', '1e400', 'nan', 'none', '=' * 300):
        got = _body(stored.admin, query='key=serial:d1&hours=' + junk)
        assert (got['hours'], [s['ts'] for s in got['samples']]) == (24, day), junk


def test_the_window_is_counted_on_the_clock_of_the_samples_and_ends_now(estate, monkeypatch):
    """The window of `hours` is counted on the clock the collector stamps the samples with,
    so a request a second later on a busy runner does not lose the sample at its edge. And
    it ends now: after the wall clock went back, samples dated ahead would take the newest
    places of a small limit and push out the ones of now."""
    stored = _sampled(estate)
    add = _add(stored.db)
    add('c1', 'n1', [_row('serial:edge', NOW - 3600), _row('serial:edge', NOW - 3601),
                     _row('serial:ahead', NOW - 600), _row('serial:ahead', NOW - 60),
                     _row('serial:ahead', NOW + 3600), _row('serial:ahead', NOW + 7200)])
    got = _body(stored.admin, query='key=serial:edge&hours=1')
    assert [s['ts'] for s in got['samples']] == [NOW - 3600]
    got = _body(stored.admin, query='key=serial:ahead&limit=1')
    assert [s['ts'] for s in got['samples']] == [NOW - 60]
    assert _body(stored.admin, query='key=serial:ahead')['count'] == 2
    # the clock moves on: the window with it
    monkeypatch.setattr(smart_history, '_now', lambda: float(NOW + 3 * 3600))
    got = _body(stored.admin, query='key=serial:ahead&hours=4')
    assert [s['ts'] for s in got['samples']] == [NOW - 600, NOW - 60, NOW + 3600, NOW + 7200]


def test_a_sample_dated_ahead_does_not_pick_the_disk_of_a_path_or_the_path_of_a_key(estate, monkeypatch):
    """MK Dec 2026 - the disk of a device path, and the device path of a key, came from the
    newest sample under it, one dated ahead included: after the clock went back the history
    of that disk then came back empty, though another disk had samples under the path."""
    stored = _sampled(estate)
    _add(stored.db)('c1', 'n1', [_row('serial:now', NOW - 120, '/dev/sdf'),
                                 _row('serial:ahead', NOW + 7 * DAY, '/dev/sdf'),
                                 _row('serial:moved', NOW - 600, '/dev/sdg'),
                                 _row('serial:moved', NOW + 2 * DAY, '/dev/sdz')])
    body = _body(stored.admin, query='disk=sdf')
    assert (body['disk'], body['devpath'], body['count']) == ('serial:now', '/dev/sdf', 1), body
    body = _body(stored.admin, query='key=serial:moved')
    assert (body['devpath'], body['count']) == ('/dev/sdg', 1), body
    # once the clock passed it, the sample counts like any other
    monkeypatch.setattr(smart_history, '_now', lambda: float(NOW + 8 * DAY))
    assert _body(stored.admin, query='disk=sdf&hours=48')['disk'] == 'serial:ahead'


def test_a_health_nobody_said_is_null(estate):
    """The table keeps '' for a sample without a health text; the answer says null, as for
    every other value a disk does not report."""
    stored = _sampled(estate)
    _add(stored.db)('c1', 'n1', [_row('serial:quiet', NOW - 60, health=None), _row('serial:quiet', NOW - 30, health='')])
    got = _body(stored.admin, query='key=serial:quiet')
    assert [s['health'] for s in got['samples']] == [None, None]
    assert _body(stored.admin, query='key=serial:d1')['samples'][0]['health'] == 'PASSED'


def test_the_hours_reach_as_far_as_the_retention(estate, monkeypatch):
    """With PEGAPROX_SMART_HISTORY_RETENTION_DAYS the samples stay longer than thirty days,
    and the read reaches as far back as they stay."""
    stored = _sampled(estate)
    _add(stored.db)('c1', 'n1', [_row('serial:long', NOW - 50 * DAY), _row('serial:long', NOW - 70 * DAY)])
    assert _body(stored.admin, query='key=serial:long&hours=99999')['hours'] == 720
    monkeypatch.setenv('PEGAPROX_SMART_HISTORY_RETENTION_DAYS', '60')
    got = _body(stored.admin, query='key=serial:long&hours=99999')
    assert (got['hours'], [s['ts'] for s in got['samples']]) == (1440, [NOW - 50 * DAY])


def test_the_limit_is_at_most_five_thousand(estate):
    stored = _sampled(estate)
    add = _add(stored.db)
    add('c1', 'n1', [_row('serial:many', stored.now - 5005 + i) for i in range(5005)])

    def body(query):
        r = _get(stored.admin, query=query)
        assert r.status_code == 200, (query, r.data)
        return r.get_json()

    # the limit keeps the newest samples, the oldest of them first: asked for a month with a
    # small limit, the answer is the latest days and not the first ones
    got = _body(stored.admin, query='key=serial:many&limit=99999')
    assert (got['count'], got['samples'][0]['ts'], got['samples'][-1]['ts']) == (5000, stored.now - 5000, stored.now - 1)
    got = _body(stored.admin, query='key=serial:many&limit=10')
    assert [s['ts'] for s in got['samples']] == [stored.now - 10 + i for i in range(10)]
    got = _body(stored.admin, query='key=serial:many&hours=0&limit=3')
    assert [s['ts'] for s in got['samples']] == [stored.now - 3, stored.now - 2, stored.now - 1]
    assert _body(stored.admin, query='key=serial:many')['count'] == 2000
    assert _body(stored.admin, query='key=serial:many&limit=0')['count'] == 1
    assert _body(stored.admin, query='key=serial:many&limit=-5')['count'] == 1
    for junk in ('abc', '', '1e400', '=' * 300):
        assert _body(stored.admin, query='key=serial:many&limit=' + junk)['count'] == 2000, junk


def test_a_confined_caller_is_refused_the_history_like_the_disk_reads(who, mgr, db, monkeypatch):
    monkeypatch.setattr(_mod(), '_now', lambda: float(NOW))
    _add(db)(CID, 'n1', [_row('serial:d1', NOW), _row('serial:d2', NOW - 60, health='FAILED!')])
    for kind in CONFINED:
        for query in ('key=serial:d1', 'disk=sda', 'key=serial:d2', ''):
            r = who[kind].get(f'{BASE}/nodes/n1/disks/smart-history' + ('?' + query if query else ''))
            text = r.get_data(as_text=True)
            assert r.status_code == 403 and 'affects the whole cluster' in text, (kind, query, r.status_code)
            assert 'FAILED' not in text and 'PASSED' not in text, (kind, query)
    for kind in WHOLE:
        r = who[kind].get(f'{BASE}/nodes/n1/disks/smart-history?key=serial:d1')
        assert r.status_code == 200 and r.get_json()['count'] == 1, kind


def test_the_history_of_a_cluster_the_caller_may_not_reach_is_refused(api, seed, db):
    seed.tenant('acme', clusters=['c1'])
    viewer = api.as_user(seed.user('v', role='viewer', tenant_id='acme'))
    api.set_manager('c1', api.make_fake_manager('c1'))
    api.set_manager('c2', api.make_fake_manager('c2'))
    _add(db)('c1', 'n1', [_row('serial:d1', NOW)])
    _add(db)('c2', 'n1', [_row('secret', NOW, health='FAILED!')])
    assert _get(viewer, cid='c1', query='key=serial:d1').status_code == 200
    for cid in ('c2', 'nope'):
        r = _get(viewer, cid=cid, query='key=secret')
        assert r.status_code == 403 and 'FAILED' not in r.get_data(as_text=True), cid


def test_a_caller_without_node_view_is_refused(api, db):
    from tests.conftest import _seed_user
    _add(db)(CID, 'n1', [_row('serial:d1', NOW, health='FAILED!')])
    api.set_manager(CID, api.make_fake_manager(CID))
    nobody = api.as_user(_seed_user(db, 'nobody', role='user', denied=['node.view']))
    r = nobody.get(f'{BASE}/nodes/n1/disks/smart-history?key=serial:d1')
    assert r.status_code == 403 and 'FAILED' not in r.get_data(as_text=True), (r.status_code, r.data[:200])


def test_the_answer_carries_no_server_setting(estate):
    """Whether the collector is on and how often it passes is for an administrator (GET
    /api/settings/server), not for everyone who may read the disks of a node."""
    stored = _sampled(estate)
    estate.db.save_server_settings({'smart_history_enabled': True, 'smart_history_interval': 45})
    body = _body(stored.admin, query='key=serial:d1')
    assert not ({'enabled', 'interval'} & set(body)), sorted(body)


def test_a_key_longer_than_any_disk_goes_by_asks_the_table_nothing(estate, monkeypatch):
    """No disk goes by more than KEY_MAX characters, so a longer one is not looked for in
    the table: it is answered as unknown, as any other key nobody stored."""
    stored = _sampled(estate)
    asked = []
    for name in ('smart_history_disk_of', 'smart_history'):
        real = getattr(stored.db, name)
        monkeypatch.setattr(stored.db, name,
                            lambda *a, _real=real, _name=name, **kw: asked.append(_name) or _real(*a, **kw))
    key_max = getattr(_mod(), 'KEY_MAX', None)
    assert key_max, 'a disk may go by a name of any length'
    long = 'k' * (key_max + 1)
    body = _body(stored.admin, query='key=' + long)
    assert (body['disk'], body['devpath'], body['count'], body['samples']) == (long, '', 0, [])
    assert asked == [], asked
    # a key that fits is looked for, by the key and by the device path
    assert _body(stored.admin, query='key=serial:d1')['count'] == 3
    assert _body(stored.admin, query='disk=nvme0n1')['count'] == 1
    assert asked == ['smart_history_disk_of', 'smart_history', 'smart_history_disk_of', 'smart_history'], asked


# --- the settings -----------------------------------------------------------------------

def _settings():
    got = load_server_settings()
    return got.get('smart_history_enabled', 'missing'), got.get('smart_history_interval', 'missing')


def test_the_history_is_off_and_every_fifteen_minutes_by_default(api, seed):
    assert _settings() == (False, 15), 'the defaults of the SMART history settings'
    admin = api.as_user(seed.user('root', role='admin'))
    r = admin.get('/api/settings/server')
    assert r.status_code == 200
    got = r.get_json()
    assert (got.get('smart_history_enabled'), got.get('smart_history_interval')) == (False, 15)


def test_the_json_branch_writes_the_switch_and_clamps_the_interval(api, seed, db):
    admin = api.as_user(seed.user('root', role='admin'))

    def save(**fields):
        r = admin.post('/api/settings/server', json=fields)
        assert r.status_code == 200, (fields, r.data[:300])
        assert r.get_json().get('success') is True, (fields, r.data[:300])
        return _settings()

    assert save(smart_history_enabled=True, smart_history_interval=20) == (True, 20)
    # the word a form or a script sends is read, never cast: bool('false') is True
    for given, kept in (('true', True), ('false', False), ('on', True), ('off', False), (1, True), (0, False)):
        assert save(smart_history_enabled=given) == (kept, 20), given
    assert save(smart_history_enabled=True, smart_history_interval=20) == (True, 20)
    assert _settings() == (True, 20)
    for given, kept in ((1, 5), (0, 5), (-30, 5), (999, 120), ('45', 45), ('7', 7), (12.9, 12), (120, 120), (5, 5)):
        assert save(smart_history_interval=given) == (True, kept), given
    for given, kept in ((False, False), (True, True)):
        assert save(smart_history_enabled=given) == (kept, 5), given
    # what is no number is refused before anything of that save lands: saved as the default
    # it would read a stored 60 as 15, four times the SMART reads
    for junk in ('abc', '', None, [5], {}):
        r = admin.post('/api/settings/server', json={'smart_history_interval': junk, 'app_name': 'X-1132'})
        assert r.status_code == 400, (junk, r.status_code, r.data[:300])
        assert (r.get_json()['code'], r.get_json()['field']) == ('INVALID_FIELD', 'smart_history_interval'), junk
        assert _settings() == (True, 5) and db.get_server_setting('app_name') != 'X-1132', junk
    # a save of something else leaves both as they are
    assert save(app_name='PegaProx') == (True, 5)
    assert _settings() == (True, 5)
    # what is not a clear yes or no is refused before anything of that save lands
    for junk in ('maybe', 'yes and no', 2, 1.5, None, [True], {}):
        r = admin.post('/api/settings/server', json={'smart_history_enabled': junk, 'smart_history_interval': 90})
        assert r.status_code == 400, (junk, r.status_code, r.data[:300])
        body = r.get_json()
        assert (body['code'], body['field']) == ('INVALID_FIELD', 'smart_history_enabled'), (junk, body)
        assert _settings() == (True, 5), junk


def test_the_form_branch_writes_the_switch_and_clamps_the_interval(api, seed):
    admin = api.as_user(seed.user('root', role='admin'))

    def save(**fields):
        r = admin.post('/api/settings/server', content_type='multipart/form-data', data=fields)
        assert r.status_code == 200, (fields, r.data[:300])
        assert r.get_json().get('success') is True, (fields, r.data[:300])
        return _settings()

    assert save(smart_history_enabled='true', smart_history_interval='20') == (True, 20)
    for given, kept in (('1', 5), ('0', 5), ('-30', 5), ('999', 120), ('45', 45), ('12.9', 12)):
        assert save(smart_history_interval=given) == (True, kept), given
    for given, kept in (('false', False), ('on', True), ('1', True), ('true', True), ('off', False), ('', False)):
        assert save(smart_history_enabled=given) == (kept, 12), given
    # what is no number is refused before anything of that form lands
    r = admin.post('/api/settings/server', content_type='multipart/form-data',
                   data={'smart_history_interval': 'abc', 'app_name': 'X-1132'})
    assert (r.status_code, r.get_json().get('field')) == (400, 'smart_history_interval')
    assert _settings() == (False, 12)
    # a form without the two fields leaves them
    assert save(domain='pp.example.org') == (False, 12)
    # what is not a clear yes or no is refused before anything of that form lands
    for junk in ('maybe', '2'):
        r = admin.post('/api/settings/server', content_type='multipart/form-data',
                       data={'smart_history_enabled': junk, 'smart_history_interval': '90', 'app_name': 'X'})
        assert r.status_code == 400, (junk, r.status_code, r.data[:300])
        assert r.get_json()['field'] == 'smart_history_enabled'
    assert _settings() == (False, 12)


def test_the_settings_are_shared_with_a_standby_like_the_alert_cooldown(api, seed):
    """The switch and the interval describe the deployment: the instance that takes over
    collects on as the one before (core/ha.py LOCAL_SETTING_KEYS names a host's own)."""
    assert _settings() == (False, 15), 'the two settings are not in the server settings'
    assert ha._is_local_setting('alert_cooldown') is False
    assert ha._is_local_setting('smart_history_enabled') is False
    assert ha._is_local_setting('smart_history_interval') is False


@pytest.fixture
def delegate(api, db):
    """admin.settings without the admin role"""
    from tests.conftest import _seed_user
    return api.as_user(_seed_user(db, 'ops', role='user', permissions=['admin.settings']))


def test_every_change_of_the_history_is_for_an_admin_whom_nothing_limits(api, seed, db, delegate):
    """The switch and the interval hold for every cluster of the installation, as the OCFS2
    switches do: every change of them, on and off, shorter and longer, is refused to anyone
    the role does not make an admin, before anything of that save lands. A save that carries
    them as they stand goes through."""
    admin = api.as_user(seed.user('root', role='admin'))
    form = {'smart_history_enabled': 'on', 'smart_history_interval': '30', 'app_name': 'X-1132'}
    json = {'smart_history_enabled': True, 'smart_history_interval': 30, 'app_name': 'X-1132'}
    for sent in (lambda: delegate.post('/api/settings/server', json=json),
                 lambda: delegate.post('/api/settings/server', content_type='multipart/form-data', data=form)):
        r = sent()
        assert (r.status_code, r.get_json().get('code')) == (403, 'SMART_HISTORY_ADMIN_ONLY'), r.data[:300]
        assert _settings() == (False, 15) and db.get_server_setting('app_name') != 'X-1132', r.data[:300]
    # off as it stands, and the interval as it stands, ask nobody
    r = delegate.post('/api/settings/server', json={'smart_history_enabled': False, 'smart_history_interval': 15})
    assert r.status_code == 200 and _settings() == (False, 15), r.data[:300]
    # the unconfined admin switches it on
    r = admin.post('/api/settings/server', json={'smart_history_enabled': True, 'smart_history_interval': 30})
    assert r.status_code == 200 and _settings() == (True, 30), r.data[:300]
    # a save that carries the two as they stand goes through for the delegate
    r = delegate.post('/api/settings/server', json={'smart_history_enabled': True, 'app_name': 'X-1132'})
    assert (r.status_code, _settings()) == (200, (True, 30)), r.data[:300]
    r = delegate.post('/api/settings/server', content_type='multipart/form-data',
                      data={'smart_history_enabled': 'true', 'smart_history_interval': '30'})
    assert (r.status_code, _settings()) == (200, (True, 30)), r.data[:300]
    # off, a longer and a shorter interval are a change: refused, in both branches
    for fields in ({'smart_history_enabled': False}, {'smart_history_interval': 60}, {'smart_history_interval': 10}):
        r = delegate.post('/api/settings/server', json=fields)
        assert (r.status_code, r.get_json().get('code')) == (403, 'SMART_HISTORY_ADMIN_ONLY'), (fields, r.data[:300])
        r = delegate.post('/api/settings/server', content_type='multipart/form-data',
                          data={k: str(v).lower() for k, v in fields.items()})
        assert (r.status_code, r.get_json().get('code')) == (403, 'SMART_HISTORY_ADMIN_ONLY'), (fields, r.data[:300])
    assert _settings() == (True, 30)


def test_an_admin_the_tenant_gate_confines_may_not_change_the_history(api, seed, monkeypatch):
    """The role alone is not enough: an admin the tenant gate confines, or a gate that
    cannot tell, gets the same 403 in both branches, before anything lands, for on and for
    off. The gate open, the same admin changes it."""
    import pegaprox.api.ha as ha_api
    admin = api.as_user(seed.user('root', role='admin'))

    def broken(user):
        raise RuntimeError('tenants unreadable')
    for confined in (lambda user: False, broken):
        monkeypatch.setattr(ha_api, '_unconfined', confined)
        for sent in (lambda: admin.post('/api/settings/server', json={'smart_history_enabled': True, 'app_name': 'X'}),
                     lambda: admin.post('/api/settings/server', content_type='multipart/form-data',
                                        data={'smart_history_enabled': 'on', 'app_name': 'X'})):
            r = sent()
            assert (r.status_code, r.get_json().get('code')) == (403, 'SMART_HISTORY_ADMIN_ONLY'), r.data[:300]
        assert _settings() == (False, 15)
    monkeypatch.setattr(ha_api, '_unconfined', lambda user: True)
    r = admin.post('/api/settings/server', json={'smart_history_enabled': True})
    assert r.status_code == 200 and _settings()[0] is True, r.data[:300]
    # confined again: the switch as it stands is not what refuses the save, off is refused
    # as on was. The save itself is refused all the same: none of the server settings is
    # for an admin a tenant or a cluster list limits (test_a_tenant_limited_admin_changes_no_server_settings.py)
    monkeypatch.setattr(ha_api, '_unconfined', lambda user: False)
    r = admin.post('/api/settings/server', json={'smart_history_enabled': True, 'app_name': 'X'})
    assert r.status_code == 403 and r.get_json().get('code') != 'SMART_HISTORY_ADMIN_ONLY', r.data[:300]
    assert 'server settings' in r.get_json()['error'] and _settings()[0] is True
    for sent in (lambda: admin.post('/api/settings/server', json={'smart_history_enabled': False}),
                 lambda: admin.post('/api/settings/server', content_type='multipart/form-data',
                                    data={'smart_history_enabled': 'off'})):
        r = sent()
        assert (r.status_code, r.get_json().get('code')) == (403, 'SMART_HISTORY_ADMIN_ONLY'), r.data[:300]
    assert _settings()[0] is True


def test_an_admin_whom_a_tenant_lowers_has_not_the_permission_to_save_at_all(who):
    """The lowered admin of the confinement tests loses admin.settings with the role in that
    tenant: the route refuses them before the gate of the switch is asked."""
    for kind in CONFINED:
        r = who[kind].post('/api/settings/server', json={'smart_history_enabled': True})
        assert (r.status_code, r.get_json().get('code')) == (403, 'MISSING_PERMISSION'), (kind, r.data[:200])
    assert _settings() == (False, 15)


def test_every_change_of_the_history_is_audited(api, seed, db):
    admin = api.as_user(seed.user('root', role='admin'))

    def audited():
        return sorted((e['user'], e['details']) for e in db.get_audit_log(limit=50, action='settings.smart_history'))

    assert audited() == []
    assert admin.post('/api/settings/server', json={'smart_history_enabled': True}).status_code == 200
    assert audited() == [('root', 'SMART history switched on')]
    # a save that carries them as they stand writes no entry; a new interval writes one
    assert admin.post('/api/settings/server', json={'smart_history_enabled': True}).status_code == 200
    assert admin.post('/api/settings/server', json={'smart_history_enabled': True, 'smart_history_interval': 15}).status_code == 200
    assert audited() == [('root', 'SMART history switched on')]
    assert admin.post('/api/settings/server', json={'smart_history_enabled': True, 'smart_history_interval': 30}).status_code == 200
    assert audited() == [('root', 'SMART history interval set to 30 minutes'), ('root', 'SMART history switched on')]
    assert admin.post('/api/settings/server', content_type='multipart/form-data',
                      data={'smart_history_enabled': 'off'}).status_code == 200
    assert admin.post('/api/settings/server', content_type='multipart/form-data',
                      data={'smart_history_enabled': 'false', 'app_name': 'X'}).status_code == 200
    assert audited() == [('root', 'SMART history interval set to 30 minutes'), ('root', 'SMART history switched off'),
                         ('root', 'SMART history switched on')]
    # a refused change writes none
    r = admin.post('/api/settings/server', json={'smart_history_enabled': 'maybe'})
    assert r.status_code == 400 and len(audited()) == 3


def test_a_stale_save_of_every_setting_does_not_turn_the_history_over(api, seed, db, monkeypatch):
    """The bulk save of the server settings leaves the switch and the interval out, as it
    does the OCFS2 and the federation switches: a route that saves back what it read a while
    ago (the ACME request saves its copy again after the certificate work) would switch the
    collector on or off again, with no line in the audit log. They are written through
    smart_history.save, which also turns the switch the reads of a pass under way look at."""
    from pegaprox.api.helpers import save_server_settings
    monkeypatch.setitem(_mod()._held, 'on', False)
    admin = api.as_user(seed.user('root', role='admin'))
    stale = load_server_settings()
    assert (stale['smart_history_enabled'], stale['smart_history_interval']) == (False, 15)
    assert admin.post('/api/settings/server', json={'smart_history_enabled': True, 'smart_history_interval': 30}).status_code == 200
    assert _settings() == (True, 30) and _mod()._held['on'] is True
    assert save_server_settings(dict(stale, app_name='Stale-1132')) is True
    assert _settings() == (True, 30) and db.get_server_setting('app_name') == 'Stale-1132'
    assert admin.post('/api/settings/server', json={'smart_history_enabled': False}).status_code == 200
    assert _mod()._held['on'] is False
    assert save_server_settings(dict(stale, smart_history_enabled=True, smart_history_interval=5)) is True
    assert _settings() == (False, 30)
    turns = [e['details'] for e in db.get_audit_log(limit=20, action='settings.smart_history')]
    assert sorted(turns) == ['SMART history interval set to 30 minutes', 'SMART history switched off',
                             'SMART history switched on'], turns
    # the setter takes a switch and a number of minutes, nothing else
    for key, value in (('smart_history_enabled', 'true'), ('smart_history_enabled', 1),
                       ('smart_history_interval', 'abc'), ('smart_history_interval', True), ('app_name', 'X')):
        with pytest.raises(ValueError):
            _mod().save(key, value)
    assert _mod().save('smart_history_interval', 999) == 120 and _settings() == (False, 120)


def test_a_restored_backup_carries_the_switch_and_the_interval_as_a_save_would_write_them():
    """A config restore changes the two settings as a save would write them: anything but a
    clear yes is off, the interval is a number of minutes or the default. Only what differs
    from the instance is a change, and none for whom a save may not change them."""
    from pegaprox.api import settings as api_settings
    restored = getattr(api_settings, '_smart_history_restored', None)
    assert restored, 'the restore does not look at the SMART history settings'
    off = (False, 15)
    for given, changes in (({'smart_history_enabled': True, 'smart_history_interval': 60},
                            {'smart_history_enabled': True, 'smart_history_interval': 60}),
                           ({'smart_history_enabled': 'yes', 'smart_history_interval': '45'},
                            {'smart_history_enabled': True, 'smart_history_interval': 45}),
                           ({'smart_history_enabled': 1, 'smart_history_interval': 999},
                            {'smart_history_enabled': True, 'smart_history_interval': 120}),
                           ({'smart_history_enabled': 'false', 'smart_history_interval': 0},
                            {'smart_history_interval': 5}),
                           ({'smart_history_enabled': 'maybe', 'smart_history_interval': 'abc'}, {}),
                           ({'smart_history_enabled': None, 'smart_history_interval': [60]}, {}),
                           ({}, {}),
                           ('no dict', {})):
        assert restored(given, off, True) == changes, given
        # who may not change them changes nothing, whatever the backup says
        assert restored(given, off, False) == {}, given
    assert restored({}, (True, 60), True) == {'smart_history_enabled': False, 'smart_history_interval': 15}
    assert restored({}, (True, 60), False) == {}
    assert restored({'smart_history_enabled': 'on', 'smart_history_interval': 60}, (True, 60), True) == {}


def test_a_restored_backup_changes_the_history_only_for_an_admin_whom_nothing_limits(api, seed, db, monkeypatch):
    """Through the route: a backup carries the two settings as a save would write them. They
    change for an unconfined admin and every change is audited; for a confined admin the
    restore leaves both as they are, on and off alike."""
    import io
    import pegaprox.api.settings as settings_api
    from test_sec_low_migrations import _ADMIN_PW, _BACKUP_PW, _admin_with_password
    seed.tenant('default', clusters=[])
    admin = _admin_with_password(api, seed)

    def restore(server_settings, mode='merge', dry_run=False):
        data = {'version': 'test', 'export_date': '2026-12-01T10:00:00', 'server_settings': server_settings}
        blob = settings_api._encrypt_backup(json.dumps(data), _BACKUP_PW)
        r = admin.post('/api/config/restore', content_type='multipart/form-data',
                       data={'user_password': _ADMIN_PW, 'backup_password': _BACKUP_PW, 'mode': mode,
                             'dry_run': 'true' if dry_run else 'false', 'backup_file': (io.BytesIO(blob), 'x.pegabackup')})
        assert r.status_code == 200, r.get_data(as_text=True)[:300]
        got = r.get_json()
        assert got['restored'].get('server_settings') is True and not got['errors'], got
        return got

    def turns():
        return sorted(e['details'] for e in db.get_audit_log(limit=20, action='settings.smart_history'))

    # the dry run says what the restore would do to the switch, and does nothing
    assert restore({'smart_history_enabled': True}, dry_run=True).get('smart_history') == 'on'
    assert _settings() == (False, 15) and turns() == []
    restore({'smart_history_enabled': True, 'smart_history_interval': 'junk'})
    assert _settings() == (True, 15), 'an interval that is no number became the default'
    assert turns() == ['SMART history switched on by a restore']
    # a merge keeps what the backup carries empty or not at all, every backup made before
    # this feature among it: the dry run says so, not what the backup alone would mean
    for backup in ({'theme': 'dark'}, {'smart_history_enabled': ''}, {'smart_history_enabled': None}):
        assert restore(backup, dry_run=True).get('smart_history') == 'on', backup
    assert restore({'theme': 'dark'}, mode='overwrite', dry_run=True).get('smart_history') == 'off'
    assert _settings() == (True, 15) and len(turns()) == 1
    # on as it is: no turn, a new interval
    restore({'smart_history_enabled': 'yes', 'smart_history_interval': '60'})
    assert _settings() == (True, 60)
    assert turns() == ['SMART history interval set to 60 minutes by a restore', 'SMART history switched on by a restore']
    restore({'smart_history_enabled': 'false', 'smart_history_interval': 20}, mode='overwrite')
    assert _settings() == (False, 20) and len(turns()) == 4
    # an admin the tenant gate confines restores everything else, but neither of the two
    import pegaprox.api.ha as ha_api
    monkeypatch.setattr(ha_api, '_unconfined', lambda user: False)
    assert restore({'smart_history_enabled': True}, dry_run=True).get('smart_history') == 'off', 'the dry run promises a turn the restore refuses'
    restore({'smart_history_enabled': True, 'smart_history_interval': 45, 'app_name': 'Restored-1132'})
    assert _settings() == (False, 20) and len(turns()) == 4
    assert db.get_server_setting('app_name') == 'Restored-1132'
    monkeypatch.setattr(ha_api, '_unconfined', lambda user: True)
    restore({'smart_history_enabled': True, 'smart_history_interval': 45})
    assert _settings() == (True, 45) and len(turns()) == 6
    monkeypatch.setattr(ha_api, '_unconfined', lambda user: False)
    restore({'smart_history_enabled': False}, mode='overwrite')
    assert _settings() == (True, 45) and len(turns()) == 6, 'a confined admin switched the history off by a restore'


# --- what the second security audit found ---------------------------------------------------

def test_a_deleted_cluster_drops_its_history_over_the_index_of_the_cluster(db):
    """Over the index of the time every slice walked the rows of every other cluster between
    two of this one: 74 ms for one lookup where a cluster without a history was deleted and
    240,000 rows of others were there. Over the index of the cluster the delete seeks the
    rows of the cluster and walks none of the others."""
    _add(db)('c1', 'n1', [_row('serial:a', NOW - 3600)])
    statements = []
    db.conn.set_trace_callback(lambda sql: statements.append(sql))
    try:
        assert db.delete_cluster('c1') is None
    finally:
        db.conn.set_trace_callback(None)
    # the trace shows each statement with its values in place: one found the row, one found none
    lookups = [sql for sql in statements if 'SELECT rowid FROM smart_history WHERE cluster_id =' in sql]
    assert len(lookups) == 2, statements
    plan = ' '.join(r['detail'] for r in db.query(
        'EXPLAIN QUERY PLAN SELECT rowid FROM smart_history WHERE cluster_id = ? LIMIT ?', ('c1', 2000)))
    assert ('idx_smart_history_disk' in plan or 'idx_smart_history_path' in plan) and 'SCAN' not in plan, plan


def test_a_pass_that_stored_nothing_thins_no_row_twice(db, monkeypatch):
    """The thinning starts at the newest sample minus a day. When passes stored nothing (every
    cluster away) that start stood still, and each pass went over a day of thinned rows
    again. Where the last pruning stood says where the unthinned samples begin."""
    add, history, prune = _add(db), _history(db), _prune(db)
    breaths = _breaths(monkeypatch)
    for i in range(96):                              # a sample a quarter of an hour, a day old
        add('c1', 'n1', [_row('serial:a', NOW - DAY + 900 * i)])
    prune(NOW + 3 * DAY)
    assert len(history('c1', 'n1', 'serial:a', 0)) == 24 and len(breaths) == 96
    breaths.clear()
    prune(NOW + 3 * DAY + 900)          # a pass 15 minutes later that stored nothing
    assert breaths == [], 'a pass that stored nothing thinned the same rows again'
    prune(NOW + 4 * DAY)                # a day later, still nothing stored
    assert breaths == []
    # a sample that grew a day old since is thinned as before
    add('c1', 'n1', [_row('serial:a', NOW + 4 * DAY + 60)])
    prune(NOW + 5 * DAY + 120)
    assert len(breaths) == 1 and len(history('c1', 'n1', 'serial:a', 0)) == 25


def test_a_row_sqlite_refuses_takes_the_whole_batch_back(db):
    """A lone surrogate in one row: SQLite refuses that row. The rows before it must not
    stay in an open transaction, where the next commit of anyone would land them."""
    add, history = _add(db), _history(db)
    good, other = _row('serial:good', NOW), _row('serial:good', NOW - 60)
    try:
        add('c1', 'n1', [good, _row('serial:bad\ud800', NOW - 30), other])
    except Exception as e:
        assert type(e).__name__ == 'UnicodeEncodeError', e
    else:
        assert False, 'SQLite took a lone surrogate'
    assert history('c1', 'n1', 'serial:good', 0) == []
    # and the table takes the next batch as before
    add('c1', 'n1', [good, other])
    assert [r['ts'] for r in history('c1', 'n1', 'serial:good', 0)] == [NOW - 60, NOW]


def test_a_change_lands_and_is_audited_only_once_the_save_passed_its_checks(api, seed, db, monkeypatch):
    """The switch and the interval are written on their own (smart_history.save) once the
    request passed every check, before the save of the rest, as the OCFS2 switches are: a
    request refused further down changes neither and leaves no line, and a line goes only
    with a write that landed."""
    import io
    import pegaprox.api.settings as settings_api
    from pegaprox.background import smart_history as smart
    admin = api.as_user(seed.user('root', role='admin'))

    def turns():
        return [e['details'] for e in db.get_audit_log(limit=20, action='settings.smart_history')]
    # a bad upload further down the form branch
    r = admin.post('/api/settings/server', content_type='multipart/form-data',
                   data={'smart_history_enabled': 'true', 'login_background': (io.BytesIO(b'MZ'), 'bg.exe')})
    assert r.status_code == 400 and _settings() == (False, 15) and turns() == [], r.data[:200]
    # the syslog toggle saves early, and the bad upload after it refuses the rest: the early
    # save does not carry the switch
    import pegaprox.background.syslog_server as syslog_server
    monkeypatch.setattr(syslog_server, 'start_syslog_server', lambda: None)
    monkeypatch.setattr(syslog_server, 'stop_syslog_server', lambda: None)
    r = admin.post('/api/settings/server', content_type='multipart/form-data',
                   data={'smart_history_enabled': 'true', 'syslog_enabled': 'false',
                         'login_background': (io.BytesIO(b'MZ'), 'bg.exe')})
    assert r.status_code == 400 and _settings() == (False, 15) and turns() == [], r.data[:200]
    # a write of the switch that fails is an error of the server, and no line
    def refuse(key, value):
        raise OSError('the disk went away')
    real = smart.save
    monkeypatch.setattr(smart, 'save', refuse)
    assert admin.post('/api/settings/server', json={'smart_history_enabled': True}).status_code == 500
    assert turns() == [] and _settings() == (False, 15)
    monkeypatch.setattr(smart, 'save', real)
    # landed: one line, whatever the save of the rest does after it
    monkeypatch.setattr(settings_api, 'save_server_settings', lambda settings: False)
    assert admin.post('/api/settings/server', json={'smart_history_enabled': True}).status_code == 500
    assert turns() == ['SMART history switched on'] and _settings() == (True, 15)


def test_a_restore_whose_settings_did_not_land_changes_and_audits_nothing(api, seed, db, monkeypatch):
    """The restore wrote the server settings and audited a turn of the switch from what it
    meant to write, also where the save failed. The switch and the interval now land after
    the rest did, and a save that failed is an error of the restore, which asks for none of
    the secrets the settings left empty."""
    import io
    import pegaprox.api.settings as settings_api
    from test_sec_low_migrations import _ADMIN_PW, _BACKUP_PW, _admin_with_password
    seed.tenant('default', clusters=[])
    admin = _admin_with_password(api, seed)
    monkeypatch.setattr(settings_api, 'save_server_settings', lambda settings: False)
    data = {'version': 'test', 'export_date': '2026-12-01T10:00:00',
            'server_settings': {'smart_history_enabled': True, 'smart_history_interval': 30,
                                'smtp_host': 'mail.example', 'smtp_user': 'alerts', 'smtp_password': ''}}
    blob = settings_api._encrypt_backup(json.dumps(data), _BACKUP_PW)
    for mode in ('merge', 'overwrite'):
        r = admin.post('/api/config/restore', content_type='multipart/form-data',
                       data={'user_password': _ADMIN_PW, 'backup_password': _BACKUP_PW, 'mode': mode,
                             'dry_run': 'false', 'backup_file': (io.BytesIO(blob), 'x.pegabackup')})
        assert r.status_code == 200, r.get_data(as_text=True)[:300]
        assert 'Server settings: could not be saved' in r.get_json()['errors'], (mode, r.get_json())
        assert 'server_settings' not in r.get_json()['restored'], (mode, r.get_json())
        assert 'secrets_to_enter' not in r.get_json(), (mode, r.get_json())
    assert _settings() == (False, 15)
    assert db.get_audit_log(limit=20, action='settings.smart_history') == []


def test_every_change_of_the_interval_asks_the_administrator_switching_on_asks(api, seed, monkeypatch):
    """A shorter interval is more SMART reads on every cluster of the installation, and a
    longer one fewer for every tenant: neither is for an administrator a tenant or a cluster
    list limits. The interval as it stands is not what refuses them, and the gate open all
    are."""
    import pegaprox.api.ha as ha_api
    admin = api.as_user(seed.user('root', role='admin'))

    def json(value):
        return admin.post('/api/settings/server', json={'smart_history_interval': value})

    def form(value):
        return admin.post('/api/settings/server', content_type='multipart/form-data',
                          data={'smart_history_interval': value})
    monkeypatch.setattr(ha_api, '_unconfined', lambda user: False)
    assert _settings() == (False, 15)
    for sent in (json, form):
        for other in (10, '5', 1, 30, '120', 999):
            r = sent(other)
            assert (r.status_code, r.get_json().get('code')) == (403, 'SMART_HISTORY_ADMIN_ONLY'), (other, r.data[:200])
        # the interval as it stands, also written another way, is not what refuses the save.
        # The save is refused all the same, as every save of the server settings is to an
        # admin a tenant or a cluster list limits: the form branch writes the domain, TLS
        # and the proxy settings it carries or their defaults with it
        for same in ('15', 15.4):
            r = sent(same)
            assert r.status_code == 403 and r.get_json().get('code') != 'SMART_HISTORY_ADMIN_ONLY', (same, r.data[:200])
            assert 'server settings' in r.get_json()['error'], (same, r.data[:200])
        assert _settings() == (False, 15)
    monkeypatch.setattr(ha_api, '_unconfined', lambda user: True)
    assert json(30).status_code == 200 and form('40').status_code == 200
    assert _settings() == (False, 40)
    assert json(10).status_code == 200 and form('20').status_code == 200
    assert _settings() == (False, 20)


def test_a_restored_backup_changes_the_interval_only_for_an_admin_whom_nothing_limits(api, seed, db, monkeypatch):
    """A restore writes the interval of the backup as a save would. An administrator whom
    the gate confines keeps the one the instance has, shorter or longer; for anyone else the
    backup's counts, the default where it has none."""
    import io
    import pegaprox.api.settings as settings_api
    import pegaprox.api.ha as ha_api
    from test_sec_low_migrations import _ADMIN_PW, _BACKUP_PW, _admin_with_password
    seed.tenant('default', clusters=[])
    admin = _admin_with_password(api, seed)

    def restore(server_settings, mode='merge'):
        data = {'version': 'test', 'export_date': '2026-12-01T10:00:00', 'server_settings': server_settings}
        blob = settings_api._encrypt_backup(json.dumps(data), _BACKUP_PW)
        r = admin.post('/api/config/restore', content_type='multipart/form-data',
                       data={'user_password': _ADMIN_PW, 'backup_password': _BACKUP_PW, 'mode': mode,
                             'dry_run': 'false', 'backup_file': (io.BytesIO(blob), 'x.pegabackup')})
        assert r.status_code == 200, r.get_data(as_text=True)[:300]
        got = r.get_json()
        assert got['restored'].get('server_settings') is True and not got['errors'], got

    assert _settings() == (False, 15)
    restore({'smart_history_interval': 60})
    assert _settings() == (False, 60)
    monkeypatch.setattr(ha_api, '_unconfined', lambda user: False)
    restore({'smart_history_interval': 10})
    assert _settings() == (False, 60), 'an administrator whom the gate confines shortened the interval'
    restore({'smart_history_interval': 90})
    assert _settings() == (False, 60), 'an administrator whom the gate confines made the interval longer'
    restore({'theme': 'dark'}, mode='overwrite')
    assert _settings() == (False, 60), 'a backup without the interval changed it'
    monkeypatch.setattr(ha_api, '_unconfined', lambda user: True)
    restore({'smart_history_interval': 10})
    assert _settings() == (False, 10)
    restore({'theme': 'dark'}, mode='overwrite')
    assert _settings() == (False, 15), 'an overwrite without the interval is the default'


# --- the registries ---------------------------------------------------------------------

def test_the_table_is_per_host_like_the_other_histories():
    """What this instance read itself, like the metrics and the node state history: too many
    rows to hand to a standby, and only the active collects."""
    assert 'metrics_history' in ha.LOCAL_TABLES and 'node_state_history' in ha.LOCAL_TABLES
    assert 'smart_history' in ha.LOCAL_TABLES, 'smart_history is in neither ha.LOCAL_TABLES nor SYNC_TABLES'
    assert 'smart_history' not in ha.SYNC_TABLES
    # so a standby that serves hands the read to the active, whose table it is
    assert '/api/clusters/<cluster_id>/nodes/<node>/disks/smart-history' in ha.LEADER_ONLY_READS


def test_the_loop_is_a_read_in_the_inventory_of_background_starts():
    import test_ha_exits as exits
    key = ('pegaprox/background/smart_history.py', 'start_smart_history_thread')
    assert exits.AUTOMATIONS.get(key) == (1, 'read'), \
        'AUTOMATIONS in tests/test_ha_exits.py does not list the SMART history loop as a read'


def test_the_service_starts_the_loop_next_to_the_other_collectors():
    import pegaprox.app as app_module
    source = inspect.getsource(app_module.main)
    assert 'start_smart_history_thread' in source, 'main() does not start the SMART history loop'


def _update_files():
    with open(os.path.join(ROOT, 'version.json'), encoding='utf-8') as fh:
        return set(json.load(fh)['update_files'])


def test_the_module_and_its_doc_ship_with_an_update():
    files = _update_files()
    assert 'pegaprox/background/smart_history.py' in files, 'version.json update_files lacks the module'
    assert 'docs/smart-history.md' in files, 'version.json update_files lacks docs/smart-history.md'
    assert 'tests/test_smart_history_1132.py' not in files and 'docs/federation.md' in files


def test_the_doc_exists_is_ascii_and_is_linked_from_the_readme():
    path = os.path.join(ROOT, 'docs', 'smart-history.md')
    assert os.path.isfile(path), 'docs/smart-history.md is missing'
    with open(path, encoding='utf-8') as fh:
        doc = fh.read()
    assert not [hex(ord(c)) for c in doc if ord(c) > 126 or ord(c) < 32 and c not in '\n\t'], 'not ASCII'
    assert doc.count('#1132') >= 1 and doc.count('smart_history_enabled') >= 1
    with open(os.path.join(ROOT, 'README.md'), encoding='utf-8') as fh:
        readme = fh.read()
    assert '(docs/smart-history.md)' in readme, 'the README does not link docs/smart-history.md'


def test_the_api_description_describes_the_route_as_the_app_serves_it(api):
    """What the generator derives is as the app serves it; the query parameters and the 404
    are written by hand into docs/openapi.json, as for the OCFS2 plan, since the generator
    does not know them. Without them a generated client cannot send the disk it asks for."""
    from pegaprox.cli.gen_openapi import build
    path = '/api/clusters/{cluster_id}/nodes/{node}/disks/smart-history'
    with open(os.path.join(ROOT, 'docs', 'openapi.json'), encoding='utf-8') as fh:
        committed = json.load(fh)
    op = committed['paths'].get(path, {}).get('get')
    assert op, 'docs/openapi.json does not describe GET ' + path
    built = build(api.app)[path]['get']
    assert {k: v for k, v in op.items() if k not in ('parameters', 'responses')} == \
        {k: v for k, v in built.items() if k not in ('parameters', 'responses')}
    assert [p for p in op['parameters'] if p['in'] == 'path'] == built['parameters']
    query = {p['name']: p for p in op['parameters'] if p['in'] == 'query'}
    assert sorted(query) == ['disk', 'hours', 'key', 'limit'], sorted(query)
    assert all(p['required'] is False and p.get('description') for p in query.values())
    assert (query['hours']['schema'], query['limit']['schema']) == (
        {'type': 'integer', 'default': 24}, {'type': 'integer', 'default': 2000})
    assert {k: v for k, v in op['responses'].items() if k != '404'} == built['responses']
    assert op['responses']['404'] == {'description': 'Cluster not found'}
    assert op['x-pegaprox-permissions'] == ['node.view'] and op['x-pegaprox-auth'] == 'decorator'
    assert op['summary'] and '\n' not in op['summary'] and len(op['summary']) <= 120
    description = op.get('description') or ''
    for what in ('percent of life left', 'smart_history_enabled', '/disks/smart', '/disks/list'):
        assert what in description, what
