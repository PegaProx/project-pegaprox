"""ocfs2_luns, and the move of a database that kept the heartbeat LUNs in ocfs2_domains.hb_luns.

  a) At the next start every domain with a heartbeat list gets one row per LUN: each
     heartbeat LUN a region at its place in the list (o2cb learnt them in that order, so
     a sort would change the cluster.conf), each datastore a LUN that is no region. The
     list is emptied, the admin's array label kept where the column takes it. The older
     tables get the new columns with their defaults, and the domain reads back with the
     generation it had.
  b) Moved once: a second start changes nothing. A domain whose list names a LUN without
     its region, or that has rows in ocfs2_luns already, stays as it was and is logged;
     the others move all the same.
  c) The table holds every LUN once, every volume once, a heartbeat LUN always as a
     region, one region per place in a domain, and goes with its domain.

MK Dec 2026
"""
import json
import logging

import pytest

from pegaprox.core import ocfs2_files as F
from pegaprox.core import ocfs2_state as S
from pegaprox.core.dbcrypto import IntegrityError
from test_ocfs2_schema_refuses_rows_no_node_could_hold import seed_domain

OLD_TABLES = (
    "CREATE TABLE ocfs2_domains (name TEXT PRIMARY KEY, cluster_id TEXT NOT NULL, display_name TEXT NOT NULL "
    "DEFAULT '', heartbeat_mode TEXT NOT NULL DEFAULT 'global', threshold INTEGER NOT NULL, hb_luns TEXT NOT NULL "
    "DEFAULT '[]', generation TEXT NOT NULL DEFAULT '', aio_autofix INTEGER NOT NULL DEFAULT 1, ha_maintenance "
    "INTEGER NOT NULL DEFAULT 1, targets TEXT NOT NULL DEFAULT '[]', held TEXT NOT NULL DEFAULT '[]', created_by "
    "TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE (name, cluster_id))",
    "CREATE TABLE ocfs2_domain_nodes (domain TEXT NOT NULL, cluster_id TEXT NOT NULL, node TEXT NOT NULL, number "
    "INTEGER NOT NULL, ip TEXT NOT NULL, added_at TEXT NOT NULL, PRIMARY KEY (domain, node), FOREIGN KEY (domain, "
    "cluster_id) REFERENCES ocfs2_domains (name, cluster_id) ON DELETE CASCADE)",
    "CREATE TABLE ocfs2_datastores (storeid TEXT NOT NULL, domain TEXT NOT NULL, cluster_id TEXT NOT NULL, wwid "
    "TEXT NOT NULL UNIQUE, fs_uuid TEXT NOT NULL UNIQUE, slots INTEGER NOT NULL, cluster_size INTEGER NOT NULL, "
    "size_bytes INTEGER NOT NULL, localalloc_mb INTEGER NOT NULL, fill_limit INTEGER NOT NULL DEFAULT 90, "
    "snapshot_mode TEXT NOT NULL, created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT "
    "NOT NULL, PRIMARY KEY (cluster_id, storeid), FOREIGN KEY (domain, cluster_id) REFERENCES ocfs2_domains "
    "(name, cluster_id) ON DELETE CASCADE)",
)
T = '2026-11-20T10:00:00+00:00'


def wwid(k, i):
    return f'36001405{k:02x}{i:023x}'


def region(k, i):
    return f'{k:02X}{i:02X}' + 'B' * 28


def ds_uuid(k):
    return f'{k:02X}' + 'D' * 30


def _old_domain(conn, k, hb_luns, datastores=1):
    name = f'ppolder{k:05d}'
    conn.execute("INSERT INTO ocfs2_domains (name, cluster_id, threshold, hb_luns, generation, created_at, "
                 "updated_at) VALUES (?, 'c1', 31, ?, ?, ?, ?)", (name, json.dumps(hb_luns), f'{k:02x}' * 32, T, T))
    for i in range(1, 4):
        conn.execute("INSERT INTO ocfs2_domain_nodes VALUES (?, 'c1', ?, ?, ?, ?)",
                     (name, f'node{k}{i}', i, f'10.0.{k}.{i}', T))
    for j in range(datastores):
        conn.execute("INSERT INTO ocfs2_datastores (storeid, domain, cluster_id, wwid, fs_uuid, slots, cluster_size, "
                     "size_bytes, localalloc_mb, snapshot_mode, created_at, updated_at) VALUES (?, ?, 'c1', ?, ?, 8, "
                     "1048576, 107374182400, 4096, 'internal', ?, ?)",
                     (f'old{k}d{j}', name, wwid(k, 0xd0 + j), ds_uuid(k)[:-1] + str(j), T, T))
    return name


def _hb(k, order, **edit):
    """The heartbeat list of domain k in `order`; i<n>= changes the n-th entry (a dict of
    keys to set, or the name of one to drop)."""
    out = [{'wwid': wwid(k, 0xa0 + i), 'array': f'array-{i}', 'region': region(k, i)} for i in order]
    for key, change in edit.items():
        entry = out[int(key[1:])]
        if isinstance(change, dict):
            entry.update(change)
        else:
            entry.pop(change)
    return out


@pytest.fixture
def older(db):
    """A database from before ocfs2_luns, with the rows the older release wrote."""
    conn = db.conn
    for t in ('ocfs2_luns', 'ocfs2_kernels', 'ocfs2_datastores', 'ocfs2_domain_nodes', 'ocfs2_domains'):
        conn.execute(f'DROP TABLE {t}')
    for ddl in OLD_TABLES:
        conn.execute(ddl)
    conn.commit()
    return conn


def _rows(conn, table, where=''):
    return sorted(tuple(r) for r in conn.execute(f'SELECT * FROM {table} {where}'))


# --- a) the move ------------------------------------------------------------------------------

def test_the_heartbeat_list_becomes_regions_in_its_order_and_the_datastores_none(db, older):
    # the list in the order o2cb learnt the regions, which is not the order of the names
    name = _old_domain(older, 1, _hb(1, [2, 0, 1], i1={'array': 'with, a comma'}), datastores=2)
    older.commit()

    db._init_db()

    d = S.get_domain(name, 'c1')
    assert [(r['wwid'], r['position'], r['role'], r['origin']) for r in d['regions']] == \
        [(wwid(1, 0xa2), 1, 'heartbeat', 'formatted'), (wwid(1, 0xa0), 2, 'heartbeat', 'formatted'),
         (wwid(1, 0xa1), 3, 'heartbeat', 'formatted')]
    assert [(r['array_key'], r['array_source']) for r in d['regions']] == \
        [('array-2', 'admin'), ('', 'unknown'), ('array-1', 'admin')]
    stores = [x for x in d['luns'] if x['role'] == 'datastore']
    assert [(x['wwid'], x['uuid'], x['position'], x['storeid']) for x in stores] == \
        [(wwid(1, 0xd0), ds_uuid(1)[:-1] + '0', None, 'old1d0'), (wwid(1, 0xd1), ds_uuid(1)[:-1] + '1', None, 'old1d1')]
    assert older.execute('SELECT hb_luns FROM ocfs2_domains WHERE name = ?', (name,)).fetchone()[0] == '[]'
    # the move leaves the generation as the job stored it; the next change of nodes or
    # regions computes it from the rows
    assert d['generation'] == '01' * 32
    assert F.regions_of(d) == [(wwid(1, 0xa2), region(1, 2)), (wwid(1, 0xa0), region(1, 0)),
                               (wwid(1, 0xa1), region(1, 1))]
    assert (d['region_target'], d['retired'], d['pending'], d['ha_expected'], d['pause_on_error']) == \
        (4, [], None, True, False)
    assert [(s['preallocation'], s['guest_trim'], s['space_reclaim'], s['fs_features']) for s in d['datastores']] == \
        [('off', False, 'daily', '')] * 2
    assert S.list_kernels() == []


def test_a_second_start_moves_nothing_again(db, older):
    _old_domain(older, 1, _hb(1, [0, 1, 2]))
    older.commit()
    db._init_db()
    tables = ('ocfs2_domains', 'ocfs2_luns', 'ocfs2_datastores', 'ocfs2_domain_nodes')
    before = {t: _rows(older, t) for t in tables}
    db._init_db()
    assert {t: _rows(older, t) for t in tables} == before


def test_a_domain_that_cannot_move_stays_as_it_was_and_the_others_move(db, older, caplog):
    stuck = _old_domain(older, 1, _hb(1, [0, 1, 2], i1='region'))
    also = _old_domain(older, 2, _hb(2, [0, 1, 2]), datastores=0)
    fine = _old_domain(older, 3, _hb(3, [1, 0, 2]))
    older.commit()
    db._init_db()
    # rows of its own already, whatever wrote them: a list of other LUNs is not taken over
    # them, even where it would fit beside them
    older.execute('DELETE FROM ocfs2_luns WHERE domain = ? AND region_position < 3', (also,))
    other = [{'wwid': wwid(2, 0xb0 + i), 'array': '', 'region': region(2, 0x10 + i)} for i in range(2)]
    older.execute("UPDATE ocfs2_domains SET hb_luns = ? WHERE name = ?", (json.dumps(other), also))
    older.commit()
    caplog.clear()
    with caplog.at_level(logging.ERROR):
        db._init_db()

    assert older.execute('SELECT hb_luns FROM ocfs2_domains WHERE name = ?', (stuck,)).fetchone()[0] != '[]'
    assert _rows(older, 'ocfs2_luns', f"WHERE domain = '{stuck}'") == []
    assert older.execute('SELECT hb_luns FROM ocfs2_domains WHERE name = ?', (also,)).fetchone()[0] != '[]'
    assert len(_rows(older, 'ocfs2_luns', f"WHERE domain = '{also}'")) == 1
    assert [r['position'] for r in S.get_domain(fine)['regions']] == [1, 2, 3]
    said = ' '.join(r.getMessage() for r in caplog.records)
    assert f'{stuck} stay in hb_luns' in said and 'has no region' in said and f'{also} stay in hb_luns' in said


# --- c) the table ------------------------------------------------------------------------------

def _lun(**kw):
    return dict({'wwid': wwid(9, 1), 'domain': 'pptest000001', 'cluster_id': 'c1', 'uuid': 'E' * 32,
                 'role': 'heartbeat', 'origin': 'formatted', 'region_position': 9, 'added_at': T,
                 'updated_at': T}, **kw)


def _put(conn, row):
    conn.execute(f"INSERT INTO ocfs2_luns ({','.join(row)}) VALUES ({','.join('?' * len(row))})", tuple(row.values()))


def test_the_table_takes_a_datastore_lun_without_a_place_and_a_kept_one_with_its_old_name(db):
    seed_domain(1)
    conn = db.conn
    _put(conn, _lun(role='datastore', origin='datastore', region_position=None))
    _put(conn, _lun(wwid=wwid(9, 2), uuid='F' * 32, origin='kept', former_storeid='gone', region_position=10))
    conn.commit()
    for bad in (_lun(wwid=wwid(9, 3), uuid='C' * 32, role='datastore', origin='datastore', region_position=10),
                _lun(wwid=wwid(9, 3), uuid='E' * 32, region_position=11)):
        with pytest.raises(IntegrityError):
            _put(conn, bad)
        conn.rollback()
    assert len(_rows(conn, 'ocfs2_luns', "WHERE domain = 'pptest000001'")) == 6
