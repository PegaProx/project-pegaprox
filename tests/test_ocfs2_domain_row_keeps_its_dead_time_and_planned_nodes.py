"""The domain row keeps the dead time mode its threshold was worked out with and the most
nodes it is planned for (ocfs2_state, core/db.py).

  - dead_time is standard or fast, nothing else; the threshold and the mode change only
    together, and only from the threshold the job read.
  - plan_nodes is 0 to 32; 0 is a row from before it existed and reads as the node count.
  - A database from before these columns gets them with those defaults and keeps its rows.
  - A config backup carries both; one written before them restores with the defaults.

MK Dec 2026
"""
import pytest

from pegaprox.core import ocfs2_state as S
from pegaprox.core.dbcrypto import IntegrityError
from test_ocfs2_luns_table_keeps_one_ordered_region_list import _hb, _old_domain, older  # noqa: F401
from test_ocfs2_schema_refuses_rows_no_node_could_hold import seed_domain


def test_a_new_row_is_standard_and_says_no_plan(db):
    name = seed_domain()
    d = S.get_domain(name, 'c1')
    assert (d['dead_time'], d['plan_nodes'], S.plan_nodes_of(d)) == ('standard', 0, 3)


def test_the_job_writes_what_the_plan_set(db):
    nodes = [{'node': f'node{i}', 'number': i, 'ip': f'10.0.9.{i}'} for i in (1, 2, 3)]
    luns = [{'wwid': f'36001405{i:024x}', 'uuid': f'{i:02X}' + 'A' * 30, 'role': 'heartbeat'} for i in (1, 2, 3)]
    S.insert_domain('c1', 'ppfastdomain', threshold=21, nodes=nodes, luns=luns, dead_time='fast', plan_nodes=16)
    d = S.get_domain('ppfastdomain', 'c1')
    assert (d['threshold'], d['dead_time'], d['plan_nodes'], S.plan_nodes_of(d)) == (21, 'fast', 16, 16)
    # another cluster, other LUNs: nothing but the value itself can refuse these
    other = [dict(x, wwid='7' + x['wwid'][1:], uuid='F' + x['uuid'][1:]) for x in luns]
    for bad, field in (({'dead_time': 'quick'}, 'dead_time'), ({'plan_nodes': 33}, 'plan_nodes'),
                       ({'plan_nodes': -1}, 'plan_nodes'), ({'plan_nodes': '8'}, 'plan_nodes')):
        with pytest.raises(S.Ocfs2StateError) as e:
            S.insert_domain('c2', 'ppbaddomain0', threshold=31, nodes=nodes, luns=other, **bad)
        assert e.value.field == field
    S.insert_domain('c2', 'ppbaddomain0', threshold=31, nodes=nodes, luns=other)


def test_the_plan_is_an_option_and_the_dead_time_is_not(db):
    name = seed_domain()
    assert S.update_domain(name, 'c1', plan_nodes=24) is True
    assert S.get_domain(name, 'c1')['plan_nodes'] == 24
    with pytest.raises(S.Ocfs2StateError):
        S.update_domain(name, 'c1', plan_nodes=40)
    for key, value in (('dead_time', 'fast'), ('threshold', 21)):
        with pytest.raises(S.Ocfs2StateError):
            S.update_domain(name, 'c1', **{key: value})
    assert S.set_dead_time(name, 'c1', threshold=21, mode='fast', expect_threshold=61) is True
    d = S.get_domain(name, 'c1')
    assert (d['threshold'], d['dead_time'], d['plan_nodes']) == (21, 'fast', 24)


def test_the_table_refuses_what_no_mode_or_plan_is(db):
    name = seed_domain()
    for sql in ("UPDATE ocfs2_domains SET dead_time = 'quick' WHERE name = ?",
                'UPDATE ocfs2_domains SET plan_nodes = 33 WHERE name = ?',
                'UPDATE ocfs2_domains SET plan_nodes = 2.5 WHERE name = ?'):
        with pytest.raises(IntegrityError):
            db.conn.execute(sql, (name,))


def test_a_database_from_before_the_columns_gets_them_with_their_defaults(db, older):
    name = _old_domain(older, 1, _hb(1, [0, 1, 2]))
    older.commit()
    db._init_db()
    cols = {r[1] for r in older.execute('PRAGMA table_info(ocfs2_domains)')}
    assert {'dead_time', 'plan_nodes'} <= cols
    d = S.get_domain(name, 'c1')
    assert (d['threshold'], d['dead_time'], d['plan_nodes'], S.plan_nodes_of(d)) == (31, 'standard', 0, 3)


def test_a_backup_carries_both_and_an_older_one_restores_with_the_defaults(db):
    name = seed_domain()
    S.update_domain(name, 'c1', plan_nodes=16)
    S.set_dead_time(name, 'c1', threshold=21, mode='fast', expect_threshold=61)
    data = S.backup_rows()
    assert data['format'] == S.BACKUP_FORMAT
    entry = next(e for e in data['domains'] if e['name'] == name)
    assert (entry['dead_time'], entry['plan_nodes']) == ('fast', 16)
    got = S.restore_rows(data, lambda cid: True, mode='overwrite')
    assert got[0]['domains'] == 1 and got[2] == []
    d = S.get_domain(name, 'c1')
    assert (d['threshold'], d['dead_time'], d['plan_nodes']) == (21, 'fast', 16)
    for e in data['domains']:
        e.pop('dead_time')
        e.pop('plan_nodes')
    got = S.restore_rows(data, lambda cid: True, mode='overwrite')
    assert got[0]['domains'] == 1 and got[2] == []
    d = S.get_domain(name, 'c1')
    assert (d['threshold'], d['dead_time'], d['plan_nodes']) == (21, 'standard', 0)
