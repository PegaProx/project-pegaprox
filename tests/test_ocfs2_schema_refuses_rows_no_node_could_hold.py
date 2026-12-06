"""The OCFS2 tables in the database, and what their schema refuses on its own.

  a) A new database has ocfs2_domains, ocfs2_luns, ocfs2_domain_nodes, ocfs2_datastores,
     ocfs2_jobs, ocfs2_kernels and the three tables of the kernel checks with their indexes.
     One from before them gets all of them at the next start and keeps every row it had; a
     start on a database that has them already keeps their rows.
  b) The schema holds what a node needs even when code writes past the helpers: a domain
     name pp + 10 lowercase letters or digits, heartbeat mode global, threshold 3-61, a
     region target of 3, 4 or 5, the retired numbers a JSON list and a pending change an
     object or nothing, o2cb numbers 0-254 and one node per number and address in a
     domain, a node in one domain of its cluster at most, fill limit 80-95, snapshot mode
     internal or volume-chain and never empty, a known preallocation and trim mode, a
     LUN and a volume UUID in one datastore and one LUN row at most, a heartbeat LUN
     always a region, one region per place, a kernel that starts with a digit. Nodes,
     LUNs and datastores belong to a domain of the same cluster and go with it.
  c) A standby gets them whole with the HA sync. The sync empties each table before it
     fills it, and emptying the domains takes LUNs, nodes and datastores with it, so the
     domains come first in SYNC_TABLES; the job log and the lease change no config
     version.
  d) No route writes them: of the write helpers only the settings save (the switches)
     and the config restore are reachable from pegaprox/api.

MK Nov 2026
"""
import ast
import os

import pytest

from pegaprox.core import ha
from pegaprox.core import ocfs2_state as st
from pegaprox.core.dbcrypto import IntegrityError
from test_ha_core import env, _be_active, _be_standby, _wire  # noqa: F401

TABLES = ('ocfs2_domains', 'ocfs2_luns', 'ocfs2_domain_nodes', 'ocfs2_datastores', 'ocfs2_jobs', 'ocfs2_kernels',
          'ocfs2_kernel_checks', 'ocfs2_kernel_pins', 'ocfs2_kernel_runs')
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def wwid(k, i):
    return f'36001405{k:02x}{i:023x}'


def fs_uuid(k, i=0):
    return f'{k:02X}{i:02X}C0FFEE00112233445566778899AA'[:32]


def region(k, i):
    return f'{k:02X}{i:02X}BEEF00112233445566778899AABB'[:32]


def seed_domain(k=1, cluster_id='c1', nodes=3, snapshot_mode='volume-chain'):
    """A domain with its heartbeat LUNs, nodes and one datastore, all made up from k."""
    name = f'pptest{k:06d}'
    st.insert_domain(cluster_id, name, threshold=61, display_name=f'SAN {k}',
                     nodes=[{'node': f'node{k}{i}', 'number': i, 'ip': f'10.0.{k}.{i}'} for i in range(1, nodes + 1)],
                     luns=[{'wwid': wwid(k, 0xa0 + i), 'uuid': region(k, i), 'role': 'heartbeat',
                            'array_key': f'array-{i % 2}', 'array_source': 'admin'} for i in range(3)],
                     created_by='root')
    st.insert_datastore(name, storeid=f'ocfs2data{k}', wwid=wwid(k, 0xd0), fs_uuid=fs_uuid(k),
                        slots=8, cluster_size=1048576, size_bytes=100 * 2 ** 30, localalloc_mb=4096,
                        snapshot_mode=snapshot_mode, fill_limit=85, created_by='root')
    return name


def dump(db):
    out = {}
    for t in TABLES:
        rows = db.conn.execute(f'SELECT * FROM {t}').fetchall()
        out[t] = sorted(tuple(r) for r in rows)
    return out


# --- a) migration --------------------------------------------------------------------------

def test_a_new_database_has_the_tables_and_their_indexes(db):
    names = {r[0] for r in db.conn.execute("SELECT name FROM sqlite_master WHERE type IN ('table', 'index')")}
    assert set(TABLES) <= names
    assert {'idx_ocfs2_jobs_cluster', 'idx_ocfs2_jobs_claim', 'ocfs2_luns_domain'} <= names
    cols = {r[1] for r in db.conn.execute('PRAGMA table_info(ocfs2_datastores)')}
    assert {'snapshot_mode', 'fill_limit', 'localalloc_mb', 'fs_uuid', 'wwid', 'slots', 'cluster_size',
            'size_bytes', 'storeid', 'domain', 'cluster_id', 'preallocation', 'guest_trim', 'space_reclaim',
            'fs_features', 'subclusters'} <= cols
    cols = {r[1] for r in db.conn.execute('PRAGMA table_info(ocfs2_domains)')}
    assert {'region_target', 'primary_array', 'placement_ack', 'retired', 'pending', 'ha_expected',
            'pause_on_error'} <= cols
    for t in TABLES:
        assert dump(db)[t] == []


def test_a_database_from_before_the_tables_gets_them_and_keeps_its_rows(db):
    for t in reversed(TABLES):
        db.conn.execute(f'DROP TABLE {t}')
    db.save_cluster('c1', {'name': 'site-a', 'host': '10.0.0.1', 'user': 'root@pam', 'pass': 'pw'})
    db.save_server_setting('smtp_from_name', 'kept')
    db.conn.commit()
    assert not db.conn.execute("SELECT 1 FROM sqlite_master WHERE name LIKE 'ocfs2%'").fetchall()

    db._init_db()

    assert db.get_cluster('c1')['host'] == '10.0.0.1'
    assert db.get_server_setting('smtp_from_name') == 'kept'
    names = {r[0] for r in db.conn.execute("SELECT name FROM sqlite_master WHERE name LIKE '%ocfs2%'")}
    assert set(TABLES) | {'idx_ocfs2_jobs_cluster', 'idx_ocfs2_jobs_claim', 'ocfs2_luns_domain',
                          'idx_ocfs2_kernel_runs_node'} <= names
    seed_domain()
    assert len(st.list_domains('c1')) == 1


def test_a_start_on_a_database_that_has_them_keeps_their_rows(db):
    seed_domain(1)
    st.start_job('c1', 'create', 'domain:pptest000001', 'inst-a', 60)
    st.add_kernel('7.0', 'series', 'root')
    before = dump(db)
    db._init_db()
    assert dump(db) == before


def test_a_restart_reads_them_back_from_the_file(db):
    import pegaprox.core.db as dbmod
    seed_domain(1)
    before = st.list_domains()
    db.conn.close()
    db._local.conn = None
    dbmod._db = None
    dbmod.PegaProxDB._instance = None
    again = dbmod.get_db()
    try:
        assert st.list_domains() == before
    finally:
        again.conn.close()
        again._local.conn = None
        dbmod._db = db
        dbmod.PegaProxDB._instance = db


# --- b) what the schema refuses ------------------------------------------------------------

def _base(db):
    """One valid row of each table, written by hand: the counter-check of every refusal."""
    return {
        'ocfs2_domains': {'name': 'ppbase000001', 'cluster_id': 'c1', 'display_name': '', 'heartbeat_mode': 'global',
                          'threshold': 31, 'hb_luns': '[]', 'generation': '', 'aio_autofix': 1,
                          'created_at': 't', 'updated_at': 't'},
        'ocfs2_domain_nodes': {'domain': 'pptest000001', 'cluster_id': 'c1', 'node': 'node9', 'number': 9,
                               'ip': '10.0.1.9', 'added_at': 't'},
        'ocfs2_datastores': {'storeid': 'other', 'domain': 'pptest000001', 'cluster_id': 'c1',
                             'wwid': wwid(9, 9), 'fs_uuid': fs_uuid(9), 'slots': 8, 'cluster_size': 4096,
                             'size_bytes': 1, 'localalloc_mb': 0, 'fill_limit': 90, 'snapshot_mode': 'internal',
                             'created_at': 't', 'updated_at': 't'},
        'ocfs2_jobs': {'id': 'f' * 16, 'cluster_id': 'c1', 'kind': 'grow', 'claim': 'domain:pptest000002',
                       'state': 'running', 'steps': '[]', 'created_at': 't', 'updated_at': 't'},
        'ocfs2_luns': {'wwid': wwid(9, 1), 'domain': 'pptest000001', 'cluster_id': 'c1', 'uuid': 'E' * 32,
                       'role': 'heartbeat', 'origin': 'formatted', 'region_position': 9, 'added_at': 't',
                       'updated_at': 't'},
        'ocfs2_kernels': {'kernel': '7.0.14-26-pve', 'note': '', 'added_by': '', 'added_at': 't'},
    }


def _insert(db, table, row):
    cols = ','.join(row)
    db.conn.execute(f'INSERT INTO {table} ({cols}) VALUES ({",".join("?" * len(row))})', tuple(row.values()))


BAD = [
    ('ocfs2_domains', 'name', 'PPBASE000001'), ('ocfs2_domains', 'name', 'ppbase00001'),
    ('ocfs2_domains', 'name', 'ppbase0000011'), ('ocfs2_domains', 'name', 'pp-ase000001'),
    ('ocfs2_domains', 'name', 'xxbase000001'), ('ocfs2_domains', 'name', 'ppbase00000ä'),
    ('ocfs2_domains', 'heartbeat_mode', 'local'), ('ocfs2_domains', 'heartbeat_mode', None),
    ('ocfs2_domains', 'threshold', 2), ('ocfs2_domains', 'threshold', 62), ('ocfs2_domains', 'threshold', 31.5),
    ('ocfs2_domains', 'threshold', 'x'), ('ocfs2_domains', 'hb_luns', '{}'), ('ocfs2_domains', 'hb_luns', 'nope'),
    ('ocfs2_domains', 'generation', 'abc'), ('ocfs2_domains', 'generation', 'A' * 64),
    ('ocfs2_domains', 'aio_autofix', 2), ('ocfs2_domains', 'display_name', 'x' * 65),
    ('ocfs2_domains', 'cluster_id', None),
    ('ocfs2_domains', 'region_target', 2), ('ocfs2_domains', 'region_target', 6),
    ('ocfs2_domains', 'primary_array', 'x' * 65), ('ocfs2_domains', 'placement_ack', 'x' * 81),
    ('ocfs2_domains', 'retired', '{}'), ('ocfs2_domains', 'retired', 'nope'), ('ocfs2_domains', 'pending', '[]'),
    ('ocfs2_domains', 'pending', 'nope'), ('ocfs2_domains', 'ha_expected', 2), ('ocfs2_domains', 'pause_on_error', 2),
    ('ocfs2_luns', 'wwid', '/dev/sda'), ('ocfs2_luns', 'wwid', wwid(1, 0xa0)), ('ocfs2_luns', 'uuid', 'e' * 32),
    ('ocfs2_luns', 'uuid', 'E' * 31), ('ocfs2_luns', 'uuid', region(1, 0)), ('ocfs2_luns', 'role', 'data'),
    ('ocfs2_luns', 'role', 'datastore'), ('ocfs2_luns', 'origin', 'datastore'), ('ocfs2_luns', 'origin', 'other'),
    ('ocfs2_luns', 'region_position', None), ('ocfs2_luns', 'region_position', 0),
    ('ocfs2_luns', 'region_position', 1.5), ('ocfs2_luns', 'region_position', 1000001),
    ('ocfs2_luns', 'region_position', 1),                     # the place of a region seeded below
    ('ocfs2_luns', 'former_storeid', 'olddata'),              # only a LUN kept as a region was a datastore
    ('ocfs2_luns', 'array_source', 'guess'), ('ocfs2_luns', 'region_pref', 'always'),
    ('ocfs2_luns', 'array_key', 'x' * 65), ('ocfs2_luns', 'domain', 'ppnone000001'),
    ('ocfs2_luns', 'cluster_id', 'c2'),
    ('ocfs2_domain_nodes', 'number', -1), ('ocfs2_domain_nodes', 'number', 255), ('ocfs2_domain_nodes', 'number', 1.5),
    ('ocfs2_domain_nodes', 'node', '-node'), ('ocfs2_domain_nodes', 'node', 'node-'),
    ('ocfs2_domain_nodes', 'node', 'no.de'), ('ocfs2_domain_nodes', 'node', ''), ('ocfs2_domain_nodes', 'node', 'n' * 64),
    ('ocfs2_domain_nodes', 'ip', '10.0.0.1/24'), ('ocfs2_domain_nodes', 'ip', 'fe80::1'),
    ('ocfs2_domain_nodes', 'ip', '1.2.3'),
    ('ocfs2_domain_nodes', 'domain', 'ppnone000001'),          # no such domain
    ('ocfs2_domain_nodes', 'cluster_id', 'c2'),                # the domain is of another cluster
    ('ocfs2_domain_nodes', 'number', 1), ('ocfs2_domain_nodes', 'ip', '10.0.1.1'),
    ('ocfs2_domain_nodes', 'node', 'node11'),
    ('ocfs2_datastores', 'fill_limit', 79), ('ocfs2_datastores', 'fill_limit', 96),
    ('ocfs2_datastores', 'snapshot_mode', None), ('ocfs2_datastores', 'snapshot_mode', ''),
    ('ocfs2_datastores', 'snapshot_mode', 'chain'), ('ocfs2_datastores', 'cluster_size', 2048),
    ('ocfs2_datastores', 'cluster_size', 3000), ('ocfs2_datastores', 'slots', 0), ('ocfs2_datastores', 'slots', 256),
    ('ocfs2_datastores', 'size_bytes', 0), ('ocfs2_datastores', 'localalloc_mb', -1),
    ('ocfs2_datastores', 'localalloc_mb', 40000), ('ocfs2_datastores', 'wwid', '/dev/sda'),
    ('ocfs2_datastores', 'wwid', ' 36001405'), ('ocfs2_datastores', 'wwid', '3600 1405'),
    ('ocfs2_datastores', 'fs_uuid', fs_uuid(9).lower()), ('ocfs2_datastores', 'fs_uuid', 'A' * 31),
    ('ocfs2_datastores', 'storeid', '1abc'), ('ocfs2_datastores', 'storeid', 'a'),
    ('ocfs2_datastores', 'storeid', 'ab/c'), ('ocfs2_datastores', 'storeid', 'ab-'),
    ('ocfs2_datastores', 'wwid', wwid(1, 0xd0)), ('ocfs2_datastores', 'fs_uuid', fs_uuid(1)),
    ('ocfs2_datastores', 'storeid', 'ocfs2data1'), ('ocfs2_datastores', 'domain', 'ppnone000001'),
    ('ocfs2_datastores', 'cluster_id', 'c2'),
    ('ocfs2_datastores', 'preallocation', 'thick'), ('ocfs2_datastores', 'preallocation', ''),
    ('ocfs2_datastores', 'guest_trim', 2), ('ocfs2_datastores', 'space_reclaim', 'weekly'),
    ('ocfs2_datastores', 'subclusters', 2),
    ('ocfs2_datastores', 'fs_features', 'Refcount'), ('ocfs2_datastores', 'fs_features', 'a;b'),
    ('ocfs2_datastores', 'fs_features', 'a' * 513),
    ('ocfs2_kernels', 'kernel', 'pve-7'), ('ocfs2_kernels', 'kernel', '7.0 x'), ('ocfs2_kernels', 'kernel', ''),
    ('ocfs2_kernels', 'kernel', '7' * 65), ('ocfs2_kernels', 'kernel', '7.0'), ('ocfs2_kernels', 'note', 'x' * 201),
    ('ocfs2_kernels', 'added_at', None),
    ('ocfs2_jobs', 'state', 'weird'), ('ocfs2_jobs', 'id', 'XYZ'), ('ocfs2_jobs', 'id', 'F' * 16),
    ('ocfs2_jobs', 'kind', 'Create!'), ('ocfs2_jobs', 'claim', ''), ('ocfs2_jobs', 'digest', 'abc'),
    ('ocfs2_jobs', 'steps', '{}'), ('ocfs2_jobs', 'steps', '[oops'),
    ('ocfs2_jobs', 'claim', 'domain:pptest000001'),           # held by the running job seeded below
]


@pytest.mark.parametrize('table,column,value', BAD, ids=[f'{t[6:]}-{c}-{v!r}'[:60] for t, c, v in BAD])
def test_the_schema_refuses_it_and_takes_the_row_without_it(db, table, column, value):
    seed_domain(1)
    st.start_job('c1', 'create', 'domain:pptest000001', 'inst-a', 60)
    st.add_kernel('7.0', 'series', 'root')
    row = _base(db)[table]
    with pytest.raises(IntegrityError):
        _insert(db, table, dict(row, **{column: value}))
    db.conn.rollback()
    _insert(db, table, row)
    db.conn.commit()


def _one_region(k):
    return [{'wwid': wwid(k, 1), 'uuid': region(k, 1), 'role': 'heartbeat'}]


def test_a_node_sits_in_one_domain_of_its_cluster_at_most(db):
    seed_domain(1, 'c1')
    st.insert_domain('c1', 'ppother00001', threshold=31, nodes=[], luns=_one_region(5))
    with pytest.raises(st.Ocfs2StateError, match='refused'):
        st.insert_domain_node('ppother00001', 'node11', 1, '10.0.9.1')
    # the same name in another cluster is another node
    st.insert_domain('c2', 'ppother00002', threshold=31, nodes=[], luns=_one_region(6))
    st.insert_domain_node('ppother00002', 'node11', 1, '10.0.9.1')


def test_a_job_lets_go_of_its_claim_only_by_ending(db):
    first = st.start_job('c1', 'grow', 'domain:pptest000001', 'inst-a', 60)
    with pytest.raises(IntegrityError):
        _insert(db, 'ocfs2_jobs', dict(_base(db)['ocfs2_jobs'], claim='domain:pptest000001'))
    db.conn.rollback()
    st.finish_job(first, 'failed', 'stopped')
    _insert(db, 'ocfs2_jobs', dict(_base(db)['ocfs2_jobs'], claim='domain:pptest000001'))
    db.conn.commit()


def test_nodes_and_datastores_go_with_their_domain(db):
    name = seed_domain(1)
    seed_domain(2)
    db.conn.execute('DELETE FROM ocfs2_domains WHERE name = ?', (name,))
    db.conn.commit()
    left = dump(db)
    assert {r[0] for r in left['ocfs2_domain_nodes']} == {'pptest000002'}
    assert {r[1] for r in left['ocfs2_datastores']} == {'pptest000002'}
    assert {r[1] for r in left['ocfs2_luns']} == {'pptest000002'} and len(left['ocfs2_luns']) == 4


# --- c) the HA sync ------------------------------------------------------------------------

def test_the_domains_come_before_their_nodes_and_datastores_in_the_sync():
    order = [ha.SYNC_TABLES.index(t) for t in TABLES]
    assert order == sorted(order)
    assert not set(TABLES) & set(ha.LOCAL_TABLES)


def test_a_standby_gets_the_domains_whole(env, db, seed):
    seed.user('alice', role='admin')
    seed_domain(1, 'c1')
    seed_domain(2, 'c2', snapshot_mode='internal')
    job = st.start_job('c1', 'create', 'domain:pptest000001', 'inst-a', 600, domain='pptest000001')
    st.log_job_step(job, 'preflight', 'ok', 'three nodes')
    st.add_kernel('7.0.14-26-pve', 'ran a week on the test nodes', 'alice')
    # every new column with a value that is not its default
    st.update_datastore('c1', 'ocfs2data1', guest_trim=True, space_reclaim='off', fs_features='refcount unwritten',
                        subclusters=True)
    st.update_domain('pptest000001', 'c1', ha_expected=False, pause_on_error=True)
    st.set_region_policy('pptest000001', 'c1', region_target=5, primary_array='array-0', placement_ack='half_on')
    st.set_lun('c1', wwid(1, 0xd0), region_pref='exclude')
    before = dump(db)
    _be_active()
    snap = _wire(ha.build_snapshot())
    assert set(TABLES) <= set(snap['tables'])

    # what the standby held before: domain 1 from the last sync with an older fill limit,
    # domain 2 not yet, a domain 3 the active no longer has. Domain 1 is the case the order
    # is about: a parent emptied after its children were filled takes them with it
    db.conn.execute("DELETE FROM ocfs2_jobs")
    db.conn.execute("DELETE FROM ocfs2_kernels")
    db.conn.execute("DELETE FROM ocfs2_domains WHERE name = 'pptest000002'")
    db.conn.execute("UPDATE ocfs2_datastores SET fill_limit = 80 WHERE domain = 'pptest000001'")
    db.conn.execute("UPDATE ocfs2_luns SET region_pref = 'auto' WHERE domain = 'pptest000001'")
    db.conn.commit()
    seed_domain(3, 'c3')
    _be_standby()

    ha.apply_snapshot(snap)

    assert dump(db) == before
    d = st.get_domain('pptest000001')
    assert d['nodes'][2]['node'] == 'node13' and d['region_target'] == 5 and d['pause_on_error'] is True
    assert [r['uuid'] for r in d['regions']] == [region(1, i) for i in range(3)]
    assert st.list_kernels()[0]['kernel'] == '7.0.14-26-pve'
    assert st.get_job(job)['state'] == 'running' and st.get_job(job)['steps'][0]['step'] == 'preflight'


def test_the_job_log_and_the_lease_step_no_config_version():
    # cover_until moves with the lease before every command a job sends
    assert set(ha.VOLATILE_COLUMNS['ocfs2_jobs']) == {'steps', 'updated_at', 'lease_until', 'cover_until'}


# --- d) no route writes them ---------------------------------------------------------------

WRITERS = {'insert_domain', 'insert_domain_node', 'insert_datastore', 'start_job', 'log_job_step',
           'finish_job', 'prune_jobs', 'save_switch', 'restore_rows', '_write', '_insert',
           # the region and membership changes are a job's database step, never a route's
           'add_regions', 'drop_regions', 'order_regions', 'adopt_domain', 'set_pending', 'clear_pending', 'join_domain_node',
           'leave_domain_node', 'set_probe_arrays', 'delete_domain', 'delete_datastore', '_settle'}


def test_only_the_settings_save_and_the_restore_reach_a_writer_from_a_route():
    used = set()
    api_dir = os.path.join(ROOT, 'pegaprox', 'api')
    for fn in sorted(os.listdir(api_dir)):
        if not fn.endswith('.py'):
            continue
        with open(os.path.join(api_dir, fn), encoding='utf-8') as fh:
            tree = ast.parse(fh.read())
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in WRITERS \
                    and isinstance(node.value, ast.Name) and node.value.id in ('ocfs2_state', 'st'):
                used.add((fn, node.attr))
            if isinstance(node, ast.ImportFrom) and (node.module or '').endswith('ocfs2_state'):
                used.update((fn, a.name) for a in node.names if a.name in WRITERS)
    assert used == {('settings.py', 'save_switch'), ('settings.py', 'restore_rows')}
