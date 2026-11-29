"""The OCFS2 domains, nodes, datastores and jobs in a config backup, a restore, and the
delete of a cluster.

  a) The export (POST /api/config/backup) carries every domain with its nodes and
     datastores, snapshot mode included, and every job, with or without the secrets:
     there is none in them. Tables that cannot be read leave the key out, so the file
     does not say there were none.
  b) A restore brings them back as they were after the database was lost. A job that was
     running comes back interrupted, its lease held by nobody, and holds no claim.
  c) A domain that is here already is kept as it is in merge mode (the default) and
     replaced, nodes and datastores with it, in overwrite mode. A domain of a cluster this
     instance does not have, one whose name, node, LUN, storage id or volume UUID another
     domain here holds, and one that does not pass the checks of a new row are left out
     whole, each with its reason, and the rest come back. A dry run writes nothing. A
     write that fails takes everything of the restore back with it.
  d) The delete of a cluster takes its rows out of all four tables and leaves the other
     clusters' rows alone.

MK Nov 2026
"""
import io
import json

import pytest

import pegaprox.api.settings as settings_api
from pegaprox.core import ocfs2_state as st
from test_ocfs2_schema_refuses_rows_no_node_could_hold import TABLES, dump, seed_domain, wwid
from test_sec_low_migrations import _ADMIN_PW, _BACKUP_PW, _admin_with_password

CLUSTER_PW = 'cluster-root-pw-ocfs2'


@pytest.fixture
def admin(api, seed):
    for cid in ('c1', 'c2'):
        seed.db.save_cluster(cid, {'name': f'site-{cid}', 'host': f'10.0.0.{cid[1]}', 'user': 'root@pam',
                                   'pass': CLUSTER_PW})
    return _admin_with_password(api, seed)


def _export(client, **flags):
    r = client.post('/api/config/backup', json=dict(user_password=_ADMIN_PW, backup_password=_BACKUP_PW, **flags))
    assert r.status_code == 200, r.get_data(as_text=True)
    return json.loads(settings_api._decrypt_backup(r.get_data(), _BACKUP_PW))


def _restore(client, backup, mode='merge', dry_run=False):
    blob = settings_api._encrypt_backup(json.dumps(backup), _BACKUP_PW)
    r = client.post('/api/config/restore', content_type='multipart/form-data',
                    data={'user_password': _ADMIN_PW, 'backup_password': _BACKUP_PW, 'mode': mode,
                          'dry_run': 'true' if dry_run else 'false',
                          'backup_file': (io.BytesIO(blob), 'x.pegabackup')})
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()


def _ocfs2_only(backup):
    return {'version': backup['version'], 'export_date': backup['export_date'], 'ocfs2': backup['ocfs2']}


def _wipe(db):
    for t in reversed(TABLES):
        db.conn.execute(f'DELETE FROM {t}')
    db.conn.commit()


def _two_domains_and_jobs():
    seed_domain(1, 'c1')
    seed_domain(2, 'c2', snapshot_mode='internal')
    done = st.start_job('c1', 'create', 'domain:pptest000001', 'inst-a', 600, domain='pptest000001',
                        digest='ab' * 32, started_by='root')
    st.log_job_step(done, 'mkfs', 'ok', 'data LUN formatted')
    st.finish_job(done, 'done')
    running = st.start_job('c2', 'grow', 'domain:pptest000002', 'inst-a', 600, domain='pptest000002')
    return done, running


# --- a) the export -------------------------------------------------------------------------

@pytest.mark.parametrize('secrets', [False, True])
def test_the_export_carries_every_domain_and_job(admin, db, secrets):
    done, running = _two_domains_and_jobs()
    backup = _export(admin, include_secrets=secrets)

    part = backup['ocfs2']
    assert part['format'] == 1
    assert [d['name'] for d in part['domains']] == ['pptest000001', 'pptest000002']
    one = part['domains'][0]
    assert one['cluster_id'] == 'c1' and one['threshold'] == 61 and one['aio_autofix'] is True
    assert [n['node'] for n in one['nodes']] == ['node11', 'node12', 'node13']
    assert [n['number'] for n in one['nodes']] == [1, 2, 3]
    assert one['hb_luns'][0] == {'wwid': wwid(1, 0xa0), 'array': 'array-0'}
    assert one['datastores'][0]['snapshot_mode'] == 'volume-chain'
    assert part['domains'][1]['datastores'][0]['snapshot_mode'] == 'internal'
    assert {j['id']: j['state'] for j in part['jobs']} == {done: 'done', running: 'running'}
    assert CLUSTER_PW not in json.dumps(part)


def test_tables_that_cannot_be_read_leave_the_key_out(admin, db, monkeypatch):
    seed_domain(1)

    def broken():
        raise RuntimeError('no such table: ocfs2_domains')
    monkeypatch.setattr(st, 'backup_rows', broken)
    backup = _export(admin)
    assert 'ocfs2' not in backup and 'clusters' in backup


# --- b) back after a loss ------------------------------------------------------------------

def test_a_restore_after_the_database_was_lost_brings_them_back(admin, db):
    done, running = _two_domains_and_jobs()
    before = dump(db)
    backup = _export(admin)
    _wipe(db)

    body = _restore(admin, backup)

    assert body['restored']['ocfs2_domains'] == 2 and body['restored']['ocfs2_jobs'] == 2
    assert not [e for e in body['errors'] if 'OCFS2' in e]
    after = dump(db)
    for t in ('ocfs2_domains', 'ocfs2_domain_nodes', 'ocfs2_datastores'):
        assert after[t] == before[t]
    assert st.get_job(done) == {**st.get_job(done), 'state': 'done'}
    assert [r for r in after['ocfs2_jobs'] if r[0] == done] == [r for r in before['ocfs2_jobs'] if r[0] == done]


def test_a_job_that_was_running_comes_back_interrupted_and_holds_no_claim(admin, db):
    _done, running = _two_domains_and_jobs()
    backup = _export(admin)
    _wipe(db)
    _restore(admin, backup)

    job = st.get_job(running)
    assert job['state'] == 'interrupted' and job['holder'] == '' and job['lease_until'] == 0
    assert job['finished_at'] and 'running when the backup was made' in job['error']
    # the claim is free for the next job
    st.start_job('c2', 'grow', 'domain:pptest000002', 'inst-b', 60)


# --- c) what a restore leaves out ----------------------------------------------------------

def test_merge_keeps_a_domain_that_is_here_and_overwrite_replaces_it(admin, db):
    seed_domain(1, 'c1')
    backup = _export(admin)
    # since the backup: a node more, another fill limit
    st.insert_domain_node('pptest000001', 'node14', 4, '10.0.1.4')
    db.conn.execute("UPDATE ocfs2_datastores SET fill_limit = 95")
    db.conn.commit()
    now = dump(db)

    body = _restore(admin, _ocfs2_only(backup))
    assert body['restored']['ocfs2_domains'] == 0
    assert 'pptest000001' in body['skipped']['ocfs2_domains']
    assert dump(db) == now

    body = _restore(admin, _ocfs2_only(backup), mode='overwrite')
    assert body['restored']['ocfs2_domains'] == 1
    domain = st.get_domain('pptest000001')
    assert [n['node'] for n in domain['nodes']] == ['node11', 'node12', 'node13']
    assert domain['datastores'][0]['fill_limit'] == 85


def test_a_domain_of_a_cluster_this_instance_does_not_have_is_left_out(admin, db):
    seed_domain(3, 'c9')
    backup = _export(admin)
    _wipe(db)
    body = _restore(admin, _ocfs2_only(backup))
    assert body['restored']['ocfs2_domains'] == 0
    assert any('cluster c9 is not on this instance' in e for e in body['errors'])
    assert dump(db)['ocfs2_domains'] == []


@pytest.mark.parametrize('clash', ['node', 'heartbeat LUN', 'datastore LUN', 'name of another cluster',
                                   'storage id', 'volume UUID'])
def test_a_domain_whose_parts_another_domain_holds_is_left_out_whole(admin, db, clash):
    seed_domain(1, 'c1')
    seed_domain(2, 'c2')
    backup = _export(admin)
    _wipe(db)
    entry = backup['ocfs2']['domains'][0]
    if clash == 'name of another cluster':
        st.insert_domain('c2', 'pptest000001', threshold=31, hb_luns=[{'wwid': wwid(7, 1), 'array': ''}])
    else:
        st.insert_domain('c1', 'ppholder0001', threshold=31, hb_luns=[{'wwid': wwid(7, 1), 'array': ''}])
        if clash == 'node':
            st.insert_domain_node('ppholder0001', 'node12', 9, '10.0.9.9')
        elif clash == 'heartbeat LUN':
            db.conn.execute('UPDATE ocfs2_domains SET hb_luns = ? WHERE name = ?',
                            (json.dumps([{'wwid': entry['hb_luns'][1]['wwid'], 'array': ''}]), 'ppholder0001'))
            db.conn.commit()
        else:
            ds = dict(storeid='elsewhere', wwid=wwid(7, 2), fs_uuid='AB' * 16)
            ds.update({'datastore LUN': {'wwid': entry['datastores'][0]['wwid']},
                       'storage id': {'storeid': entry['datastores'][0]['storeid']},
                       'volume UUID': {'fs_uuid': entry['datastores'][0]['fs_uuid']}}[clash])
            st.insert_datastore('ppholder0001', slots=4, cluster_size=4096, size_bytes=10 ** 9,
                                localalloc_mb=0, snapshot_mode='internal', **ds)
    held = dump(db)

    body = _restore(admin, _ocfs2_only(backup))

    assert body['restored']['ocfs2_domains'] == 1
    assert any(e.startswith('OCFS2 domain pptest000001:') for e in body['errors']), body['errors']
    after = dump(db)
    assert {r[0] for r in after['ocfs2_domains']} == {r[0] for r in held['ocfs2_domains']} | {'pptest000002'}
    assert not [r for r in after['ocfs2_domain_nodes'] if r[0] == 'pptest000001']
    assert not [r for r in after['ocfs2_datastores'] if r[1] == 'pptest000001']


@pytest.mark.parametrize('field,value', [
    ('snapshot_mode', 'chain'), ('snapshot_mode', None), ('fill_limit', 99), ('number', 300),
    ('threshold', 1), ('name', 'PPTEST000001'), ('nodes', 'node11'), ('hb_luns', []),
    ('datastore on a heartbeat LUN', None), ('one number twice', None),
])
def test_a_domain_that_fails_the_checks_of_a_new_row_is_left_out(admin, db, field, value):
    seed_domain(1, 'c1')
    seed_domain(2, 'c2')
    backup = _export(admin)
    _wipe(db)
    entry = backup['ocfs2']['domains'][0]
    if field in ('snapshot_mode', 'fill_limit'):
        entry['datastores'][0][field] = value
    elif field == 'number':
        entry['nodes'][1][field] = value
    elif field == 'datastore on a heartbeat LUN':
        entry['datastores'][0]['wwid'] = entry['hb_luns'][1]['wwid']
    elif field == 'one number twice':
        entry['nodes'][2]['number'] = entry['nodes'][0]['number']
    else:
        entry[field] = value

    body = _restore(admin, _ocfs2_only(backup))

    assert body['restored']['ocfs2_domains'] == 1
    assert any(e.startswith('OCFS2 domain') for e in body['errors'])
    assert {r[0] for r in dump(db)['ocfs2_domains']} == {'pptest000002'}


def test_the_same_domain_twice_in_a_backup_comes_back_once(admin, db):
    seed_domain(1, 'c1')
    backup = _export(admin)
    _wipe(db)
    backup['ocfs2']['domains'].append(backup['ocfs2']['domains'][0])
    body = _restore(admin, _ocfs2_only(backup))
    assert body['restored']['ocfs2_domains'] == 1
    assert any('twice' in e for e in body['errors'])


def test_a_dry_run_writes_nothing_and_counts_the_clusters_the_backup_brings(admin, db):
    seed_domain(1, 'c1')
    seed_domain(3, 'c3')
    backup = _export(admin)
    _wipe(db)
    backup['clusters']['c3'] = dict(backup['clusters']['c1'], name='site-c3', host='10.0.0.3')

    body = _restore(admin, backup, dry_run=True)

    assert body['restored']['ocfs2_domains'] == 2
    assert dump(db) == {t: [] for t in TABLES}
    assert db.get_cluster('c3') is None


def test_a_write_that_fails_takes_the_whole_restore_back(admin, db, monkeypatch):
    seed_domain(1, 'c1')
    seed_domain(2, 'c2')
    backup = _export(admin)
    _wipe(db)
    real = st._insert

    def insert(conn, table, row):
        if table == 'ocfs2_datastores' and row['domain'] == 'pptest000002':
            raise RuntimeError('disk I/O error')
        real(conn, table, row)
    monkeypatch.setattr(st, '_insert', insert)

    body = _restore(admin, _ocfs2_only(backup))

    assert 'OCFS2 domains: could not be restored' in body['errors']
    assert dump(db) == {t: [] for t in TABLES}


def test_a_backup_part_of_another_format_is_refused(admin, db):
    body = _restore(admin, {'version': 't', 'export_date': '2026-11-20', 'ocfs2': {'format': 2, 'domains': []}})
    assert any('not a format this version reads' in e for e in body['errors'])


# --- d) the delete of a cluster ------------------------------------------------------------

def test_the_delete_of_a_cluster_takes_its_rows_out_of_all_four(db):
    seed_domain(1, 'c1')
    seed_domain(2, 'c2')
    st.start_job('c1', 'create', 'domain:pptest000001', 'inst-a', 60, domain='pptest000001')
    j2 = st.start_job('c2', 'create', 'domain:pptest000002', 'inst-a', 60, domain='pptest000002')
    before = dump(db)

    db.delete_cluster('c1')

    after = dump(db)
    for t in TABLES:
        assert after[t] and all('c1' not in r for r in after[t]), t
        assert len(after[t]) < len(before[t]), t
    assert st.list_domains('c1') == [] and [d['name'] for d in st.list_domains('c2')] == ['pptest000002']
    assert [j['id'] for j in st.list_jobs('c2')] == [j2] and st.list_jobs('c1') == []
