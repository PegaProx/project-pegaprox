"""A config restore brings a cluster group back with all its settings.

The restore wrote five columns of a group (id, name, tenant, description, created_at), and
INSERT OR REPLACE put the table's defaults into the rest: colour, order, collapse and the
whole cross-cluster balancing of every group were lost. Now every column the backup holds
goes back as long as the table knows it. A backup from before a column existed leaves that
one to the table's default, a column this version does not know is passed over. MK
"""
import io
import json

import pytest

from test_sec_low_migrations import _ADMIN_PW, _BACKUP_PW, _admin_with_password

ACME = 'acme'

# every column a group has here, none of them at the table's default
SETTINGS = {
    'name': 'Prod', 'description': 'the production clusters', 'color': '#123456', 'tenant_id': ACME,
    'sort_order': 7, 'collapsed': 1, 'created_at': '2026-02-01T10:00:00', 'updated_at': '2026-11-30T09:00:00',
    'cross_cluster_lb_enabled': 1, 'cross_cluster_threshold': 45, 'cross_cluster_interval': 900,
    'cross_cluster_dry_run': 0, 'cross_cluster_target_storage': 'ceph-pool',
    'cross_cluster_target_bridge': 'vmbr9', 'cross_cluster_max_migrations': 3,
    'cross_cluster_last_run': '2026-11-30T08:00:00', 'cross_cluster_include_containers': 1,
}


def _columns(db):
    return [r[1] for r in db.conn.execute('PRAGMA table_info(cluster_groups)').fetchall()]


def _row(db, gid):
    row = db.query_one('SELECT * FROM cluster_groups WHERE id = ?', (gid,))
    return dict(row) if row else None


@pytest.fixture
def admin(api, seed):
    seed.tenant('default', clusters=[])
    seed.tenant(ACME, clusters=[])
    return _admin_with_password(api, seed)


@pytest.fixture
def group(admin, seed):
    db = seed.db
    row = dict(SETTINGS, id='g1')
    db.execute(f"INSERT INTO cluster_groups ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
               tuple(row.values()))
    db.conn.commit()
    assert set(_columns(db)) == set(row), 'the table has a column this test does not set'
    return _row(db, 'g1')


def _restore(client, groups, mode='merge', dry_run=False):
    import pegaprox.api.settings as settings_api
    data = {'version': 'test', 'export_date': '2026-12-01T10:00:00', 'cluster_groups': groups}
    return _send(client, settings_api._encrypt_backup(json.dumps(data), _BACKUP_PW), mode, dry_run)


def _send(client, blob, mode='merge', dry_run=False):
    r = client.post('/api/config/restore', content_type='multipart/form-data',
                    data={'user_password': _ADMIN_PW, 'backup_password': _BACKUP_PW, 'mode': mode,
                          'dry_run': 'true' if dry_run else 'false',
                          'backup_file': (io.BytesIO(blob), 'x.pegabackup')})
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()


@pytest.mark.parametrize('mode', ['merge', 'overwrite'])
def test_a_backup_brings_every_setting_of_a_group_back(admin, group, seed, mode):
    r = admin.post('/api/config/backup', json={'user_password': _ADMIN_PW, 'backup_password': _BACKUP_PW})
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    blob = r.get_data()
    # since the backup: everything changed through the route an admin uses
    assert admin.put('/api/cluster-groups/g1', json={
        'name': 'Other', 'description': '', 'color': '#ffffff', 'tenant_id': None, 'sort_order': 0,
        'collapsed': False, 'cross_cluster_lb_enabled': False, 'cross_cluster_threshold': 30,
        'cross_cluster_interval': 600, 'cross_cluster_dry_run': True, 'cross_cluster_target_storage': '',
        'cross_cluster_target_bridge': 'vmbr0', 'cross_cluster_max_migrations': 1,
        'cross_cluster_include_containers': False}).status_code == 200

    res = _send(admin, blob, mode)

    assert res['restored']['cluster_groups'] == 1 and not res['errors'], res
    assert _row(seed.db, 'g1') == group


def test_a_group_that_is_gone_comes_back_whole(admin, group, seed):
    seed.db.execute("DELETE FROM cluster_groups WHERE id = 'g1'")
    seed.db.conn.commit()

    res = _restore(admin, [group])

    assert not res['errors'], res
    assert _row(seed.db, 'g1') == group


def test_an_older_backup_leaves_the_newer_columns_to_their_defaults(admin, seed):
    """What a backup from before the cross-cluster balancing holds."""
    old = {'id': 'g2', 'name': 'Old', 'tenant_id': None, 'description': 'from 1.2',
           'color': '#00ff00', 'sort_order': 2, 'collapsed': 0,
           'created_at': '2026-01-05T10:00:00', 'updated_at': '2026-01-05T10:00:00'}

    res = _restore(admin, [old])

    assert res['restored']['cluster_groups'] == 1 and not res['errors'], res
    row = _row(seed.db, 'g2')
    assert {k: row[k] for k in old} == old
    assert (row['cross_cluster_lb_enabled'], row['cross_cluster_threshold'], row['cross_cluster_interval'],
            row['cross_cluster_dry_run'], row['cross_cluster_target_bridge'],
            row['cross_cluster_max_migrations']) == (0, 30, 600, 1, 'vmbr0', 1)


def test_the_oldest_backup_still_restores(admin, seed):
    """The five columns the restore used to write, and no created_at: now is taken."""
    res = _restore(admin, [{'id': 'g3', 'name': 'Oldest', 'tenant_id': ACME, 'description': ''}])

    assert not res['errors'], res
    row = _row(seed.db, 'g3')
    assert row['tenant_id'] == ACME and row['color'] == '#E86F2D' and row['created_at']


def test_a_column_this_version_does_not_know_is_passed_over(admin, seed):
    res = _restore(admin, [{'id': 'g4', 'name': 'Newer', 'color': '#abcdef', 'some_later_column': 'x'}])

    assert res['restored']['cluster_groups'] == 1 and not res['errors'], res
    assert _row(seed.db, 'g4')['color'] == '#abcdef'


def test_a_record_without_an_id_is_named_and_the_rest_restored(admin, seed):
    res = _restore(admin, [{'name': 'No id'}, 'not a group', {'id': 'g5', 'name': 'Fine'}])

    assert res['restored']['cluster_groups'] == 1, res
    assert len([e for e in res['errors'] if e.startswith('Cluster group')]) == 2, res['errors']
    assert [r['id'] for r in seed.db.query('SELECT id FROM cluster_groups')] == ['g5']


def test_a_dry_run_writes_no_group(admin, group, seed):
    res = _restore(admin, [dict(group, color='#000000')], dry_run=True)

    assert res['restored']['cluster_groups'] == 1, res
    assert _row(seed.db, 'g1') == group
