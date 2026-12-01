"""The datastore option subclusters: whether PegaProx makes the new qcow2 disks there itself,
with 128 KiB clusters and subclusters (core/ocfs2_subclusters.py).

Off for a new datastore and for every row of a database or a backup from before the column. It
is a column of the datastore row with a CHECK of its own, changed through
update_datastore() and through PUT .../datastores/<storeid>/options next to the other options:
a change of the database only, which wants the switch like the other options but the fill
limit, and is audited. The datastore dict, the status and the defaults carry it.

MK Dec 2026
"""
import json
import time

import pytest

import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_state

URL = f'/api/clusters/{CID}/ocfs2/datastores/ocfsdata/options'


def row(cid=CID, sid='ocfsdata'):
    return next(s for d in ocfs2_state.list_domains(cid) for s in d['datastores'] if s['storeid'] == sid)


def test_a_new_datastore_has_it_off_and_it_changes_through_the_row(db):
    db_domain()
    assert row()['subclusters'] is False and ocfs2_state.SUBCLUSTERS_DEFAULT is False
    assert ocfs2_state.update_datastore(CID, 'ocfsdata', subclusters=True)
    assert row()['subclusters'] is True
    with pytest.raises(ocfs2_state.Ocfs2StateError):
        ocfs2_state.update_datastore(CID, 'ocfsdata', subclusters=1)
    assert row()['subclusters'] is True
    with pytest.raises(Exception, match='CHECK constraint failed: subclusters'):
        db.conn.execute("UPDATE ocfs2_datastores SET subclusters = 2 WHERE storeid = 'ocfsdata'")


def test_a_table_from_before_the_column_gets_it_off_and_keeps_its_rows(db):
    db_domain()
    db.conn.execute('ALTER TABLE ocfs2_datastores DROP COLUMN subclusters')
    db.conn.commit()
    assert 'subclusters' not in {r[1] for r in db.conn.execute('PRAGMA table_info(ocfs2_datastores)')}
    db._init_db()
    assert 'subclusters' in {r[1] for r in db.conn.execute('PRAGMA table_info(ocfs2_datastores)')}
    assert row()['subclusters'] is False and row()['size_bytes'] == 100 * N.GIB


def test_a_backup_carries_it_and_one_from_before_reads_as_off(db):
    db_domain()
    ocfs2_state.update_datastore(CID, 'ocfsdata', subclusters=True)
    data = json.loads(json.dumps(ocfs2_state.backup_rows()))
    assert data['format'] == ocfs2_state.BACKUP_FORMAT
    assert data['domains'][0]['datastores'][0]['subclusters'] is True
    counts, _kept, errors, _w = ocfs2_state.restore_rows(data, lambda cid: True, mode='overwrite')
    assert counts['domains'] == 1 and not errors and row()['subclusters'] is True
    # a backup written before the option: the key is not there
    for ds in data['domains'][0]['datastores']:
        ds.pop('subclusters')
    counts, _kept, errors, _w = ocfs2_state.restore_rows(data, lambda cid: True, mode='overwrite')
    assert counts['domains'] == 1 and not errors and row()['subclusters'] is False
    data['domains'][0]['datastores'][0]['subclusters'] = 'yes'
    counts, _kept, errors, _w = ocfs2_state.restore_rows(data, lambda cid: True, mode='overwrite')
    assert counts['domains'] == 0 and errors


def test_the_status_target_carries_it(db):
    db_domain()
    ocfs2_state.update_datastore(CID, 'ocfsdata', subclusters=True)
    t = H._managed_target(ocfs2_state.get_domain(N.CLUSTER, CID))
    assert t['domain']['datastores'][0]['subclusters'] is True and t['domain']['cluster_id'] == CID


# --- the route ---------------------------------------------------------------------------------------

@pytest.fixture
def world(api, seed, monkeypatch):
    monkeypatch.setattr(R, '_busy', set())
    monkeypatch.setattr(H, '_cache', {(CID, N.CLUSTER): {'datastores': [{'storeid': 'ocfsdata', 'offline': None}],
                                                         'items': [], 'views': {}}})
    seed.tenant('acme', clusters=[CID])
    both = ['cluster.admin', 'storage.view', 'storage.config']
    users = {'storage_admin': seed.user('sanop', role='user', tenant_id='acme', permissions=both),
             'cluster_admin': seed.user('clusterop', role='user', tenant_id='acme', permissions=['cluster.admin'])}
    env = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    api.set_manager(CID, env.mgr)
    db_domain()
    audit = []
    monkeypatch.setattr(R, 'log_audit', lambda user, action, text, **kw: audit.append((user, action, text)))
    w = type('W', (), {})()
    w.as_ = {k: api.as_user(u) for k, u in users.items()}
    w.env, w.audit = env, audit
    return w


def test_the_option_is_saved_audited_and_said_to_affect_new_disks_only(world):
    r = world.as_['storage_admin'].put(URL, json={'subclusters': True})
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body['datastore']['subclusters'] is True and body['affects'] == 'new disks only'
    assert row()['subclusters'] is True
    # the database only: neither the storage nor a node is written
    assert world.env.pve.writes == [] and world.env.c.called('install') == []
    assert world.audit[-1][1] == 'ocfs2.datastore.options' and 'subclusters True' in world.audit[-1][2]
    # once more with the same value: nothing to change, nothing audited
    n = len(world.audit)
    assert world.as_['storage_admin'].put(URL, json={'subclusters': True}).status_code == 200
    assert len(world.audit) == n


def test_it_wants_the_switch_the_permission_and_a_boolean(world):
    ocfs2_state.save_switch('ocfs2_enabled', False)
    r = world.as_['storage_admin'].put(URL, json={'subclusters': True})
    assert r.status_code == 403 and r.get_json()['code'] == 'switched_off'
    ocfs2_state.save_switch('ocfs2_enabled', True)
    assert world.as_['cluster_admin'].put(URL, json={'subclusters': True}).status_code == 403
    for bad in ('yes', 1, None, []):
        assert world.as_['storage_admin'].put(URL, json={'subclusters': bad}).status_code == 400, bad
    assert row()['subclusters'] is False


def test_the_status_and_its_defaults_carry_it(world):
    ocfs2_state.update_datastore(CID, 'ocfsdata', subclusters=True)
    H._cache[(CID, N.CLUSTER)] = {
        'cluster_id': CID, 'domain': N.CLUSTER, 'managed': True, 'display_name': 'san one', 'state': 'ok',
        'items': [], 'unknown': [], 'nodes': {'node1': {'readable': True, 'error': None}},
        'datastores': [{'storeid': 'ocfsdata', 'wwid': N.DATA, 'uuid': N.DATA_UUID, 'mountpoint': '/mnt/pve/ocfsdata',
                        'storages': ['ocfsdata'], 'mounted_on': ['node1'], 'size_bytes': 1, 'used_bytes': 0}],
        'scripts': {}, 'checked_at': time.time(), 'duration_s': 1.0, 'deadline_s': 185, 'lawinmoves': {},
        'storages_on': {}}
    body = world.as_['storage_admin'].get(f'/api/clusters/{CID}/ocfs2/status').get_json()
    assert body['defaults']['subclusters'] is False
    assert body['domains'][0]['datastores'][0]['options']['subclusters'] is True
