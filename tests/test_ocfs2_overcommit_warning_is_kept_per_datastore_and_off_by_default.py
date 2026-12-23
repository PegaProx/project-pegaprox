"""The datastore option overcommit_warn: from which share of its size the virtual disks on a datastore
make the status warn (core/ocfs2_provision.py, overcommit_high).

Off (None) for a new datastore and for every row of a database or a backup from before the column;
a whole number from 100 to 1000 otherwise, held by a CHECK of the column as well. It changes through
update_datastore() and through PUT .../datastores/<storeid>/options next to the other options: a
value of PegaProx alone, which like the fill limit is taken with the server switch off, and is
audited. The status target, the status and the answer of the route carry it.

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
    assert row()['overcommit_warn'] is None
    assert (ocfs2_state.OVERCOMMIT_WARN_MIN, ocfs2_state.OVERCOMMIT_WARN_MAX) == (100, 1000)
    for ok in (100, 150, 1000):
        assert ocfs2_state.update_datastore(CID, 'ocfsdata', overcommit_warn=ok)
        assert row()['overcommit_warn'] == ok
    for bad in (99, 1001, 0, True, '150', 150.0):
        with pytest.raises(ocfs2_state.Ocfs2StateError, match='overcommit_warn'):
            ocfs2_state.update_datastore(CID, 'ocfsdata', overcommit_warn=bad)
    assert row()['overcommit_warn'] == 1000
    assert ocfs2_state.update_datastore(CID, 'ocfsdata', overcommit_warn=None)
    assert row()['overcommit_warn'] is None


@pytest.mark.parametrize('bad', ['99', '1001', "'many'", '150.5'])
def test_the_column_holds_its_range_without_the_code(db, bad):
    db_domain()
    with pytest.raises(Exception, match='CHECK constraint failed'):
        db.conn.execute(f"UPDATE ocfs2_datastores SET overcommit_warn = {bad} WHERE storeid = 'ocfsdata'")
    db.conn.execute("UPDATE ocfs2_datastores SET overcommit_warn = NULL WHERE storeid = 'ocfsdata'")


def test_a_table_from_before_the_column_gets_it_off_and_keeps_its_rows(db):
    db_domain()
    db.conn.execute('ALTER TABLE ocfs2_datastores DROP COLUMN overcommit_warn')
    db.conn.commit()
    assert 'overcommit_warn' not in {r[1] for r in db.conn.execute('PRAGMA table_info(ocfs2_datastores)')}
    db._init_db()
    assert 'overcommit_warn' in {r[1] for r in db.conn.execute('PRAGMA table_info(ocfs2_datastores)')}
    assert row()['overcommit_warn'] is None and row()['size_bytes'] == 100 * N.GIB
    with pytest.raises(Exception, match='CHECK constraint failed'):
        db.conn.execute("UPDATE ocfs2_datastores SET overcommit_warn = 50 WHERE storeid = 'ocfsdata'")


def test_a_backup_carries_it_and_one_from_before_reads_as_off(db):
    db_domain()
    ocfs2_state.update_datastore(CID, 'ocfsdata', overcommit_warn=180)
    data = json.loads(json.dumps(ocfs2_state.backup_rows()))
    assert data['domains'][0]['datastores'][0]['overcommit_warn'] == 180
    counts, _kept, errors, _w = ocfs2_state.restore_rows(data, lambda cid: True, mode='overwrite')
    assert counts['domains'] == 1 and not errors and row()['overcommit_warn'] == 180
    for ds in data['domains'][0]['datastores']:
        ds.pop('overcommit_warn')
    counts, _kept, errors, _w = ocfs2_state.restore_rows(data, lambda cid: True, mode='overwrite')
    assert counts['domains'] == 1 and not errors and row()['overcommit_warn'] is None
    data['domains'][0]['datastores'][0]['overcommit_warn'] = 5000
    counts, _kept, errors, _w = ocfs2_state.restore_rows(data, lambda cid: True, mode='overwrite')
    assert counts['domains'] == 0 and errors


def test_the_status_target_carries_it(db):
    db_domain()
    ocfs2_state.update_datastore(CID, 'ocfsdata', overcommit_warn=250)
    t = H._managed_target(ocfs2_state.get_domain(N.CLUSTER, CID))
    assert t['domain']['datastores'][0]['overcommit_warn'] == 250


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


def test_it_is_saved_audited_and_switched_off_again(world):
    r = world.as_['storage_admin'].put(URL, json={'overcommit_warn': 150})
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['datastore']['overcommit_warn'] == 150 and 'affects' not in r.get_json()
    assert row()['overcommit_warn'] == 150
    # the database only: neither the storage nor a node is written
    assert world.env.pve.writes == [] and world.env.c.called('install') == []
    assert world.audit[-1][1] == 'ocfs2.datastore.options' and world.audit[-1][2].endswith('overcommit_warn 150')
    n = len(world.audit)
    assert world.as_['storage_admin'].put(URL, json={'overcommit_warn': 150}).status_code == 200
    assert len(world.audit) == n
    r = world.as_['storage_admin'].put(URL, json={'overcommit_warn': None})
    assert r.status_code == 200 and r.get_json()['datastore']['overcommit_warn'] is None
    assert row()['overcommit_warn'] is None and world.audit[-1][2].endswith('overcommit_warn off')


def test_it_is_taken_with_the_switch_off_as_the_fill_limit_is(world):
    ocfs2_state.save_switch('ocfs2_enabled', False)
    r = world.as_['storage_admin'].put(URL, json={'overcommit_warn': 300, 'fill_limit': 85})
    assert r.status_code == 200, r.get_json()
    assert (row()['overcommit_warn'], row()['fill_limit']) == (300, 85)
    # anything else with it still wants the switch
    r = world.as_['storage_admin'].put(URL, json={'overcommit_warn': 200, 'guest_trim': True})
    assert r.status_code == 403 and r.get_json()['code'] == 'switched_off'
    assert row()['overcommit_warn'] == 300 and row()['guest_trim'] is False


def test_it_wants_the_permission_and_a_whole_number_in_range_or_null(world):
    assert world.as_['cluster_admin'].put(URL, json={'overcommit_warn': 150}).status_code == 403
    for bad in (99, 1001, 0, -150, True, '150', 150.5, [], {}):
        r = world.as_['storage_admin'].put(URL, json={'overcommit_warn': bad})
        assert r.status_code == 400, bad
        assert 'overcommit_warn' in r.get_json()['error'], bad
    assert row()['overcommit_warn'] is None


def test_the_status_carries_it(world):
    ocfs2_state.update_datastore(CID, 'ocfsdata', overcommit_warn=400)
    H._cache[(CID, N.CLUSTER)] = {
        'cluster_id': CID, 'domain': N.CLUSTER, 'managed': True, 'display_name': 'san one', 'state': 'ok',
        'items': [], 'unknown': [], 'nodes': {'node1': {'readable': True, 'error': None}},
        'datastores': [{'storeid': 'ocfsdata', 'wwid': N.DATA, 'uuid': N.DATA_UUID, 'mountpoint': '/mnt/pve/ocfsdata',
                        'storages': ['ocfsdata'], 'mounted_on': ['node1'], 'size_bytes': 1, 'used_bytes': 0}],
        'scripts': {}, 'checked_at': time.time(), 'duration_s': 1.0, 'deadline_s': 185, 'lawinmoves': {},
        'storages_on': {}}
    body = world.as_['storage_admin'].get(f'/api/clusters/{CID}/ocfs2/status').get_json()
    assert body['domains'][0]['datastores'][0]['options']['overcommit_warn'] == 400
