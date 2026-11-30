"""What the status loop (background/ocfs2_health.py) keeps stays what the looks found:

- the status route fills in per datastore what the database knows (the snapshot mode, the
  size where df gave none) on its own copy; the cache keeps the look's values, so the next
  read takes the database again;
- a node whose mountpoint holds another OCFS2 than the datastore's (debugfs names it, the
  datastore_wrong_device item) does not have the datastore mounted, and the df of that
  filesystem is not the datastore's size;
- a managed domain torn down since names no storage as on OCFS2 any more, and the next cycle
  forgets it; while the database cannot be read, every entry still counts.

MK Nov 2026
"""
import threading
import time

import pytest

import _ocfs2_node as N
from _ocfs2_pve import CID, Logins, Pve, health_answers, seed_domain
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_aio as A, ocfs2_health as H
from pegaprox.core import ocfs2_state
from pegaprox.globals import cluster_managers

GONE = 'ppgone000001'
OTHER_UUID = 'E0000000000000000000000000000002'
SMALL_DF = '53687091200 1073741824 52613349376'
DF = '107374182400 14600372224 92773810176'


@pytest.fixture
def loop(db, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_domain_clusters', [None])
    monkeypatch.setattr(H, '_discovered', {})
    monkeypatch.setattr(H, '_inflight', set())
    monkeypatch.setattr(H, '_cycle', dict(H._cycle))
    monkeypatch.setattr(H, '_stop', threading.Event())
    monkeypatch.setattr(H, 'STEP_MAX', 0)
    seed_domain()
    cluster_managers[CID] = Pve().manager()
    yield monkeypatch
    cluster_managers.pop(CID, None)


def _entry(name, storages_on, size=None):
    return {'cluster_id': CID, 'domain': name, 'managed': True, 'display_name': '', 'state': 'ok',
            'items': [], 'unknown': [], 'nodes': {'node1': {'readable': True, 'error': None}},
            'datastores': [{'storeid': 'ocfsdata', 'wwid': N.DATA, 'uuid': N.DATA_UUID,
                            'mountpoint': '/mnt/pve/ocfsdata', 'storages': ['ocfsdata'], 'mounted_on': ['node1'],
                            'size_bytes': size, 'used_bytes': None}],
            'scripts': {}, 'checked_at': time.time(), 'duration_s': 1.0, 'deadline_s': 185, 'lawinmoves': {},
            'storages_on': dict(storages_on)}


# --- the status read --------------------------------------------------------------------------

def test_a_status_read_leaves_the_cache_as_the_look_left_it(loop):
    H._cache[(CID, N.CLUSTER)] = _entry(N.CLUSTER, {'ocfsdata': '/mnt/pve/ocfsdata'})
    views = H.status(CID)['domains']
    R._status_more(CID, views, None)
    assert views[0]['datastores'][0]['size_bytes'] == 100 * N.GIB
    assert views[0]['datastores'][0]['snapshot_mode'] == 'internal'
    kept = H._cache[(CID, N.CLUSTER)]['datastores'][0]
    assert kept['size_bytes'] is None and 'snapshot_mode' not in kept
    # the database changed: the next read says so, not what the first one wrote down
    ocfs2_state.get_db().conn.execute('UPDATE ocfs2_datastores SET size_bytes = ? WHERE storeid = ?',
                                      (200 * N.GIB, 'ocfsdata'))
    ocfs2_state.get_db().conn.commit()
    views = H.status(CID)['domains']
    R._status_more(CID, views, None)
    assert views[0]['datastores'][0]['size_bytes'] == 200 * N.GIB


# --- the mount of another filesystem ------------------------------------------------------------

def _wrong_device(i):
    body = N.bodies(i)
    return {'fs_state': [ln.replace(N.DATA_UUID, OTHER_UUID) for ln in body['fs_state']],
            'mounts': [ln.replace(DF, SMALL_DF) for ln in body['mounts']]}


def test_a_mount_that_holds_another_ocfs2_is_not_the_datastore_mounted(loop):
    loop.setattr(H, '_opener', Logins(health_answers(fw=N.cluster_fw(), per_node={1: {'override': _wrong_device(1)}})))
    assert H.run_cycle() is True
    v = H.status(CID)['domains'][0]
    assert [i['node'] for i in v['items'] if i['code'] == 'datastore_wrong_device'] == ['node1']
    ds = v['datastores'][0]
    assert ds['mounted_on'] == ['node2', 'node3']
    assert (ds['size_bytes'], ds['used_bytes']) == (107374182400, 14600372224)


def test_a_mount_whose_filesystem_debugfs_does_not_name_still_counts(loop):
    answers = health_answers(fw=N.cluster_fw(), per_node={1: {'override': {'fs_state': ['debugfs 1', 'ocfs2 1']}}})
    loop.setattr(H, '_opener', Logins(answers))
    assert H.run_cycle() is True
    assert H.status(CID)['domains'][0]['datastores'][0]['mounted_on'] == ['node1', 'node2', 'node3']


# --- a domain torn down -------------------------------------------------------------------------

def _two_entries():
    H._cache[(CID, N.CLUSTER)] = _entry(N.CLUSTER, {'ocfsdata': '/mnt/pve/ocfsdata'})
    H._cache[(CID, GONE)] = _entry(GONE, {'olddir': '/mnt/pve/olddata'})


def test_the_storages_of_a_domain_torn_down_are_no_ocfs2_any_more(loop):
    _two_entries()
    assert set(H.storages_seen(CID)) == {'ocfsdata'}
    assert 'olddir' not in A.ocfs2_storages(CID)
    assert 'ocfsdata' in A.ocfs2_storages(CID)


def test_the_next_cycle_forgets_a_domain_torn_down(loop):
    _two_entries()
    loop.setattr(H, '_opener', Logins(health_answers(fw=N.cluster_fw())))
    assert H.run_cycle() is True
    assert (CID, GONE) not in H._cache and (CID, N.CLUSTER) in H._cache


def test_with_the_database_unread_every_entry_still_counts(loop):
    _two_entries()

    def unread():
        raise RuntimeError('database is locked')
    loop.setattr(ocfs2_state, 'managed_names', unread)
    assert set(H.storages_seen(CID)) == {'ocfsdata', 'olddir'}
