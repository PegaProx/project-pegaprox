"""GET .../ocfs2/datastores/<storeid>/volumes through the real app: the volumes of one datastore that
take the most space, as the status look read them last (core/ocfs2_provision.py).

It reads the cache only, never a node or the API of the cluster, and asks what the status asks:
storage.view on the whole cluster, not on a standby that keeps no looks. Without cluster.admin
it lists the volumes of the guests the caller may see and counts the others as hidden. Figures
that are too old, or a domain not looked at yet, give nulls and no rows, never zeros.

MK Dec 2026
"""
import time

import pytest

import _ocfs2_node as N
from _ocfs2_pve import CID, Logins, Pve, seed_domain
import pegaprox.utils.rbac as rbac
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ha, ocfs2_provision as P

BASE = f'/api/clusters/{CID}/ocfs2'
URL = f'{BASE}/datastores/ocfsdata/volumes'
GIB = 1024 ** 3


@pytest.fixture
def world(api, seed, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_discovered', {})
    monkeypatch.setattr(R, '_busy', set())
    seed.tenant('acme', clusters=[CID])
    seed.tenant('t_pool', clusters=[])
    seed.pool(CID, 'pool1', 'pooled', ['vm.view'])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[CID] = {'data': {'100:qemu': 'pool1'}, 'timestamp': time.time(),
                                            'refreshing': False}
    users = {
        'admin': seed.user('root', role='admin'),
        'confined': seed.user('pooled', role='user', tenant_id='t_pool', permissions=['storage.view', 'cluster.admin']),
        'operator': seed.user('storeop', role='user', tenant_id='acme'),
        'cluster_admin': seed.user('clusterop', role='user', tenant_id='acme',
                                   permissions=['cluster.admin', 'storage.view']),
        'outsider': seed.user('elsewhere', role='user', tenant_id='t_pool'),
        'blind': seed.user('nostore', role='user', tenant_id='acme', denied=['storage.view']),
        'noguests': seed.user('noguests', role='user', tenant_id='acme', denied=['vm.view']),
    }
    pve = Pve()
    api.set_manager(CID, pve.manager())
    logins = Logins({})
    monkeypatch.setattr(R, '_opener', logins)
    seed_domain()
    w = type('W', (), {})()
    w.as_ = {k: api.as_user(u) for k, u in users.items()}
    w.pve, w.logins = pve, logins
    return w


ROWS = [{'vmid': 101, 'volid': 'ocfsdata:101/vm-101-disk-0.qcow2', 'format': 'qcow2', 'size_bytes': 64 * GIB,
         'allocated_bytes': 40 * GIB},
        {'vmid': 100, 'volid': 'ocfsdata:100/vm-100-disk-0.qcow2', 'format': 'qcow2', 'size_bytes': 32 * GIB,
         'allocated_bytes': 8 * GIB},
        {'vmid': None, 'volid': 'ocfsdata:x/odd.raw', 'format': 'raw', 'size_bytes': GIB, 'allocated_bytes': None}]


def _looked(at=None, rows=ROWS, managed=True):
    at = time.time() - 60 if at is None else at
    kept = {'at': at, 'tried_at': at, 'why': None, 'provisioned_bytes': 97 * GIB, 'allocated_bytes': None,
            'volume_count': 3, 'size_bytes': 100 * GIB, 'rows': [dict(r) for r in rows]}
    H._cache[(CID, N.CLUSTER)] = {
        'cluster_id': CID, 'domain': N.CLUSTER, 'managed': managed, 'display_name': 'san one', 'state': 'ok',
        'items': [], 'unknown': [], 'nodes': {'node1': {'readable': True, 'error': None}},
        'datastores': [{'storeid': 'ocfsdata', 'wwid': N.DATA, 'uuid': N.DATA_UUID, 'mountpoint': '/mnt/pve/ocfsdata',
                        'storages': ['ocfsdata']}],
        'checked_at': time.time(), 'duration_s': 1.0, 'deadline_s': 185, 'lawinmoves': {},
        'views': {}, 'carry': {P.KEY: {'ocfsdata': kept}}}
    return at


@pytest.mark.parametrize('kind', ['admin', 'cluster_admin'])
def test_a_cluster_admin_reads_every_volume_kept_from_the_cache(world, kind):
    at = _looked()
    r = world.as_[kind].get(URL)
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    body = r.get_json()
    assert body['volumes'] == ROWS and body['hidden'] == 0
    assert (body['storeid'], body['domain'], body['limit'], body['volume_count']) == ('ocfsdata', N.CLUSTER, 500, 3)
    assert (body['provisioned_bytes'], body['allocated_bytes'], body['provisioned_pct']) == (97 * GIB, None, 97.0)
    assert (body['provisioned_at'], body['provisioned_stale'], body['provisioned_why']) == (at, False, None)
    # the cache only: no login, no request to the cluster
    assert world.logins.count == {} and world.pve.asked == []


def test_without_cluster_admin_only_the_guests_the_caller_sees_are_listed(world):
    _looked()
    body = world.as_['operator'].get(URL).get_json()
    # a volume no guest id can be read from names nobody the caller may see
    assert [v['vmid'] for v in body['volumes']] == [101, 100] and body['hidden'] == 1
    assert body['volume_count'] == 3 and body['provisioned_bytes'] == 97 * GIB
    body = world.as_['noguests'].get(URL).get_json()
    assert body['volumes'] == [] and body['hidden'] == 3


@pytest.mark.parametrize('kind,status,what', [
    ('confined', 403, 'affects the whole cluster'),
    ('outsider', 403, 'Access denied to this cluster'),
    ('blind', 403, None),
])
def test_who_may_not_read_the_status_reads_no_volume(world, kind, status, what):
    _looked()
    r = world.as_[kind].get(URL)
    assert r.status_code == status
    body = r.get_json()
    assert 'volumes' not in body
    if what:
        assert what in body['error']
    else:
        assert body['required'] == 'storage.view'


def test_figures_too_old_or_not_read_yet_are_nulls_and_no_rows(world):
    _looked(at=time.time() - P.KEEP_S - 5)
    body = world.as_['admin'].get(URL).get_json()
    assert body['volumes'] == [] and body['provisioned_bytes'] is None and body['volume_count'] is None
    assert body['provisioned_at'] is None
    # before the first look the domain is pending: the datastore is there, its figures are not
    H._cache.clear()
    r = world.as_['admin'].get(URL)
    assert r.status_code == 200
    body = r.get_json()
    assert body['volumes'] == [] and body['provisioned_bytes'] is None and body['provisioned_why'] == 'not read yet'
    # a cache entry of another kind than the domain the status shows is none of its looks
    _looked(managed=False)
    assert world.as_['admin'].get(URL).get_json()['volumes'] == []


def test_a_datastore_no_domain_has_and_a_name_that_is_none(world):
    _looked()
    r = world.as_['admin'].get(f'{BASE}/datastores/elsewhere/volumes')
    assert r.status_code == 404 and 'elsewhere' in r.get_json()['error']
    assert world.as_['admin'].get(f'{BASE}/datastores/x/volumes').status_code == 400
    assert world.as_['admin'].get(f'/api/clusters/nosuch/ocfs2/datastores/ocfsdata/volumes').status_code in (403, 404)


def test_a_standby_that_does_not_hand_it_on_answers_none_of_its_own(world, monkeypatch):
    _looked()
    monkeypatch.setattr(ha, 'is_standby', lambda: True)
    monkeypatch.setattr(ha, 'forwards_read', lambda rule, view_args=None: False)
    r = world.as_['admin'].get(URL)
    assert r.status_code == 503 and 'standby' in r.get_json()['error']
    assert '/api/clusters/<cluster_id>/ocfs2/datastores/<storeid>/volumes' in ha.LEADER_ONLY_READS


def test_an_unreadable_domain_table_is_an_error_not_an_empty_list(world, monkeypatch):
    _looked()

    def broken(cluster_id=None):
        raise RuntimeError('no such table: ocfs2_domains')
    monkeypatch.setattr(H.ocfs2_state, 'list_domains', broken)
    r = world.as_['admin'].get(URL)
    assert r.status_code == 500 and 'volumes' not in r.get_json()


def test_the_status_carries_the_figures_of_the_same_look(world):
    at = _looked()
    H._cache[(CID, N.CLUSTER)]['views'] = {P.KEY: {'ocfsdata': P.figures(
        H._cache[(CID, N.CLUSTER)]['carry'][P.KEY]['ocfsdata'], time.time())}}
    for kind in ('admin', 'operator'):
        ds = world.as_[kind].get(f'{BASE}/status').get_json()['domains'][0]['datastores'][0]
        assert (ds['provisioned_bytes'], ds['volume_count'], ds['provisioned_pct'], ds['provisioned_at']) == \
            (97 * GIB, 3, 97.0, at), kind
        assert 'rows' not in str(ds)
