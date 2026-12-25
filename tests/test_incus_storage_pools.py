"""The guided storage pool of an Incus cluster (core/incus_storage.py create_storage_pool, delete_storage_pool,
pool_options, get_node_disks): a pending row on every member, then the finalize; the pending
rows taken back when a member fails; refused before anything is sent while a member is
offline, for a path, a disk that is not free, a driver a member lacks and a name in use.

On the lab fake (three members, the dir pool local, one free 10 GiB disk per member).
MK Dec 2026 (#542)
"""
import json

import pytest

from _incus_env import lab_fake
from _incus_fake import GIB, IncusFake
from _incus_infra_env import (ADMIN, CID, CONFINED, ELSEWHERE, PORTAL, USER, _no_claims_left,  # noqa: F401
                              app_lab, lab, listed, manager, mgr, writes)
from _incus_env import trusted_identity
from pegaprox.core import incus_storage
from pegaprox.core.incus_client import IncusError

SDB = '/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_drive-scsi1'


def _pool_posts(fake):
    return [(c.query.get('target'), c.json) for c in fake.calls
            if c.method == 'POST' and c.path == '/1.0/storage-pools']


# -- the create ---------------------------------------------------------------------------

def test_a_dir_pool_is_pending_on_every_member_then_finalized(mgr, lab):
    lab.clear_calls()
    r = mgr.create_storage_pool('p1', 'dir', caller=ADMIN, description='scratch')
    assert r['success'], r
    assert r['data']['members'] == ['incus-1', 'incus-2', 'incus-3'] and r['data']['driver'] == 'dir'
    # one row per member with no key of its own (no path), then the finalize with the description
    assert _pool_posts(lab) == [('incus-1', {'name': 'p1', 'driver': 'dir', 'config': {}}),
                                ('incus-2', {'name': 'p1', 'driver': 'dir', 'config': {}}),
                                ('incus-3', {'name': 'p1', 'driver': 'dir', 'config': {}}),
                                (None, {'name': 'p1', 'driver': 'dir', 'config': {}, 'description': 'scratch'})]
    pool = lab.pools['p1']
    assert pool['status'] == 'Created' and {m: r['state'] for m, r in pool['_members'].items()} == \
        {'incus-1': 'Created', 'incus-2': 'Created', 'incus-3': 'Created'}
    # MK Dec 2026 - read before the answer. The page reads the list right after the
    # 201, and it showed the list of before (or the pool Errored, as a pass during the finalize
    # read it) until the next pass a minute later
    assert [p['status'] for p in mgr._cache['pools'] if p['name'] == 'p1'] == ['Created']
    # the claim is gone again
    assert incus_storage.claim(CID, 'pool', 'p1')


def test_a_btrfs_pool_takes_the_free_disk_by_id_or_a_loop_file(mgr, lab):
    r = mgr.create_storage_pool('fast', 'btrfs', {'incus-1': {'disk': 'sdb'}, 'incus-2': {'disk': SDB},
                                          'incus-3': {'size': 12}}, caller=ADMIN, wipe=True)
    assert r['success'], r
    rows = {t: b['config'] for t, b in _pool_posts(lab) if t}
    assert rows == {'incus-1': {'source': SDB}, 'incus-2': {'source': SDB}, 'incus-3': {'size': '12GiB'}}
    # the disk a pool has is no free disk any more
    disks = {d['name']: d for d in mgr.get_node_disks('incus-1')}
    assert disks['sdb']['free'] is False and disks['sdb']['used'] == 'Incus pool fast'
    assert disks['sda']['free'] is False and disks['sda']['used'] == 'partitions'
    assert {d['name']: d['free'] for d in mgr.get_node_disks('incus-3')}['sdb'] is True


def test_a_size_for_every_member_without_a_disk(mgr, lab):
    assert mgr.create_storage_pool('loops', 'btrfs', None, {'size': 8}, caller=ADMIN)['success']
    assert {t: b['config'] for t, b in _pool_posts(lab) if t} == {m: {'size': '8GiB'} for m in
                                                                  ('incus-1', 'incus-2', 'incus-3')}


def test_a_failure_on_member_3_takes_the_pending_rows_back(mgr, lab):
    lab.fail_pool_on('incus-3', 'Failed to create storage pool: mkfs.btrfs: /dev/sdb is busy')
    lab.clear_calls()
    r = mgr.create_storage_pool('p1', 'btrfs', {'incus-1': {'size': 5}, 'incus-2': {'size': 5}, 'incus-3': {'size': 5}},
                        caller=ADMIN)
    assert r['success'] is False and r['taken_back'] is True and r['http_status'] == 502
    assert 'mkfs.btrfs: /dev/sdb is busy' in r['error'] and 'taken back' in r['error']
    assert 'p1' not in lab.pools
    assert [c.method for c in lab.calls if c.path == '/1.0/storage-pools/p1'][-1] == 'DELETE'
    assert incus_storage.claim(CID, 'pool', 'p1')


def test_a_row_whose_answer_was_lost_counts_as_made(mgr, lab, monkeypatch):
    """The third pending row goes through, its answer does not come back: the take-back
    deletes the pool with every row it has, that one included."""
    post = mgr._client.post

    def lossy(path, body=None, **kw):
        if kw.get('target') == 'incus-3':
            lab.fail('/1.0/storage-pools', kind='lost', method='POST', exact=True)
        return post(path, body, **kw)
    monkeypatch.setattr(mgr._client, 'post', lossy)
    r = mgr.create_storage_pool('p1', 'dir', caller=ADMIN)
    assert r['success'] is False and r['taken_back'] is True, r
    assert 'incus-3' in r['error']
    assert 'p1' not in lab.pools
    # no finalize went out after the lost row
    assert [t for t, _b in _pool_posts(lab)] == ['incus-1', 'incus-2', 'incus-3']


def test_a_member_lost_before_the_finalize_leaves_the_pool_and_says_so(mgr, lab, monkeypatch):
    post = mgr._client.post

    def finalize_with_one_down(path, body=None, **kw):
        if kw.get('target') is None:
            lab.set_member('incus-3', status='Offline')
        return post(path, body, **kw)
    monkeypatch.setattr(mgr._client, 'post', finalize_with_one_down)
    r = mgr.create_storage_pool('p1', 'dir', caller=ADMIN)
    assert r['success'] is False and r['taken_back'] is False
    assert 'is down' in r['error'] and 'left on the cluster' in r['error']
    assert lab.pools['p1']['status'] == 'Errored'
    # once the member is back, the delete takes it away
    lab.set_member('incus-3', status='Online')
    monkeypatch.undo()
    assert mgr.delete_storage_pool('p1', caller=ADMIN)['success']
    assert 'p1' not in lab.pools


def test_a_standalone_server_gets_the_pool_in_one_call(db):
    with IncusFake(clustered=False) as fake:
        m = manager(fake)
        try:
            fake.clear_calls()
            assert m.create_storage_pool('p2', 'dir', caller=ADMIN)['success']
            assert _pool_posts(fake) == [(None, {'name': 'p2', 'driver': 'dir', 'config': {}, 'description': ''})]
            assert fake.pools['p2']['status'] == 'Created'
        finally:
            m.stop()


# -- refused before anything is sent ------------------------------------------------------

@pytest.mark.parametrize('caller,code', [(None, 'INCUS_NO_CALLER'), (PORTAL, 'INCUS_NO_CALLER'),
                                         (ELSEWHERE, 'INCUS_NO_CALLER'), ('admin', 'INCUS_NO_CALLER'),
                                         (CONFINED, 'INCUS_CONFINED')])
def test_no_caller_or_a_confined_one_is_refused_before_any_call(mgr, lab, caller, code):
    lab.clear_calls()
    for r in (mgr.create_storage_pool('p1', 'dir', caller=caller), mgr.delete_storage_pool('local', caller=caller)):
        assert r['success'] is False and r['http_status'] == 403 and r['code'] == code, r
    assert lab.calls == []


def test_a_user_who_holds_the_route_permission_may_create(mgr, lab):
    assert mgr.create_storage_pool('p1', 'dir', caller=USER)['success']


def test_a_restricted_certificate_makes_no_pool(db):
    with lab_fake(incus3='Online') as fake:
        m = manager(fake, ident=trusted_identity(fake, restricted=True, projects=('tenant-a',)))
        try:
            fake.clear_calls()
            r = m.create_storage_pool('p1', 'dir', caller=ADMIN)
            assert (r['http_status'], r['code']) == (403, 'INCUS_RESTRICTED')
            assert fake.calls == []
        finally:
            m.stop()


@pytest.mark.parametrize('args,status,words', [
    (('p1', 'dir', None, {'source': '/etc'}), 400, 'no path'),
    (('p1', 'dir', {'incus-1': {'disk': 'sdb'}, 'incus-2': {}, 'incus-3': {}}), 400, 'takes no disk'),
    (('p1', 'btrfs', {'incus-1': {'disk': '/etc'}, 'incus-2': {}, 'incus-3': {}}), 400, 'has no disk /etc'),
    (('p1', 'btrfs', {'incus-1': {'disk': 'sda'}, 'incus-2': {}, 'incus-3': {}}), 409, 'not free (partitions)'),
    (('p1', 'btrfs', {'incus-1': {'disk': 'sdb', 'size': 3}, 'incus-2': {}, 'incus-3': {}}), 400, 'not both'),
    (('p1', 'btrfs', {'incus-1': {'source': SDB}, 'incus-2': {}, 'incus-3': {}}), 400, 'give disk'),
    (('p1', 'btrfs', {'incus-1': {}, 'incus-2': {}}), 400, 'incus-3 is missing'),
    (('p1', 'btrfs', {'incus-1': {}, 'incus-2': {}, 'incus-3': {}, 'incus-9': {}}), 400, 'incus-9 is no member'),
    (('p1', 'zfs'), 400, 'incus-1 has no zfs'),
    (('p1', 'ceph'), 400, 'not of ceph'),
    (('p1', 'dir', None, {'size': 5}), 400, 'dir pool has no size'),
    (('p1', 'btrfs', None, {'size': 0}), 400, 'whole number of GiB'),
    (('bad/name', 'dir'), 400, 'pool name'),
    (('local', 'dir'), 409, 'exists already'),
])
def test_what_a_guided_pool_does_not_take_sends_nothing(mgr, lab, args, status, words):
    lab.clear_calls()
    r = mgr.create_storage_pool(*args, caller=ADMIN)
    assert r['success'] is False and r['http_status'] == status and words in r['error'], r
    assert writes(lab) == []


def test_an_offline_member_refuses_the_create_before_anything_is_sent(mgr, lab):
    lab.set_member('incus-3', status='Offline')
    assert mgr.refresh_cache(force=True)
    lab.clear_calls()
    r = mgr.create_storage_pool('p1', 'dir', caller=ADMIN)
    assert (r['success'], r['http_status']) == (False, 409) and 'incus-3 is offline' in r['error']
    assert writes(lab) == []


def test_a_member_that_lacks_the_driver_is_named(mgr, lab, monkeypatch):
    env = mgr._member_environment

    def without_btrfs(node):
        got = env(node)
        if node == 'incus-3':
            got = dict(got, storage_supported_drivers=[{'Name': 'dir', 'Remote': False}])
        return got
    monkeypatch.setattr(mgr, '_member_environment', without_btrfs)
    lab.clear_calls()
    r = mgr.create_storage_pool('p1', 'btrfs', caller=ADMIN)
    assert r['http_status'] == 400 and 'incus-3 has no btrfs' in r['error']
    assert writes(lab) == []
    opts = mgr.pool_options()
    btrfs = next(d for d in opts['drivers'] if d['name'] == 'btrfs')
    assert btrfs['guided'] is False and btrfs['missing'] == ['incus-3']


def test_a_second_create_of_the_same_pool_is_refused_while_one_runs(mgr, lab):
    assert incus_storage.claim(CID, 'pool', 'p1')
    lab.clear_calls()
    r = mgr.create_storage_pool('p1', 'dir', caller=ADMIN)
    assert (r['success'], r['http_status']) == (False, 409) and 'runs already' in r['error']
    assert writes(lab) == []
    # another name is not held up
    assert mgr.create_storage_pool('p2', 'dir', caller=ADMIN)['success']


# -- delete -------------------------------------------------------------------------------

def test_a_pool_in_use_is_not_deleted(mgr, lab):
    lab.clear_calls()
    r = mgr.delete_storage_pool('local', caller=ADMIN)
    assert (r['http_status'], r['code']) == (409, 'INCUS_POOL_IN_USE') and 'instances' in r['error']
    assert writes(lab) == [] and 'local' in lab.pools


def test_a_free_pool_and_a_pending_one_are_deleted(mgr, lab):
    lab.add_pool('spare', driver='dir')
    lab.add_pool('half', driver='dir', status='Pending', members=('incus-1',))
    assert mgr.refresh_cache(force=True)
    for name in ('spare', 'half'):
        r = mgr.delete_storage_pool(name, caller=ADMIN)
        assert r['success'], r
        assert name not in lab.pools
        # gone from the list in the answer already (lab, Incus 7.0.2)
        assert name not in {p['name'] for p in mgr._cache['pools']}
    assert mgr.delete_storage_pool('nope', caller=ADMIN)['http_status'] == 404


# -- what the dialog reads ----------------------------------------------------------------

def test_the_options_name_the_drivers_every_member_has(mgr):
    opts = mgr.pool_options()
    assert {d['name']: d['guided'] for d in opts['drivers']} == {'btrfs': True, 'dir': True}
    assert [m['name'] for m in opts['members'] if m['online']] == ['incus-1', 'incus-2', 'incus-3']
    assert opts['clustered'] is True and opts['restricted'] is False


def test_the_disks_of_a_member_in_rows_like_pves(mgr, lab):
    lab.add_disk('incus-2', 'sdc', size=GIB // 2)
    lab.add_disk('incus-2', 'sdd', size=4 * GIB, read_only=True)
    rows = {d['name']: d for d in mgr.get_node_disks('incus-2')}
    assert set(rows) == {'sda', 'sdb', 'sdc', 'sdd'}
    sdb = rows['sdb']
    assert sdb['devpath'] == '/dev/sdb' and sdb['size'] == 10 * GIB and sdb['free'] is True and sdb['used'] is None
    assert sdb['source'] == SDB and sdb['by_id_link'] == SDB and sdb['node'] == 'incus-2'
    assert (rows['sdc']['used'], rows['sdd']['used']) == ('too small', 'read-only')
    assert not any(r['free'] for n, r in rows.items() if n != 'sdb')
    # asked of that member
    assert any(c.path == '/1.0/resources' and c.query.get('target') == 'incus-2' for c in lab.calls)


def test_disks_that_were_not_read_are_no_empty_list(mgr, lab):
    from pegaprox.core.manager import UnreadList
    lab.fail('/1.0/resources', status=500, message='resources broke')
    got = mgr.get_node_disks('incus-1')
    assert isinstance(got, UnreadList) and got.unavailable and 'resources broke' in got.text
    lab.set_member('incus-3', status='Offline')
    assert mgr.refresh_cache(force=True)
    got = mgr.get_node_disks('incus-3')
    assert isinstance(got, UnreadList) and got.offline
    assert mgr.get_node_disks('incus-9')['http_status'] == 404



def test_the_smart_collector_gets_none_for_a_list_not_read(mgr, lab):
    """PegaProxManager's contract with max_bytes: None is a list that was not read, [] one
    that holds no disk."""
    lab.fail('/1.0/resources', status=500, message='resources broke')
    assert mgr.get_node_disks('incus-1', max_bytes=1 << 20, quiet=True, skipsmart=True, max_seconds=5) is None
    rows = mgr.get_node_disks('incus-1', max_bytes=1 << 20, quiet=True, skipsmart=True, max_seconds=5)
    assert isinstance(rows, list) and [d['name'] for d in rows if d['free']] == ['sdb']

def test_a_restricted_certificate_sees_no_free_disk(db):
    with lab_fake(incus3='Online') as fake:
        m = manager(fake, ident=trusted_identity(fake, restricted=True, projects=('tenant-a',)))
        try:
            assert not any(d['free'] for d in m.get_node_disks('incus-1'))
        finally:
            m.stop()


def test_the_create_answer_says_nothing_secret(mgr, lab):
    r = mgr.create_storage_pool('p1', 'btrfs', {'incus-1': {'disk': 'sdb'}, 'incus-2': {}, 'incus-3': {}}, caller=ADMIN,
                                wipe=True)
    text = json.dumps(r)
    assert 'PRIVATE KEY' not in text and 'CERTIFICATE' not in text


def test_an_incus_error_on_the_name_check_sends_nothing(mgr, lab):
    lab.fail('/1.0/storage-pools/p1', status=500, message='database is locked', method='GET')
    lab.clear_calls()
    r = mgr.create_storage_pool('p1', 'dir', caller=ADMIN)
    assert r['success'] is False and 'database is locked' in r['error'] and r['http_status'] == 502
    assert writes(lab) == []


def test_failure_of_maps_what_the_caller_can_act_on():
    assert incus_storage.failure_of(IncusError('x', status=409))['http_status'] == 409
    assert incus_storage.failure_of(IncusError('x', status=500))['http_status'] == 502
    assert incus_storage.failure_of(IncusError('x', code='INCUS_UNREACHABLE'))['http_status'] == 503


# -- the routes ---------------------------------------------------------------------------

POOLS = f'/api/clusters/{CID}/incus/storage-pools'


def test_the_routes_offer_create_and_delete_a_pool_and_audit_it(app_lab, seed, db):
    from test_ha_api import _admin
    api, _m, lab = app_lab
    admin = _admin(api, seed)
    r = admin.get(POOLS + '/options')
    assert r.status_code == 200 and {d['name'] for d in r.get_json()['drivers'] if d['guided']} == {'btrfs', 'dir'}
    r = admin.get(f'/api/clusters/{CID}/nodes/incus-2/disks')
    assert r.status_code == 200 and [d['name'] for d in r.get_json() if d['free']] == ['sdb']
    r = admin.post(POOLS, json={'name': 'fast', 'driver': 'btrfs', 'members': {
        'incus-1': {'disk': 'sdb'}, 'incus-2': {'disk': 'sdb'}, 'incus-3': {'size': 6}}, 'description': 'ssd',
        'wipe': True})
    assert r.status_code == 201, r.get_json()
    assert r.get_json()['data']['sources'] == {'incus-1': SDB, 'incus-2': SDB, 'incus-3': '6GiB'}
    assert lab.pools['fast']['status'] == 'Created'
    rows = db.get_audit_log(limit=10, action='incus.storage_pool_created')
    assert rows and 'fast (btrfs)' in rows[0]['details'] and 'incus-3' in rows[0]['details']
    r = admin.post(POOLS, json={'name': 'x', 'driver': 'dir', 'size': 3})
    assert r.status_code == 400 and 'no size' in r.get_json()['error']
    lab.fail_pool_on('incus-2', 'Failed to create storage pool: no space left')
    r = admin.post(POOLS, json={'name': 'y', 'driver': 'dir'})
    assert r.status_code == 502 and r.get_json()['taken_back'] is True and 'y' not in lab.pools
    r = admin.delete(POOLS + '/fast')
    assert r.status_code == 200 and 'fast' not in lab.pools
    assert db.get_audit_log(limit=10, action='incus.storage_pool_deleted')
    r = admin.delete(POOLS + '/local')
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_POOL_IN_USE'
    for body in ({}, {'name': 'z'}, {'driver': 'dir'}, ['z']):
        assert admin.post(POOLS, json=body).status_code == 400, body


def test_the_pool_routes_refuse_before_anything_is_sent(app_lab, seed):
    api, m, lab = app_lab
    seed.user('viewer1', role='viewer')
    seed.user('carol', role='user', permissions=['storage.create', 'storage.delete'])
    seed.vm_acl(CID, m._cache['guest_keys'][('default', 'vm1')], ['carol'])
    lab.clear_calls()
    for name in ('viewer1', 'carol'):
        client = api.as_user(seed.db.get_user(name) | {'username': name})
        assert client.post(POOLS, json={'name': 'p1', 'driver': 'dir'}).status_code == 403, name
        assert client.delete(POOLS + '/local').status_code == 403, name
        assert client.get(POOLS + '/options').status_code == 403, name
    assert api.anon().post(POOLS, json={'name': 'p1', 'driver': 'dir'}).status_code == 401
    assert writes(lab) == [] and 'p1' not in lab.pools
