"""The vmid of an Incus instance hangs on its volatile.uuid (core/db.py incus_* helpers):
it stays across a rename and a move to another project, a copy is a new instance with a
new vmid, a name in two projects is two instances, and an instance deleted behind
PegaProx and created again under its name gets a new vmid, so what was granted on the old
one does not reach the new one. Instances as the protocol fake lists them.

MK Dec 2026 (#542)
"""
import pytest

from _incus_fake import IncusFake
from pegaprox.core.incus import vmid_key

CID = 'inc0map1'


@pytest.fixture
def fake():
    # not started: only its instance dicts are used here
    return IncusFake()


def _sync(db, fake, cid=CID, create=True):
    with fake.lock:
        keys = [vmid_key(i) for i in fake.instances.values()]
    return db.incus_sync_vmids(cid, keys, create=create)


def _uuid(inst):
    return inst['config']['volatile.uuid']


def test_ids_start_at_100_and_go_up(db, fake):
    a, b = fake.add_instance('web1'), fake.add_instance('db1', itype='virtual-machine')
    got = _sync(db, fake)
    assert sorted(got.values()) == [100, 101]
    assert db.incus_resolve_vmid(CID, got[_uuid(b)]) == {
        'vmid': got[_uuid(b)], 'uuid': _uuid(b), 'project': 'default', 'name': 'db1',
        'itype': 'virtual-machine'}
    # the same list again: the same ids, nothing written
    before = db.conn.total_changes
    assert _sync(db, fake) == got and db.conn.total_changes == before
    # one instance alone gets the id the list gave it
    assert db.incus_get_vmid(CID, _uuid(a), 'default', 'web1', 'container') == got[_uuid(a)]


def test_a_rename_and_a_move_keep_the_vmid(db, fake):
    inst = fake.add_instance('web1')
    vmid = _sync(db, fake)[_uuid(inst)]

    fake.rename_instance('web1', 'web2')
    assert _sync(db, fake)[_uuid(inst)] == vmid
    assert db.incus_resolve_vmid(CID, vmid)['name'] == 'web2'

    fake.add_project('tenant-b')
    fake.move_instance('web2', 'tenant-b')
    assert _sync(db, fake)[_uuid(inst)] == vmid
    row = db.incus_resolve_vmid(CID, vmid)
    assert (row['project'], row['name']) == ('tenant-b', 'web2')

    # and the single lookup follows a rename the same way
    assert db.incus_get_vmid(CID, _uuid(inst), 'tenant-b', 'web3', 'container') == vmid
    assert db.incus_resolve_vmid(CID, vmid)['name'] == 'web3'
    assert db.incus_track_rename(CID, _uuid(inst), 'tenant-b', 'web3') is False
    assert db.incus_track_rename(CID, _uuid(inst), 'default', 'web3') is True
    assert db.incus_resolve_vmid(CID, vmid)['project'] == 'default'


def test_a_copy_is_a_new_instance(db, fake):
    src = fake.add_instance('web1')
    first = _sync(db, fake)[_uuid(src)]
    copy = fake.copy_instance('web1', 'web1-copy')
    got = _sync(db, fake)
    assert got[_uuid(src)] == first and got[_uuid(copy)] not in (first, None)


def test_one_name_in_two_projects_is_two_instances(db, fake):
    fake.add_project('tenant-a')
    a = fake.add_instance('web1')
    b = fake.add_instance('web1', project='tenant-a')
    got = _sync(db, fake)
    assert got[_uuid(a)] != got[_uuid(b)]
    assert db.incus_resolve_vmid(CID, got[_uuid(a)])['project'] == 'default'
    assert db.incus_resolve_vmid(CID, got[_uuid(b)])['project'] == 'tenant-a'


def test_deleted_and_created_again_under_its_name_is_another_instance(db, seed, fake):
    old = fake.add_instance('web1')
    old_vmid = _sync(db, fake)[_uuid(old)]
    seed.user('alice', role='user')
    seed.vm_acl(CID, old_vmid, ['alice'])

    fake.delete_instance('web1')
    new = fake.add_instance('web1')
    new_vmid = _sync(db, fake)[_uuid(new)]

    assert new_vmid != old_vmid
    # the old id still names the instance it was given to, not the one there now: the uuid
    # the guest routes compare before they act is not the live one
    gone = db.incus_resolve_vmid(CID, old_vmid)
    assert gone['name'] == 'web1' and gone['uuid'] == _uuid(old) != _uuid(new)
    from pegaprox.utils.rbac import load_vm_acls
    acls = load_vm_acls().get(CID, {})
    assert str(old_vmid) in acls and str(new_vmid) not in acls


def test_what_is_not_an_instance_gets_no_id(db, fake):
    good = fake.add_instance('web1')
    keys = [vmid_key(good), vmid_key({'name': 'x', 'type': 'container', 'config': {}}),
            vmid_key({'name': 'x', 'type': 'oci', 'config': {'volatile.uuid': _uuid(good)}}),
            ('not-a-uuid', 'default', 'x', 'container'),
            (_uuid(good).upper(), 'default', 'x\n', 'container'),
            None, 'junk', (1, 2)]
    got = db.incus_sync_vmids(CID, keys)
    assert list(got) == [_uuid(good)]
    assert db.incus_get_vmid(CID, 'retired:100', 'default', 'x', 'container') is None
    assert db.incus_resolve_vmid(CID, True) is None and db.incus_resolve_vmid(CID, 'x') is None


def test_the_clusters_keep_their_ids_apart(db, fake):
    inst = fake.add_instance('web1')
    a = _sync(db, fake, cid='inc0aaaa')[_uuid(inst)]
    b = _sync(db, fake, cid='inc0bbbb')[_uuid(inst)]
    assert a == b == 100
    db.delete_cluster('inc0aaaa')
    assert db.incus_resolve_vmid('inc0aaaa', a) is None and db.incus_resolve_vmid('inc0bbbb', b)


def test_a_large_list_is_one_read_and_one_commit(db, fake):
    fake.seed_scale(members=4, instances=3000)
    with fake.lock:
        keys = [vmid_key(i) for i in fake.instances.values()]
    commits = []
    real = db.conn.commit

    class _Conn:
        """The connection, counting its commits."""
        def __getattr__(self, name):
            return getattr(real.__self__, name)

        def commit(self):
            commits.append(1)
            return real()
    db._local.conn = _Conn()
    try:
        got = db.incus_sync_vmids(CID, keys)
    finally:
        db._local.conn = real.__self__
    assert len(got) == 3000 and sorted(got.values()) == list(range(100, 3100))
    assert commits == [1]
