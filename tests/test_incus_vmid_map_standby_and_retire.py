"""Who may write the Incus vmid map and what a retired id does.

A PegaProx standby holds the active's map (ha.SYNC_TABLES) and writes nothing into it:
no id for an instance the active has not seen, no rename it noticed first, or the next
sync would differ from what it handed out (#625). A retired id resolves to nothing and is
never handed out again, also when its instance shows up again.

MK Dec 2026 (#542)
"""
import pytest

from _incus_fake import IncusFake
from _incus_env import store, trusted_identity
from pegaprox.core import ha
from pegaprox.core.incus import IncusManager, vmid_key
from pegaprox.models.tasks import PegaProxConfig

CID = 'inc0map2'


@pytest.fixture
def fake():
    return IncusFake()


def _manager(fake):
    cfg = PegaProxConfig({'name': 'lab', 'host': '127.0.0.1', 'api_port': 8443, 'user': 'pegaprox',
                          'cluster_type': 'incus'})
    return IncusManager(CID, cfg, identity=trusted_identity(fake))


def _uuid(inst):
    return inst['config']['volatile.uuid']


def test_the_map_is_shared_configuration():
    assert {'incus_vmid_map', 'incus_identities'} <= set(ha.SYNC_TABLES)
    # the key in use and the pending one of a rotation under way, both sealed
    assert ha.ENCRYPTED_COLUMNS['incus_identities'] == ('client_key_encrypted', 'pending_key_encrypted')


def test_a_standby_looks_ids_up_and_hands_none_out(db, fake, monkeypatch):
    mgr = _manager(fake)
    known = fake.add_instance('web1')
    vmid = mgr.map_vmids([known])[_uuid(known)]

    monkeypatch.setattr(ha, 'is_active', lambda: False)
    fresh = fake.add_instance('web2')
    fake.rename_instance('web1', 'web1b')
    before = db.conn.total_changes
    got = mgr.map_vmids([known, fresh])

    assert got == {_uuid(known): vmid}
    assert db.conn.total_changes == before
    assert db.incus_resolve_vmid(CID, vmid)['name'] == 'web1'
    assert db.incus_get_vmid(CID, _uuid(fresh), 'default', 'web2', 'container', create=False) is None
    assert [r['vmid'] for r in db.incus_vmid_rows(CID)] == [vmid]

    # once active again it hands the id out and takes the rename
    monkeypatch.setattr(ha, 'is_active', lambda: True)
    got = mgr.map_vmids([known, fresh])
    assert got[_uuid(known)] == vmid and got[_uuid(fresh)] == vmid + 1
    assert db.incus_resolve_vmid(CID, vmid)['name'] == 'web1b'


def test_a_retired_id_resolves_to_nothing_and_is_spent(db, fake):
    a, b = fake.add_instance('web1'), fake.add_instance('web2')
    keys = [vmid_key(a), vmid_key(b)]
    got = db.incus_sync_vmids(CID, keys)
    va, vb = got[_uuid(a)], got[_uuid(b)]

    assert db.incus_retire_vmid(CID, vb) == 1
    assert db.incus_retire_vmid(CID, vb) == 0
    assert db.incus_resolve_vmid(CID, vb) is None
    assert [r['vmid'] for r in db.incus_vmid_rows(CID)] == [va]

    # the highest id is retired, the next one is still above it
    c = fake.add_instance('web3')
    assert db.incus_get_vmid(CID, *vmid_key(c)) == vb + 1
    # an instance whose id was retired and that is listed again is a new one to the map
    again = db.incus_get_vmid(CID, *vmid_key(b))
    assert again not in (va, vb) and again == vb + 2


def test_a_deleted_cluster_takes_its_map_and_identity_along(db, fake):
    inst = fake.add_instance('web1')
    store(db, CID, fake, trusted_identity(fake))
    db.incus_sync_vmids(CID, [vmid_key(inst)])
    db.delete_cluster(CID)
    assert db.incus_vmid_rows(CID) == [] and db.incus_get_identity(CID) is None
