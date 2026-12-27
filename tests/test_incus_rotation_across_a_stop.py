"""A rotation of the client certificate of an Incus cluster that PegaProx does not see to its
end: the process stops between two of its steps (core/incus.py rotate_identity, connect).

  * the new pair is stored as pending before Incus is asked to take it: a restricted
    certificate that Incus swapped before PegaProx stored the new one as its own signs in
    with the pending one at the next start, which then is the identity
  * an unrestricted rotation that stopped after the add and before the store leaves the
    old one in use; the new one, which Incus may hold beside it, is removed at the next
    start
  * an old certificate PegaProx did not see removed stays on a list (the cluster row shows
    it) until a read shows it gone, PegaProx removes it, or an admin clears it; each of
    those writes its audit row
  * a re-configure without a token holds the claim of a rotation
  * the pending key is sealed like the current one and survives a rotation of the
    database key

Against the protocol fake (tests/_incus_fake.py). MK Dec 2026 (#542)
"""
import pytest

from _incus_env import manager_from_db, store, trusted_identity
from _incus_fake import IncusFake
from _incus_parity_env import CID as PCID, admin, app_lab, audit, lab, listed  # noqa: F401
from pegaprox.core import incus_identity as idn
from pegaprox.core import incus_storage

CID = 'inc4bstp'


class Stop(BaseException):
    """The process going away: no except Exception of the rotation sees it."""


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_project('tenant-a')
    yield f
    f.stop()


@pytest.fixture(autouse=True)
def _claims_go():
    yield
    with incus_storage._claims_lock:
        for key in [k for k in incus_storage._claims if k[0] in (CID, PCID)]:
            del incus_storage._claims[key]


def _clients(fake):
    return sorted(fp for fp, e in fake.trusted.items() if e['type'] == 'client')


def _rows(db, action):
    return [r for r in db.get_audit_log(limit=200) if r.get('action') == action]


def _stop_at(monkeypatch, db, method):
    real = getattr(db, method)

    def stop(*a, **k):
        raise Stop()
    monkeypatch.setattr(db, method, stop)
    return real


def test_a_restricted_swap_that_stopped_before_the_store_signs_in_with_the_pending_pair(fake, db, monkeypatch):
    ident = trusted_identity(fake, restricted=True, projects=['tenant-a'])
    store(db, CID, fake, ident)
    old_fp = idn.fingerprint(ident['client_cert_pem'])
    mgr = manager_from_db(db, CID)
    try:
        assert mgr.connect(), mgr.connection_error
        _stop_at(monkeypatch, db, 'incus_save_identity')
        with pytest.raises(Stop):
            mgr.rotate_identity()
    finally:
        mgr.stop()
    monkeypatch.undo()
    # Incus holds the new certificate only, PegaProx's row the old one and the pending one
    (new_fp,) = _clients(fake)
    assert new_fp != old_fp
    row = db.incus_get_identity(CID)
    assert idn.fingerprint(row['client_cert_pem']) == old_fp
    assert idn.fingerprint(row['pending_cert_pem']) == new_fp
    # the next start: the old one is refused, the pending one signs in and is stored
    again = manager_from_db(db, CID)
    try:
        assert again.connect(), again.connection_error
        assert again.client_fingerprint == new_fp
    finally:
        again.stop()
    row = db.incus_get_identity(CID)
    assert idn.fingerprint(row['client_cert_pem']) == new_fp and 'pending_cert_pem' not in row
    (done,) = _rows(db, 'incus.identity.rotation_completed')
    assert f'{old_fp[:12]}... -> {new_fp[:12]}...' in done['details'] and 'BEGIN' not in done['details']
    assert db.incus_revocations(CID) == []


def test_an_add_that_stopped_before_the_store_keeps_the_old_pair_and_takes_the_new_one_out(fake, db, monkeypatch):
    ident = trusted_identity(fake)
    store(db, CID, fake, ident)
    old_fp = idn.fingerprint(ident['client_cert_pem'])
    mgr = manager_from_db(db, CID)
    try:
        assert mgr.connect(), mgr.connection_error
        _stop_at(monkeypatch, db, 'incus_save_identity')
        with pytest.raises(Stop):
            mgr.rotate_identity()
    finally:
        mgr.stop()
    monkeypatch.undo()
    assert len(_clients(fake)) == 2 and old_fp in _clients(fake)
    (new_fp,) = [fp for fp in _clients(fake) if fp != old_fp]
    again = manager_from_db(db, CID)
    try:
        assert again.connect(), again.connection_error
        assert again.client_fingerprint == old_fp
    finally:
        again.stop()
    # the new one, never stored as the identity, left the trust store again
    assert _clients(fake) == [old_fp]
    assert 'pending_cert_pem' not in db.incus_get_identity(CID) and db.incus_revocations(CID) == []
    (row,) = _rows(db, 'incus.identity.old_removed')
    assert f'{new_fp[:12]}...' in row['details'] and new_fp not in row['details']


def test_an_add_that_stopped_before_the_old_one_went_is_listed_and_removed_at_the_next_start(fake, db,
                                                                                            monkeypatch):
    ident = trusted_identity(fake)
    store(db, CID, fake, ident)
    old_fp = idn.fingerprint(ident['client_cert_pem'])
    mgr = manager_from_db(db, CID)
    real = idn.forget
    try:
        assert mgr.connect(), mgr.connection_error

        def stop_at_the_old_one(client, fp=None):
            if fp is None:
                raise Stop()
            return real(client, fp)
        monkeypatch.setattr(idn, 'forget', stop_at_the_old_one)
        with pytest.raises(Stop):
            mgr.rotate_identity()
    finally:
        mgr.stop()
    monkeypatch.undo()
    assert old_fp in _clients(fake) and len(_clients(fake)) == 2
    new_fp = idn.fingerprint(db.incus_get_identity(CID)['client_cert_pem'])
    assert new_fp != old_fp
    # what the cluster row shows until it is settled
    assert db.incus_revocations(CID) == [old_fp]
    again = manager_from_db(db, CID)
    try:
        assert again.old_certificates() == [old_fp]
        assert again.connect(), again.connection_error
        assert again.client_fingerprint == new_fp
        assert again.old_certificates() == []
    finally:
        again.stop()
    assert _clients(fake) == [new_fp]
    (row,) = _rows(db, 'incus.identity.old_removed')
    assert f'{old_fp[:12]}...' in row['details'] and row['user'] == 'system'


def test_an_old_certificate_incus_keeps_is_shown_until_an_admin_clears_it(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    old_fp = mgr.client_fingerprint
    fake.fail(f'/1.0/certificates/{old_fp}', kind='status', status=500, message='Database is locked',
              method='DELETE', exact=True, times=None)
    r = client.post(f'/api/clusters/{PCID}/incus/identity/rotate', json={'confirm': 'lab'})
    assert r.status_code == 200 and r.get_json()['old_removed'] is False, r.get_json()
    (row,) = [c for c in client.get('/api/clusters').get_json() if c['id'] == PCID]
    assert row['incus_old_certificates'] == [old_fp]
    assert client.get(f'/api/clusters/{PCID}/config/export').get_json()['incus']['old_certificates'] == [old_fp]
    # one that is not on the list
    url = f'/api/clusters/{PCID}/incus/identity/old-certificates'
    r = client.delete(f'{url}/{"0" * 64}')
    assert r.status_code == 404 and r.get_json()['code'] == 'INCUS_NO_OLD_CERTIFICATE'
    # Incus still refuses the removal: the mark goes, the audit row says it may still be trusted
    r = client.delete(f'{url}/{old_fp}')
    assert r.status_code == 200 and r.get_json()['state'] == 'cleared', r.get_json()
    assert old_fp in fake.trusted
    (row,) = audit(db, 'incus.identity.old_cleared')
    assert row[0] == 'root' and 'may still be in' in row[1] and old_fp not in row[1]
    (row,) = [c for c in client.get('/api/clusters').get_json() if c['id'] == PCID]
    assert row['incus_old_certificates'] == []


def test_an_admin_clearing_an_old_certificate_removes_it_where_incus_lets_it(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    old_fp = mgr.client_fingerprint
    fake.fail(f'/1.0/certificates/{old_fp}', kind='status', status=500, message='Database is locked',
              method='DELETE', exact=True)
    assert client.post(f'/api/clusters/{PCID}/incus/identity/rotate', json={'confirm': 'lab'}).status_code == 200
    assert old_fp in fake.trusted
    r = client.delete(f'/api/clusters/{PCID}/incus/identity/old-certificates/{old_fp}')
    assert r.status_code == 200 and r.get_json()['state'] == 'removed', r.get_json()
    assert old_fp not in fake.trusted and mgr.old_certificates() == []
    assert len(audit(db, 'incus.identity.old_removed')) == 1


def test_a_reconfigure_without_a_token_waits_for_a_rotation(app_lab, seed):
    """It takes the certificate in use into the new manager: a rotation meanwhile would
    retire that one, so the two do not run together."""
    import pegaprox.globals as ppglobals
    from test_ha_api import ADMIN_PW, _admin
    api, mgr, fake = app_lab
    client = _admin(api, seed)
    body = {'current_password': ADMIN_PW, 'host': fake.host, 'api_port': fake.port, 'name': 'lab'}
    assert incus_storage.claim(PCID, 'identity_rotate')
    r = client.post(f'/api/clusters/{PCID}/reconfigure', json=body)
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_ROTATE_BUSY', r.get_json()
    assert ppglobals.cluster_managers[PCID] is mgr
    incus_storage.release(PCID, 'identity_rotate')
    r = client.post(f'/api/clusters/{PCID}/reconfigure', json=body)
    assert r.status_code == 200, r.get_json()
    # and it let go of the claim
    assert incus_storage.claim(PCID, 'identity_rotate')
    incus_storage.release(PCID, 'identity_rotate')


def test_the_pending_key_survives_a_rotation_of_the_database_key(fake, db):
    ident = trusted_identity(fake)
    store(db, CID, fake, ident)
    new = idn.generate_identity('pegaprox')
    db.incus_stage_identity(CID, new.cert_pem, new.key_pem)
    res = db.rotate_encryption_key()
    assert res.get('success') is True and res['errors'] == [], res
    row = db.incus_get_identity(CID)
    assert row['pending_key_pem'] == new.key_pem and row['client_key_pem'] == ident['client_key_pem']
    raw = db.conn.execute('SELECT pending_key_encrypted FROM incus_identities WHERE cluster_id = ?',
                          (CID,)).fetchone()[0]
    assert raw.startswith('aes256:') and 'PRIVATE' not in raw
