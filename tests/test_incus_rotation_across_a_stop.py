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


def _stopped_restricted_swap(fake, db, monkeypatch, **row):
    """A restricted rotation that stopped after Incus took the new pair and before PegaProx
    stored it: (old fingerprint, new fingerprint)."""
    ident = trusted_identity(fake, restricted=True, projects=['tenant-a'])
    store(db, CID, fake, ident, **row)
    mgr = manager_from_db(db, CID)
    try:
        assert mgr.connect(), mgr.connection_error
        _stop_at(monkeypatch, db, 'incus_save_identity')
        with pytest.raises(Stop):
            mgr.rotate_identity()
    finally:
        mgr.stop()
    monkeypatch.undo()
    (new_fp,) = _clients(fake)
    return idn.fingerprint(ident['client_cert_pem']), new_fp


def test_the_pending_pair_is_tried_when_a_fallback_host_refuses_the_stored_one(fake, db, monkeypatch):
    """The first host does not answer, the fallback says the stored pair is not trusted: that
    refusal, not the first host's error, decides that the pending pair is tried."""
    # nothing listens on port 1: the first candidate fails before any certificate is shown
    _old, new_fp = _stopped_restricted_swap(fake, db, monkeypatch, host=fake.host, api_port=1,
                                            fallback_hosts=[f'{fake.host}:{fake.port}'])
    again = manager_from_db(db, CID)
    try:
        assert again._candidates() == [(fake.host, 1), (fake.host, fake.port)]
        assert again.connect(), again.connection_error
        assert again.client_fingerprint == new_fp
    finally:
        again.stop()
    assert idn.fingerprint(db.incus_get_identity(CID)['client_cert_pem']) == new_fp


def test_a_rotation_waits_while_the_pending_pair_that_signs_in_is_not_stored(fake, db, monkeypatch):
    """The pending pair signs in but its store failed: a rotation stores it first, and while that
    fails it is refused before a new pair takes the pending place or anything reaches Incus."""
    old_fp, new_fp = _stopped_restricted_swap(fake, db, monkeypatch)

    def locked(*a, **k):
        raise RuntimeError('database is locked')
    again = manager_from_db(db, CID)
    try:
        monkeypatch.setattr(db, 'incus_promote_pending', locked)
        assert again.connect(), again.connection_error
        assert again.client_fingerprint == new_fp
        row = db.incus_get_identity(CID)
        assert idn.fingerprint(row['client_cert_pem']) == old_fp
        fake.clear_calls()
        with pytest.raises(idn.RotationRefused) as e:
            again.rotate_identity()
        assert e.value.code == 'INCUS_ROTATION_NOT_STORED' and e.value.status == 409
        assert [c for c in fake.calls if c.method != 'GET'] == []
        # the pending pair Incus holds is still the one stored as pending
        assert idn.fingerprint(db.incus_get_identity(CID)['pending_cert_pem']) == new_fp
        assert _clients(fake) == [new_fp]
        monkeypatch.undo()
        # stored now, first, and then rotated
        result = again.rotate_identity()
        assert result.old_fingerprint == new_fp and _clients(fake) == [result.identity.fingerprint]
        row = db.incus_get_identity(CID)
        assert idn.fingerprint(row['client_cert_pem']) == result.identity.fingerprint
        assert 'pending_cert_pem' not in row
    finally:
        again.stop()
    (done,) = _rows(db, 'incus.identity.rotation_completed')
    assert f'{old_fp[:12]}... -> {new_fp[:12]}...' in done['details']


def test_a_full_list_of_old_certificates_refuses_a_rotation_before_incus_is_asked(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    olds = [f'{i:064x}' for i in range(1, db.INCUS_REVOKE_MAX + 1)]
    cur = db.conn.cursor()
    for fp in olds:
        db._incus_revoke_add(cur, PCID, fp)
    db.conn.commit()
    fake.clear_calls()
    r = client.post(f'/api/clusters/{PCID}/incus/identity/rotate', json={'confirm': 'lab'})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_OLD_CERTIFICATES_FULL', r.get_json()
    assert r.get_json()['rotated'] is False
    assert [c for c in fake.calls if c.method != 'GET'] == []
    assert 'pending_cert_pem' not in db.incus_get_identity(PCID)
    # none was dropped, and one more is kept as well
    assert db.incus_revocations(PCID) == olds
    db._incus_revoke_add(cur, PCID, 'f' * 64)
    db.conn.commit()
    assert db.incus_revocations(PCID) == olds + ['f' * 64]
    # the claim went: once one is cleared, the next rotation goes through
    for fp in olds[:2] + ['f' * 64]:
        assert db.incus_settle_revocation(PCID, fp)
    assert client.post(f'/api/clusters/{PCID}/incus/identity/rotate', json={'confirm': 'lab'}).status_code == 200


def test_a_new_certificate_incus_is_not_seen_to_drop_again_goes_on_the_list(app_lab, seed, db, monkeypatch):
    """The store of the new pair failed and Incus refused to remove the new certificate: it may
    be trusted beside the old one, so it is listed like an old one, with its audit row."""
    api, mgr, fake = app_lab
    client = admin(api, seed)
    old_fp = mgr.client_fingerprint

    def broken(*a, **k):
        raise RuntimeError('disk full')
    monkeypatch.setattr(db, 'incus_save_identity', broken)
    fake.fail('/1.0/certificates', kind='status', status=500, message='Database is locked', method='DELETE',
              times=None)
    r = client.post(f'/api/clusters/{PCID}/incus/identity/rotate', json={'confirm': 'lab'})
    assert r.status_code == 500 and r.get_json()['signs_in'] is True, r.get_json()
    (new_fp,) = [fp for fp in _clients(fake) if fp != old_fp]
    assert db.incus_revocations(PCID) == [new_fp]
    (row,) = [c for c in client.get('/api/clusters').get_json() if c['id'] == PCID]
    assert row['incus_old_certificates'] == [new_fp]
    (row,) = audit(db, 'incus.identity.new_listed')
    assert row[0] == 'root' and f'{new_fp[:12]}...' in row[1] and new_fp not in row[1]
    # the old one is still the identity, and the clear route takes the new one out
    monkeypatch.undo()
    fake.clear_faults()
    assert mgr.client_fingerprint == old_fp
    r = client.delete(f'/api/clusters/{PCID}/incus/identity/old-certificates/{new_fp}')
    assert r.status_code == 200 and r.get_json()['state'] == 'removed', r.get_json()
    assert _clients(fake) == [old_fp]


def test_a_new_certificate_incus_dropped_again_is_not_listed(app_lab, seed, db, monkeypatch):
    api, mgr, fake = app_lab

    def broken(*a, **k):
        raise RuntimeError('disk full')
    monkeypatch.setattr(db, 'incus_save_identity', broken)
    r = admin(api, seed).post(f'/api/clusters/{PCID}/incus/identity/rotate', json={'confirm': 'lab'})
    assert r.status_code == 500, r.get_json()
    assert _clients(fake) == [mgr.client_fingerprint] and db.incus_revocations(PCID) == []
    assert audit(db, 'incus.identity.new_listed') == []


def test_a_rotation_is_refused_while_incus_shows_the_restriction_otherwise_than_stored(app_lab, seed, db):
    """Incus would add a second certificate where PegaProx tracks a swap of the one entry: a stop
    half way would leave it trusted and unlisted."""
    api, mgr, fake = app_lab
    client = admin(api, seed)
    assert db.incus_get_identity(PCID)['restricted'] is False
    fake.trusted[mgr.client_fingerprint]['restricted'] = True
    fake.clear_calls()
    r = client.post(f'/api/clusters/{PCID}/incus/identity/rotate', json={'confirm': 'lab'})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_RESTRICTION_CHANGED', r.get_json()
    assert r.get_json()['rotated'] is False
    assert [c for c in fake.calls if c.method != 'GET'] == []
    assert 'pending_cert_pem' not in db.incus_get_identity(PCID)
    # the claim went with the refusal
    fake.trusted[mgr.client_fingerprint]['restricted'] = False
    assert client.post(f'/api/clusters/{PCID}/incus/identity/rotate', json={'confirm': 'lab'}).status_code == 200


def _rotated_with_the_old_one_kept(api, seed, mgr, fake, times=1):
    """A rotation whose removal of the old certificate Incus refused: (client, old fingerprint),
    the old one listed and still trusted."""
    client = admin(api, seed)
    old_fp = mgr.client_fingerprint
    fake.fail(f'/1.0/certificates/{old_fp}', kind='status', status=500, message='Database is locked',
              method='DELETE', exact=True, times=times)
    r = client.post(f'/api/clusters/{PCID}/incus/identity/rotate', json={'confirm': 'lab'})
    assert r.status_code == 200 and r.get_json()['old_removed'] is False, r.get_json()
    assert old_fp in fake.trusted
    return client, old_fp


def test_a_delete_removes_the_old_certificates_on_the_list_before_its_own(app_lab, seed, db):
    """Their list goes with the cluster: one left in Incus then would be trusted with no record."""
    api, mgr, fake = app_lab
    client, old_fp = _rotated_with_the_old_one_kept(api, seed, mgr, fake)
    assert db.incus_revocations(PCID) == [old_fp]
    r = client.delete(f'/api/clusters/{PCID}')
    assert r.status_code == 200, r.get_json()
    assert 'incus_old_certificates_left' not in r.get_json() and 'incus_old_certificates_unread' not in r.get_json()
    assert _clients(fake) == []


def test_a_delete_names_the_old_certificates_incus_keeps(app_lab, seed, db):
    api, mgr, fake = app_lab
    client, old_fp = _rotated_with_the_old_one_kept(api, seed, mgr, fake, times=None)
    r = client.delete(f'/api/clusters/{PCID}')
    assert r.status_code == 200 and r.get_json()['incus_old_certificates_left'] == [old_fp[:12]], r.get_json()
    assert _clients(fake) == [old_fp]
    (row,) = audit(db, 'cluster.deleted')
    assert f'{old_fp[:12]}...' in row[1] and old_fp not in row[1]


def test_a_delete_whose_list_of_old_certificates_cannot_be_read_says_so(app_lab, seed, db, monkeypatch):
    api, mgr, fake = app_lab
    monkeypatch.setattr(db, 'incus_revocations', _locked)
    r = admin(api, seed).delete(f'/api/clusters/{PCID}')
    assert r.status_code == 200 and r.get_json()['incus_old_certificates_unread'] is True, r.get_json()
    (row,) = audit(db, 'cluster.deleted')
    assert 'could not be read' in row[1]


def _pending_in_incus(mgr, fake, db):
    """A pair a rotation staged and Incus took beside ours, which no list names: its fingerprint."""
    from pegaprox.core.incus_client import api_path
    left = idn.generate_identity('pegaprox')
    mgr._client.post(api_path('certificates'), {'type': 'client', 'name': 'pegaprox', 'certificate': left.cert_pem,
                                                'restricted': False, 'projects': []})
    db.incus_stage_identity(PCID, left.cert_pem, left.key_pem)
    assert left.fingerprint in fake.trusted and db.incus_revocations(PCID) == []
    return left.fingerprint


def test_a_delete_removes_a_pending_certificate_incus_holds(app_lab, seed, db):
    api, mgr, fake = app_lab
    _pending_in_incus(mgr, fake, db)
    r = admin(api, seed).delete(f'/api/clusters/{PCID}')
    assert r.status_code == 200 and 'incus_old_certificates_left' not in r.get_json(), r.get_json()
    assert _clients(fake) == []


def test_a_delete_names_a_pending_certificate_incus_keeps(app_lab, seed, db):
    api, mgr, fake = app_lab
    left_fp = _pending_in_incus(mgr, fake, db)
    fake.fail(f'/1.0/certificates/{left_fp}', kind='status', status=500, message='Database is locked',
              method='DELETE', exact=True, times=None)
    r = admin(api, seed).delete(f'/api/clusters/{PCID}')
    assert r.status_code == 200 and r.get_json()['incus_old_certificates_left'] == [left_fp[:12]], r.get_json()
    assert _clients(fake) == [left_fp]
    (row,) = audit(db, 'cluster.deleted')
    assert f'{left_fp[:12]}...' in row[1]


def test_a_delete_waits_for_a_rotation(app_lab, seed, db):
    """One that stores its pair after the delete read the list would leave a certificate no record names."""
    import pegaprox.globals as ppglobals
    from pegaprox.api.incus_cluster_api import ROTATE_CLAIM
    api, mgr, fake = app_lab
    client = admin(api, seed)
    assert incus_storage.claim(PCID, ROTATE_CLAIM)
    try:
        fake.clear_calls()
        r = client.delete(f'/api/clusters/{PCID}')
        assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_ROTATE_BUSY', r.get_json()
        assert [c for c in fake.calls if c.method != 'GET'] == [] and PCID in ppglobals.cluster_managers
    finally:
        incus_storage.release(PCID, ROTATE_CLAIM)
    assert client.delete(f'/api/clusters/{PCID}').status_code == 200


def test_a_token_re_configure_installs_no_manager_while_the_cluster_is_deleted(app_lab, seed):
    """The delete cleans up the manager it read: one installed meanwhile would leave its new
    certificate trusted, and no record of it once the cluster is gone."""
    import pegaprox.globals as ppglobals
    from pegaprox.api import clusters as capi
    from test_ha_api import _admin
    api, mgr, fake = app_lab
    with capi._adding:
        capi._incus_deleting.add(PCID)
    try:
        r = _admin(api, seed).post(f'/api/clusters/{PCID}/reconfigure', json=_token_body(fake))
        assert r.status_code == 409 and r.get_json()['code'] == 'CLUSTER_CHANGED', r.get_json()
        assert ppglobals.cluster_managers[PCID] is mgr
        # the new certificate was taken out again
        assert _clients(fake) == [mgr.client_fingerprint]
    finally:
        with capi._adding:
            capi._incus_deleting.discard(PCID)


def test_a_delete_cleans_up_the_manager_installed_before_it_took_the_claim(app_lab, seed, db, monkeypatch):
    import pegaprox.globals as ppglobals
    api, mgr, fake = app_lab
    second = manager_from_db(db, PCID)
    stop = type(second).stop
    try:
        assert second.connect(), second.connection_error
        claim = incus_storage.claim

        def and_a_re_configure(cid, key):
            got = claim(cid, key)
            ppglobals.cluster_managers[PCID] = second
            return got
        monkeypatch.setattr(incus_storage, 'claim', and_a_re_configure)
        stopped = []
        for m in (mgr, second):
            monkeypatch.setattr(m, 'stop', lambda m=m: stopped.append(m))
        r = admin(api, seed).delete(f'/api/clusters/{PCID}')
        assert r.status_code == 200, r.get_json()
        assert stopped == [second] and PCID not in ppglobals.cluster_managers
    finally:
        monkeypatch.undo()
        stop(second)
        stop(mgr)


def test_an_unrestricted_old_certificate_incus_keeps_is_tried_again_at_the_next_connect(app_lab, seed, db):
    """Also on a manager that settled the list since its start, before the rotation put it there."""
    api, mgr, fake = app_lab
    assert mgr._settled is True
    _client, old_fp = _rotated_with_the_old_one_kept(api, seed, mgr, fake, times=None)
    assert mgr.connect() and db.incus_revocations(PCID) == [old_fp] and old_fp in fake.trusted
    fake.clear_faults()
    assert mgr.connect()
    assert _clients(fake) == [mgr.client_fingerprint] and db.incus_revocations(PCID) == []


def test_a_settlement_that_read_the_list_before_a_rotation_listed_one_keeps_no_result(app_lab, seed, db):
    """A settlement started before a rotation and done after it: its True was about the list
    before, the rotation's certificate is settled at the next try."""
    api, mgr, fake = app_lab
    real = mgr._settle_old_certificates

    def while_a_rotation_lists_one():
        done = real()
        mgr._unsettle()
        return done
    mgr._unsettle()
    mgr._settle_old_certificates = while_a_rotation_lists_one
    try:
        assert mgr._settle() is True and mgr._settled is False
    finally:
        mgr._settle_old_certificates = real
    assert mgr._settle() is True and mgr._settled is True


def test_the_loop_tries_a_refused_removal_again_without_a_reconnect(app_lab, seed, db, monkeypatch):
    import gevent
    from pegaprox.core import incus as incus_mod
    api, mgr, fake = app_lab
    _client, old_fp = _rotated_with_the_old_one_kept(api, seed, mgr, fake, times=None)
    fake.clear_faults()
    monkeypatch.setattr(incus_mod, 'SETTLE_EVERY', 0.0)
    monkeypatch.setattr(incus_mod, 'LOOP_TICK', 0.05)
    connects = []
    monkeypatch.setattr(mgr, 'connect', lambda *a, **k: connects.append(1) or True)
    mgr.start()
    try:
        for _ in range(100):
            if old_fp not in fake.trusted:
                break
            gevent.sleep(0.05)
    finally:
        mgr.stop()
    assert old_fp not in fake.trusted and db.incus_revocations(PCID) == [] and connects == []


def test_a_token_re_configure_settles_the_pending_certificate_its_store_listed(app_lab, seed, db):
    """The new manager connected before its store listed the pending certificate it overtook:
    that one is settled by the new manager, not left to an admin."""
    import pegaprox.globals as ppglobals
    from test_ha_api import _admin
    api, mgr, fake = app_lab
    left_fp = _pending_in_incus(mgr, fake, db)
    r = _admin(api, seed).post(f'/api/clusters/{PCID}/reconfigure', json=_token_body(fake))
    assert r.status_code == 200, r.get_json()
    now = ppglobals.cluster_managers[PCID]
    try:
        assert now.connect()
        assert left_fp not in fake.trusted and db.incus_revocations(PCID) == []
        assert _clients(fake) == [now.client_fingerprint]
    finally:
        now.stop()


def test_a_delete_names_the_server_from_the_read_its_cleanup_went_by(app_lab, seed, db, monkeypatch):
    """A second read of the servers that fails would leave the certificate named without one."""
    api, mgr, fake = app_lab
    other_fp, server = 'c' * 64, 'b' * 64
    db.incus_drop_pending(PCID, revoke=other_fp, server=server)
    real, reads = mgr.old_certificates_elsewhere, []

    def once():
        reads.append(1)
        return real() if len(reads) == 1 else None
    monkeypatch.setattr(mgr, 'old_certificates_elsewhere', once)
    r = admin(api, seed).delete(f'/api/clusters/{PCID}')
    assert r.status_code == 200 and r.get_json()['incus_old_certificates_elsewhere'] == {other_fp[:12]: server[:12]}


def test_a_re_configure_refused_while_the_cluster_is_deleted_names_a_certificate_incus_keeps(app_lab, seed):
    """A restricted certificate cannot remove itself: the refusal names the one it left trusted,
    which no record here holds once the cluster is gone."""
    from pegaprox.api import clusters as capi
    from test_ha_api import _admin
    api, mgr, fake = app_lab
    body = dict(_token_body(fake), trust_token=fake.issue_token('pegaprox-new', restricted=True, projects=['default']))
    with capi._adding:
        capi._incus_deleting.add(PCID)
    try:
        r = _admin(api, seed).post(f'/api/clusters/{PCID}/reconfigure', json=body)
        assert r.status_code == 409 and r.get_json()['code'] == 'CLUSTER_CHANGED', r.get_json()
        (left,) = [fp for fp in _clients(fake) if fp != mgr.client_fingerprint]
        assert r.get_json()['incus_certificate_left'] == left
    finally:
        with capi._adding:
            capi._incus_deleting.discard(PCID)


def test_a_delete_names_the_server_of_an_old_certificate_listed_under_another(app_lab, seed, db):
    """One listed under the server pinned before a re-configure with a token is in that one's
    trust store: the record of which goes with the cluster, so the answer and the audit row name it."""
    api, mgr, fake = app_lab
    other_fp, server = 'c' * 64, 'b' * 64
    db.incus_drop_pending(PCID, revoke=other_fp, server=server)
    assert db.incus_revocations_elsewhere(PCID) == {other_fp: server}
    r = admin(api, seed).delete(f'/api/clusters/{PCID}')
    body = r.get_json()
    assert r.status_code == 200 and body['incus_old_certificates_left'] == [other_fp[:12]], body
    assert body['incus_old_certificates_elsewhere'] == {other_fp[:12]: server[:12]}
    (row,) = audit(db, 'cluster.deleted')
    assert f'{other_fp[:12]}... (server {server[:12]}...)' in row[1]


def test_a_rotation_does_not_store_its_pair_over_a_re_enrolment_with_a_token(app_lab, seed, db, monkeypatch):
    """A re-configure with a token installs another manager while a rotation has its new pair
    trusted and not stored yet: the rotation's store is fenced, the re-enrolment's identity is
    the stored one, and the rotation's certificate, which Incus may still hold, is listed."""
    import pegaprox.globals as ppglobals
    from test_ha_api import ADMIN_PW, _admin
    api, mgr, fake = app_lab
    client = _admin(api, seed)
    old_fp, real, seen = mgr.client_fingerprint, idn._trusted, {}

    def trusted_then_re_enrolled(twin):
        ok = real(twin)
        if ok and twin.client_fingerprint != old_fp and not seen:
            seen['rotated'] = twin.client_fingerprint
            seen['answer'] = client.post(f'/api/clusters/{PCID}/reconfigure', json={
                'current_password': ADMIN_PW, 'host': fake.host, 'api_port': fake.port, 'name': 'lab',
                'trust_token': fake.issue_token('pegaprox-new')})
        return ok
    monkeypatch.setattr(idn, '_trusted', trusted_then_re_enrolled)
    try:
        r = client.post(f'/api/clusters/{PCID}/incus/identity/rotate', json={'confirm': 'lab'})
    finally:
        mgr.stop()
    assert seen['answer'].status_code == 200, seen['answer'].get_json()
    now = ppglobals.cluster_managers[PCID]
    assert now is not mgr
    stored = idn.fingerprint(db.incus_get_identity(PCID)['client_cert_pem'])
    assert stored == now.client_fingerprint != seen['rotated']
    assert r.status_code == 409 and r.get_json()['code'] == 'CLUSTER_CHANGED', r.get_json()
    # the re-enrolment took the old certificate out, so the rotation could not take its own
    # back with it: that one is on the list, and the installed manager removes it there
    assert old_fp not in fake.trusted and now.client_fingerprint in fake.trusted
    assert seen['rotated'] in fake.trusted and db.incus_revocations(PCID) == [seen['rotated']]
    (row,) = audit(db, 'incus.identity.new_listed')
    assert f"{seen['rotated'][:12]}..." in row[1]
    r = client.delete(f"/api/clusters/{PCID}/incus/identity/old-certificates/{seen['rotated']}")
    assert r.status_code == 200 and r.get_json()['state'] == 'removed', r.get_json()
    assert _clients(fake) == [now.client_fingerprint]


def test_a_re_enrolment_after_a_rotation_stored_its_pair_removes_that_pair(app_lab, seed, db, monkeypatch):
    """The other order: the rotation stored its new pair, then a re-configure with a token
    replaced it before the rotation took the old one out. The re-enrolment removes the
    certificate the old manager signed in with last, the rotation's, not only the first one."""
    import pegaprox.globals as ppglobals
    from test_ha_api import ADMIN_PW, _admin
    api, mgr, fake = app_lab
    client = _admin(api, seed)
    old_fp, real, seen = mgr.client_fingerprint, idn.forget, {}

    def re_enrol_first(c, fp=None):
        if fp is None and c.client_fingerprint == old_fp and not seen:
            seen['answer'] = None
            seen['answer'] = client.post(f'/api/clusters/{PCID}/reconfigure', json={
                'current_password': ADMIN_PW, 'host': fake.host, 'api_port': fake.port, 'name': 'lab',
                'trust_token': fake.issue_token('pegaprox-new')})
        return real(c, fp)
    monkeypatch.setattr(idn, 'forget', re_enrol_first)
    try:
        r = client.post(f'/api/clusters/{PCID}/incus/identity/rotate', json={'confirm': 'lab'})
    finally:
        mgr.stop()
    assert seen['answer'].status_code == 200, seen['answer'].get_json()
    assert seen['answer'].get_json()['old_certificate_removed'] is True
    now = ppglobals.cluster_managers[PCID]
    assert idn.fingerprint(db.incus_get_identity(PCID)['client_cert_pem']) == now.client_fingerprint
    assert r.status_code == 200, r.get_json()
    # neither the first certificate nor the rotation's stays trusted
    assert _clients(fake) == [now.client_fingerprint]


def _token_body(fake):
    from test_ha_api import ADMIN_PW
    return {'current_password': ADMIN_PW, 'host': fake.host, 'api_port': fake.port, 'name': 'lab',
            'trust_token': fake.issue_token('pegaprox-new')}


def _rows_unwritable(db, monkeypatch):
    def unwritable(*a, **k):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(db, 'save_cluster', unwritable)


def test_a_failed_token_re_configure_does_not_store_an_identity_a_rotation_retired(app_lab, seed, db,
                                                                                  monkeypatch):
    """A rotation stores its pair after the token path connected and before it takes the lock;
    the settings then are not stored: the rotation's pair stays the stored one, the one the
    running manager signs in with, and is not written over with the pair it retired."""
    import pegaprox.globals as ppglobals
    from pegaprox.api import clusters
    from pegaprox.api.incus_cluster_api import _installed
    from test_ha_api import _admin
    api, mgr, fake = app_lab
    client = _admin(api, seed)
    old_fp, real, seen = mgr.client_fingerprint, clusters._adding, {}

    class RotationFirst:
        """The lock, with a rotation run just before the re-configure takes it."""
        def __enter__(self):
            if not seen:
                seen['rotated'] = None
                seen['rotated'] = mgr.rotate_identity(fence=lambda: _installed(mgr, PCID)).identity.fingerprint
            return real.__enter__()

        def __exit__(self, *exc):
            return real.__exit__(*exc)
    monkeypatch.setattr(clusters, '_adding', RotationFirst())
    _rows_unwritable(db, monkeypatch)
    r = client.post(f'/api/clusters/{PCID}/reconfigure', json=_token_body(fake))
    assert r.status_code == 500, r.get_json()
    rotated = seen['rotated']
    assert rotated and rotated != old_fp
    assert ppglobals.cluster_managers[PCID] is mgr and mgr.client_fingerprint == rotated
    assert idn.fingerprint(db.incus_get_identity(PCID)['client_cert_pem']) == rotated
    # the token's certificate was taken back; the retired one stays gone
    assert _clients(fake) == [rotated]


def test_a_failed_token_re_configure_keeps_the_pending_pair_of_a_rotation(app_lab, seed, db, monkeypatch):
    """The token path is the way back while a rotation's outcome is not known: its rollback
    leaves the row as it was, the pending pair included, and nothing writes the row again."""
    from test_ha_api import _admin
    api, mgr, fake = app_lab
    client = _admin(api, seed)
    left = idn.generate_identity('pegaprox')
    db.incus_stage_identity(PCID, left.cert_pem, left.key_pem)
    _rows_unwritable(db, monkeypatch)
    r = client.post(f'/api/clusters/{PCID}/reconfigure', json=_token_body(fake))
    assert r.status_code == 500, r.get_json()
    row = db.incus_get_identity(PCID)
    assert idn.fingerprint(row['client_cert_pem']) == mgr.client_fingerprint
    assert row['pending_key_pem'] == left.key_pem


def test_an_old_certificate_of_the_server_pinned_before_stays_listed_until_an_admin_clears_it(app_lab, seed, db):
    """A re-configure with a token pins another Incus server: an old certificate the first one
    still trusts is not in the trust store of the new one, whose 404 says nothing of it. It stays
    listed, with the server it belongs to, until an admin clears it."""
    import pegaprox.globals as ppglobals
    from _incus_env import lab_fake
    from test_ha_api import _admin
    api, mgr, fake = app_lab
    client = _admin(api, seed)
    old_fp = mgr.client_fingerprint
    fake.fail(f'/1.0/certificates/{old_fp}', kind='status', status=500, message='Database is locked',
              method='DELETE', exact=True, times=None)
    r = client.post(f'/api/clusters/{PCID}/incus/identity/rotate', json={'confirm': 'lab'})
    assert r.status_code == 200 and r.get_json()['old_removed'] is False, r.get_json()
    assert db.incus_revocations(PCID) == [old_fp]
    with lab_fake() as other:
        assert other.fingerprint != fake.fingerprint
        r = client.post(f'/api/clusters/{PCID}/reconfigure', json=_token_body(other))
        assert r.status_code == 200, r.get_json()
        now = ppglobals.cluster_managers[PCID]
        assert now.server_fingerprint == other.fingerprint
        try:
            # its connect and a settle after a start read the new server, which shows none
            assert now._settle_old_certificates()
            assert db.incus_revocations(PCID) == [old_fp] and old_fp in fake.trusted
            (row,) = [c for c in client.get('/api/clusters').get_json() if c['id'] == PCID]
            assert row['incus_old_certificates'] == [old_fp]
            assert row['incus_old_certificates_elsewhere'] == {old_fp: fake.fingerprint}
            assert audit(db, 'incus.identity.old_gone') == []
            # cleared, not "gone": the new server is not asked
            other.clear_calls()
            r = client.delete(f'/api/clusters/{PCID}/incus/identity/old-certificates/{old_fp}')
            assert r.status_code == 200 and r.get_json()['state'] == 'cleared', r.get_json()
            assert not [c for c in other.calls if old_fp in c.path]
            assert db.incus_revocations(PCID) == [] and old_fp in fake.trusted
            (row,) = audit(db, 'incus.identity.old_cleared')
            assert 'may still be in' in row[1]
        finally:
            now.stop()


def test_a_rotation_fenced_by_a_re_configure_to_another_server_lists_its_certificate_there(app_lab, seed, db,
                                                                                             monkeypatch):
    """A re-configure with a token pins another Incus server while a rotation has its new
    certificate trusted by the first one: the rotation lists it under the server it spoke to,
    so the 404 of the new server does not take it off the list."""
    import pegaprox.globals as ppglobals
    from _incus_env import lab_fake
    from test_ha_api import _admin
    api, mgr, fake = app_lab
    client = _admin(api, seed)
    old_fp, real, seen = mgr.client_fingerprint, idn._trusted, {}
    with lab_fake() as other:
        def trusted_then_re_configured(twin):
            ok = real(twin)
            if ok and twin.client_fingerprint != old_fp and not seen:
                seen['rotated'] = twin.client_fingerprint
                seen['answer'] = client.post(f'/api/clusters/{PCID}/reconfigure', json=_token_body(other))
            return ok
        monkeypatch.setattr(idn, '_trusted', trusted_then_re_configured)
        try:
            r = client.post(f'/api/clusters/{PCID}/incus/identity/rotate', json={'confirm': 'lab'})
        finally:
            mgr.stop()
        monkeypatch.undo()
        assert seen['answer'].status_code == 200, seen['answer'].get_json()
        assert r.status_code == 409 and r.get_json()['code'] == 'CLUSTER_CHANGED', r.get_json()
        now = ppglobals.cluster_managers[PCID]
        try:
            assert now.server_fingerprint == other.fingerprint and seen['rotated'] in fake.trusted
            assert db.incus_revocations_elsewhere(PCID) == {seen['rotated']: fake.fingerprint}
            # a settle after a start reads the new server, which shows none: it stays
            assert now._settle_old_certificates()
            assert db.incus_revocations(PCID) == [seen['rotated']]
            (row,) = [c for c in client.get('/api/clusters').get_json() if c['id'] == PCID]
            assert row['incus_old_certificates_elsewhere'] == {seen['rotated']: fake.fingerprint}
            assert audit(db, 'incus.identity.old_gone') == []
        finally:
            now.stop()


def test_a_late_drop_of_a_pending_pair_leaves_another_one_alone(fake, db):
    """The manager before a re-configure drops only the pending pair it staged itself, lists
    its fingerprint under the server it spoke to, and promotes only that pair."""
    from _incus_env import lab_fake
    store(db, CID, fake, trusted_identity(fake))
    mine, theirs = idn.generate_identity('pegaprox'), idn.generate_identity('pegaprox')
    db.incus_stage_identity(CID, mine.cert_pem, mine.key_pem)
    with lab_fake() as other:
        store(db, CID, other, trusted_identity(other))
        db.incus_stage_identity(CID, theirs.cert_pem, theirs.key_pem)
        db.incus_drop_pending(CID, revoke=mine.fingerprint, pending=mine.fingerprint, server=fake.fingerprint)
        assert idn.fingerprint(db.incus_get_identity(CID)['pending_cert_pem']) == theirs.fingerprint
        assert db.incus_revocations_elsewhere(CID) == {mine.fingerprint: fake.fingerprint}
        assert db.incus_promote_pending(CID, pending=mine.fingerprint) is False
        assert idn.fingerprint(db.incus_get_identity(CID)['pending_cert_pem']) == theirs.fingerprint
        # its own server, or none named: a plain entry, as before
        db.incus_drop_pending(CID, revoke='a' * 64, server=other.fingerprint)
        assert 'a' * 64 not in db.incus_revocations_elsewhere(CID) and 'a' * 64 in db.incus_revocations(CID)
        assert db.incus_promote_pending(CID, pending=theirs.fingerprint) is False   # dropped just now
        db.incus_stage_identity(CID, theirs.cert_pem, theirs.key_pem)
        assert db.incus_promote_pending(CID, pending=theirs.fingerprint) is True
        assert idn.fingerprint(db.incus_get_identity(CID)['client_cert_pem']) == theirs.fingerprint


def test_a_store_of_another_pair_lists_the_pending_pair_it_drops(fake, db):
    """A re-configure with a token stores its own pair over the pending one of a rotation that
    may have added it to Incus: that one is listed under the server pinned before, so a stop
    before the rotation lists it leaves a record. The rotation's own store lists nothing."""
    from _incus_env import lab_fake
    store(db, CID, fake, trusted_identity(fake))
    mine = idn.generate_identity('pegaprox')
    db.incus_stage_identity(CID, mine.cert_pem, mine.key_pem)
    row = db.incus_get_identity(CID)
    db.incus_save_identity(CID, mine.cert_pem, mine.key_pem, row['server_cert_pem'], row['server_fingerprint'])
    assert db.incus_revocations(CID) == [] and 'pending_cert_pem' not in db.incus_get_identity(CID)
    # the same server: a plain entry
    again = idn.generate_identity('pegaprox')
    db.incus_stage_identity(CID, again.cert_pem, again.key_pem)
    store(db, CID, fake, trusted_identity(fake))
    assert 'pending_cert_pem' not in db.incus_get_identity(CID)
    assert db.incus_revocations(CID) == [again.fingerprint] and db.incus_revocations_elsewhere(CID) == {}
    # another server: under the one before
    third = idn.generate_identity('pegaprox')
    db.incus_stage_identity(CID, third.cert_pem, third.key_pem)
    with lab_fake() as other:
        store(db, CID, other, trusted_identity(other))
    assert db.incus_revocations(CID) == [again.fingerprint, third.fingerprint]
    assert db.incus_revocations_elsewhere(CID) == {again.fingerprint: fake.fingerprint,
                                                   third.fingerprint: fake.fingerprint}


def test_a_rotation_a_re_configure_overtook_stays_listed_when_its_own_listing_is_lost(app_lab, seed, db,
                                                                                       monkeypatch):
    """A re-configure with a token pins another server while a rotation has its new certificate
    trusted by the first one, and the rotation's own listing of it never reaches the database
    (a stop of PegaProx right then): the re-configure listed it already, under the first server."""
    import pegaprox.globals as ppglobals
    from _incus_env import lab_fake
    from test_ha_api import _admin
    api, mgr, fake = app_lab
    client = _admin(api, seed)
    old_fp, real, seen = mgr.client_fingerprint, idn._trusted, {}
    with lab_fake() as other:
        def trusted_then_re_configured(twin):
            ok = real(twin)
            if ok and twin.client_fingerprint != old_fp and not seen:
                seen['rotated'] = twin.client_fingerprint
                seen['answer'] = client.post(f'/api/clusters/{PCID}/reconfigure', json=_token_body(other))
                monkeypatch.setattr(db, 'incus_drop_pending', _locked)
            return ok
        monkeypatch.setattr(idn, '_trusted', trusted_then_re_configured)
        try:
            r = client.post(f'/api/clusters/{PCID}/incus/identity/rotate', json={'confirm': 'lab'})
        finally:
            mgr.stop()
        monkeypatch.undo()
        assert seen['answer'].status_code == 200, seen['answer'].get_json()
        assert r.status_code == 409 and r.get_json()['code'] == 'CLUSTER_CHANGED', r.get_json()
        now = ppglobals.cluster_managers[PCID]
        try:
            assert seen['rotated'] in fake.trusted and audit(db, 'incus.identity.new_listed') == []
            assert db.incus_revocations_elsewhere(PCID) == {seen['rotated']: fake.fingerprint}
            assert now._settle_old_certificates() and db.incus_revocations(PCID) == [seen['rotated']]
        finally:
            now.stop()


def test_a_rotation_stages_nothing_once_the_cluster_was_re_configured(fake, db):
    """The stage of the new pair is fenced like its store: a re-configure that installed another
    manager meanwhile does not get it as its pending pair, and Incus is asked nothing."""
    from pegaprox.core.incus_client import IncusError
    store(db, CID, fake, trusted_identity(fake))
    mgr = manager_from_db(db, CID)
    try:
        assert mgr.connect(), mgr.connection_error
        was, fenced = mgr.client_fingerprint, []

        def fence():
            fenced.append(1)
            raise IncusError('The cluster was re-configured while its certificate was rotated', code='CLUSTER_CHANGED')
        fake.clear_calls()
        with pytest.raises(IncusError) as e:
            mgr.rotate_identity(fence=fence)
        assert e.value.code == 'CLUSTER_CHANGED' and fenced == [1]
        assert 'pending_cert_pem' not in db.incus_get_identity(CID)
        assert [c for c in fake.calls if c.method != 'GET'] == [] and _clients(fake) == [was]
        assert db.incus_revocations(CID) == []
    finally:
        mgr.stop()


def test_a_list_entry_follows_the_server_it_was_recorded_under(fake, db):
    """A plain entry is of the server stored with it; a store of another server marks the ones
    before with theirs, and a store of the first one again makes them its own once more."""
    from _incus_env import lab_fake
    ident = trusted_identity(fake)
    store(db, CID, fake, ident)
    cur = db.conn.cursor()
    db._incus_revoke_add(cur, CID, 'a' * 64)
    db.conn.commit()
    assert db.incus_revocations_elsewhere(CID) == {}
    assert db.incus_revocations_elsewhere(CID, 'b' * 64) == {'a' * 64: fake.fingerprint}
    # the same server again (a token re-enrolment there) changes nothing
    store(db, CID, fake, ident)
    assert db.incus_revocations_elsewhere(CID) == {}
    with lab_fake() as other:
        store(db, CID, other, trusted_identity(other))
        db._incus_revoke_add(cur, CID, 'c' * 64)
        db.conn.commit()
        assert db.incus_revocations(CID) == ['a' * 64, 'c' * 64]
        assert db.incus_revocations_elsewhere(CID) == {'a' * 64: fake.fingerprint}
        store(db, CID, fake, ident)
        assert db.incus_revocations_elsewhere(CID) == {'c' * 64: other.fingerprint}
    assert db.incus_settle_revocation(CID, 'c' * 64) and db.incus_revocations(CID) == ['a' * 64]
    assert not db.incus_settle_revocation(CID, 'c' * 64)


def test_a_staged_pair_that_does_not_reach_the_disk_asks_incus_nothing(app_lab, seed, db, monkeypatch):
    """The pending pair may be the only one Incus takes after a restricted swap: its commit is
    synced before Incus is asked, and a sync that fails ends the rotation there."""
    from pegaprox.core import dbcrypto
    api, mgr, fake = app_lab
    client = admin(api, seed)
    old_fp, real, seen = mgr.client_fingerprint, dbcrypto.sync_wal, []

    def no_space(path):
        if not seen and db.incus_get_identity(PCID).get('pending_cert_pem'):
            seen.append(idn.fingerprint(db.incus_get_identity(PCID)['pending_cert_pem']))
            raise OSError(28, 'No space left on device')
        return real(path)
    monkeypatch.setattr(dbcrypto, 'sync_wal', no_space)
    fake.clear_calls()
    r = client.post(f'/api/clusters/{PCID}/incus/identity/rotate', json={'confirm': 'lab'})
    assert r.status_code == 500 and r.get_json()['code'] == 'INCUS_ROTATE_FAILED', r.get_json()
    assert r.get_json()['rotated'] is False and r.get_json()['signs_in'] is True
    assert seen and [c for c in fake.calls if c.method != 'GET'] == []
    assert _clients(fake) == [old_fp] and mgr.client_fingerprint == old_fp
    assert not any(k.startswith('pending_') for k in mgr._identity)
    # the pair left in the row is settled by the next rotation: Incus never had it, so it is
    # not listed
    monkeypatch.setattr(dbcrypto, 'sync_wal', real)
    r = client.post(f'/api/clusters/{PCID}/incus/identity/rotate', json={'confirm': 'lab'})
    assert r.status_code == 200, r.get_json()
    assert db.incus_revocations(PCID) == [] and audit(db, 'incus.identity.new_listed') == []
    assert seen[0] not in fake.trusted and _clients(fake) == [mgr.client_fingerprint]


def _add_stopped_before_the_store(fake, db, monkeypatch):
    """An unrestricted rotation that stopped after Incus took the new pair and before PegaProx
    stored it: (old fingerprint, new fingerprint), both trusted, the new one pending."""
    ident = trusted_identity(fake)
    store(db, CID, fake, ident)
    mgr = manager_from_db(db, CID)
    try:
        assert mgr.connect(), mgr.connection_error
        _stop_at(monkeypatch, db, 'incus_save_identity')
        with pytest.raises(Stop):
            mgr.rotate_identity()
    finally:
        mgr.stop()
    monkeypatch.undo()
    old_fp = idn.fingerprint(ident['client_cert_pem'])
    (new_fp,) = [fp for fp in _clients(fake) if fp != old_fp]
    return old_fp, new_fp


def _locked(*a, **k):
    raise RuntimeError('database is locked')


def test_a_pending_pair_whose_drop_was_not_stored_is_listed_before_the_next_rotation(fake, db, monkeypatch):
    """The next start signs in with the old pair and drops the pending one in memory, but its
    database write fails: the next rotation lists it before its own pair takes the pending place."""
    old_fp, left_fp = _add_stopped_before_the_store(fake, db, monkeypatch)
    again = manager_from_db(db, CID)
    try:
        monkeypatch.setattr(db, 'incus_drop_pending', _locked)
        assert again.connect(), again.connection_error
        monkeypatch.undo()
        assert again.client_fingerprint == old_fp and 'pending_cert_pem' not in again._identity
        assert idn.fingerprint(db.incus_get_identity(CID)['pending_cert_pem']) == left_fp
        result = again.rotate_identity(user='root')
        # the one Incus still holds is on the list, with its audit row
        assert db.incus_revocations(CID) == [left_fp]
        assert sorted(_clients(fake)) == sorted([left_fp, result.identity.fingerprint])
        (row,) = _rows(db, 'incus.identity.new_listed')
        assert row['user'] == 'root' and f'{left_fp[:12]}...' in row['details'] and left_fp not in row['details']
        # and leaves the trust store like an old one
        assert again._settle_old_certificates()
        assert _clients(fake) == [result.identity.fingerprint] and db.incus_revocations(CID) == []
    finally:
        again.stop()


def test_a_pending_pair_that_cannot_be_settled_refuses_the_rotation(fake, db, monkeypatch):
    old_fp, left_fp = _add_stopped_before_the_store(fake, db, monkeypatch)
    again = manager_from_db(db, CID)
    try:
        monkeypatch.setattr(db, 'incus_drop_pending', _locked)
        assert again.connect(), again.connection_error
        fake.clear_calls()
        with pytest.raises(idn.RotationRefused) as e:
            again.rotate_identity()
        assert e.value.code == 'INCUS_ROTATION_NOT_STORED' and e.value.status == 409
        assert [c for c in fake.calls if c.method != 'GET'] == []
        assert idn.fingerprint(db.incus_get_identity(CID)['pending_cert_pem']) == left_fp
        assert sorted(_clients(fake)) == sorted([old_fp, left_fp])
    finally:
        again.stop()


def test_the_pending_pair_of_a_restricted_swap_is_named_while_incus_cannot_be_asked(fake, db):
    """A swap Incus made before PegaProx stored the new pair: the pending one may be the one it
    trusts, and the delete of a cluster that cannot reach Incus names it."""
    store(db, CID, fake, trusted_identity(fake, restricted=True, projects=['tenant-a']))
    mgr = manager_from_db(db, CID)
    try:
        left = idn.generate_identity('pegaprox')
        db.incus_stage_identity(CID, left.cert_pem, left.key_pem)
        assert mgr.forget_old_certificates() == [left.fingerprint]
    finally:
        mgr.stop()


def test_a_pending_certificate_whose_key_does_not_open_is_named_as_well(fake, db):
    """The key is not needed to name it, and it may be trusted all the same."""
    import base64
    store(db, CID, fake, trusted_identity(fake))
    mgr = manager_from_db(db, CID)
    try:
        left = idn.generate_identity('pegaprox')
        db.incus_stage_identity(CID, left.cert_pem, left.key_pem)
        # sealed under a key this database does not have
        db.conn.execute("UPDATE incus_identities SET pending_key_encrypted = ? WHERE cluster_id = ?",
                        ('aes256:' + base64.b64encode(b'\0' * 12 + b'not the key of this database').decode(), CID))
        db.conn.commit()
        assert 'pending_cert_pem' not in db.incus_get_identity(CID)
        assert mgr.forget_old_certificates() == [left.fingerprint]
    finally:
        mgr.stop()


def test_a_changed_restriction_refuses_the_rotation_before_a_pending_pair_is_settled(fake, db, monkeypatch):
    """The refusal writes nothing: the pending pair an earlier rotation left stays as it was,
    and nothing goes on the list."""
    old_fp, left_fp = _add_stopped_before_the_store(fake, db, monkeypatch)
    again = manager_from_db(db, CID)
    try:
        monkeypatch.setattr(db, 'incus_drop_pending', _locked)
        assert again.connect(), again.connection_error
        monkeypatch.undo()
        fake.trusted[old_fp]['restricted'] = True
        fake.clear_calls()
        with pytest.raises(idn.RotationRefused) as e:
            again.rotate_identity(user='root')
        assert e.value.code == 'INCUS_RESTRICTION_CHANGED' and e.value.status == 409
        assert [c for c in fake.calls if c.method != 'GET'] == []
        assert idn.fingerprint(db.incus_get_identity(CID)['pending_cert_pem']) == left_fp
        assert db.incus_revocations(CID) == [] and _rows(db, 'incus.identity.new_listed') == []
    finally:
        again.stop()


def test_a_restricted_pending_pair_beside_a_stored_pair_that_signs_in_is_dropped(fake, db):
    """No swap happened while the stored pair signs in: the pending one is no certificate of
    Incus, so it goes without a place on the list."""
    store(db, CID, fake, trusted_identity(fake, restricted=True, projects=['tenant-a']))
    mgr = manager_from_db(db, CID)
    try:
        assert mgr.connect(), mgr.connection_error
        left = idn.generate_identity('pegaprox')
        db.incus_stage_identity(CID, left.cert_pem, left.key_pem)
        result = mgr.rotate_identity()
        assert _clients(fake) == [result.identity.fingerprint]
        assert db.incus_revocations(CID) == [] and _rows(db, 'incus.identity.new_listed') == []
        assert 'pending_cert_pem' not in db.incus_get_identity(CID)
    finally:
        mgr.stop()


def test_a_version_refusal_does_not_make_connect_try_the_pending_pair(fake, db, monkeypatch):
    """Only a host that says it does not trust the stored pair makes connect() try the pending
    one; an Incus that is too old says nothing of that."""
    store(db, CID, fake, trusted_identity(fake))
    left = idn.generate_identity('pegaprox')
    db.incus_stage_identity(CID, left.cert_pem, left.key_pem)
    fake.version = '5.21'
    mgr = manager_from_db(db, CID)
    real, dialled = mgr._client_for, []

    def spy(ident, host, port):
        dialled.append(idn.fingerprint(ident['client_cert_pem']))
        return real(ident, host, port)
    monkeypatch.setattr(mgr, '_client_for', spy)
    try:
        assert not mgr.connect()
        assert mgr.connection_error_code == 'INCUS_VERSION_TOO_OLD', mgr.connection_error
        assert dialled and left.fingerprint not in dialled
    finally:
        mgr.stop()


def test_the_statements_on_incus_identities_are_fixed_text():
    """No statement on the identities is built from an f-string, the column names included."""
    import ast
    import pathlib
    src = (pathlib.Path(__file__).resolve().parents[1] / 'pegaprox' / 'core' / 'db.py').read_text()
    built = [n.lineno for n in ast.walk(ast.parse(src))
             if isinstance(n, ast.Call) and getattr(n.func, 'attr', '') == 'execute' and n.args
             and isinstance(n.args[0], ast.JoinedStr) and 'incus_identities' in ast.unparse(n.args[0])]
    assert built == [], f'db.py lines {built}'


def test_an_identities_table_of_before_the_rotation_gets_its_three_columns(fake, db):
    ident = trusted_identity(fake)
    store(db, CID, fake, ident)
    cur = db.conn.cursor()
    cur.execute('ALTER TABLE incus_identities RENAME TO _incus_identities_new')
    cur.execute('''CREATE TABLE incus_identities (cluster_id TEXT PRIMARY KEY, cert_name TEXT NOT NULL DEFAULT '',
        client_cert_pem TEXT NOT NULL, client_key_encrypted TEXT NOT NULL, server_cert_pem TEXT NOT NULL,
        server_fingerprint TEXT NOT NULL, restricted INTEGER NOT NULL DEFAULT 0,
        projects_json TEXT NOT NULL DEFAULT '[]', created_at TEXT NOT NULL, updated_at TEXT)''')
    cur.execute('INSERT INTO incus_identities SELECT cluster_id, cert_name, client_cert_pem, client_key_encrypted, '
                'server_cert_pem, server_fingerprint, restricted, projects_json, created_at, updated_at '
                'FROM _incus_identities_new')
    cur.execute('DROP TABLE _incus_identities_new')
    db.conn.commit()
    db._init_db()
    cols = {r[1] for r in db.conn.execute('PRAGMA table_info(incus_identities)').fetchall()}
    assert {'pending_cert_pem', 'pending_key_encrypted', 'revoke_json'} <= cols
    assert db.incus_revocations(CID) == [] and 'pending_cert_pem' not in db.incus_get_identity(CID)
    new = idn.generate_identity('pegaprox')
    db.incus_stage_identity(CID, new.cert_pem, new.key_pem)
    assert db.incus_get_identity(CID)['pending_key_pem'] == new.key_pem
