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
