"""The rotation of the client certificate PegaProx signs in to an Incus cluster with
(POST /api/clusters/<id>/incus/identity/rotate, api/incus_cluster_api.py, phase 4b):

  * an admin's who is not limited to a tenant or to clusters, with the cluster's name typed
    as the confirm; anyone else is refused before anything of Incus is read
  * the old certificate leaves the trust store only after the new one was read back as
    signing in, and the new one is what the manager connects with and what is stored
  * an answer of Incus that was lost is read back, never sent again: a removal of the old
    certificate whose answer was lost and that reads as gone is a removal; one that cannot
    be read back is not known, the answer says the old one may still be trusted, and the
    claim on the cluster stays until a read shows what became of it
  * a rotation that fails says whether PegaProx still signs in with the old certificate; it
    writes no audit row while it does, one of an outcome not known while that cannot be told;
    a confirmed one writes one with the request user, the first 12 characters of each
    fingerprint and nothing of a key or a PEM

Against the protocol fake (tests/_incus_fake.py). MK Dec 2026 (#542)
"""
import pytest

from _incus_parity_env import CID, admin, app_lab, audit, lab, listed, writes  # noqa: F401
from pegaprox.core import incus_routes, incus_storage
from pegaprox.core.incus_client import cert_fingerprint

URL = f'/api/clusters/{CID}/incus/identity/rotate'


@pytest.fixture(autouse=True)
def _claims_go():
    """A claim a test leaves held (an outcome not known) is not the next test's."""
    yield
    with incus_storage._claims_lock:
        for key in [k for k in incus_storage._claims if k[0] == CID]:
            del incus_storage._claims[key]


def _stored(db):
    return db.incus_get_identity(CID)


def _rotate(client, confirm='lab'):
    return client.post(URL, json={'confirm': confirm})


def test_an_admin_rotates_and_the_old_certificate_goes_only_after_the_new_one_signs_in(app_lab, seed, db):
    api, mgr, fake = app_lab
    old_fp = mgr.client_fingerprint
    fake.clear_calls()
    r = _rotate(admin(api, seed))
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    new_fp = body['fingerprint']
    assert body['old_fingerprint'] == old_fp and new_fp != old_fp and len(new_fp) == 64
    assert body['method'] == 'add' and body['old_removed'] is True and body['connected'] is True
    assert body['warnings'] == [] and 'read_back' not in body and body['not_after']
    # the trust store: the new one in, the old one out
    assert new_fp in fake.trusted and old_fp not in fake.trusted
    # stored, and the manager signs in with it
    assert cert_fingerprint(_stored(db)['client_cert_pem']) == new_fp
    assert mgr.client_fingerprint == new_fp and mgr.is_connected
    # order: the old one was removed after the new one was read back as signing in
    calls = list(fake.calls)
    gone = next(i for i, c in enumerate(calls) if c.method == 'DELETE' and c.path == f'/1.0/certificates/{old_fp}')
    signed_in = [i for i, c in enumerate(calls) if c.method == 'GET' and c.path == '/1.0' and c.fingerprint == new_fp]
    assert signed_in and signed_in[0] < gone, [(c.method, c.path, (c.fingerprint or '')[:8]) for c in calls]
    assert [c.method for c in writes(fake)] == ['POST', 'DELETE']
    rows = audit(db, 'incus.identity.rotated')
    assert len(rows) == 1 and rows[0][0] == 'root'
    assert f'{old_fp[:12]}... -> {new_fp[:12]}...' in rows[0][1] and 'old certificate removed' in rows[0][1]
    assert old_fp not in rows[0][1] and new_fp not in rows[0][1] and 'BEGIN' not in rows[0][1]
    # the claim went with the answer: a second rotation goes through
    assert _rotate(admin(api, seed)).status_code == 200


def test_the_confirm_must_be_the_cluster_name_and_nothing_goes_out_without_it(app_lab, seed):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    fake.clear_calls()
    for body in ({'confirm': 'Lab'}, {'confirm': ''}, {}, {'confirm': ['lab']}):
        r = client.post(URL, json=body)
        assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_CONFIRM_MISMATCH', (body, r.get_json())
    assert client.post(URL, data='not json', content_type='application/json').get_json()['code'] == 'INVALID_BODY'
    assert fake.calls == []


def test_who_may_rotate_is_asked_before_anything_of_incus(app_lab, seed):
    api, mgr, fake = app_lab
    fake.clear_calls()
    assert api.anon().post(URL, json={'confirm': 'lab'}).status_code == 401
    user = api.as_user(seed.user('ursula', role='user'))
    assert _rotate(user).status_code == 403
    # a tenant admin (role user, admin by its tenant) is no admin here
    seed.tenant('t_ta', [CID])
    tadmin = api.as_user(seed.user('tadmin', role='user', tenant_id='t_ta',
                                   tenant_permissions={'t_ta': {'role': 'admin'}}))
    assert _rotate(tadmin).status_code == 403
    assert fake.calls == []


def test_an_account_limited_to_a_tenant_or_to_clusters_is_refused(app_lab, seed, monkeypatch):
    """The bar of refuse_confined (helpers.caller_unconfined): the role check lets no such
    admin through today, the route asks it all the same."""
    from pegaprox.api import helpers
    api, mgr, fake = app_lab
    monkeypatch.setattr(helpers, 'caller_unconfined', lambda: False)
    fake.clear_calls()
    r = _rotate(admin(api, seed))
    assert r.status_code == 403 and 'not limited to a tenant' in r.get_json()['error'], r.get_json()
    assert fake.calls == []


def test_the_route_is_listed_in_the_gate_and_refused_once_it_drops_it(api, seed, db, lab, monkeypatch):
    # phase 4b: the gate lists it (core/incus_routes.py); taken out, it answers NOT_ON_INCUS before it runs
    from _incus_parity_env import connect
    m = connect(db, lab)
    api.set_manager(CID, m)
    try:
        with monkeypatch.context() as mp:
            mp.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS - {'incus_cluster.rotate_identity'})
            r = _rotate(admin(api, seed))
            assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS'
        assert 'incus_cluster.rotate_identity' in incus_routes.INCUS_ENDPOINTS
        assert _rotate(admin(api, seed)).status_code == 200
    finally:
        m.stop()


def test_a_proxmox_cluster_is_no_incus_cluster(api, seed):
    pve = api.make_fake_manager(cluster_id='cluster_1')
    api.set_manager('cluster_1', pve)
    r = admin(api, seed).post('/api/clusters/cluster_1/incus/identity/rotate', json={'confirm': 'cluster_1'})
    assert r.status_code == 400 and r.get_json()['code'] == 'ONLY_ON_INCUS'
    assert not pve.rotate_identity.called


def test_a_cluster_that_is_not_connected_is_a_503(app_lab, seed):
    api, mgr, fake = app_lab
    mgr.is_connected = False
    fake.clear_calls()
    assert _rotate(admin(api, seed)).status_code == 503
    assert fake.calls == []


def test_a_lost_answer_of_the_removal_is_read_back(app_lab, seed, db):
    """Incus removed the old certificate and the answer never came: forget() cannot tell,
    the read of the old fingerprint answers 404, so it is gone."""
    api, mgr, fake = app_lab
    old_fp = mgr.client_fingerprint
    fake.fail(f'/1.0/certificates/{old_fp}', kind='lost', method='DELETE', exact=True)
    r = _rotate(admin(api, seed))
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert old_fp not in fake.trusted
    assert body['old_removed'] is True and body.get('read_back') is True and body['warnings'] == []
    # sent once, never again
    assert len(fake.calls_to(f'/1.0/certificates/{old_fp}', 'DELETE')) == 1
    assert 'old certificate removed' in audit(db, 'incus.identity.rotated')[0][1]


def test_a_lost_removal_that_cannot_be_read_back_is_not_known_and_keeps_the_claim(app_lab, seed, db):
    api, mgr, fake = app_lab
    old_fp = mgr.client_fingerprint
    fake.fail(f'/1.0/certificates/{old_fp}', kind='lost', method='DELETE', exact=True)
    # from the removal on, a read of the old certificate gets no answer either
    own = fake._certificates

    def certificates(call, rest):
        out = own(call, rest)
        if call.method == 'DELETE' and rest and rest[0] == old_fp:
            fake.fail(f'/1.0/certificates/{old_fp}', kind='reset', method='GET', exact=True, times=None)
        return out
    fake._certificates = certificates
    client = admin(api, seed)
    r = _rotate(client)
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body['old_removed'] is False and 'read_back' not in body
    assert any(old_fp in w and 'may still be trusted' in w for w in body['warnings']), body['warnings']
    assert 'may still be trusted' in body['message']
    assert 'removal not confirmed' in audit(db, 'incus.identity.rotated')[0][1]
    # what became of it is not known: the next rotation waits for it
    posts = len(fake.calls_to('/1.0/certificates', 'POST'))
    r = _rotate(client)
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_ROTATE_BUSY', r.get_json()
    assert len(fake.calls_to('/1.0/certificates', 'POST')) == posts
    # once a read tells (404: it went), the claim is free again
    fake.clear_faults()
    r = _rotate(client)
    assert r.status_code == 200, r.get_json()


def test_a_removal_incus_refuses_says_the_old_certificate_is_still_trusted(app_lab, seed, db):
    api, mgr, fake = app_lab
    old_fp = mgr.client_fingerprint
    fake.fail(f'/1.0/certificates/{old_fp}', kind='status', status=500, message='Database is locked',
              method='DELETE', exact=True)
    r = _rotate(admin(api, seed))
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert old_fp in fake.trusted
    assert body['old_removed'] is False
    assert any(f'still trusts the old certificate {old_fp}' in w for w in body['warnings']), body['warnings']
    assert 'still trusted' in audit(db, 'incus.identity.rotated')[0][1]
    # a read showed it: the claim is free
    assert _rotate(admin(api, seed)).status_code == 200


def test_a_new_certificate_incus_does_not_take_leaves_the_old_one(app_lab, seed, db):
    """The new certificate does not sign in (the check after the add): it is taken out
    again, the old one is untouched and still signs in, nothing is stored, no audit row."""
    api, mgr, fake = app_lab
    old_fp, before = mgr.client_fingerprint, _stored(db)
    fake.fail('/1.0', kind='status', status=500, message='Internal server error', method='GET', exact=True)
    r = _rotate(admin(api, seed))
    assert r.status_code == 502, r.get_json()
    body = r.get_json()
    assert body['code'] == 'INCUS_UNTRUSTED' and body['rotated'] is False and body['signs_in'] is True
    assert 'still signs in with the old certificate' in body['error']
    assert [fp for fp, e in fake.trusted.items() if e['type'] == 'client'] == [old_fp]
    assert _stored(db)['client_cert_pem'] == before['client_cert_pem'] and mgr.client_fingerprint == old_fp
    assert audit(db, 'incus.identity.rotated') == [] and audit(db, 'incus.identity.rotate_unknown') == []
    # known: the claim is free
    assert _rotate(admin(api, seed)).status_code == 200


def test_a_lost_answer_of_the_add_is_taken_back_by_its_fingerprint_not_sent_again(app_lab, seed, db):
    api, mgr, fake = app_lab
    old_fp, before = mgr.client_fingerprint, _stored(db)
    fake.fail('/1.0/certificates', kind='lost', method='POST', exact=True)
    r = _rotate(admin(api, seed))
    assert r.status_code == 503, r.get_json()
    assert r.get_json()['signs_in'] is True
    # one POST, and the certificate it added (made by PegaProx, its own fingerprint) went again
    (post,) = fake.calls_to('/1.0/certificates', 'POST')
    new_fp = cert_fingerprint(post.json['certificate'])
    assert new_fp not in fake.trusted and old_fp in fake.trusted
    assert len(fake.calls_to(f'/1.0/certificates/{new_fp}', 'DELETE')) == 1
    assert _stored(db)['client_cert_pem'] == before['client_cert_pem']
    assert audit(db, 'incus.identity.rotated') == []


def test_a_rotation_under_way_refuses_a_second_one(app_lab, seed):
    api, mgr, fake = app_lab
    assert incus_storage.claim(CID, 'identity_rotate')
    fake.clear_calls()
    r = _rotate(admin(api, seed))
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_ROTATE_BUSY'
    assert writes(fake) == []
    incus_storage.release(CID, 'identity_rotate')
    assert _rotate(admin(api, seed)).status_code == 200


def test_a_restricted_certificate_replaces_itself(api, seed, db, lab, listed):
    from _incus_parity_env import connect
    m = connect(db, lab, restricted=True, projects=('tenant-a',))
    api.set_manager(CID, m)
    try:
        old_fp = m.client_fingerprint
        r = _rotate(admin(api, seed))
        assert r.status_code == 200, r.get_json()
        body = r.get_json()
        assert body['method'] == 'replace' and body['old_removed'] is True
        assert old_fp not in lab.trusted and body['fingerprint'] in lab.trusted
        assert lab.trusted[body['fingerprint']]['restricted'] is True
    finally:
        m.stop()


def test_a_failure_after_which_the_old_certificate_may_not_sign_in_says_so_and_keeps_the_claim(app_lab, seed, db):
    """Incus no longer takes the old certificate when the rotation fails (a restricted swap
    that may have gone through): the answer does not claim it still works, and while that
    cannot be read the claim stays."""
    api, mgr, fake = app_lab
    client = admin(api, seed)
    fake.untrust(mgr.client_fingerprint)
    r = _rotate(client)
    assert r.status_code == 502, r.get_json()
    body = r.get_json()
    assert body['signs_in'] is False and 'could not confirm that it still signs in' in body['error']
    assert 'PegaProx still signs in' not in body['error']
    # Incus says no: known, the next one may try (and fails the same way)
    assert _rotate(client).status_code == 502
    # no answer to the check: not known, the claim stays
    fake.fail('/1.0', kind='reset', method='GET', exact=True, times=None)
    r = _rotate(client)
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_ROTATE_BUSY', r.get_json()
    fake.clear_faults()
    assert _rotate(client).status_code == 502
    assert audit(db, 'incus.identity.rotated') == []
    # an outcome that is not known has its row each time, with the start of the fingerprint only
    rows = audit(db, 'incus.identity.rotate_unknown')
    assert len(rows) == 3 and all(u == 'root' and 'is not known' in d for u, d in rows), rows
    old_fp = mgr.client_fingerprint
    assert f'{old_fp[:12]}...' in rows[0][1] and old_fp not in rows[0][1] and 'BEGIN' not in rows[0][1]


def test_a_failure_of_pegaprox_itself_takes_the_new_certificate_back_and_frees_the_claim(app_lab, seed, db, monkeypatch):
    """The new identity could not be stored: Incus is told to drop it again, the old one still
    signs in, the answer says so in JSON, no audit row (nothing changed), the claim goes."""
    api, mgr, fake = app_lab
    old_fp, before = mgr.client_fingerprint, _stored(db)

    def broken(*a, **k):
        raise RuntimeError('disk full')
    monkeypatch.setattr(db, 'incus_save_identity', broken)
    r = _rotate(admin(api, seed))
    assert r.status_code == 500, r.get_json()
    body = r.get_json()
    assert body['code'] == 'INCUS_ROTATE_FAILED' and body['rotated'] is False and body['signs_in'] is True
    assert 'disk full' not in body['error'] and 'still signs in with the old certificate' in body['error']
    assert [fp for fp, e in fake.trusted.items() if e['type'] == 'client'] == [old_fp]
    assert _stored(db)['client_cert_pem'] == before['client_cert_pem'] and mgr.client_fingerprint == old_fp
    assert audit(db, 'incus.identity.rotated') == [] and audit(db, 'incus.identity.rotate_unknown') == []
    monkeypatch.undo()
    assert _rotate(admin(api, seed)).status_code == 200
