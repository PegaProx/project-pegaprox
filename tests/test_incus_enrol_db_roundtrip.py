"""The identity of an Incus cluster from the enrolment to a manager that connects with it:
enrol with a token, store it, read the row back the way a start does (PegaProxConfig,
build_manager) and connect. The key is sealed at rest and nowhere else in the clear, a
rotation of the database key and one of the certificate leave a manager that connects, a
standby gets it sealed and rebuilds its manager when it changes.

MK Dec 2026 (#542)
"""
import json

import pytest

from _incus_fake import IncusFake
from _incus_env import manager_from_db, store, trusted_identity
from pegaprox.core import ha
from pegaprox.core import incus_identity as idn
from pegaprox.core.incus import IncusManager
from pegaprox.core.managers import build_manager
from pegaprox.models.tasks import PegaProxConfig
from test_ha_core import env, _be_active, _be_standby, _row, _wire  # noqa: F401 - env is a fixture

CID = 'inc0a1b2'


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_instance('web1')
    yield f
    f.stop()


def _row_of(db, cid=CID):
    return dict(db.conn.execute('SELECT * FROM incus_identities WHERE cluster_id = ?', (cid,)).fetchone())


def test_enrol_store_restart_connect(fake, db):
    res = idn.enrol(fake.host, fake.port, fake.issue_token('pegaprox-lab'), cluster_id=CID)
    ident = {'cert_name': res.cert_name, 'client_cert_pem': res.identity.cert_pem,
             'client_key_pem': res.identity.key_pem, 'server_cert_pem': res.server_cert_pem,
             'server_fingerprint': res.server_fingerprint, 'restricted': bool(res.restricted),
             'projects': res.projects}
    store(db, CID, fake, ident)

    # at rest: the key sealed, and in no column in the clear
    row = _row_of(db)
    assert row['client_key_encrypted'].startswith('aes256:')
    assert not [c for c, v in row.items() if 'PRIVATE KEY' in str(v)]
    assert row['server_fingerprint'] == fake.fingerprint
    got = db.incus_get_identity(CID)
    assert got['client_key_pem'] == res.identity.key_pem and got['cert_name'] == 'pegaprox-lab'
    assert db.get_cluster(CID)['cluster_type'] == 'incus'

    # what a start does with the row
    mgr = manager_from_db(db, CID)
    assert isinstance(mgr, IncusManager) and mgr.config.api_port == fake.port
    assert mgr.server_fingerprint == fake.fingerprint
    assert mgr.client_fingerprint == res.identity.fingerprint
    try:
        assert mgr.connect() is True, mgr.connection_error
        assert mgr.is_connected and mgr.current_host == fake.host
        assert mgr.server['environment']['server_name'] == 'incus1'
        # the calls went out with the stored certificate
        assert {c.fingerprint for c in fake.calls_to('/1.0')} == {res.identity.fingerprint}
        # the cheap alias of the loops sends nothing when connected
        fake.clear_calls()
        assert mgr.connect_to_proxmox() is True and fake.calls == []
    finally:
        mgr.stop()


def test_the_key_survives_a_rotation_of_the_database_key(fake, db):
    ident = trusted_identity(fake)
    store(db, CID, fake, ident)
    sealed = _row_of(db)['client_key_encrypted']

    res = db.rotate_encryption_key()

    assert res.get('success') is True and res['errors'] == [], res
    after = _row_of(db)['client_key_encrypted']
    assert after != sealed and after.startswith('aes256:')
    assert db.incus_get_identity(CID)['client_key_pem'] == ident['client_key_pem']
    mgr = manager_from_db(db, CID)
    try:
        assert mgr.connect() is True, mgr.connection_error
    finally:
        mgr.stop()


@pytest.mark.parametrize('restricted', [False, True])
def test_a_new_certificate_is_stored_before_the_old_one_goes(fake, db, restricted):
    fake.add_project('tenant-a')
    ident = trusted_identity(fake, restricted=restricted, projects=['tenant-a'] if restricted else [])
    store(db, CID, fake, ident)
    old_fp = idn.fingerprint(ident['client_cert_pem'])
    mgr = manager_from_db(db, CID)
    try:
        assert mgr.connect(), mgr.connection_error
        result = mgr.rotate_identity()

        new_fp = result.identity.fingerprint
        assert result.method == ('replace' if restricted else 'add')
        assert old_fp not in fake.trusted and new_fp in fake.trusted
        assert fake.trusted[new_fp]['restricted'] is restricted
        stored = db.incus_get_identity(CID)
        assert idn.fingerprint(stored['client_cert_pem']) == new_fp
        assert stored['restricted'] is restricted and stored['cert_name'] == 'pegaprox'
        # the manager goes on with the new one, and so does the next start
        assert mgr.is_connected and mgr.client_fingerprint == new_fp
        fake.clear_calls()
        again = manager_from_db(db, CID)
        try:
            assert again.connect(), again.connection_error
            assert {c.fingerprint for c in fake.calls} == {new_fp}
        finally:
            again.stop()
    finally:
        mgr.stop()


def test_without_an_identity_the_manager_stays_offline_and_says_why(fake, db):
    db.save_cluster(CID, {'name': 'lab', 'host': fake.host, 'api_port': fake.port, 'user': 'pegaprox',
                          'pass': '', 'cluster_type': 'incus'})
    mgr = manager_from_db(db, CID)
    assert mgr.connect() is False
    assert mgr.connection_error_code == 'INCUS_NO_IDENTITY' and fake.calls == []

    # a key that does not open: the same, and nothing raises
    ident = trusted_identity(fake)
    store(db, CID, fake, ident)
    db.conn.execute("UPDATE incus_identities SET client_key_encrypted = 'aes256:AAAA' WHERE cluster_id = ?", (CID,))
    db.conn.commit()
    mgr = manager_from_db(db, CID)
    assert mgr.connect() is False and mgr.connection_error_code == 'INCUS_NO_IDENTITY'
    assert 'AAAA' not in mgr.connection_error and fake.calls == []


def test_a_certificate_that_is_not_trusted_any_more_is_said_so(fake, db):
    ident = trusted_identity(fake)
    store(db, CID, fake, ident)
    fake.untrust(idn.fingerprint(ident['client_cert_pem']))
    mgr = manager_from_db(db, CID)
    assert mgr.connect() is False and mgr.connection_error_code == 'INCUS_UNTRUSTED'


def test_a_changed_server_certificate_is_never_taken(fake, db):
    store(db, CID, fake, trusted_identity(fake))
    fake.replace_server_cert()
    mgr = manager_from_db(db, CID)
    assert mgr.connect() is False and mgr.connection_error_code == 'INCUS_CERT_CHANGED'
    assert db.incus_get_identity(CID)['server_fingerprint'] != fake.fingerprint


def test_the_save_checks_the_pin_against_its_certificate(fake, db):
    ident = trusted_identity(fake)
    with pytest.raises(ValueError):
        db.incus_save_identity(CID, ident['client_cert_pem'], ident['client_key_pem'], fake.cert_pem, 'ab' * 32)
    with pytest.raises(ValueError):
        db.incus_save_identity(CID, ident['client_cert_pem'], '', fake.cert_pem, fake.fingerprint)
    assert db.incus_get_identity(CID) is None


def test_the_identity_goes_to_a_standby_sealed_and_a_re_enrol_rebuilds_its_manager(env, db, seed, fake):
    _be_active()
    ident = trusted_identity(fake)
    store(db, CID, fake, ident)
    before = ha._identity_items()[f'cluster:{CID}']

    snap = _wire(ha.build_snapshot())
    sent = _row(snap, 'incus_identities', 'cluster_id', CID)
    assert sent['client_key_encrypted'].startswith('aes256:')
    assert ident['client_key_pem'] not in json.dumps(snap)

    # a save of the same identity seals it under a new nonce: nothing to rebuild
    store(db, CID, fake, ident)
    assert ha._identity_items()[f'cluster:{CID}'] == before
    # a new certificate is a new identity of that cluster
    store(db, CID, fake, trusted_identity(fake))
    assert ha._identity_items()[f'cluster:{CID}'] != before
    # an identity without its cluster row names nothing to build
    db.incus_save_identity('orphan1', ident['client_cert_pem'], ident['client_key_pem'], fake.cert_pem,
                           fake.fingerprint)
    assert 'cluster:orphan1' not in ha._identity_items()

    db.conn.execute('DELETE FROM incus_identities')
    db.conn.commit()
    _be_standby()
    ha.apply_snapshot(snap)
    assert db.incus_get_identity(CID)['client_key_pem'] == ident['client_key_pem']


def test_a_built_identity_is_used_before_it_is_stored(fake, db):
    """The add route connects with the identity it just enrolled, and stores it only once
    the cluster is taken."""
    ident = trusted_identity(fake)
    cfg = PegaProxConfig({'name': 'lab', 'host': fake.host, 'api_port': fake.port, 'user': 'pegaprox',
                          'cluster_type': 'incus'})
    mgr = build_manager(CID, cfg, 'incus', identity=ident)
    try:
        assert mgr.connect(), mgr.connection_error
        assert db.incus_get_identity(CID) is None
    finally:
        mgr.stop()
