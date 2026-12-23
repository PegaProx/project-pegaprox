"""Enrolment of a PegaProx identity with a trust token, and its rotation, against the
protocol fake: the server certificate must be the one the token names, the token goes
out only to that server, a used or expired token and a server below the floor are refused
(and leave nothing in the trust store), the old certificate goes only after the new one
works and was stored.
"""
import base64
import datetime
import json
import ssl

import pytest

from _incus_fake import IncusFake
from pegaprox.core import incus_identity as idn
from pegaprox.core.incus_client import IncusClient, IncusError, api_path
from pegaprox.core.incus_identity import IncusEnrolError, enrol


@pytest.fixture
def fake():
    f = IncusFake().start()
    yield f
    f.stop()


def _no_token_in(fake, token, *texts):
    secret = json.loads(base64.b64decode(token))['secret']
    for t in texts:
        assert token not in str(t) and secret not in str(t)


def test_enrol_with_a_token_pins_the_server_and_is_trusted(fake):
    fake.add_instance('web1')
    token = fake.issue_token('pegaprox-lab')
    res = enrol(fake.host, fake.port, token, cluster_id='c1')
    assert res.server_fingerprint == fake.fingerprint and res.server_cert_pem.strip() == fake.cert_pem.strip()
    assert res.server['auth'] == 'trusted' and res.version == (7, 0, 1)
    assert res.cert_name == 'pegaprox-lab' and res.restricted is False and res.projects == []
    assert res.token_addresses == [('127.0.0.1', fake.port)]
    assert res.identity.fingerprint in fake.trusted
    assert fake.trusted[res.identity.fingerprint]['name'] == 'pegaprox-lab'
    # the token went out once, as trust_token, from a connection with our certificate
    posts = fake.calls_to('/1.0/certificates', 'POST')
    assert len(posts) == 1 and posts[0].json == {'type': 'client', 'trust_token': token}
    assert posts[0].fingerprint == res.identity.fingerprint
    # and the stored identity works on its own
    with IncusClient(fake.host, fake.port, res.identity.cert_pem, res.identity.key_pem,
                     res.server_cert_pem) as c:
        assert c.get(api_path('instances')) == ['/1.0/instances/web1']


def test_a_restricted_token_comes_back_restricted(fake):
    fake.add_project('tenant-a')
    token = fake.issue_token('pegaprox', restricted=True, projects=['tenant-a'])
    res = enrol(fake.host, fake.port, token)
    assert res.restricted is True and res.projects == ['tenant-a']


def test_stable_6_0_ignores_a_certificate_in_the_body_and_enrol_still_works(fake):
    fake.ignore_body_certificate = True
    fake.version = '6.0.4'
    res = enrol(fake.host, fake.port, fake.issue_token())
    assert res.version == (6, 0, 4) and res.identity.fingerprint in fake.trusted


def test_a_server_that_is_not_the_one_of_the_token_gets_no_token(fake):
    with IncusFake() as other:
        token = other.issue_token()
        # the token names `other`, the admin typed the address of `fake`
        with pytest.raises(IncusEnrolError) as e:
            enrol(fake.host, fake.port, token)
        assert e.value.code == 'INCUS_FINGERPRINT_MISMATCH' and e.value.status == 400
        assert fake.calls == [] and other.calls == []
        assert fake.trusted == {} and other.trusted == {}
        _no_token_in(fake, token, e.value, repr(e.value))


def test_an_expired_token_is_refused_before_anything_is_dialled(fake):
    token = fake.issue_token(expired=True)
    with pytest.raises(IncusEnrolError) as e:
        enrol(fake.host, fake.port, token)
    assert e.value.code == 'INCUS_TOKEN_REFUSED'
    assert fake.calls == [] and fake.trusted == {}


def test_a_token_incus_says_has_expired_is_refused(fake):
    # our clock says it still holds, the server's does not
    expires = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=5)
    token = fake.issue_token(expires_at=expires)
    with pytest.raises(IncusEnrolError) as e:
        enrol(fake.host, fake.port, token, now=expires - datetime.timedelta(minutes=1))
    assert e.value.code == 'INCUS_TOKEN_REFUSED'
    assert fake.trusted == {}
    _no_token_in(fake, token, e.value)


def test_a_used_token_is_refused_the_second_time(fake):
    token = fake.issue_token()
    enrol(fake.host, fake.port, token)
    with pytest.raises(IncusEnrolError) as e:
        enrol(fake.host, fake.port, token)
    assert e.value.code == 'INCUS_TOKEN_REFUSED'
    assert len(fake.trusted) == 1
    _no_token_in(fake, token, e.value, repr(e.value))


def test_a_server_below_the_floor_is_refused_and_keeps_nothing_of_ours(fake):
    fake.version = '5.21.0'
    with pytest.raises(IncusEnrolError) as e:
        enrol(fake.host, fake.port, fake.issue_token())
    assert e.value.code == 'INCUS_VERSION_TOO_OLD'
    assert fake.trusted == {}
    assert fake.calls_to(None, 'DELETE')


def test_a_server_that_does_not_trust_us_afterwards(fake):
    real = fake._cert_store

    def lost(pem, name, restricted, projects):
        out = real(pem, name, restricted, projects)
        fake.trusted.clear()
        return out
    fake._cert_store = lost
    with pytest.raises(IncusEnrolError) as e:
        enrol(fake.host, fake.port, fake.issue_token())
    assert e.value.code == 'INCUS_UNTRUSTED'


def test_a_link_local_host_is_never_dialled():
    token = base64.b64encode(json.dumps({
        'client_name': 'p', 'fingerprint': 'a' * 64, 'addresses': ['169.254.169.254:8443'],
        'secret': 's' * 64, 'expires_at': '0001-01-01T00:00:00Z'}).encode()).decode()
    with pytest.raises(IncusEnrolError) as e:
        enrol('169.254.169.254', 8443, token)
    assert e.value.code == 'INCUS_BAD_HOST'


def test_the_token_addresses_are_checked_against_the_pin(fake):
    with IncusFake() as other:
        rows = idn.check_addresses([('127.0.0.1', fake.port), ['127.0.0.1', other.port],
                                    ('169.254.1.1', 8443), ('127.0.0.1', 1)], fake.fingerprint, timeout=2)
    got = {(r['port'], r['ok']) for r in rows}
    assert (fake.port, True) in got and (other.port, False) in got and (1, False) in got
    assert [r for r in rows if r['host'] == '169.254.1.1'][0]['reason']


# --- rotation -------------------------------------------------------------------------

def _enrolled(fake, **kw):
    res = enrol(fake.host, fake.port, fake.issue_token(**kw))
    return res, IncusClient(fake.host, fake.port, res.identity.cert_pem, res.identity.key_pem,
                            res.server_cert_pem, cluster_id='c1')


def test_rotation_adds_the_new_certificate_stores_it_and_only_then_removes_the_old(fake):
    res, old = _enrolled(fake)
    order = []

    def persist(new):
        order.append('persist')
        assert new.fingerprint in fake.trusted and res.identity.fingerprint in fake.trusted
    try:
        out = idn.rotate(old, persist=persist)
    finally:
        old.close()
    assert out.method == 'add' and out.old_removed and order == ['persist']
    assert out.old_fingerprint == res.identity.fingerprint
    assert list(fake.trusted) == [out.identity.fingerprint]
    assert fake.trusted[out.identity.fingerprint]['name'] == 'pegaprox'
    with IncusClient(fake.host, fake.port, out.identity.cert_pem, out.identity.key_pem, fake.cert_pem) as c:
        assert c.server()['auth'] == 'trusted'


def test_a_rotation_that_cannot_be_stored_leaves_the_old_identity_alone(fake):
    res, old = _enrolled(fake)

    def persist(new):
        raise RuntimeError('database is locked')
    try:
        with pytest.raises(RuntimeError):
            idn.rotate(old, persist=persist)
        assert list(fake.trusted) == [res.identity.fingerprint]
        assert old.server()['auth'] == 'trusted'
    finally:
        old.close()


def test_a_restricted_identity_replaces_its_own_certificate(fake):
    fake.add_project('tenant-a')
    res, old = _enrolled(fake, restricted=True, projects=['tenant-a'])
    try:
        out = idn.rotate(old)
    finally:
        old.close()
    assert out.method == 'replace' and out.old_removed
    assert list(fake.trusted) == [out.identity.fingerprint]
    entry = fake.trusted[out.identity.fingerprint]
    assert entry['restricted'] is True and entry['projects'] == ['tenant-a']


def test_a_restricted_rotation_that_cannot_be_stored_puts_the_old_certificate_back(fake):
    fake.add_project('tenant-a')
    res, old = _enrolled(fake, restricted=True, projects=['tenant-a'])
    try:
        with pytest.raises(RuntimeError):
            idn.rotate(old, persist=lambda new: (_ for _ in ()).throw(RuntimeError('disk full')))
        assert list(fake.trusted) == [res.identity.fingerprint]
        assert old.server()['auth'] == 'trusted'
    finally:
        old.close()


# MK Dec 2026 - what fails before the swap changes nothing, a swap whose answer was lost is
# undone like one that failed later

@pytest.mark.parametrize('restricted', [False, True])
def test_a_new_client_that_cannot_be_built_leaves_the_trust_store_alone(fake, monkeypatch, restricted):
    if restricted:
        fake.add_project('tenant-a')
    res, old = _enrolled(fake, **({'restricted': True, 'projects': ['tenant-a']} if restricted else {}))

    def broken(client, identity):
        raise ssl.SSLError('the new pair does not load')
    monkeypatch.setattr(idn, '_twin', broken)
    try:
        fake.clear_calls()
        with pytest.raises(ssl.SSLError):
            idn.rotate(old)
        assert list(fake.trusted) == [res.identity.fingerprint]
        assert not fake.calls_to('/1.0/certificates', 'POST') and not fake.calls_to(None, 'PATCH')
        assert old.server()['auth'] == 'trusted'
    finally:
        old.close()


def _lose_the_answer(monkeypatch, method):
    """The first call of `method` goes through in Incus, its answer is lost."""
    real = getattr(IncusClient, method)
    lost = []

    def call(self, path, body=None, **kw):
        out = real(self, path, body, **kw)
        if not lost and path.startswith('/1.0/certificates'):
            lost.append(path)
            raise IncusError(f'The connection to Incus broke while reading {method.upper()} {path}',
                             code='INCUS_UNREACHABLE')
        return out
    monkeypatch.setattr(IncusClient, method, call)
    return lost


def test_a_restricted_swap_whose_answer_was_lost_puts_the_old_certificate_back(fake, monkeypatch):
    fake.add_project('tenant-a')
    res, old = _enrolled(fake, restricted=True, projects=['tenant-a'])
    lost = _lose_the_answer(monkeypatch, 'patch')
    try:
        with pytest.raises(IncusError):
            idn.rotate(old, persist=lambda new: pytest.fail('persisted an identity of a failed swap'))
        assert lost
        assert list(fake.trusted) == [res.identity.fingerprint]
        assert old.server()['auth'] == 'trusted'
    finally:
        old.close()


def test_an_added_certificate_whose_answer_was_lost_is_taken_back(fake, monkeypatch):
    res, old = _enrolled(fake)
    lost = _lose_the_answer(monkeypatch, 'post')
    try:
        with pytest.raises(IncusError):
            idn.rotate(old, persist=lambda new: pytest.fail('persisted an identity of a failed add'))
        assert lost
        assert list(fake.trusted) == [res.identity.fingerprint]
        assert old.server()['auth'] == 'trusted'
    finally:
        old.close()


def test_reenrol_with_a_new_token_removes_the_old_certificate(fake):
    res, old = _enrolled(fake)
    stored = []
    try:
        new = idn.reenrol(old, fake.host, fake.port, fake.issue_token('pegaprox'), persist=stored.append)
    finally:
        old.close()
    assert stored == [new] and new.old_removed is True
    assert list(fake.trusted) == [new.identity.fingerprint]


def test_reenrol_that_cannot_be_stored_takes_the_new_certificate_back(fake):
    res, old = _enrolled(fake)
    try:
        with pytest.raises(RuntimeError):
            idn.reenrol(old, fake.host, fake.port, fake.issue_token(),
                        persist=lambda r: (_ for _ in ()).throw(RuntimeError('no')))
    finally:
        old.close()
    assert list(fake.trusted) == [res.identity.fingerprint]


def test_forget_removes_our_own_certificate(fake):
    res, c = _enrolled(fake)
    with c:
        assert idn.forget(c) is True
        assert fake.trusted == {}
        assert idn.forget(c) is False
        with pytest.raises(IncusError):
            c.get(api_path('instances'))
