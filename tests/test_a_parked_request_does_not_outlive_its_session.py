"""A request that was left waiting for its body is not carried out for a caller who has gone.

require_auth judged the caller when the headers were in, and the route then asked for the
body, which comes whenever the client chooses to send it. Somebody with a stolen session
sent POST /api/auth/tokens up to the end of its headers and stopped there. The owner
changed the password: every session of the account ended, every API token of it was
revoked. Then the intruder sent the body, and the route made a new token with the owner's
role and no expiry, since the revocation had just made room under the one-token rule. A
token revoked, an admin lowered or an account disabled with a body still on its way went
the same way on any route behind require_auth.

Now the body is there before the caller is judged (utils/auth.py take_body_in). A small
one is fetched first of all. A large one once the caller is known and its clock is off,
and the caller is judged a second time after it.
"""
import io
import json

import pytest

import pegaprox.utils.auth as authmod
from pegaprox.utils.auth import create_api_token, hash_password

PASSWORD = 'Correct-Horse-42'
SMALL = 0
# more than authmod._SMALL_BODY, so that require_auth takes the clock off this body
LARGE = 80 * 1024


class _Arriving(io.RawIOBase):
    """A body the server gets only once `meanwhile` has taken place."""

    def __init__(self, body, meanwhile):
        self._body, self._meanwhile = io.BytesIO(body), meanwhile
        self.asked = False

    def readable(self):
        return True

    def readinto(self, buf):
        self.asked = True
        meanwhile, self._meanwhile = self._meanwhile, None
        if meanwhile is not None:
            meanwhile()
        return self._body.readinto(buf)


def _send(client, method, path, stream, length, **kw):
    return getattr(client, method)(path, content_type='application/json', environ_overrides={
        'wsgi.input': stream, 'CONTENT_LENGTH': str(length)}, **kw)


def _parked(client, method, path, payload, pad, meanwhile, **kw):
    body = json.dumps(payload).encode() + b' ' * pad
    return _send(client, method, path, _Arriving(body, meanwhile), len(body), **kw)


def _with_password(db, username):
    salt, pw_hash = hash_password(PASSWORD)
    rec = db.get_user(username)
    rec.update({'password_salt': salt, 'password_hash': pw_hash})
    db.save_user(username, rec)


def _tokens(db):
    return [dict(r) for r in db.conn.execute('SELECT name, role, revoked FROM api_tokens').fetchall()]


@pytest.mark.parametrize('pad', [SMALL, LARGE], ids=['small', 'large'])
def test_a_token_request_parked_before_the_password_change_mints_nothing(api, seed, db, pad):
    """The case that was reported: a stolen session, the owner's new password, and the
    body only after that."""
    seed.user('root', role='admin')
    _with_password(db, 'root')
    authmod.ensure_api_tokens_table()
    stolen = api.as_user({'username': 'root', 'role': 'admin'})
    owner = api.as_user({'username': 'root', 'role': 'admin'})

    def the_owner_locks_the_intruder_out():
        r = owner.post('/api/auth/change-password',
                       json={'current_password': PASSWORD, 'new_password': PASSWORD + '!'})
        assert r.status_code == 200, r.data

    r = _parked(stolen, 'post', '/api/auth/tokens', {'name': 'updater'}, pad,
                the_owner_locks_the_intruder_out)

    assert r.status_code == 401, r.data
    assert _tokens(db) == [], 'a token was made for a session the password change had ended'


@pytest.mark.parametrize('pad', [SMALL, LARGE], ids=['small', 'large'])
def test_a_request_sent_whole_mints_its_token(api, seed, db, pad):
    """Counterproof: with nothing going on while the body comes in, the token is made."""
    seed.user('root', role='admin')
    authmod.ensure_api_tokens_table()
    root = api.as_user({'username': 'root', 'role': 'admin'})

    r = _parked(root, 'post', '/api/auth/tokens', {'name': 'updater'}, pad, None)

    assert r.status_code == 200, r.data
    assert _tokens(db) == [{'name': 'updater', 'role': 'admin', 'revoked': 0}]


@pytest.mark.parametrize('pad', [SMALL, LARGE], ids=['small', 'large'])
def test_a_token_revoked_while_its_body_arrives_writes_nothing(api, seed, db, pad):
    seed.user('alice', role='user')
    tok = create_api_token('alice', 'ci')
    bearer = {'Authorization': f"Bearer {tok['token']}"}

    r = _parked(api.anon(), 'put', '/api/user/preferences', {'theme': 'nord'}, pad,
                lambda: authmod.revoke_api_token(tok['token_id'], 'alice'), headers=bearer)

    assert r.status_code == 401, r.data
    assert db.get_user('alice').get('theme') != 'nord'


@pytest.mark.parametrize('pad', [SMALL, LARGE], ids=['small', 'large'])
def test_an_admin_lowered_while_the_body_arrives_is_judged_as_lowered(api, seed, db, pad):
    seed.user('mallory', role='admin')

    def lowered():
        rec = db.get_user('mallory')
        rec['role'] = 'viewer'
        db.save_user('mallory', rec)

    r = _parked(api.as_user({'username': 'mallory', 'role': 'admin'}), 'post', '/api/users',
                {'username': 'backdoor', 'password': PASSWORD, 'role': 'admin'}, pad, lowered)

    assert r.status_code == 403, r.data
    assert db.get_user('backdoor') is None


@pytest.mark.parametrize('pad', [SMALL, LARGE], ids=['small', 'large'])
def test_a_security_key_is_not_registered_for_a_session_that_ended(api, seed, pad):
    """No require_auth on the WebAuthn routes: _require_session finds their session."""
    pytest.importorskip('fido2')
    seed.user('root', role='admin')
    root = api.as_user({'username': 'root', 'role': 'admin'})

    r = _parked(root, 'post', '/api/webauthn/register/finish', {'name': 'key'}, pad,
                lambda: authmod.invalidate_session(root.session_id))

    assert r.status_code == 401, r.data


def test_a_large_body_is_read_for_a_caller_the_route_takes_only(api, seed):
    """As long as nobody is signed in for it, only a body short enough to come with its
    headers is fetched. A viewer asking an admin's route has its 403 and the rest of the
    request stays where it is."""
    seed.user('vic', role='viewer')

    for client, status in ((api.anon(), 401), (api.as_user({'username': 'vic', 'role': 'viewer'}), 403)):
        body = b'{"username": "x"}' + b' ' * LARGE
        stream = _Arriving(body, None)
        r = _send(client, 'post', '/api/users', stream, len(body))
        assert r.status_code == status, r.data
        assert not stream.asked, 'a caller the route turns away had its large body read'


def test_an_upload_is_left_to_its_route(api):
    """The upload route takes its body from request.stream and writes it away as it comes."""
    with api.app.test_request_context('/api/clusters/c1/datastores/local/upload', method='POST',
                                      data=b'x' * 10, content_type='multipart/form-data; boundary=x'):
        from flask import request
        assert authmod.take_body_in() is False
        assert authmod.take_body_in(large=True) is False
        assert request.stream.read() == b'x' * 10
