"""An ID token without the nonce the sign-in sent is refused.

Every authorization request carries a nonce, and the callback hands it to the token check.
Only a nonce the token carried was compared: a token without one passed, kept for
Authentik setups that leave it out. OIDC Core 3.1.3.7 says the nonce has to be there and
equal when one was sent, and a token that leaves it out is not tied to this sign-in. Now:

  * a token without the nonce, or with an empty or null one, is refused on every path of
    the check: the signature-checked one, the one for a key set that cannot be loaded, and
    the one behind the admin's oidc_skip_jwt_verification switch
  * the log line names the provider and says the identity provider has to return the nonce
  * a sign-in through the callback with such a token gets no session and no account

What still holds:
  * an equal nonce passes on every path
  * another nonce keeps its own answer (the mismatch)
  * a check for a flow that sent no nonce takes a token without one, as before

The tokens are signed for real, against the loopback IdP of test_oidc_id_token_fails_closed.

MK Dec 2026
"""
import logging
import time

import pytest

from pegaprox.utils import oidc
from tests.test_oidc_id_token_fails_closed import (  # noqa: F401
    CFG, DEAD, INVALID, NONCE, REFUSED, _answer, _claims, _decode, _sign_in, _signed,
    full_idp, keys, signer, stranger)
from tests.test_pyjwt_oidc_verification_972 import FALLBACK, _token

NO_NONCE = {'error': 'The identity provider returned no nonce in the ID token'}
SAYS_WHY = 'has to return the nonce'


def _without_nonce(**over):
    claims = _claims(**over)
    del claims['nonce']
    return claims


# --- the check itself ------------------------------------------------------------------------

@pytest.mark.parametrize('path', ['signed', 'no-key-set', 'switch'])
def test_a_token_without_the_nonce_is_refused_on_every_path(keys, signer, stranger, caplog, path):
    kw = {}
    key = signer
    if path == 'no-key-set':
        keys.endpoints['jwks'] = DEAD
    elif path == 'switch':
        key = stranger
        kw['oidc_skip_jwt_verification'] = True
    got = _decode(_token(key, _without_nonce()), caplog, **kw)
    assert got == NO_NONCE, (got, caplog.text)
    assert REFUSED in caplog.text and SAYS_WHY in caplog.text, caplog.text
    if path == 'no-key-set':
        assert FALLBACK in caplog.text


@pytest.mark.parametrize('empty', ['', None], ids=['empty', 'null'])
def test_an_empty_nonce_is_no_nonce(keys, signer, caplog, empty):
    assert _decode(_token(signer, _claims(nonce=empty)), caplog) == NO_NONCE
    assert SAYS_WHY in caplog.text


def test_the_log_line_names_the_provider(keys, signer, caplog):
    _decode(_token(signer, _without_nonce()), caplog)
    line = [r.getMessage() for r in caplog.records if SAYS_WHY in r.getMessage()]
    assert len(line) == 1, caplog.text
    assert 'generic' in line[0] and CFG['authority'] in line[0], line[0]


def test_the_log_line_names_an_entra_tenant(caplog, stranger):
    """Entra has no authority to name, its tenant stands in. The admin's switch keeps this
    clear of discovery, the nonce is checked on that path as well."""
    tenant = '72f988bf-86f1-41af-91ab-2d7cd011db47'
    app = '6731de76-14a6-49ae-97bc-6eba6914391e'
    claims = _without_nonce(aud=app)
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        got = oidc.oidc_decode_id_token(_token(stranger, claims), expected_nonce='n-1',
                                        config={'provider': 'entra', 'tenant_id': tenant,
                                                'client_id': app, 'oidc_skip_jwt_verification': True})
    assert got == NO_NONCE
    line = [r.getMessage() for r in caplog.records if SAYS_WHY in r.getMessage()]
    assert line and 'entra' in line[0] and tenant in line[0], caplog.text


# --- what still holds ------------------------------------------------------------------------

@pytest.mark.parametrize('path', ['signed', 'no-key-set', 'switch'])
def test_an_equal_nonce_passes_on_every_path(keys, signer, stranger, caplog, path):
    kw = {}
    key = signer
    if path == 'no-key-set':
        keys.endpoints['jwks'] = DEAD
    elif path == 'switch':
        key = stranger
        kw['oidc_skip_jwt_verification'] = True
    claims = _claims()
    got = _decode(_token(key, claims), caplog, **kw)
    assert got == claims, caplog.text
    assert oidc.oidc_id_token_verified(got) is (path == 'signed')
    assert SAYS_WHY not in caplog.text


def test_another_nonce_keeps_its_own_answer(keys, signer, caplog):
    assert _answer(_decode(_token(signer, _claims(nonce='n-1')), caplog, nonce='n-2')) == NONCE
    assert SAYS_WHY not in caplog.text


@pytest.mark.parametrize('sent', [None, ''], ids=['none', 'empty'])
def test_a_flow_that_sent_no_nonce_takes_a_token_without_one(keys, signer, caplog, sent):
    claims = _without_nonce()
    got = _decode(_token(signer, claims), caplog, nonce=sent)
    assert got == claims and oidc.oidc_id_token_verified(got), caplog.text


# --- through the callback --------------------------------------------------------------------

def _id_token_without_nonce(idp):
    def id_token():
        now = int(time.time())
        return _signed(idp.token_key, idp.alg,
                       {'iss': idp.url, 'sub': 'morgan-sub', 'aud': 'pegaprox', 'iat': now,
                        'exp': now + 300, 'preferred_username': 'morgan', 'groups': ['pp-admins']})
    return id_token


def test_a_sign_in_whose_token_leaves_out_the_nonce_gets_no_session(api, db, full_idp, caplog):
    full_idp.id_token = _id_token_without_nonce(full_idp)
    with caplog.at_level(logging.WARNING):
        r = _sign_in(api, db, full_idp)
    assert r.status_code == 401, r.get_data(as_text=True)
    assert r.get_json()['error'] == 'Authentication failed - ' + NO_NONCE['error']
    assert 'session_id' not in r.get_json()
    assert db.get_user('morgan') is None
    assert SAYS_WHY in caplog.text and 'generic' in caplog.text


def test_the_same_sign_in_with_the_nonce_goes_through(api, db, full_idp, caplog):
    with caplog.at_level(logging.WARNING):
        r = _sign_in(api, db, full_idp)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert db.get_user('morgan')['role'] == 'admin'
    assert SAYS_WHY not in caplog.text
