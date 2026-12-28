"""The key set of the identity provider is fetched with PegaProx's own User-Agent (#1474).

PyJWT fetches the JWKS with urllib, whose default User-Agent (Python-urllib/3.x) the
Browser Integrity Check of Cloudflare answers with 403 (error 1010). Discovery, token and
userinfo got through, as PegaProx makes those with requests; the key set did not, and every
sign-in took the fallback meant for an IdP that is briefly unreachable. The IdP here
refuses urllib's User-Agent on its key set, as Cloudflare does in front of one.

MK Dec 2026
"""
import ipaddress
import logging

import pytest

import pegaprox.utils.url_security as url_security
from pegaprox.constants import PEGAPROX_VERSION
from pegaprox.utils import oidc
from tests.test_oidc_tls_switch_reaches_every_idp_call import _IdP, _cfg, fresh, signer  # noqa: F401
from tests.test_pyjwt_oidc_verification_972 import FALLBACK, _tls_files


class _BehindCloudflare(_IdP):
    def _app(self, environ, start_response):
        if environ['PATH_INFO'] == '/jwks' and environ.get('HTTP_USER_AGENT', '').startswith('Python-urllib'):
            self.hits.append(('GET', '/jwks', 'refused', ''))
            start_response('403 Forbidden', [('Content-Length', '0')])
            return [b'']
        return super()._app(environ, start_response)


def test_the_id_token_of_an_idp_behind_cloudflare_is_verified_by_its_signature(tmp_path, signer, fresh, caplog):
    ep = _BehindCloudflare(_tls_files(tmp_path), signer)
    try:
        with caplog.at_level(logging.WARNING):
            claims = oidc.oidc_decode_id_token(ep.id_token(), expected_nonce='the-nonce', config=_cfg(ep))
        assert oidc.oidc_id_token_verified(claims), caplog.text
        assert FALLBACK not in caplog.text
        assert ('GET', '/jwks', 'refused', '') not in ep.hits
    finally:
        ep.server.stop()


@pytest.mark.parametrize('switch', [False, True], ids=['verified', 'unverified'])
def test_both_key_clients_name_pegaprox(monkeypatch, switch):
    built = []

    class _Client:
        def __init__(self, *a, **kw):
            built.append(kw)

    monkeypatch.setattr(oidc, '_jwks_clients', {})
    monkeypatch.setattr(oidc, 'PyJWKClient', _Client)
    monkeypatch.setattr(url_security, '_resolve_all', lambda host: [ipaddress.ip_address('203.0.113.7')])
    cfg = {'provider': 'generic', 'authority': 'https://idp.example', 'client_id': 'pegaprox',
           'oidc_skip_ssl_verify': switch}
    oidc._oidc_jwks_client(cfg, 'https://idp.example/jwks')
    assert [kw['headers'] for kw in built] == [{'User-Agent': f'PegaProx/{PEGAPROX_VERSION}'}]
