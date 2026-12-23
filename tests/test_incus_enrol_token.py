"""The trust token and the PegaProx client certificate for Incus.

The token is what `incus config trust add <name>` prints: standard base64 of the JSON of
api.CertificateAddToken (client_name, fingerprint, addresses, secret, expires_at, Go's
zero time when it does not expire). decode_trust_token checks what incus checks and the
expiry; the certificate is EC P-384, self-signed, clientAuth and no CA.
"""
import base64
import datetime
import json

import pytest

from pegaprox.core import incus_identity as idn
from pegaprox.core.incus_identity import IncusEnrolError, decode_trust_token

FP = 'c0ffee' + '0' * 58
UTC = datetime.timezone.utc


def _token(**over):
    doc = {'client_name': 'pegaprox', 'fingerprint': FP, 'addresses': ['10.0.0.11:8443', '[fd42::11]:8443'],
           'secret': 'f' * 64, 'expires_at': '0001-01-01T00:00:00Z'}
    doc.update(over)
    doc = {k: v for k, v in doc.items() if v is not ...}
    return base64.b64encode(json.dumps(doc).encode()).decode()


def test_a_token_decodes_to_its_fields():
    tok = decode_trust_token(_token())
    assert tok.client_name == 'pegaprox' and tok.fingerprint == FP
    assert tok.addresses == (('10.0.0.11', 8443), ('fd42::11', 8443))
    assert tok.expires_at is None and not tok.expired()
    assert tok.secret == 'f' * 64
    # the secret and the token itself never show in a repr
    assert 'f' * 64 not in repr(tok) and _token() not in repr(tok)


def test_a_pasted_token_with_line_breaks_and_without_padding_still_decodes():
    raw = _token().rstrip('=')
    pasted = '\n'.join(raw[i:i + 60] for i in range(0, len(raw), 60)) + '\n  '
    tok = decode_trust_token(pasted)
    assert tok.client_name == 'pegaprox'
    # what goes to Incus is the token as Go's padded base64 reads it
    assert tok.raw == _token()


def test_an_expired_token_is_refused_and_one_in_the_future_is_not():
    past = (datetime.datetime.now(UTC) - datetime.timedelta(minutes=1)).strftime('%Y-%m-%dT%H:%M:%S.%fZ')
    with pytest.raises(IncusEnrolError) as e:
        decode_trust_token(_token(expires_at=past))
    assert e.value.code == 'INCUS_TOKEN_REFUSED'
    # Go writes nanoseconds and a zone offset
    tok = decode_trust_token(_token(expires_at='2099-01-02T03:04:05.123456789+02:00'))
    assert tok.expires_at == datetime.datetime(2099, 1, 2, 1, 4, 5, 123456, tzinfo=UTC)
    assert tok.expired(now=datetime.datetime(2099, 1, 2, 1, 4, 6, tzinfo=UTC))
    assert decode_trust_token(_token(expires_at=past), check_expiry=False).expired()


@pytest.mark.parametrize('token', [
    '', '   ', 'not base64 at all!', base64.b64encode(b'not json').decode(),
    base64.b64encode(b'[1, 2]').decode(),
    _token(client_name=''), _token(client_name=...), _token(secret=''), _token(secret=...),
    _token(fingerprint='abc'), _token(fingerprint=...), _token(addresses=[]), _token(addresses=...),
    _token(addresses=['http://evil/', '10.0.0.1:99999', 'a b']), _token(expires_at='tomorrow'),
    'A' * (idn.TOKEN_MAX + 4),
])
def test_what_is_no_token_is_refused_as_invalid(token):
    with pytest.raises(IncusEnrolError) as e:
        decode_trust_token(token)
    assert e.value.code == 'INCUS_TOKEN_INVALID'
    assert 'f' * 64 not in e.value.message


def test_the_token_fingerprint_may_come_with_colons_and_capitals():
    fp = ':'.join(FP[i:i + 2].upper() for i in range(0, 64, 2))
    assert decode_trust_token(_token(fingerprint=fp)).fingerprint == FP


def test_fingerprint_helpers():
    assert idn.normalize_fingerprint('AB:' * 31 + 'AB') == 'ab' * 32
    assert idn.normalize_fingerprint('zz') == ''
    assert idn.same_fingerprint('AB' * 32, 'ab' * 32)
    assert not idn.same_fingerprint('', '')
    assert not idn.same_fingerprint('ab' * 32, 'ac' * 32)


def test_the_client_certificate_is_p384_self_signed_client_auth_and_no_ca():
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    ident = idn.generate_identity('pegaprox-lab')
    cert = x509.load_pem_x509_certificate(ident.cert_pem.encode())
    assert isinstance(cert.public_key(), ec.EllipticCurvePublicKey)
    assert cert.public_key().curve.name == 'secp384r1'
    assert cert.issuer == cert.subject
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == 'pegaprox-lab'
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    assert cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value == x509.ExtendedKeyUsage(
        [ExtendedKeyUsageOID.CLIENT_AUTH])
    assert not cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign
    assert ident.fingerprint == idn.fingerprint(cert.public_bytes(serialization.Encoding.DER))
    assert idn.cert_not_after(ident.cert_pem) == ident.not_after.replace(microsecond=0)
    key = serialization.load_pem_private_key(ident.key_pem.encode(), None)
    assert key.public_key().public_numbers() == cert.public_key().public_numbers()
    assert 'PRIVATE KEY' not in repr(ident)
    # two identities never share a key
    assert idn.generate_identity().fingerprint != ident.fingerprint


def test_a_name_that_does_not_fit_falls_back_to_pegaprox():
    assert idn.generate_identity('').name == 'pegaprox'
    assert idn.generate_identity('a/b\x00c').name == 'pegaprox'
    assert idn.generate_identity('pegaprox lab').name == 'pegaprox lab'


@pytest.mark.parametrize('info, code', [
    ({'environment': {'server': 'incus', 'server_version': '7.0.1'}}, None),
    ({'environment': {'server': 'incus', 'server_version': '6.0.4'}}, None),
    ({'environment': {'server': 'incus', 'server_version': '0.6'}}, 'INCUS_VERSION_TOO_OLD'),
    ({'environment': {'server': 'incus', 'server_version': 'git'}}, 'INCUS_VERSION_TOO_OLD'),
    ({'environment': {'server': 'incus'}}, 'INCUS_VERSION_TOO_OLD'),
    ({'environment': {'server': 'lxd', 'server_version': '6.1'}}, 'INCUS_UNSUPPORTED_SERVER'),
])
def test_the_version_floor(info, code):
    got = idn.version_refusal(info)
    assert (got[0] if got else None) == code
