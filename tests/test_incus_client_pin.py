"""The pin of IncusClient: the Incus server certificate is the only trust anchor, a
different certificate stops the call before a request goes out, the fingerprint fallback
takes over only for exactly the pinned certificate, and the client key never stays on
disk. Real TLS against the protocol fake.
"""
import os
import ssl

import pytest

import pegaprox.core.incus_client as ic
from _incus_fake import IncusFake, make_server_cert
from pegaprox.core.incus_client import IncusCertChanged, IncusClient, IncusError, api_path
from pegaprox.core.incus_identity import generate_identity


@pytest.fixture(scope='module')
def ident():
    return generate_identity('pegaprox')


@pytest.fixture
def fake():
    f = IncusFake().start()
    yield f
    f.stop()


def _client(fake, ident, pin=None, **kw):
    return IncusClient(fake.host, fake.port, ident.cert_pem, ident.key_pem, pin or fake.cert_pem, **kw)


def test_the_pinned_certificate_is_the_only_anchor_and_the_client_cert_is_presented(fake, ident):
    fake.trust(ident.cert_pem)
    with _client(fake, ident) as c:
        assert c.server()['auth'] == 'trusted'
        assert c.pin_mode == 'anchor'
        assert c.ssl_context.verify_mode == ssl.CERT_REQUIRED and not c.ssl_context.check_hostname
        # nothing but our pin in the trust store of the context (it is no CA certificate)
        assert c.ssl_context.cert_store_stats()['x509'] == 1
    assert fake.calls[-1].fingerprint == ident.fingerprint


def test_a_server_with_another_certificate_gets_no_request(fake, ident):
    other, _ = make_server_cert('incus1')     # same name, other key: a stand-in
    fake.trust(ident.cert_pem)
    with _client(fake, ident, pin=other) as c:
        with pytest.raises(IncusCertChanged) as e:
            c.server()
        assert e.value.code == 'INCUS_CERT_CHANGED'
        assert e.value.seen == fake.fingerprint and e.value.pinned == c.fingerprint
        assert c.pin_mode == 'anchor'
    assert fake.calls == []


def test_a_changed_cluster_certificate_is_never_taken_on_its_own(fake, ident):
    fake.trust(ident.cert_pem)
    with _client(fake, ident) as c:
        assert c.server()['auth'] == 'trusted'
        fake.replace_server_cert()
        c.close()
    with _client(fake, ident, pin=c.server_cert_pem) as c2:
        fake.clear_calls()
        with pytest.raises(IncusCertChanged):
            c2.get(api_path('instances'))
    assert fake.calls == []


def test_the_fingerprint_check_takes_over_only_for_exactly_the_pinned_certificate(ident):
    # OpenSSL refuses this one as an anchor (expired); its fingerprint is still ours
    with IncusFake(expired_cert=True) as fake:
        fake.trust(ident.cert_pem)
        with _client(fake, ident) as c:
            assert c.server()['auth'] == 'trusted'
            assert c.pin_mode == 'fingerprint'
            assert c.ssl_context.verify_mode == ssl.CERT_NONE
            c.open_tls_socket(timeout=5).close()
            # in fingerprint mode a swapped certificate is refused as well: the next
            # connection of this very client meets the new one
            fake.replace_server_cert(make_server_cert('incus1', expired=True))
            c._session.adapters['https://'].poolmanager.clear()
            fake.clear_calls()
            with pytest.raises(IncusCertChanged) as e:
                c.server()
            assert e.value.seen == fake.fingerprint
            assert fake.calls == []
            assert c.pin_mode == 'fingerprint'


def test_no_pin_means_no_client(fake, ident):
    with pytest.raises(IncusError) as e:
        IncusClient(fake.host, fake.port, ident.cert_pem, ident.key_pem, None)
    assert e.value.code == 'INCUS_NO_PIN'
    assert 'verify' not in IncusClient.__init__.__code__.co_varnames


def test_open_tls_socket_checks_the_pin(fake, ident):
    fake.trust(ident.cert_pem)
    with _client(fake, ident) as c:
        sock = c.open_tls_socket(timeout=5)
        try:
            assert sock.version() in ('TLSv1.2', 'TLSv1.3')
        finally:
            sock.close()
        assert c.ws_sslopt() == {'context': c.ssl_context, 'check_hostname': False}
        url = c.websocket_url('/1.0/operations/0b6a4f9a-3c5c-4c5e-9a39-5f1c0e8c1d2e/websocket', secret='s')
        assert url.startswith(f'wss://127.0.0.1:{fake.port}/1.0/operations/')
    other, _ = make_server_cert('incus1')
    with _client(fake, ident, pin=other) as c:
        with pytest.raises(IncusCertChanged):
            c.open_tls_socket(timeout=5)


def test_the_key_file_is_gone_right_after_the_load(fake, ident, tmp_path, monkeypatch):
    seen = []
    keys = tmp_path / 'keys'
    keys.mkdir()

    class Recording(ssl.SSLContext):
        def load_cert_chain(self, certfile, keyfile=None, password=None):
            seen.append((oct(os.stat(os.path.dirname(certfile)).st_mode & 0o777),
                         oct(os.stat(certfile).st_mode & 0o777), os.path.dirname(certfile)))
            return super().load_cert_chain(certfile, keyfile, password)

    monkeypatch.setattr(ic, '_key_dir', lambda: str(keys))
    monkeypatch.setattr(ic.ssl, 'SSLContext', Recording)
    c = _client(fake, ident)
    monkeypatch.undo()
    try:
        assert seen and seen[0][0] == '0o700' and seen[0][1] == '0o600'
        assert seen[0][2].startswith(str(keys))
        assert os.listdir(keys) == []
    finally:
        c.close()


def test_a_key_that_does_not_fit_the_certificate_is_refused_without_a_trace(fake, ident, tmp_path, monkeypatch):
    other = generate_identity('other')
    keys = tmp_path / 'keys'
    keys.mkdir()
    monkeypatch.setattr(ic, '_key_dir', lambda: str(keys))
    with pytest.raises(IncusError) as e:
        IncusClient(fake.host, fake.port, ident.cert_pem, other.key_pem, fake.cert_pem)
    assert e.value.code == 'INCUS_NO_IDENTITY'
    assert 'BEGIN' not in str(e.value) and os.listdir(keys) == []


def test_no_proxy_from_the_environment_and_no_plain_http(fake, ident, monkeypatch):
    monkeypatch.setenv('HTTPS_PROXY', 'http://10.255.255.1:3128')
    monkeypatch.setenv('https_proxy', 'http://10.255.255.1:3128')
    fake.trust(ident.cert_pem)
    with _client(fake, ident, timeout=(2, 5)) as c:
        assert c.server()['auth'] == 'trusted'
        with pytest.raises(IncusError):
            c._session.get(f'http://127.0.0.1:{fake.port}/1.0')


def test_a_requests_verify_false_cannot_switch_the_check_off(fake, ident):
    other, _ = make_server_cert('incus1')
    with _client(fake, ident, pin=other) as c:
        c._session.verify = False
        with pytest.raises(IncusCertChanged):
            c.server()
    assert fake.calls == []


def test_probe_reads_the_certificate_without_trusting_it(fake):
    got = ic.probe_certificate(fake.host, fake.port, timeout=5)
    assert got['fingerprint'] == fake.fingerprint
    assert ic.cert_fingerprint(got['certificate']) == fake.fingerprint
    assert got['subject'] == 'root@incus1' and got['not_after']
    assert fake.calls == []
    with pytest.raises(IncusError) as e:
        ic.probe_certificate('127.0.0.1', 1, timeout=2)
    assert e.value.code == 'INCUS_UNREACHABLE'
    with pytest.raises(ic.IncusNameError):
        ic.probe_certificate('https://evil/', 8443)


def test_the_target_refusal_keeps_link_local_and_metadata_out():
    assert ic.target_refusal('169.254.169.254')
    assert ic.target_refusal('fe80::1')
    assert ic.target_refusal('127.0.0.1', allow_loopback=False)
    assert ic.target_refusal('127.0.0.1') == ''
    assert ic.target_refusal('10.0.0.5') == ''
    assert ic.target_refusal('host/../x')
