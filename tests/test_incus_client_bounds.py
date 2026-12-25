"""What IncusClient does not do: follow a redirect, read an answer without a cap or a
deadline, send a write twice, or put a secret into an error text. And every write asks
the HA guard first. Real TLS against the protocol fake, with its failure injection.
"""
import json
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import pegaprox.core.incus_client as ic
from _incus_fake import IncusFake, make_server_cert
from pegaprox.core import ha
from pegaprox.core.incus_client import IncusClient, IncusError, api_path, instance_path, scrub
from pegaprox.core.incus_identity import generate_identity


@pytest.fixture(scope='module')
def ident():
    return generate_identity('pegaprox')


@pytest.fixture
def fake():
    f = IncusFake().start()
    yield f
    f.stop()


@pytest.fixture
def client(fake, ident):
    fake.trust(ident.cert_pem)
    c = IncusClient(fake.host, fake.port, ident.cert_pem, ident.key_pem, fake.cert_pem, cluster_id='c1',
                    timeout=(2, 2))
    yield c
    c.close()


@pytest.fixture
def elsewhere():
    """A plain HTTP server where a redirect points. It must never see a request."""
    seen = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            seen.append(self.path)
            out = json.dumps({'type': 'sync', 'metadata': 'redirected'}).encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(out)))
            self.end_headers()
            self.wfile.write(out)
        do_POST = do_PUT = do_GET

    srv = ThreadingHTTPServer(('127.0.0.1', 0), H)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.seen = seen
    srv.url = f'http://127.0.0.1:{srv.server_address[1]}'
    yield srv
    srv.shutdown()
    srv.server_close()


@pytest.mark.parametrize('code', [301, 302, 303, 307, 308])
@pytest.mark.parametrize('method', ['GET', 'PUT'])
def test_a_redirect_is_an_error_and_nothing_goes_to_its_location(fake, client, elsewhere, code, method):
    fake.add_instance('web1')
    fake.fail('/1.0/instances', kind='redirect', status=code, location=elsewhere.url + '/1.0/instances')
    with pytest.raises(IncusError) as e:
        client.request(method, instance_path('web1', 'state'), body={'action': 'stop'} if method == 'PUT' else None)
    assert e.value.code == 'INCUS_REDIRECT' and e.value.status == code
    assert str(code) in e.value.message and 'redirect' in e.value.message
    assert elsewhere.seen == []


def test_an_answer_over_the_cap_is_refused_by_its_length(fake, client):
    fake.fail('/1.0/instances', kind='huge', size=200_000)
    with pytest.raises(IncusError) as e:
        client.get(api_path('instances'), max_bytes=64 << 10)
    assert e.value.code == 'INCUS_TOO_LARGE'


def test_an_answer_over_the_cap_without_a_length_stops_at_the_cap(fake, client):
    fake.fail('/1.0/instances', kind='huge', size=5 << 20, chunked=True)
    with pytest.raises(IncusError) as e:
        client.get(api_path('instances'), max_bytes=256 << 10)
    assert e.value.code == 'INCUS_TOO_LARGE'
    # the client is still fine afterwards
    assert client.get(api_path('instances')) == []


def test_the_default_cap_holds_a_normal_answer(fake, client):
    fake.fail('/1.0/instances', kind='huge', size=1 << 20)
    assert len(client.get(api_path('instances'))) > (1 << 20) - 100


def test_a_slow_body_runs_into_the_total_deadline(fake, client):
    # MK Dec 2026 - and at the deadline, not once the drip is over: 8 bytes every 0.2 s never
    # run into the read timeout of 2 s, and the whole body takes some 5 s
    import time
    fake.fail('/1.0/instances', kind='slow', chunk=8, interval=0.2)
    began = time.monotonic()
    with pytest.raises(IncusError) as e:
        client.request('GET', api_path('instances'), total=0.5)
    took = time.monotonic() - began
    assert e.value.code == 'INCUS_TIMEOUT'
    assert took < 1.5, f'the call took {took:.2f} s for a total of 0.5 s'


def test_without_gevent_a_slow_body_ends_with_the_piece_past_the_deadline(fake, client, monkeypatch):
    """PEGAPROX_NO_GEVENT: the sockets are not gevent's and no timer stops a read. The body is
    read as it comes and the clock looked at between two pieces: with pieces of 64 KiB the
    drip was read whole first, some 5 s for a total of 0.5 s."""
    import time
    from pegaprox.core import incus_client as ic
    monkeypatch.setattr(ic, '_sockets_yield', lambda: False)
    fake.fail('/1.0/instances', kind='slow', chunk=8, interval=0.2)
    began = time.monotonic()
    with pytest.raises(IncusError) as e:
        client.request('GET', api_path('instances'), total=0.5)
    took = time.monotonic() - began
    assert e.value.code == 'INCUS_TIMEOUT'
    assert took < 1.5, f'the call took {took:.2f} s for a total of 0.5 s'


def test_without_gevent_an_answer_in_time_reads_whole(fake, client, monkeypatch):
    from pegaprox.core import incus_client as ic
    monkeypatch.setattr(ic, '_sockets_yield', lambda: False)
    for i in range(300):
        fake.add_instance(f'web{i}')
    assert len(client.get(api_path('instances'), recursion=1)) == 300


def test_a_call_in_time_leaves_no_timer_behind(fake, client):
    """The timer of the total is cancelled with the call: a later sleep of the same greenlet
    is not cut short by it."""
    import gevent
    fake.add_instance('web1')
    assert [r['name'] for r in client.get(api_path('instances'), recursion=1, total=0.3)] == ['web1']
    gevent.sleep(0.5)
    assert client.get(api_path('instances'), total=0.3)


def test_no_answer_is_a_timeout(fake, client):
    fake.fail('/1.0/instances', kind='timeout', delay=5)
    with pytest.raises(IncusError) as e:
        client.get(api_path('instances'))
    assert e.value.code == 'INCUS_TIMEOUT'


def test_a_reset_read_goes_once_more_and_a_reset_write_does_not(fake, client):
    fake.add_instance('web1')
    fake.fail('/1.0/instances', kind='reset', method='GET', times=1)
    assert [r['name'] for r in client.get(api_path('instances'), recursion=1)] == ['web1']
    assert len(fake.calls_to('/1.0/instances', 'GET')) == 2
    fake.fail('/1.0/instances', kind='reset', method='PUT', times=1)
    with pytest.raises(IncusError) as e:
        client.put(instance_path('web1', 'state'), {'action': 'stop'})
    assert e.value.code == 'INCUS_UNREACHABLE'
    assert len(fake.calls_to('/1.0/instances/web1/state', 'PUT')) == 1
    assert fake.instance('web1')['status'] == 'Running'


def test_a_body_cut_off_midway_is_an_error(fake, client):
    fake.fail('/1.0/instances', kind='cut')
    with pytest.raises(IncusError) as e:
        client.get(api_path('instances'))
    assert e.value.code == 'INCUS_UNREACHABLE'


def test_403_per_project_and_the_restricted_certificate(fake, ident):
    fake.add_project('tenant-a')
    fake.add_project('tenant-b')
    fake.add_instance('web1', project='tenant-a')
    fake.trust(ident.cert_pem, restricted=True, projects=['tenant-a'])
    with IncusClient(fake.host, fake.port, ident.cert_pem, ident.key_pem, fake.cert_pem) as c:
        assert [r['name'] for r in c.get(api_path('instances'), project='tenant-a', recursion=1)] == ['web1']
        # MK Dec 2026 - phase 3b fake: a list of another project is 200 and empty, all-projects
        # the certificate's own (Incus 7.0.2, the lab); one object is the 403
        assert c.get(api_path('instances'), project='tenant-b') == []
        assert [r['name'] for r in c.get(api_path('instances'), all_projects=True, recursion=1)] == ['web1']
        with pytest.raises(IncusError) as e:
            c.get(api_path('instances', 'web1'), project='tenant-b')
        assert e.value.status == 403 and 'tenant-b' in e.value.message
        with pytest.raises(IncusError) as e:
            c.get(api_path('instances', 'web1'), all_projects=True)
        assert e.value.status == 403 and e.value.message == 'Certificate is restricted'
        assert [p['name'] for p in c.get(api_path('projects'), recursion=1)] == ['tenant-a']
        fake.deny_project('tenant-a')
        with pytest.raises(IncusError) as e:
            c.get(api_path('instances'), project='tenant-a')
        assert e.value.status == 403


def test_an_untrusted_certificate_reads_only_the_untrusted_server_info(fake, ident):
    with IncusClient(fake.host, fake.port, ident.cert_pem, ident.key_pem, fake.cert_pem) as c:
        info = c.server()
        assert info['auth'] == 'untrusted' and 'environment' not in info
        with pytest.raises(IncusError) as e:
            c.get(api_path('instances'))
        assert e.value.status == 403


def test_scrub_takes_out_secrets_and_keeps_fingerprints():
    key = generate_identity().key_pem
    fp = 'ab' * 32
    token = 'eyJjbGllbnRfbmFtZSI6InBlZ2Fwcm94IiwiZmluZ2VycHJpbnQiOiJhYmNkIiwic2VjcmV0IjoiMDAwIn0' * 3
    text = (f'failed {key} for {fp} with token {token} at /1.0/operations/x/websocket?secret=deadbeef42 '
            f'body {{"trust_token": "plain-token-text", "secret": "s3cr3t"}}')
    out = scrub(text, secrets=('my-own-secret-value',))
    assert 'PRIVATE KEY' not in out and key.splitlines()[1] not in out
    assert token not in out and 'deadbeef42' not in out
    assert 'plain-token-text' not in out and 's3cr3t' not in out
    assert fp in out
    assert scrub('x my-own-secret-value y', ['my-own-secret-value']) == 'x *** y'


def test_no_secret_reaches_an_error_of_the_client(fake, client):
    secret_text = 'trust-token-value-that-must-not-show'
    client.add_secret(secret_text)
    key_line = client._client_key_pem.splitlines()[1]
    fake.fail('/1.0/instances', status=500,
              message=f'cannot use {secret_text}; {client._client_key_pem}; secret=0123456789abcdef')
    with pytest.raises(IncusError) as e:
        client.get(api_path('instances'))
    for text in (str(e.value), repr(e.value), e.value.message):
        assert secret_text not in text and key_line not in text and '0123456789abcdef' not in text
    assert key_line not in repr(client)


def test_an_operation_secret_is_remembered_and_scrubbed(fake, client):
    fake.add_instance('web1')
    fake.plan_operation(metadata={'fds': {'0': 'a' * 64, 'control': 'b' * 64}}, hold=True)
    r = client.put(instance_path('web1', 'state'), {'action': 'stop'})
    assert r.metadata['metadata']['fds']['0'] == 'a' * 64
    assert 'a' * 64 not in client.scrub(f'websocket with {"a" * 64} failed')


def test_every_write_asks_the_ha_guard_and_a_read_does_not(fake, client, monkeypatch):
    assert client._session._ha_guarded is True
    fake.add_instance('web1')
    asked = []

    def guard(action, kind=None, need=None, again=False):
        asked.append(action)
        raise ha.GuardRefused(action, 'no lease')
    monkeypatch.setattr(ha, 'guard_on', lambda: True)
    monkeypatch.setattr(ha, 'guard', guard)
    fake.clear_calls()
    assert client.get(api_path('instances')) == ['/1.0/instances/web1']
    with pytest.raises(ha.GuardRefused):
        client.put(instance_path('web1', 'state'), {'action': 'stop'})
    assert asked == ['PUT /1.0/instances/web1/state']
    assert [c.method for c in fake.calls] == ['GET']


def test_the_anchor_alone_refuses_another_certificate(fake, ident):
    """The pin checked by OpenSSL itself, before urllib3's fingerprint comparison."""
    other, _ = make_server_cert('incus1')
    ctx = ic.build_ssl_context(ident.cert_pem, ident.key_pem, other, anchor=True)
    with socket.create_connection((fake.host, fake.port), timeout=5) as raw:
        with pytest.raises(ssl.SSLCertVerificationError):
            ctx.wrap_socket(raw, server_hostname=None)
    ctx = ic.build_ssl_context(ident.cert_pem, ident.key_pem, fake.cert_pem, anchor=True)
    with socket.create_connection((fake.host, fake.port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=None) as tls:
            assert ic.cert_fingerprint(tls.getpeercert(binary_form=True)) == fake.fingerprint
