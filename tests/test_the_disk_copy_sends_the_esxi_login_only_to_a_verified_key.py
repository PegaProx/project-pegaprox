"""With "SSL verification" on for an ESXi server, the node's curl sends the ESXi login only
to the key PegaProx verified itself.

_ssh_pipe_transfer had the node run its curl commands against ESXi with a fixed -k, and the
-K file sends the login with the first request, before the copy chooses between HTTPS and
ssh: whoever answered on 443 for the node got the ESXi root password, whatever the server's
setting said. Now a server with verification off keeps its commands as they were; with it on
curl gets --pinnedpubkey with the key PegaProx read over a verified connection, and without
such a key no curl runs and the copy goes over ssh.

The node's commands run for real here (the Machine of
tests/test_v2p_copies_keep_names_and_password_off_shells.py), and its curl talks TLS to a
listener on loopback that notes every login it is sent. MK Jan 2027
"""
import base64
import hashlib
import os
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

import pegaprox.core.v2p as v2p
import pegaprox.core.vmware as esxi_api
import test_v2p_copies_keep_names_and_password_off_shells as keep
from tests._pve_behind_a_proxy import cert_pair

GOOD_PIN_OF_ANOTHER_HOST = 'sha256//' + base64.b64encode(hashlib.sha256(b'the real ESXi').digest()).decode()


def _pin_of(certfile):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    cert = x509.load_pem_x509_certificate(open(certfile, 'rb').read())
    spki = cert.public_key().public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    return 'sha256//' + base64.b64encode(hashlib.sha256(spki).digest()).decode()


@pytest.fixture
def listener(tmp_path):
    """An HTTPS server on loopback with a certificate of its own: notes the login of every
    request and serves no data, so the copy goes on over ssh."""
    certfile, keyfile = cert_pair(tmp_path, names=('localhost',))
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            auth = self.headers.get('Authorization') or ''
            seen.append(base64.b64decode(auth[6:]).decode('utf-8', 'replace') if auth.startswith('Basic ')
                        else self.path)
            self.send_response(200)
            self.send_header('Content-Length', '0')
            self.end_headers()

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield SimpleNamespace(port=server.server_port, seen=seen, pin=_pin_of(certfile), certfile=certfile)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


class _Node(keep.Machine):
    """The node of the copy test, whose https://esx1.lab/ is the listener."""

    def __init__(self, tmp, monkeypatch, tls_port):
        super().__init__(tmp, monkeypatch)
        self.tls_port = tls_port

    def local(self, cmd):
        return super().local(cmd).replace('https://esx1.lab/', f'https://localhost:{self.tls_port}/')


def _copy(monkeypatch, tmp_path, listener, ssl_verify, pin=None):
    """One disk copy against the listener. ssl_verify None: the server was removed during the
    run. pin: what the verified read of the key gives, an exception to raise instead."""
    m = _Node(tmp_path, monkeypatch, listener.port)
    data = os.urandom(keep.MiB + 4096)
    m.flat(data)
    if ssl_verify is None:
        monkeypatch.delitem(v2p.vmware_managers, 'vw1')
    else:
        monkeypatch.setitem(v2p.vmware_managers, 'vw1', SimpleNamespace(ssl_verify=ssl_verify))
    asked = []

    def read_pin(host, port=443):
        asked.append((host, port))
        if isinstance(pin, Exception):
            raise pin
        return pin
    monkeypatch.setattr(esxi_api, 'verified_key_pin', read_pin)
    vol = tmp_path / 'vm-120-disk-0'
    monkeypatch.setattr(v2p, '_pvesm_alloc_disk', lambda *a, **k: ('local-lvm:vm-120-disk-0', str(vol)))
    monkeypatch.setattr(v2p, '_monitor_disk_write', lambda *a, **k: None)
    monkeypatch.setattr(v2p, '_rbd_map_sink', lambda task: [])
    t = keep._task()
    got = v2p._ssh_pipe_transfer(SimpleNamespace(), t, 'esx1.lab', 'root', keep.PASSWORD, 'ds1', 'web01',
                                 keep.NAME, 0)
    assert got == ('local-lvm:vm-120-disk-0', str(vol)), t.log_lines[-12:]
    assert vol.read_bytes() == data
    curls = [c for c, _ in m.node_sent if c.startswith('curl ')]
    return SimpleNamespace(task=t, node=m, curls=curls, asked=asked)


def test_a_server_with_verification_off_copies_as_before(monkeypatch, tmp_path, listener):
    r = _copy(monkeypatch, tmp_path, listener, ssl_verify=False)
    assert r.curls and all(c.startswith(('curl -sk -K /run/', 'curl -sk -b ', 'curl -vsk -b ')) for c in r.curls)
    assert not any('pinnedpubkey' in c for c in r.curls)
    assert r.asked == []
    # the setting says no certificate is checked: the login goes to whoever answers
    assert f'root:{keep.PASSWORD}' in listener.seen


def test_with_verification_on_a_peer_without_the_verified_key_gets_nothing(monkeypatch, tmp_path, listener):
    r = _copy(monkeypatch, tmp_path, listener, ssl_verify=True, pin=GOOD_PIN_OF_ANOTHER_HOST)
    assert listener.seen == [], 'a request reached a peer that does not show the verified key'
    assert r.asked == [('esx1.lab', 443)]
    assert r.curls and all(f' --pinnedpubkey {GOOD_PIN_OF_ANOTHER_HOST} ' in c for c in r.curls), r.curls
    # and the disk came over ssh
    assert keep.PASSWORD in r.node.handed_to_sshpass()
    assert any('does not show the key PegaProx verified' in ln for ln in r.task.log_lines), r.task.log_lines


def test_with_verification_on_the_host_that_shows_the_verified_key_gets_the_login(monkeypatch, tmp_path,
                                                                                  listener):
    r = _copy(monkeypatch, tmp_path, listener, ssl_verify=True, pin=listener.pin)
    # the cookie-only probe comes without a login
    assert {s for s in listener.seen if not s.startswith('/folder/')} == {f'root:{keep.PASSWORD}'}, listener.seen
    assert all(f' --pinnedpubkey {listener.pin} ' in c for c in r.curls)


def test_a_key_that_did_not_verify_here_sends_no_curl_and_no_login_to_the_node(monkeypatch, tmp_path, listener):
    r = _copy(monkeypatch, tmp_path, listener, ssl_verify=True,
              pin=ssl.SSLCertVerificationError('certificate verify failed: self-signed certificate'))
    assert r.curls == [] and listener.seen == []
    assert not [c for c, _ in r.node.node_sent if c.startswith('umask 077; rm -f /run/pegaprox-v2p-t1-curl-')]
    assert any('did not verify here' in ln and 'over ssh' in ln for ln in r.task.log_lines), r.task.log_lines
    assert keep.PASSWORD in r.node.handed_to_sshpass()


def test_a_server_removed_during_the_run_counts_as_verifying(monkeypatch, tmp_path, listener):
    r = _copy(monkeypatch, tmp_path, listener, ssl_verify=None, pin=ValueError('no such host'))
    assert r.asked == [('esx1.lab', 443)]
    assert r.curls == [] and listener.seen == []


# --------------------------------------------------------------------------- the verified read

def test_the_key_is_read_over_a_connection_checked_against_the_ca_of_the_rest_calls(monkeypatch, listener,
                                                                                  tmp_path):
    monkeypatch.delenv('CURL_CA_BUNDLE', raising=False)
    monkeypatch.setenv('REQUESTS_CA_BUNDLE', listener.certfile)
    assert esxi_api.verified_key_pin('localhost', listener.port) == listener.pin
    # a CA that did not sign the certificate: no key
    other, _ = cert_pair(tmp_path, names=('localhost',))
    monkeypatch.setenv('REQUESTS_CA_BUNDLE', other)
    with pytest.raises(ssl.SSLError):
        esxi_api.verified_key_pin('localhost', listener.port)
    # nor one for another name
    monkeypatch.setenv('REQUESTS_CA_BUNDLE', listener.certfile)
    with pytest.raises(ssl.SSLError):
        esxi_api.verified_key_pin('127.0.0.1', listener.port)
