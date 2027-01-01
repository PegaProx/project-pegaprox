"""The certificate a remote migration pins is read on the server PegaProx makes the token on.

get_cluster_fingerprint read a direct cluster's certificate on 8006 of its host, whatever
api_port the cluster is logged in on, and the endpoint then named no port. With PVE on
another port, whatever answered on 8006 was pinned, and the source node handed it the
migration token, a root@pam token without privilege separation. And the read never
verified, so a cluster with ssl_verification on pinned whatever an interceptor showed.

Two real TLS listeners on loopback stand for the cluster's port and for 8006; the read of
8006 is steered to the second one. MK Jan 2027
"""
import hashlib
import socket
import ssl
import threading

import pytest

from pegaprox.core import transfer_net
from pegaprox.core.manager import PegaProxManager
from pegaprox.models.tasks import PegaProxConfig
from tests._pve_behind_a_proxy import cert_pair

HOST = '127.0.0.1'
TOKEN = {'token_id': 'root@pam!xcrepl-1', 'token_value': 'secret'}


class _Tls:
    """Completes a TLS handshake with its own certificate on a loopback port, then closes."""

    def __init__(self, tmp_path):
        certfile, keyfile = cert_pair(tmp_path, names=('localhost',))
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(certfile, keyfile)
        der = ssl.PEM_cert_to_DER_cert(open(certfile).read())
        h = hashlib.sha256(der).hexdigest()
        self.fingerprint = ':'.join(h[i:i + 2].upper() for i in range(0, len(h), 2))
        self.sock = socket.socket()
        self.sock.bind((HOST, 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            try:
                with self.ctx.wrap_socket(c, server_side=True) as s:
                    s.recv(1)
            except (OSError, ssl.SSLError):
                pass

    def stop(self):
        self.sock.close()


@pytest.fixture
def servers(tmp_path, monkeypatch):
    cluster, other = _Tls(tmp_path), _Tls(tmp_path)
    at_8006 = {'to': other}
    real = PegaProxManager.tls_fingerprint

    def steered(host, port, timeout=None, verify=False):
        if port == 8006:
            if at_8006['to'] is None:
                raise ConnectionRefusedError('nothing on 8006')
            port = at_8006['to'].port
        return real(host, port, timeout=timeout or 5, **({'verify': True} if verify else {}))
    monkeypatch.setattr(PegaProxManager, 'tls_fingerprint', staticmethod(steered))
    yield cluster, other, at_8006
    cluster.stop()
    other.stop()


def _cluster(port, ssl_verify=False):
    m = PegaProxManager('direct', PegaProxConfig({
        'name': 'direct', 'host': HOST, 'api_port': port, 'user': 'root@pam', 'pass': 'pw',
        'ssl_verification': ssl_verify, 'via_proxy': False}))
    m.is_connected = True
    m._ssl_verify = ssl_verify
    return m


def test_another_server_on_8006_is_not_pinned(servers):
    cluster, other, _ = servers
    got = _cluster(cluster.port).get_cluster_fingerprint()

    assert got['success'] is True, got
    assert got['fingerprint'] == cluster.fingerprint != other.fingerprint
    assert got['port'] == cluster.port
    ep = transfer_net.endpoint(TOKEN, got['host'], got['fingerprint'], got['port'])
    assert ep.endswith(f'fingerprint={cluster.fingerprint},port={cluster.port}'), ep


def test_nothing_on_8006_keeps_the_cluster_port(servers):
    cluster, _, at_8006 = servers
    at_8006['to'] = None
    got = _cluster(cluster.port).get_cluster_fingerprint()

    assert (got['fingerprint'], got['port']) == (cluster.fingerprint, cluster.port)


def test_the_same_server_on_8006_keeps_the_endpoint_as_it_was(servers):
    cluster, _, at_8006 = servers
    at_8006['to'] = cluster
    got = _cluster(cluster.port).get_cluster_fingerprint()

    assert (got['fingerprint'], got['port']) == (cluster.fingerprint, 8006)
    assert ',port=' not in transfer_net.endpoint(TOKEN, got['host'], got['fingerprint'], got['port'])


def test_a_verified_cluster_pins_no_certificate_it_would_not_accept(servers):
    cluster, _, _ = servers
    got = _cluster(cluster.port, ssl_verify=True).get_cluster_fingerprint()

    assert got['success'] is False, got
    assert 'fingerprint' not in got
    with pytest.raises(ssl.SSLError):
        PegaProxManager.tls_fingerprint(HOST, cluster.port, verify=True)
    assert PegaProxManager.tls_fingerprint(HOST, cluster.port) == cluster.fingerprint


def test_site_recovery_names_the_host_the_pin_was_read_on(monkeypatch):
    """After a failover the manager talks to another node than config.host, and each node has
    a certificate of its own: the endpoint names the host the fingerprint comes from."""
    import gevent
    import pegaprox.background.site_recovery as sr
    from test_transfer_network import _manager, _source
    src = _source()
    src.get_node_status.return_value = {'pve1': {}}
    src.get_vms.return_value = [{'vmid': 100}]
    monkeypatch.setattr(transfer_net, 'drop_token_when_done', lambda *a, **k: ('ok', 'OK'))
    monkeypatch.setattr(gevent, 'spawn', lambda *a, **k: None)
    tgt = _manager('tgt', transfer='', host='10.0.0.11')
    tgt.current_host = '10.0.0.12'
    tgt.create_api_token = lambda name, **kw: {'success': True, 'token_id': 'root@pam!' + name,
                                               'token_value': 'secret'}
    tgt.get_cluster_fingerprint = lambda: {'success': True, 'fingerprint': 'AA:BB', 'host': '10.0.0.11',
                                           'port': 18007}

    ok, err = sr._migrate_vm_cross_cluster(src, tgt, 100, 'qemu', {}, {})

    assert ok, err
    endpoint = src.remote_migrate_vm.call_args[1]['target_endpoint']
    assert endpoint.endswith('host=10.0.0.11,fingerprint=AA:BB,port=18007'), endpoint
