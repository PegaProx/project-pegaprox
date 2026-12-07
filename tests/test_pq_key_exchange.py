"""SSH to the nodes offers mlkem768x25519-sha256 first, and HTTPS keeps the groups of the host's
OpenSSL (utils/pq_kex.py).

paramiko only had classical key exchanges, so a recording of today's SSH traffic to the nodes
could be read once X25519 falls to a quantum computer. OpenSSH 10 (Proxmox VE 9) offers the
hybrid of RFC 10042 and prefers it.

  * a client and a server of this process agree on it, and H and the keys are what RFC 10042
    says, computed here from the raw secrets without paramiko's Message
  * K goes into the key derivation as a string, every classical K still as an mpint
  * a peer without it gets curve25519, as before
  * wrong lengths and a bad X25519 value end the exchange
  * where cryptography has no ML-KEM nothing is registered and the reason is told
  * HTTPS: OpenSSL 3.5 and newer counts as post-quantum, older ones and LibreSSL do not, and
    nothing in PegaProx narrows the TLS groups

MK Dec 2026
"""
import hashlib
import pathlib
import re
import socket
import ssl
import struct
import threading

import paramiko
import pytest
from paramiko.transport import Transport

from pegaprox.utils import pq_kex

ROOT = pathlib.Path(__file__).resolve().parents[1]


@pytest.fixture
def keep_paramiko(monkeypatch):
    """A paramiko without the hybrid for the test, whatever registered it before in this
    process (get_paramiko() does, from any test that reaches it); all of it comes back after."""
    monkeypatch.setattr(Transport, '_preferred_kex', tuple(k for k in Transport._preferred_kex if k != pq_kex.NAME))
    monkeypatch.setattr(Transport, '_kex_info', {k: v for k, v in Transport._kex_info.items() if k != pq_kex.NAME})
    monkeypatch.setattr(Transport, '_compute_key', Transport._compute_key)
    monkeypatch.setattr(pq_kex, '_registered', None)


needs_mlkem = pytest.mark.skipif(not pq_kex._check_available(), reason='this cryptography has no ML-KEM-768')


@pytest.fixture
def registered(keep_paramiko):
    if not pq_kex._check_available():
        pytest.skip('this cryptography has no ML-KEM-768')
    assert pq_kex.register_pq_kex() == pq_kex.NAME
    return pq_kex.NAME


class _Server(paramiko.ServerInterface):
    def check_auth_password(self, username, password):
        return paramiko.AUTH_SUCCESSFUL if (username, password) == ('root', 'pw') else paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return 'password'

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED


def _handshake(host_key, server_kex=None):
    """A paramiko client and server over a socket pair; the client logs in with a password,
    which only works when both sides derived the same keys."""
    a, b = socket.socketpair()
    server = Transport(b)
    server.add_server_key(paramiko.Ed25519Key.from_private_key_file(str(host_key)))
    if server_kex is not None:
        server.get_security_options().kex = server_kex
    done = threading.Event()
    threading.Thread(target=lambda: (server.start_server(server=_Server()), done.set()), daemon=True).start()
    client = Transport(a)
    client.start_client(timeout=10)
    client.auth_password('root', 'pw')
    assert client.is_authenticated()
    assert done.wait(10)
    return client, server


@pytest.fixture(scope='module')
def host_key(tmp_path_factory):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    path = tmp_path_factory.mktemp('hostkey') / 'host_ed25519'
    path.write_bytes(Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()))
    return path


def _spy(monkeypatch):
    """What the client side of the hybrid exchange held, and the keys paramiko derived from it."""
    seen = {}
    plain = pq_kex.KexMLKEM768X25519._parse_reply

    def parse_reply(self, m):
        t = self.transport
        seen.update(kem_key=self.kem_key, x_key=self.x_key, c_init=self.c_init,
                    v=(t.local_version, t.remote_version, t.local_kex_init, t.remote_kex_init))
        plain(self, m)
        seen.update(s_reply=self.s_reply, H=t.H, K=t.K, key_c=t._compute_key('C', 32),
                    key_e=t._compute_key('E', 64), host_key=t.host_key.asbytes())

    monkeypatch.setattr(pq_kex.KexMLKEM768X25519, '_parse_reply', parse_reply)
    return seen


def _string(b):
    if isinstance(b, str):
        b = b.encode()
    return struct.pack('>I', len(b)) + b


def test_both_sides_agree_on_the_hybrid_and_h_and_the_keys_are_rfc_10042(registered, host_key, monkeypatch):
    seen = _spy(monkeypatch)
    client, server = _handshake(host_key)
    try:
        assert seen, 'the hybrid exchange did not run'
        assert Transport._preferred_kex[0] == registered
        ct, s_x = seen['s_reply'][:1088], seen['s_reply'][1088:]
        assert len(seen['c_init']) == 1184 + 32 and len(seen['s_reply']) == 1088 + 32
        # K = SHA256(K_PQ || K_CL), both fixed-length byte arrays
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
        k_pq = seen['kem_key'].decapsulate(ct)
        k_cl = seen['x_key'].exchange(X25519PublicKey.from_public_bytes(s_x))
        K = hashlib.sha256(k_pq + k_cl).digest()
        assert bytes(seen['K']) == K
        # H over V_C, V_S, I_C, I_S, K_S, C_INIT, S_REPLY and K, every one a string
        v_c, v_s, i_c, i_s = seen['v']
        H = hashlib.sha256(b''.join(_string(x) for x in (v_c, v_s, i_c, i_s, seen['host_key'], seen['c_init'],
                                                          seen['s_reply'], K))).digest()
        assert seen['H'] == H == client.session_id
        # RFC 4253 7.2 with K as a string: HASH(K || H || "C" || session_id), extended as needed
        assert seen['key_c'] == hashlib.sha256(_string(K) + H + b'C' + H).digest()
        first = hashlib.sha256(_string(K) + H + b'E' + H).digest()
        assert seen['key_e'] == first + hashlib.sha256(_string(K) + H + first).digest()
        # and the session works both ways
        chan = client.open_session()
        assert chan is not None
        chan.close()
    finally:
        client.close()
        server.close()


def test_a_reply_signed_over_anything_but_h_is_refused(registered, host_key, monkeypatch):
    """The client checks the host key's signature on its own H before it switches keys; a
    server whose signature does not cover that H never gets a session."""
    plain = paramiko.Ed25519Key.sign_ssh_data
    monkeypatch.setattr(paramiko.Ed25519Key, 'sign_ssh_data',
                        lambda self, data, algorithm=None: plain(self, b'not the exchange hash ' + data, algorithm))
    switched = []
    activate = Transport._activate_outbound
    monkeypatch.setattr(Transport, '_activate_outbound',
                        lambda self: (switched.append(self.server_mode), activate(self))[1])
    a, b = socket.socketpair()
    server = Transport(b)
    server.add_server_key(paramiko.Ed25519Key.from_private_key_file(str(host_key)))
    threading.Thread(target=lambda: server.start_server(server=_Server()), daemon=True).start()
    client = Transport(a)
    try:
        with pytest.raises(paramiko.SSHException, match='Signature verification'):
            client.start_client(timeout=10)
        assert False not in switched, 'the client switched keys on a bad signature'
        assert not client.is_authenticated()
    finally:
        client.close()
        server.close()


# a random K encodes the same as a string and as an mpint about half the time; these two do not
@pytest.mark.parametrize('K', [b'\x80' + b'\x11' * 31, b'\x00\x00' + b'\x22' * 30], ids=['top bit', 'leading zeros'])
def test_k_is_a_string_where_an_mpint_would_differ(registered, K):
    from paramiko.util import deflate_long
    assert _string(deflate_long(int.from_bytes(K, 'big'))) != _string(K)
    H, sid = b'h' * 32, b's' * 32

    class _T:
        kex_engine = pq_kex.KexMLKEM768X25519

        def _log(self, *a):
            pass

    t = _T()
    t.K, t.H, t.session_id = pq_kex.StringSecret(K), H, sid
    first = hashlib.sha256(_string(K) + H + b'A' + sid).digest()
    assert Transport._compute_key(t, 'A', 64) == first + hashlib.sha256(_string(K) + H + first).digest()
    parts = ('SSH-2.0-a', 'SSH-2.0-b', b'ic', b'is', b'ks', b'ci', b'sr')
    assert pq_kex.KexMLKEM768X25519.exchange_hash(*parts, pq_kex.StringSecret(K)) == \
        hashlib.sha256(b''.join(_string(x) for x in parts + (K,))).digest()


def test_a_classical_k_is_still_derived_as_an_mpint(registered):
    class _T:
        K = 2 ** 255 + 7
        H = b'h' * 32
        session_id = b's' * 32
        kex_engine = type('E', (), {'hash_algo': hashlib.sha256})()

        def _log(self, *a):
            pass

    from paramiko.util import deflate_long
    mpint = _string(deflate_long(_T.K))
    assert Transport._compute_key(_T(), 'A', 32) == hashlib.sha256(mpint + _T.H + b'A' + _T.session_id).digest()


def test_a_peer_without_it_gets_curve25519(registered, host_key, monkeypatch):
    seen = _spy(monkeypatch)
    classical = [k for k in Transport._preferred_kex if k != registered]
    client, server = _handshake(host_key, server_kex=classical)
    try:
        assert seen == {} and client.is_authenticated()
    finally:
        client.close()
        server.close()


class _FakeTransport:
    server_mode = False

    def __init__(self):
        self.sent = []

    def _send_message(self, m):
        self.sent.append(m)

    def _expect_packet(self, *a):
        pass


def _reply(s_reply):
    m = paramiko.Message()
    m.add_string(b'hostkey')
    m.add_string(s_reply)
    m.add_string(b'sig')
    m.rewind()
    return m


@needs_mlkem
@pytest.mark.parametrize('length', [0, 1088 + 31, 1088 + 33, 2000])
def test_a_server_message_of_the_wrong_length_ends_it(length):
    kex = pq_kex.KexMLKEM768X25519(_FakeTransport())
    kex.start_kex()
    with pytest.raises(paramiko.SSHException, match='the server sent'):
        kex.parse_next(31, _reply(b'\x01' * length))


@needs_mlkem
@pytest.mark.parametrize('length', [0, 1184 + 31, 1184 + 33, 32])
def test_a_client_message_of_the_wrong_length_ends_it(length):
    t = _FakeTransport()
    t.server_mode = True
    kex = pq_kex.KexMLKEM768X25519(t)
    kex.start_kex()
    m = paramiko.Message()
    m.add_string(b'\x01' * length)
    m.rewind()
    with pytest.raises(paramiko.SSHException, match='the client sent'):
        kex.parse_next(30, m)


@needs_mlkem
def test_an_x25519_value_of_low_order_ends_it():
    kex = pq_kex.KexMLKEM768X25519(_FakeTransport())
    kex.start_kex()
    from cryptography.hazmat.primitives.asymmetric import mlkem
    _ss, ct = mlkem.MLKEM768PublicKey.from_public_bytes(kex.c_init[:1184]).encapsulate()
    with pytest.raises(paramiko.SSHException, match='X25519'):
        kex.parse_next(31, _reply(ct + b'\x00' * 32))


def test_without_ml_kem_nothing_is_registered_and_the_reason_is_told(keep_paramiko, monkeypatch):
    monkeypatch.setattr(pq_kex, '_available', False)
    monkeypatch.setattr(pq_kex, '_why_not', 'python cryptography 43.0.0 has no ML-KEM-768 (ImportError)')
    monkeypatch.setattr(pq_kex, '_why_code', ('no_mlkem', {'version': '43.0.0', 'error': 'ImportError'}))
    before = Transport._preferred_kex
    assert pq_kex.register_pq_kex() is None
    assert Transport._preferred_kex == before and pq_kex.NAME not in Transport._kex_info
    ssh = pq_kex.key_exchange_status()['ssh']
    assert ssh == {'post_quantum': False, 'method': None,
                   'reason': 'python cryptography 43.0.0 has no ML-KEM-768 (ImportError)',
                   'reason_code': 'no_mlkem', 'reason_args': {'version': '43.0.0', 'error': 'ImportError'}}


def test_a_missing_ml_kem_module_is_found_out(monkeypatch):
    import builtins
    plain = builtins.__import__

    def no_mlkem(name, *a, **kw):
        if name.endswith('asymmetric.mlkem'):
            raise ImportError('no mlkem here')
        return plain(name, *a, **kw)

    monkeypatch.setattr(pq_kex, '_available', None)
    monkeypatch.setattr(pq_kex, '_why_not', '')
    monkeypatch.setattr(pq_kex, '_why_code', ('', {}))
    monkeypatch.setattr(builtins, '__import__', no_mlkem)
    assert pq_kex._check_available() is False
    assert 'has no ML-KEM-768 (ImportError)' in pq_kex._why_not
    assert pq_kex._why_code[0] == 'no_mlkem' and pq_kex._why_code[1]['error'] == 'ImportError'


@needs_mlkem
def test_get_paramiko_registers_it(keep_paramiko):
    from pegaprox.utils.ssh import get_paramiko
    assert get_paramiko() is paramiko
    assert Transport._preferred_kex[0] == pq_kex.NAME


@pytest.mark.parametrize('version, info, pq', [
    ('OpenSSL 3.0.13 30 Jan 2024', (3, 0, 13, 0, 0), False),
    ('OpenSSL 3.4.1 11 Feb 2025', (3, 4, 1, 0, 0), False),
    ('OpenSSL 3.5.0 8 Apr 2025', (3, 5, 0, 0, 0), True),
    ('OpenSSL 4.0.1 9 Jun 2026', (4, 0, 1, 0, 0), True),
    ('LibreSSL 4.1.0', (4, 1, 0, 0, 0), False),
])
def test_https_counts_openssl_3_5_and_newer(keep_paramiko, monkeypatch, tmp_path, version, info, pq):
    monkeypatch.setenv('OPENSSL_CONF', str(tmp_path / 'none.cnf'))
    monkeypatch.setattr(ssl, 'OPENSSL_VERSION', version)
    monkeypatch.setattr(ssl, 'OPENSSL_VERSION_INFO', info)
    status = pq_kex.key_exchange_status()
    https = status['https']
    assert https == status['https_out']
    assert https['post_quantum'] is pq and https['library'] == version
    assert https['group'] == ('X25519MLKEM768' if pq else None)
    assert (https['reason'] == '') is pq
    if not pq:
        assert https['reason'] == f'{version} has no ML-KEM; it takes OpenSSL 3.5 or newer'
        assert (https['reason_code'], https['reason_args']) == ('openssl_old', {'library': version})


@pytest.fixture
def openssl_3_5(monkeypatch):
    monkeypatch.setattr(ssl, 'OPENSSL_VERSION', 'OpenSSL 3.5.6 7 Apr 2026')
    monkeypatch.setattr(ssl, 'OPENSSL_VERSION_INFO', (3, 5, 6, 0, 0))


@pytest.mark.parametrize('groups, pq', [
    ('X25519:secp256r1:secp384r1', False),
    ('?*X25519MLKEM768 / ?*X25519:?secp256r1', True),
    ('DEFAULT:-secp521r1', True),
    (None, True),
], ids=['classical list', 'with the hybrid', 'the default list', 'no groups line'])
def test_a_groups_line_of_the_openssl_configuration_counts(keep_paramiko, openssl_3_5, monkeypatch, tmp_path,
                                                            groups, pq):
    # the line sits in a file the main configuration includes, as a distribution would place it
    (tmp_path / 'conf.d').mkdir()
    main = tmp_path / 'openssl.cnf'
    main.write_text('openssl_conf = init\n.include conf.d\n[init]\nssl_conf = ssl_sect\n')
    (tmp_path / 'conf.d' / 'tls.cnf').write_text(
        '[ssl_sect]\nsystem_default = sys\n[sys]\n# Groups = X25519\n' + (f'Groups = {groups}\n' if groups else ''))
    monkeypatch.setenv('OPENSSL_CONF', str(main))
    pq_now, why, (code, args) = pq_kex.tls_offers_pq()
    assert pq_now is pq
    if not pq:
        cnf = str(tmp_path / 'conf.d' / 'tls.cnf')
        assert why == f'{cnf} sets the TLS groups to {groups}, without X25519MLKEM768'
        assert (code, args) == ('groups_config', {'file': cnf, 'groups': groups})


def test_behind_a_reverse_proxy_the_served_https_is_up_to_it(keep_paramiko, openssl_3_5, monkeypatch, tmp_path):
    monkeypatch.setenv('OPENSSL_CONF', str(tmp_path / 'none.cnf'))
    status = pq_kex.key_exchange_status(behind_proxy=True)
    assert status['https'] == {'post_quantum': None, 'group': None, 'library': None,
                               'reason': 'a reverse proxy in front serves HTTPS; what browsers get is up to it',
                               'reason_code': 'proxy', 'reason_args': {}}
    assert status['https_out']['post_quantum'] is True
    # both ways app.py takes to plain HTTP behind a proxy
    monkeypatch.delenv('PEGAPROX_BEHIND_PROXY', raising=False)
    assert pq_kex.behind_reverse_proxy({'reverse_proxy_enabled': True})
    assert not pq_kex.behind_reverse_proxy({'reverse_proxy_enabled': False})
    monkeypatch.setenv('PEGAPROX_BEHIND_PROXY', 'true')
    assert pq_kex.behind_reverse_proxy({})


def test_nothing_in_pegaprox_narrows_the_tls_groups():
    # the default groups of OpenSSL 3.5 put X25519MLKEM768 first; one set_ecdh_curve (or a
    # set_groups once Python has it) on any context would take it away there
    narrowing = re.compile(r'\.(set_ecdh_curve|set_groups|set1_groups)\s*\(')
    hits = [f'{p.relative_to(ROOT)}:{n}' for p in sorted((ROOT / 'pegaprox').rglob('*.py'))
            for n, line in enumerate(p.read_text(errors='replace').splitlines(), 1) if narrowing.search(line)]
    hits += [str(p.relative_to(ROOT)) for p in [ROOT / 'pegaprox_multi_cluster.py']
             if p.exists() and narrowing.search(p.read_text(errors='replace'))]
    assert hits == []


@pytest.fixture
def admin(api, db, seed):
    return api.as_user(seed.user('root', role='admin'))


def test_the_server_settings_tell_the_admin(admin, keep_paramiko, monkeypatch, tmp_path):
    monkeypatch.setenv('OPENSSL_CONF', str(tmp_path / 'none.cnf'))
    monkeypatch.delenv('PEGAPROX_BEHIND_PROXY', raising=False)
    monkeypatch.setattr(ssl, 'OPENSSL_VERSION', 'OpenSSL 3.0.13 30 Jan 2024')
    monkeypatch.setattr(ssl, 'OPENSSL_VERSION_INFO', (3, 0, 13, 0, 0))
    r = admin.get('/api/settings/server')
    assert r.status_code == 200
    kx = r.get_json()['key_exchange']
    assert kx['https'] == {'post_quantum': False, 'group': None, 'library': 'OpenSSL 3.0.13 30 Jan 2024',
                           'reason': 'OpenSSL 3.0.13 30 Jan 2024 has no ML-KEM; it takes OpenSSL 3.5 or newer',
                           'reason_code': 'openssl_old', 'reason_args': {'library': 'OpenSSL 3.0.13 30 Jan 2024'}}
    assert kx['ssh']['post_quantum'] is pq_kex._check_available()
    # behind a reverse proxy the served HTTPS is that one's
    from pegaprox.core.db import get_db
    get_db().save_server_setting('reverse_proxy_enabled', True)
    kx = admin.get('/api/settings/server').get_json()['key_exchange']
    assert kx['https']['post_quantum'] is None and kx['https_out']['post_quantum'] is False
