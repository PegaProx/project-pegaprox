# -*- coding: utf-8 -*-
"""Post-quantum key exchange: SSH to the nodes and what this host's HTTPS offers.

MK Dec 2026 - paramiko only speaks classical key exchanges (curve25519, ECDH, DH). Whoever
records the SSH traffic to the nodes today can read it once a quantum computer breaks X25519,
and that traffic carries root commands and the secrets some of them pass along. OpenSSH 10,
which Proxmox VE 9 ships, offers the hybrid mlkem768x25519-sha256 (RFC 10042) and prefers it.
PegaProx offers it first as well; a node without it gets curve25519 as before. Both halves have
to be broken to read the session, so the hybrid is never weaker than curve25519 alone.

HTTPS needs no code: the ssl module takes the host's OpenSSL, and 3.5 and newer offer the
hybrid group X25519MLKEM768 first unless something narrows the groups. Nothing in PegaProx does
(tests/test_pq_key_exchange.py keeps it that way). key_exchange_status() tells an admin where
this host falls short.
"""

import hashlib
import logging
import ssl
import threading

NAME = 'mlkem768x25519-sha256'
TLS_GROUP = 'X25519MLKEM768'

_MSG_HYBRID_INIT, _MSG_HYBRID_REPLY = 30, 31
_KEM_PK_LEN, _KEM_CT_LEN, _X_LEN = 1184, 1088, 32

_lock = threading.Lock()
_registered = None  # NAME once register_pq_kex() put it in place
_available = None   # cached is_available() answer
_why_not = ''


class StringSecret(bytes):
    """K of a hybrid exchange. RFC 10042 2.4/2.5: it is a hash output, so it goes into the
    exchange hash and the key derivation as a string, where every classical method puts an mpint."""


def _raw(public_key):
    from cryptography.hazmat.primitives import serialization
    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class KexMLKEM768X25519:
    """mlkem768x25519-sha256 for paramiko, client and server side (the VNC tunnel runs a
    paramiko server, and it offers what every Transport of the process offers)."""

    name = NAME
    hash_algo = hashlib.sha256

    def __init__(self, transport):
        self.transport = transport
        self.x_key = None
        self.kem_key = None
        # both messages as sent, for the exchange hash (and the tests that recompute it)
        self.c_init = None
        self.s_reply = None

    @classmethod
    def is_available(cls):
        return _check_available()

    # -- the two messages ------------------------------------------------------------------

    def start_kex(self):
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        self.x_key = X25519PrivateKey.generate()
        if self.transport.server_mode:
            self.transport._expect_packet(_MSG_HYBRID_INIT)
            return
        from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
        from paramiko.message import Message
        self.kem_key = MLKEM768PrivateKey.generate()
        # C_INIT = C_PK2 || C_PK1: the ML-KEM encapsulation key, then the X25519 key
        self.c_init = _raw(self.kem_key.public_key()) + _raw(self.x_key.public_key())
        m = Message()
        m.add_byte(bytes([_MSG_HYBRID_INIT]))
        m.add_string(self.c_init)
        self.transport._send_message(m)
        self.transport._expect_packet(_MSG_HYBRID_REPLY)

    def parse_next(self, ptype, m):
        from paramiko.ssh_exception import SSHException
        if self.transport.server_mode and ptype == _MSG_HYBRID_INIT:
            return self._parse_init(m)
        if not self.transport.server_mode and ptype == _MSG_HYBRID_REPLY:
            return self._parse_reply(m)
        raise SSHException(f'{NAME} asked to handle packet type {ptype:d}')

    def _parse_init(self, m):
        """Server: encapsulate to the client's ML-KEM key, X25519 with its key, sign H."""
        from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey
        from paramiko.message import Message
        from paramiko.ssh_exception import SSHException
        c_init = m.get_binary()
        # the length check comes before anything reads the key (RFC 10042 2.1)
        if len(c_init) != _KEM_PK_LEN + _X_LEN:
            raise SSHException(f'{NAME}: the client sent {len(c_init)} bytes, '
                               f'{_KEM_PK_LEN + _X_LEN} expected')
        try:
            # from_public_bytes runs the encapsulation key check of FIPS 203 7.2
            k_pq, ct = MLKEM768PublicKey.from_public_bytes(c_init[:_KEM_PK_LEN]).encapsulate()
        except ValueError as e:
            raise SSHException(f'{NAME}: the client ML-KEM key was refused ({e})')
        k_cl = self._x25519(c_init[_KEM_PK_LEN:])
        self.c_init = c_init
        self.s_reply = ct + _raw(self.x_key.public_key())
        K = StringSecret(self.hash_algo(k_pq + k_cl).digest())
        t = self.transport
        server_key = t.get_server_key().asbytes()
        H = self.exchange_hash(t.remote_version, t.local_version, t.remote_kex_init, t.local_kex_init,
                               server_key, self.c_init, self.s_reply, K)
        t._set_K_H(K, H)
        sig = t.get_server_key().sign_ssh_data(H, t.host_key_type)
        r = Message()
        r.add_byte(bytes([_MSG_HYBRID_REPLY]))
        r.add_string(server_key)
        r.add_string(self.s_reply)
        r.add_string(sig)
        t._send_message(r)
        t._activate_outbound()

    def _parse_reply(self, m):
        """Client: decapsulate, X25519, recompute H and check the host key's signature on it."""
        from paramiko.ssh_exception import SSHException
        host_key = m.get_binary()
        s_reply = m.get_binary()
        sig = m.get_binary()
        if len(s_reply) != _KEM_CT_LEN + _X_LEN:
            raise SSHException(f'{NAME}: the server sent {len(s_reply)} bytes, '
                               f'{_KEM_CT_LEN + _X_LEN} expected')
        try:
            k_pq = self.kem_key.decapsulate(s_reply[:_KEM_CT_LEN])
        except ValueError as e:
            raise SSHException(f'{NAME}: decapsulation failed ({e})')
        self.kem_key = None
        k_cl = self._x25519(s_reply[_KEM_CT_LEN:])
        self.s_reply = s_reply
        K = StringSecret(self.hash_algo(k_pq + k_cl).digest())
        t = self.transport
        H = self.exchange_hash(t.local_version, t.remote_version, t.local_kex_init, t.remote_kex_init,
                               host_key, self.c_init, s_reply, K)
        t._set_K_H(K, H)
        t._verify_key(host_key, sig)
        t._activate_outbound()

    # -- the pieces both sides share -------------------------------------------------------

    def _x25519(self, peer):
        """K_CL as 32 raw bytes, with the checks of RFC 8731 3."""
        from cryptography.hazmat.primitives import constant_time
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
        from paramiko.ssh_exception import SSHException
        try:
            secret = self.x_key.exchange(X25519PublicKey.from_public_bytes(peer))
        except ValueError as e:
            raise SSHException(f'{NAME}: the peer X25519 key was refused ({e})')
        if constant_time.bytes_eq(secret, b'\x00' * 32):
            raise SSHException(f"{NAME}: the peer's X25519 value has the wrong order")
        return secret

    @classmethod
    def exchange_hash(cls, v_c, v_s, i_c, i_s, k_s, c_init, s_reply, K):
        """H of RFC 10042 2.5, every part a string, K too."""
        from paramiko.message import Message
        hm = Message()
        hm.add(v_c, v_s, i_c, i_s)
        hm.add_string(k_s)
        hm.add_string(c_init)
        hm.add_string(s_reply)
        hm.add_string(bytes(K))
        return cls.hash_algo(hm.asbytes()).digest()


def derive_key(K, H, session_id, letter, nbytes, hash_algo=hashlib.sha256):
    """RFC 4253 7.2 with K as a string: HASH(K || H || letter || session_id), then extended
    with HASH(K || H || what came so far) until nbytes are there."""
    from paramiko.message import Message
    m = Message()
    m.add_string(bytes(K))
    m.add_bytes(H)
    m.add_byte(letter if isinstance(letter, bytes) else letter.encode())
    m.add_bytes(session_id)
    out = sofar = hash_algo(m.asbytes()).digest()
    while len(out) < nbytes:
        m = Message()
        m.add_string(bytes(K))
        m.add_bytes(H)
        m.add_bytes(sofar)
        digest = hash_algo(m.asbytes()).digest()
        out += digest
        sofar += digest
    return out[:nbytes]


def _install_string_k(transport_cls):
    """paramiko's key derivation writes K as an mpint, fixed in Transport._compute_key. For a
    StringSecret it derives as RFC 10042 says; every other K goes the old way untouched."""
    if getattr(transport_cls._compute_key, '_pegaprox_string_k', False):
        return
    plain = transport_cls._compute_key

    def _compute_key(self, id, nbytes):
        if not isinstance(self.K, StringSecret):
            return plain(self, id, nbytes)
        return derive_key(self.K, self.H, self.session_id, id, nbytes, self.kex_engine.hash_algo)

    _compute_key._pegaprox_string_k = True
    transport_cls._compute_key = _compute_key


def _check_available():
    """True where this cryptography can do ML-KEM-768 and X25519 and this paramiko has the
    Transport hooks the method plugs into. Asked once per process."""
    global _available, _why_not
    if _available is not None:
        return _available
    try:
        import cryptography
        version = getattr(cryptography, '__version__', '?')
    except ImportError:
        _available, _why_not = False, 'the python cryptography package is missing'
        return False
    try:
        from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        key = MLKEM768PrivateKey.generate()
        ss, ct = key.public_key().encapsulate()
        if key.decapsulate(ct) != ss:
            raise ValueError('ML-KEM-768 did not round-trip')
        X25519PrivateKey.generate()
    except Exception as e:  # ImportError, UnsupportedAlgorithm, anything the backend says
        _available = False
        _why_not = f'python cryptography {version} has no ML-KEM-768 ({type(e).__name__})'
        return False
    try:
        from paramiko.transport import Transport
    except ImportError:
        _available, _why_not = False, 'paramiko is missing'
        return False
    hooks = ('_compute_key', '_set_K_H', '_expect_packet', '_activate_outbound', '_verify_key')
    if not isinstance(getattr(Transport, '_kex_info', None), dict) or not all(hasattr(Transport, h) for h in hooks):
        _available, _why_not = False, 'this paramiko has no key exchange hooks PegaProx knows'
        return False
    _available, _why_not = True, ''
    return True


def register_pq_kex():
    """Offer mlkem768x25519-sha256 first on every paramiko Transport this process makes from
    now on, client and server. Returns NAME, or None where this host cannot (the reason is in
    key_exchange_status()). Safe to call any number of times."""
    global _registered
    if _registered:
        return _registered
    if not _check_available():
        return None
    from paramiko.transport import Transport
    with _lock:
        if _registered:
            return _registered
        _install_string_k(Transport)
        Transport._kex_info[NAME] = KexMLKEM768X25519
        if NAME not in Transport._preferred_kex:
            Transport._preferred_kex = (NAME,) + tuple(Transport._preferred_kex)
        _registered = NAME
    logging.info(f'[SSH] key exchange {NAME} offered first (post-quantum hybrid)')
    return _registered


def tls_offers_pq():
    """Whether HTTPS here offers X25519MLKEM768: the OpenSSL behind the ssl module, 3.5 or
    newer. LibreSSL and others are not counted."""
    lib = ssl.OPENSSL_VERSION or ''
    return lib.startswith('OpenSSL ') and tuple(ssl.OPENSSL_VERSION_INFO[:3]) >= (3, 5, 0)


def key_exchange_status():
    """What this host offers for HTTPS (served and towards Proxmox VE, PBS and the other
    PegaProx instances) and for SSH to the nodes, with the reason where it is classical only."""
    https_pq = tls_offers_pq()
    ssh_pq = bool(_registered) or bool(register_pq_kex())
    return {
        'https': {
            'post_quantum': https_pq,
            'group': TLS_GROUP if https_pq else None,
            'library': ssl.OPENSSL_VERSION,
            'reason': '' if https_pq else f'{ssl.OPENSSL_VERSION} has no ML-KEM; it takes OpenSSL 3.5 or newer',
        },
        'ssh': {
            'post_quantum': ssh_pq,
            'method': NAME if ssh_pq else None,
            'reason': '' if ssh_pq else _why_not,
        },
    }
