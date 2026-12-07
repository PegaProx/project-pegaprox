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
import os
import re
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
_why_code = ('', {})  # the reason as a code and its values, for the UI to translate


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
    global _available, _why_not, _why_code
    if _available is not None:
        return _available
    try:
        import cryptography
        version = getattr(cryptography, '__version__', '?')
    except ImportError:
        _available, _why_not, _why_code = False, 'the python cryptography package is missing', ('no_cryptography', {})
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
        _why_code = ('no_mlkem', {'version': version, 'error': type(e).__name__})
        return False
    try:
        from paramiko.transport import Transport
    except ImportError:
        _available, _why_not, _why_code = False, 'paramiko is missing', ('no_paramiko', {})
        return False
    hooks = ('_compute_key', '_set_K_H', '_expect_packet', '_activate_outbound', '_verify_key')
    if not isinstance(getattr(Transport, '_kex_info', None), dict) or not all(hasattr(Transport, h) for h in hooks):
        _available, _why_not, _why_code = False, 'this paramiko has no key exchange hooks PegaProx knows', ('paramiko_hooks', {})
        return False
    _available, _why_not, _why_code = True, '', ('', {})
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


# MK Dec 2026 - the ssh_crypto hardening check, for Proxmox VE (core/manager.py) and XCP-ng
# (core/xcpng.py) alike: what the running sshd uses (sshd -T), never a marker of ours. A daemon
# whose OpenSSH has a post-quantum hybrid (ssh -Q kex of the same package) and offers none of
# them fails too: a fixed classical list, ours included until Dec 2026, takes away what OpenSSH
# 10 offers first. The names are spelled out, a group in the regex reads like a handle.
SSHD_CRYPTO_CHECK = (
    "pq=$(ssh -Q kex 2>/dev/null | grep -c -x -E "
    "'mlkem768x25519-sha256|sntrup761x25519-sha512|sntrup761x25519-sha512@openssh\\.com'); "
    "{ /usr/sbin/sshd -T 2>/dev/null || sshd -T 2>/dev/null; } | awk -v pq=\"${pq:-0}\" "
    "'/^ciphers /{seen=1; if ($0 ~ /cbc|arcfour|3des/) bad=1} /^macs /{if ($0 ~ /md5|-96/) bad=1} "
    "/^kexalgorithms /{if (pq > 0 && $0 !~ /mlkem768x25519|sntrup761x25519/) bad=1} "
    "/^gssapiauthentication yes/{bad=1} /^hostbasedauthentication yes/{bad=1} /^ignorerhosts no/{bad=1} "
    "/^permituserenvironment yes/{bad=1} END{print (seen && !bad) ? \"OK\" : \"FAIL\"}'"
)


def _openssl_config_groups():
    """(file, value) of the first Groups or Curves line in the OpenSSL configuration the ssl
    module reads (OPENSSL_CONF, else openssl.cnf next to its CA file, and what they .include),
    or None. Such a line replaces the default groups, X25519MLKEM768 with them."""
    start = os.environ.get('OPENSSL_CONF')
    if not start:
        cafile = ssl.get_default_verify_paths().openssl_cafile or ''
        start = os.path.join(os.path.dirname(cafile), 'openssl.cnf') if cafile else ''
    todo, seen = [start] if start else [], set()
    while todo and len(seen) < 32:
        path = todo.pop(0)
        if path in seen:
            continue
        seen.add(path)
        try:
            with open(path, encoding='utf-8', errors='replace') as fh:
                text = fh.read(1 << 20)
        except OSError:
            continue
        for raw in text.splitlines():
            line = raw.split('#', 1)[0].strip()
            inc = re.match(r'\.include\s*=?\s*(\S+)$', line)
            if inc:
                target = os.path.join(os.path.dirname(path), inc.group(1))
                if os.path.isdir(target):
                    todo += sorted(os.path.join(target, f) for f in os.listdir(target))
                else:
                    todo.append(target)
                continue
            m = re.match(r'(groups|curves)\s*=\s*(.+)$', line, re.I)
            if m:
                return path, m.group(2).strip()
    return None


def tls_offers_pq():
    """(True, '', ('', {})) where HTTPS through the ssl module offers X25519MLKEM768: OpenSSL
    3.5 or newer, and no Groups line of the OpenSSL configuration that leaves it out. Else
    (False, why, (code, values)). This reads the library and its configuration; it is not a
    handshake. LibreSSL and others are not counted."""
    lib = ssl.OPENSSL_VERSION or ''
    if not (lib.startswith('OpenSSL ') and tuple(ssl.OPENSSL_VERSION_INFO[:3]) >= (3, 5, 0)):
        return False, f'{lib} has no ML-KEM; it takes OpenSSL 3.5 or newer', ('openssl_old', {'library': lib})
    narrowed = _openssl_config_groups()
    if narrowed:
        path, value = narrowed
        names = {g.strip().lstrip('?*').lower() for g in re.split(r'[:/,]', value)}
        if TLS_GROUP.lower() not in names and 'default' not in names:
            return False, f'{path} sets the TLS groups to {value}, without {TLS_GROUP}', \
                ('groups_config', {'file': path, 'groups': value})
    return True, '', ('', {})


def behind_reverse_proxy(settings):
    """The same test app.py makes before it decides to serve plain HTTP."""
    return bool((settings or {}).get('reverse_proxy_enabled')) or \
        os.environ.get('PEGAPROX_BEHIND_PROXY', '').lower() in ('1', 'true', 'yes')


def key_exchange_status(behind_proxy=False):
    """What this host offers first, with the reason where it is classical only (reason in
    English, reason_code and reason_args for the UI to translate). An offer, not what a peer
    agreed on: a browser or node without the hybrid gets X25519 or curve25519.
      https      the HTTPS PegaProx serves; behind a reverse proxy that one serves it, and
                 post_quantum is None
      https_out  HTTPS from PegaProx to Proxmox VE, PBS and the other PegaProx instances
      ssh        SSH to the nodes"""
    tls_pq, tls_why, (tls_code, tls_args) = tls_offers_pq()
    out = {
        'post_quantum': tls_pq,
        'group': TLS_GROUP if tls_pq else None,
        'library': ssl.OPENSSL_VERSION,
        'reason': tls_why,
        'reason_code': tls_code,
        'reason_args': tls_args,
    }
    served = dict(out)
    if behind_proxy:
        served = {'post_quantum': None, 'group': None, 'library': None,
                  'reason': 'a reverse proxy in front serves HTTPS; what browsers get is up to it',
                  'reason_code': 'proxy', 'reason_args': {}}
    ssh_pq = bool(_registered) or bool(register_pq_kex())
    return {
        'https': served,
        'https_out': out,
        'ssh': {
            'post_quantum': ssh_pq,
            'method': NAME if ssh_pq else None,
            'reason': '' if ssh_pq else _why_not,
            'reason_code': '' if ssh_pq else _why_code[0],
            'reason_args': {} if ssh_pq else dict(_why_code[1]),
        },
    }
