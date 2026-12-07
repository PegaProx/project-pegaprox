# -*- coding: utf-8 -*-
"""Post-quantum key exchange: what SSH to the nodes and this host's HTTPS offer.

MK Dec 2026 - whoever records the SSH traffic to the nodes today can read it once a quantum
computer breaks X25519, and that traffic carries root commands and the secrets some of them
pass along. OpenSSH 10, which Proxmox VE 9 ships, offers the hybrid mlkem768x25519-sha256
(RFC 10042) and prefers it. paramiko has it since 5.1 and offers it first where python
cryptography can do ML-KEM-768 (requirements.txt asks for both); a node without it gets
curve25519 as before. Both halves have to be broken to read the session, so the hybrid is
never weaker than curve25519 alone.

HTTPS needs no code: the ssl module takes the host's OpenSSL, and 3.5 and newer offer the
hybrid group X25519MLKEM768 first unless something narrows the groups. Nothing in PegaProx does
(tests/test_pq_key_exchange.py keeps it that way). key_exchange_status() tells an admin where
this host falls short.
"""

import os
import re
import ssl

NAME = 'mlkem768x25519-sha256'
TLS_GROUP = 'X25519MLKEM768'


def ssh_offers_pq():
    """(True, '', ('', {})) where paramiko offers mlkem768x25519-sha256 first: paramiko 5.1 or
    newer, with a python cryptography that does ML-KEM-768. Else (False, why, (code, values))."""
    try:
        import paramiko
        from paramiko.transport import Transport
    except ImportError:
        return False, 'paramiko is missing', ('no_paramiko', {})
    version = str(getattr(paramiko, '__version__', '?'))
    kex = (getattr(Transport, '_kex_info', None) or {}).get(NAME)
    if kex is None:
        return False, f'paramiko {version} has no {NAME}; it takes paramiko 5.1 or newer', \
            ('paramiko_old', {'version': version})
    if NAME in tuple(getattr(Transport, '_preferred_kex', ()) or ()):
        return True, '', ('', {})
    # paramiko leaves it out of its list where cryptography cannot do ML-KEM
    try:
        import cryptography
    except ImportError:
        return False, 'the python cryptography package is missing', ('no_cryptography', {})
    cv = str(getattr(cryptography, '__version__', '?'))
    return False, f'python cryptography {cv} has no ML-KEM-768', ('no_mlkem', {'version': cv})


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
    ssh_pq, ssh_why, (ssh_code, ssh_args) = ssh_offers_pq()
    return {
        'https': served,
        'https_out': out,
        'ssh': {
            'post_quantum': ssh_pq,
            'method': NAME if ssh_pq else None,
            'reason': ssh_why,
            'reason_code': ssh_code,
            'reason_args': ssh_args,
        },
    }
