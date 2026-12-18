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
# MK Dec 2026 - in the context of the login that runs it (-C from SSH_CONNECTION): a Match block
# can turn HostbasedAuthentication or GSSAPIAuthentication on for exactly that login while the
# global section says no. All five keys, as OpenSSH 7.4 (XCP-ng 8.2) wants them; an sshd that
# takes no -C, or a run outside an SSH session, answers for the global section as before
SSHD_CRYPTO_CHECK = (
    "pq=$(ssh -Q kex 2>/dev/null | grep -c -x -E "
    "'mlkem768x25519-sha256|sntrup761x25519-sha512|sntrup761x25519-sha512@openssh\\.com'); "
    "ctx=$(echo \"$SSH_CONNECTION\" | awk -v u=\"$(id -un 2>/dev/null)\" "
    "'NF==4 && u!=\"\"{printf \"-C user=%s,host=%s,addr=%s,laddr=%s,lport=%s\", u, $1, $1, $3, $4}'); "
    "{ /usr/sbin/sshd -T $ctx 2>/dev/null || sshd -T $ctx 2>/dev/null "
    "|| /usr/sbin/sshd -T 2>/dev/null || sshd -T 2>/dev/null; } | awk -v pq=\"${pq:-0}\" "
    "'/^ciphers /{seen=1; if ($0 ~ /cbc|arcfour|3des/) bad=1} /^macs /{if ($0 ~ /md5|-96/) bad=1} "
    "/^kexalgorithms /{if (pq > 0 && $0 !~ /mlkem768x25519|sntrup761x25519/) bad=1} "
    "/^gssapiauthentication yes/{bad=1} /^hostbasedauthentication yes/{bad=1} /^ignorerhosts no/{bad=1} "
    "/^permituserenvironment yes/{bad=1} END{print (seen && !bad) ? \"OK\" : \"FAIL\"}'"
)


# MK Dec 2026 - openssl.cnf as OpenSSL's NCONF reads it. Only the section chain counts:
# openssl_conf (default section) -> its ssl_conf module -> that section's system_default ->
# the commands there, where the last Groups or Curves that OpenSSL takes wins (names without
# regard to case, as SSL_CONF reads a file); one with a list it refuses fails, and the groups
# before it stay. For a server, ECDHParameters sets the groups the same way at its place among
# them: one group, as 'automatic' and '+automatic' set nothing and a list with ':' fails the
# command (cmd_ECDHParameters in ssl_conf.c); a client context never runs it. A key set twice
# in a section keeps the later value, and a .include is read where it stands, the current
# section carried across it. Where OpenSSL would drop the whole file (a line it refuses, a
# $variable with no value) or a value is quoted, escaped or expanded, the answer is unknown
# rather than a value OpenSSL may not apply, and so it is for a group name OpenSSL 3.5 has not
# where a newer OpenSSL or a provider it loads may have it. Assumed: the other modules of the
# openssl_conf section load.
_CONF_ALNUM = frozenset('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_')
_CONF_NAME = _CONF_ALNUM | frozenset('!.%&*+,/;?@^~|-')
_CONF_QUOTES = '\'"`'
_CONF_WS = ' \t\r\n'
_CONF_FILES_MAX = 32
_CONF_DEPTH_MAX = 16
_CONF_FILE_MAX = 1 << 20
# the files of an included directory OpenSSL reads; others there are left alone
_CONF_DIR_FILE = re.compile(r'.+\.(?:conf|cnf)\Z', re.I)


# OpenSSL's own configuration modules in the order module_find() in conf_mod.c tries them
# (conf_mall.c)
_CONF_MODULES = ('oid_section', 'stbl_section', 'engines', 'alg_section', 'ssl_conf', 'providers', 'random')


# the TLS groups of OpenSSL's own providers (openssl list -all-tls-groups, with -tls1_2 and
# -tls1_3), and the curve names it takes for them as well (prime192v1, prime256v1, X25519, X448)
_TLS_GROUPS = frozenset((
    'sect163k1 K-163 sect163r1 sect163r2 B-163 sect193r1 sect193r2 sect233k1 K-233 sect233r1 B-233 '
    'sect239k1 sect283k1 K-283 sect283r1 B-283 sect409k1 K-409 sect409r1 B-409 sect571k1 K-571 sect571r1 '
    'B-571 secp160k1 secp160r1 secp160r2 secp192k1 secp192r1 P-192 prime192v1 secp224k1 secp224r1 P-224 '
    'secp256k1 secp256r1 P-256 prime256v1 secp384r1 P-384 secp521r1 P-521 brainpoolP256r1 brainpoolP384r1 '
    'brainpoolP512r1 x25519 X25519 x448 X448 ffdhe2048 ffdhe3072 ffdhe4096 ffdhe6144 ffdhe8192').split())
# 3.5 has these too, and reads every name without regard to case
_TLS_GROUPS_3_5 = frozenset(g.lower() for g in _TLS_GROUPS | {
    'brainpoolP256r1tls13', 'brainpoolP384r1tls13', 'brainpoolP512r1tls13', 'MLKEM512', 'MLKEM768', 'MLKEM1024',
    'SecP256r1MLKEM768', TLS_GROUP, 'SecP384r1MLKEM1024'})
# the names above that stand for a group under another name too (in lower case): named both
# ways it is still one group
_TLS_ALIASES = {
    'p-192': 'secp192r1', 'prime192v1': 'secp192r1', 'p-224': 'secp224r1', 'p-256': 'secp256r1',
    'prime256v1': 'secp256r1', 'p-384': 'secp384r1', 'p-521': 'secp521r1', 'k-163': 'sect163k1',
    'b-163': 'sect163r2', 'k-233': 'sect233k1', 'b-233': 'sect233r1', 'k-283': 'sect283k1',
    'b-283': 'sect283r1', 'k-409': 'sect409k1', 'b-409': 'sect409r1', 'k-571': 'sect571k1',
    'b-571': 'sect571r1'}
# what DEFAULT stands for in 3.5 (t1_lib.c), and the most key shares a list may ask for there;
# one more and OpenSSL refuses the whole list ("To many keyshares requested")
_TLS_DEFAULT_3_5 = '?*X25519MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1 / ?ffdhe2048:?ffdhe3072'
_TLS_KEY_SHARES_MAX = 4
_TLS_BLANKS = ' \t\n\v\f\r'
# provider names OpenSSL has built in; another one, or one from a module file, may bring groups
_OWN_PROVIDERS = ('default', 'base', 'legacy', 'fips', 'null')
# MaxProtocol values of a TLS context and whether they leave TLS 1.3 out (ssl_conf.c); a DTLS
# one fails on a TLS context and is not here
_TLS_MAX_VERSIONS = {'None': False, 'SSLv3': True, 'TLSv1': True, 'TLSv1.1': True, 'TLSv1.2': True,
                     'TLSv1.3': False}
_TLS_PROTOCOL_NAMES = ('ALL', 'SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3', 'DTLSv1', 'DTLSv1.2')


def _groups_refused(value):
    """Why the OpenSSL of the ssl module refuses `value` as its list of TLS groups (the
    SSL_CTX_set1_groups_list() of Groups, Curves and ECDHParameters): 'form' for the way it is
    written, 'name' for a group none of OpenSSL's own providers has, 'shares' for more key
    shares than 3.5 takes; '' where it takes it. Read as 3.0.13 and 3.5.9 do. The status reads
    the configuration from 3.5 on; the rules of the older ones are here for the tests, which
    hold the reader to the OpenSSL they run on."""
    if tuple(ssl.OPENSSL_VERSION_INFO[:2]) < (3, 5):
        # name:name, each spelled as OpenSSL spells it, and no group twice under any of its names
        names = [n.strip(_TLS_BLANKS) for n in value.split(':')]
        groups = [_TLS_ALIASES.get(n.lower(), n.lower()) if n in _TLS_GROUPS else n for n in names]
        if not all(names) or len(set(groups)) < len(groups):
            return 'form'
        return '' if all(n in _TLS_GROUPS for n in names) else 'name'
    return _groups_3_5(value)[0]


def _groups_3_5_entries(value):
    # tuples a/b:c, blanks cut off the ends of each name only. Before a name ? (left out where
    # unknown), * (a key share) and - (taken out), each once at most; DEFAULT without them. An
    # empty value is taken and leaves no group at all. None where it is not written that way
    entries = []
    for name in (n.strip(_TLS_BLANKS) for t in value.split(':') for n in t.split('/')) if value else ():
        bare = name.lstrip('?*-')
        marks = name[:len(name) - len(bare)]
        if not bare or len(set(marks)) < len(marks) or (marks and bare.lower() == 'default'):
            return None
        entries.append((marks, bare.lower()))
    return entries


def _groups_3_5(value):
    """(why, groups) for a list as OpenSSL 3.5 reads it: why as _groups_refused() says it,
    groups the ones the list leaves (None where it is refused). It goes from left to right: a
    name adds its group unless it is there already, a key share only with it; '-' takes a group
    out with its key share, and a later name puts it back."""
    entries = _groups_3_5_entries(value)
    if entries is None:
        return 'form', None
    if any('?' not in marks and name not in _TLS_GROUPS_3_5 and name != 'default' for marks, name in entries):
        return 'name', None
    groups, shares = [], set()
    for marks, name in entries:
        for how, what in _groups_3_5_entries(_TLS_DEFAULT_3_5) if name == 'default' else ((marks, name),):
            group = _TLS_ALIASES.get(what, what)
            if group not in _TLS_GROUPS_3_5:
                continue                # ?name, a name it has not
            if '-' in how:
                groups = [g for g in groups if g != group]
                shares.discard(group)
            elif group not in groups:
                groups.append(group)
                if '*' in how:
                    shares.add(group)
    if len(shares) > _TLS_KEY_SHARES_MAX:
        return 'shares', None
    return '', groups


def _conf_module(key):
    """The module a key of the openssl_conf section runs, as module_find() picks it: the name
    up to its last dot, taken as the start of a module's name (ssl, ss.x and ssl_conf.x all run
    ssl_conf; ssl_conf.a.b runs none of them, nor does SSL_CONF). None for none."""
    want = key[:key.rindex('.')] if '.' in key else key
    return next((m for m in _CONF_MODULES if m.startswith(want)), None)


class _Unsound(Exception):
    """openssl.cnf says something this reader cannot take the way OpenSSL would.

    MK Dec 2026 - the message names the file and the line, never what is written there: it
    goes into the startup log and the server settings, and a line OpenSSL refuses can be one
    that holds a PIN or a password (an engine section)."""

    def __init__(self, path, why):
        super().__init__(why)
        self.path = path


def _conf_uncomment(line):
    # a # starts the comment, outside quotes and not escaped
    i, q = 0, None
    while i < len(line):
        c = line[i]
        if c == '\\':
            i += 2
            continue
        if q:
            if c == q:
                q = None
        elif c in _CONF_QUOTES:
            q = c
        elif c == '#':
            return line[:i]
        i += 1
    return line


def _conf_name_end(s, i):
    while i < len(s) and (s[i] in _CONF_NAME or s[i] == '\\'):
        i += 2 if s[i] == '\\' else 1
    return min(i, len(s))


def _conf_ws(s, i):
    while i < len(s) and s[i] in _CONF_WS:
        i += 1
    return i


class _ConfReader:
    def __init__(self, start):
        self.start = start
        self.sections = {'default': {}}     # name -> {key: (file, value, line)}, the later key last
        self.section = 'default'
        self.lineno = 0
        self.files = 0
        self.includedir = None
        self.abspath = False
        self.dollarid = False

    def lookup(self, section, name):
        got = self.sections.get(section, {}).get(name)
        if got is None and section == 'ENV' and name in os.environ:
            return os.environ[name]
        if got is None:
            got = self.sections['default'].get(name)
        return None if got is None else got[1]

    def check_variables(self, path, value, section):
        # a $name, ${name}, $(name) or $section::name with no value so far drops the file
        i = 0
        while i < len(value):
            c = value[i]
            if c in _CONF_QUOTES:
                j = i + 1
                while j < len(value) and value[j] != c:
                    j += 2 if value[j] == '\\' else 1
                i = j + 1
            elif c == '\\':
                i += 2
            elif c == '$' and (not self.dollarid or value[i + 1:i + 2] in ('{', '(')):
                close = {'{': '}', '(': ')'}.get(value[i + 1:i + 2])
                chars = _CONF_ALNUM | ({'$'} if self.dollarid else set())
                j = k = i + 2 if close else i + 1
                while k < len(value) and value[k] in chars:
                    k += 1
                sec, name = section, value[j:k]
                if value[k:k + 2] == '::':
                    sec, j = name, k + 2
                    k = j
                    while k < len(value) and value[k] in chars:
                        k += 1
                    name = value[j:k]
                if close:
                    if value[k:k + 1] != close:
                        raise _Unsound(path, f'line {self.lineno} opens a variable it does not close')
                    k += 1
                if self.lookup(sec, name) is None:
                    raise _Unsound(path, f'line {self.lineno} names a variable with no value there')
                i = k
            else:
                i += 1

    def read(self, path, in_dir=False, depth=0):
        """False for a main file that is not there; OpenSSL then runs on its defaults."""
        if self.files >= _CONF_FILES_MAX or depth > _CONF_DEPTH_MAX:
            raise _Unsound(path, f'more than {_CONF_FILES_MAX} files, or includes deeper than {_CONF_DEPTH_MAX}')
        self.files += 1
        try:
            with open(path, 'rb') as fh:
                raw = fh.read(_CONF_FILE_MAX + 1)
        except FileNotFoundError:
            return depth > 0
        except OSError:
            if depth == 0:
                raise _Unsound(path, 'it cannot be read')
            # an include it cannot open is skipped by OpenSSL too, in this same process
            return True
        if len(raw) > _CONF_FILE_MAX:
            raise _Unsound(path, 'it is larger than 1 MiB')
        text = raw.decode('utf-8', 'replace')
        if depth == 0 and text.startswith('\ufeff'):
            text = text[1:]
        lines, pending = text.split('\n'), ''
        for n, line in enumerate(lines):
            line = pending + line.rstrip('\r')
            pending = ''
            # a line that ends in one backslash goes on in the next
            if line.endswith('\\') and not line.endswith('\\\\') and n + 1 < len(lines):
                pending = line[:-1]
                continue
            self.lineno = n + 1
            self.line(path, _conf_uncomment(line).strip(_CONF_WS), in_dir, depth)
        return True

    def line(self, path, s, in_dir, depth):
        if not s:
            return
        if s[0] == '[':
            start = ss = _conf_ws(s, 1)
            while True:
                end = _conf_name_end(s, ss)
                p = _conf_ws(s, end)
                if p < len(s) and s[p] == ']':
                    break
                if p < len(s) and ss != p:
                    ss = p
                    continue
                raise _Unsound(path, f'OpenSSL refuses line {self.lineno}')
            if '\\' in s[start:end]:
                raise _Unsound(path, f'the section name on line {self.lineno} has an escape')
            self.section = s[start:end]
            self.sections.setdefault(self.section, {})
            return
        pstart, sec = 0, self.section
        end = _conf_name_end(s, 0)
        if s[end:end + 2] == '::':
            sec, pstart = s[:end], end + 2
            end = _conf_name_end(s, pstart)
        name = s[pstart:end]
        p = _conf_ws(s, end)
        for word, then in (('.pragma', self.pragma), ('.include', self.include)):
            if name.startswith(word) and (p != pstart + len(word) or s[p:p + 1] == '='):
                # the value starts where conf_def.c takes it: after the whole name, its blanks and
                # an = with the blanks after that, also where more name characters follow the word
                # (.includex = /x includes /x, and .include/x includes nothing, the name being all)
                rest = s[p + 1:] if s[p:p + 1] == '=' else s[p:]
                then(path, rest.strip(_CONF_WS), in_dir, depth)
                return
        if s[p:p + 1] != '=':
            raise _Unsound(path, f'OpenSSL refuses line {self.lineno}')
        if '\\' in name or '\\' in sec:
            raise _Unsound(path, f'the key on line {self.lineno} has an escape')
        value = s[p + 1:].strip(_CONF_WS)
        self.check_variables(path, value, sec)
        keys = self.sections.setdefault(sec, {})
        keys.pop(name, None)
        keys[name] = (path, value, self.lineno)

    def pragma(self, path, rest, in_dir, depth):
        key, colon, val = rest.partition(':')
        key, val = key.strip(_CONF_WS), val.strip(_CONF_WS)
        if not colon or not key or not val or \
                key in ('abspath', 'dollarid') and val not in ('on', 'true', 'off', 'false'):
            raise _Unsound(path, f'OpenSSL refuses the pragma on line {self.lineno}')
        if key == 'includedir':
            self.includedir = val
        elif key in ('abspath', 'dollarid'):
            setattr(self, key, val in ('on', 'true'))

    def include(self, path, target, in_dir, depth):
        if any(c in target for c in '$\\' + _CONF_QUOTES):
            raise _Unsound(path, f'the .include on line {self.lineno} is a path OpenSSL expands')
        # config(5): OPENSSL_CONF_INCLUDE before a relative path, else the includedir pragma,
        # else the working directory; never the directory of the file that includes it
        prefix = os.environ.get('OPENSSL_CONF_INCLUDE') or self.includedir
        if prefix and not os.path.isabs(target):
            target = os.path.join(prefix, target)
        if self.abspath and not os.path.isabs(target):
            raise _Unsound(path, f'the .include on line {self.lineno} is relative where abspath is on')
        if not target:
            # stat("") finds nothing, and OpenSSL goes on without it
            return
        target = os.path.join(os.getcwd(), target)
        if not os.path.isdir(target):
            self.read(target, in_dir, depth + 1)
        elif not in_dir:
            # its .conf and .cnf files in the order of the directory, as OpenSSL reads them; a
            # directory included from one is skipped, as by OpenSSL
            try:
                names = os.listdir(target)
            except OSError:
                return
            for f in names:
                if _CONF_DIR_FILE.fullmatch(f):
                    self.read(os.path.join(target, f), True, depth + 1)

    def plain(self, entry):
        if any(c in entry[1] for c in '$\\' + _CONF_QUOTES):
            raise _Unsound(entry[0], f'the value on line {entry[2]} has quotes, escapes or variables')
        return entry[1]

    def init_section(self):
        got = self.sections['default'].get('openssl_conf')
        return (self.sections.get(self.plain(got)) if got else None) or {}

    def more_providers(self):
        """Whether the providers module loads a provider besides OpenSSL's own, whose groups
        this reader cannot know."""
        for k, v in self.init_section().items():
            if _conf_module(k) != 'providers':
                continue
            for name, sect in self.sections.get(self.plain(v), {}).items():
                if name not in _OWN_PROVIDERS or 'module' in self.sections.get(self.plain(sect), {}):
                    return True
        return False

    def system_default(self):
        """The commands of the system_default section openssl_conf -> ssl_conf names, in their
        order, as [(key, entry)]; None where OpenSSL applies none."""
        mods = [v for k, v in self.init_section().items() if _conf_module(k) == 'ssl_conf']
        if not mods:
            return None
        ssl_sect = self.sections.get(self.plain(mods[-1]))
        # the ssl_conf module fails, and OpenSSL takes none of its sections, where it names one
        # that is not there or empty (measured: the default groups then)
        if not ssl_sect or not all(self.sections.get(self.plain(v)) for v in ssl_sect.values()):
            return None
        sysd = ssl_sect.get('system_default')
        if sysd is None:
            return None
        return list(self.sections[self.plain(sysd)].items())

    def tls13_cut(self):
        """(file, version) where the system_default commands leave TLS 1.3 out, which
        X25519MLKEM768 needs: a MaxProtocol below it, or a Protocol list that takes it out
        (-TLSv1.3, -ALL). None where they do not. MK Dec 2026 - the groups alone said yes
        with MaxProtocol = TLSv1.2, and the listener only sets a minimum."""
        cmds = self.system_default()
        if not cmds:
            return None
        by_max = by_protocol = None
        for k, v in cmds:
            cmd = k.lower()
            if cmd == 'maxprotocol':
                value = self.plain(v)
                if value not in _TLS_MAX_VERSIONS:
                    raise _Unsound(v[0], f'line {v[2]} sets a MaxProtocol this reader does not know')
                by_max = (v[0], value) if _TLS_MAX_VERSIONS[value] else None
            elif cmd == 'protocol':
                for item in (t.strip(_CONF_WS) for t in self.plain(v).split(',')):
                    sign, name = (item[0], item[1:]) if item[:1] in ('+', '-') else ('+', item)
                    if name not in _TLS_PROTOCOL_NAMES:
                        raise _Unsound(v[0], f'line {v[2]} names a protocol this reader does not know')
                    if name in ('TLSv1.3', 'ALL'):
                        by_protocol = (v[0], 'no TLSv1.3') if sign == '-' else None
        return by_max or by_protocol

    def groups(self, server=True):
        cmds = self.system_default()
        if cmds is None:
            return None
        # the last command OpenSSL takes; one it refuses leaves the groups before it
        for k, v in reversed(cmds):
            cmd = k.lower()
            if cmd not in ('groups', 'curves', 'ecdhparameters') or (cmd == 'ecdhparameters' and not server):
                continue
            value = self.plain(v)
            if cmd == 'ecdhparameters' and (value.lower() in ('automatic', '+automatic') or ':' in value):
                continue
            why = _groups_refused(value)
            # the names are those of 3.5.9; a newer OpenSSL may have one more
            if why == 'name' and tuple(ssl.OPENSSL_VERSION_INFO[:2]) > (3, 5):
                raise _Unsound(v[0], f'line {v[2]} names a group OpenSSL 3.5 has not, and {ssl.OPENSSL_VERSION} '
                                     f'may have it')
            if why == 'name' and self.more_providers():
                raise _Unsound(v[0], f'line {v[2]} names a group OpenSSL has not, and a provider it loads may have it')
            if not why:
                return v[0], value
        return None


def _openssl_config_reader():
    """(start file, a _ConfReader that read it) of the OpenSSL configuration the ssl module
    reads; (start, None) when the file is not there, None when there is none to look for."""
    start = os.environ.get('OPENSSL_CONF')
    if not start:
        cafile = ssl.get_default_verify_paths().openssl_cafile or ''
        start = os.path.join(os.path.dirname(cafile), 'openssl.cnf') if cafile else ''
    if not start:
        return None
    r = _ConfReader(start)
    try:
        return start, (r if r.read(start) else None)
    except _Unsound:
        raise
    except Exception as e:      # a diagnostic: what it does not expect is unknown, never a crash
        raise _Unsound(start, f'the reader stopped on it ({type(e).__name__})')


_UNREAD = object()


def _openssl_config_tls13_cut(got=_UNREAD):
    """(file, version) where the OpenSSL configuration leaves TLS 1.3 out (_ConfReader.tls13_cut),
    None where it does not. Raises _Unsound where that cannot be told. `got`: what
    _openssl_config_reader() returned, when the caller read it already."""
    if got is _UNREAD:
        got = _openssl_config_reader()
    if not got or got[1] is None:
        return None
    try:
        return got[1].tls13_cut()
    except _Unsound:
        raise
    except Exception as e:
        raise _Unsound(got[0], f'the reader stopped on it ({type(e).__name__})')


def _openssl_config_groups(server=True, got=_UNREAD):
    """(file, value) of the Groups or Curves line that applies to the TLS of the ssl module:
    the last one OpenSSL takes in the system_default section openssl_conf -> ssl_conf names, in
    the OpenSSL configuration the module reads (OPENSSL_CONF, else openssl.cnf next to its CA
    file, and what that includes); for a server context (`server`) an ECDHParameters line of
    one group as well. None when none applies, and when the file is not there. Such a line
    replaces the default groups, X25519MLKEM768 with them. Raises _Unsound where the answer
    cannot be told; nothing else. `got` as for _openssl_config_tls13_cut."""
    if got is _UNREAD:
        got = _openssl_config_reader()
    if not got or got[1] is None:
        return None
    try:
        return got[1].groups(server)
    except _Unsound:
        raise
    except Exception as e:      # a diagnostic: what it does not expect is unknown, never a crash
        raise _Unsound(got[0], f'the reader stopped on it ({type(e).__name__})')


def _groups_keep_hybrid(value):
    """Whether a Groups list OpenSSL 3.5 takes keeps X25519MLKEM768: named or in DEFAULT, and
    not taken out after that by a '-X25519MLKEM768' (a later name puts it back). A ?name with a
    blank or a comma in it is one name OpenSSL has not, and adds nothing."""
    return TLS_GROUP.lower() in (_groups_3_5(value)[1] or ())


def tls_offers_pq(server=True):
    """(True, '', ('', {})) where HTTPS through the ssl module offers X25519MLKEM768: OpenSSL
    3.5 or newer, and no Groups line of the OpenSSL configuration that leaves it out (for a
    server context, `server`, no ECDHParameters line either). Else (False, why, (code,
    values)), or (None, why, ...) where the configuration cannot be read the way OpenSSL
    reads it. This reads the library and its configuration; it is not a handshake. LibreSSL
    and others are not counted."""
    lib = ssl.OPENSSL_VERSION or ''
    if not (lib.startswith('OpenSSL ') and tuple(ssl.OPENSSL_VERSION_INFO[:3]) >= (3, 5, 0)):
        return False, f'{lib} has no ML-KEM; it takes OpenSSL 3.5 or newer', ('openssl_old', {'library': lib})
    try:
        # MK Dec 2026 - the configuration is read once for both questions
        got = _openssl_config_reader()
        narrowed = _openssl_config_groups(server, got)
        cut = _openssl_config_tls13_cut(got)
    except _Unsound as e:
        return None, f'whether {e.path} keeps {TLS_GROUP} cannot be told: {e}', \
            ('groups_unknown', {'file': e.path})
    if cut:
        path, version = cut
        return False, f'{path} limits TLS to {version}, and {TLS_GROUP} takes TLS 1.3', \
            ('tls13_off', {'file': path, 'version': version})
    if narrowed:
        path, value = narrowed
        if not _groups_keep_hybrid(value):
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
    def tls(server):
        pq, why, (code, args) = tls_offers_pq(server)
        return {
            # None: the OpenSSL configuration cannot be read the way OpenSSL reads it
            'post_quantum': pq,
            'group': TLS_GROUP if pq else None,
            'library': ssl.OPENSSL_VERSION,
            'reason': why,
            'reason_code': code,
            'reason_args': args,
        }

    # a server context and a client one: ECDHParameters narrows the first only
    out = tls(False)
    served = tls(True)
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


def startup_lines(status):
    """What app.py prints at startup for a key_exchange_status(): SSH, the HTTPS PegaProx serves
    with this host's OpenSSL (behind a reverse proxy the browsers get what that one does), and
    the outgoing HTTPS where it differs, as an ECDHParameters line narrows only the served one."""
    ssh = status['ssh']
    lines = [f"  ✓ SSH key exchange {ssh['method']} (post-quantum hybrid)" if ssh['post_quantum']
             else f"  ⚠ SSH key exchange classical only - {ssh['reason']}"]
    for which, label in (('https', 'HTTPS key exchange'), ('https_out', 'Outgoing HTTPS key exchange')):
        kx = status[which]
        if which == 'https_out' and kx == status['https']:
            continue
        if kx['post_quantum']:
            lines.append(f"  ✓ {label} {kx['group']} (post-quantum hybrid, {kx['library']})")
        elif kx['post_quantum'] is None:
            lines.append(f"  ⚠ {label} cannot be told - {kx['reason']}")
        else:
            lines.append(f"  ⚠ {label} classical only - {kx['reason']}")
    return lines
