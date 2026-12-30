# -*- coding: utf-8 -*-
"""
Incus member system settings - Layer 5
The DNS servers, the hosts file and the timezone of an Incus member over SSH.

MK Dec 2026 - Incus support, phase 4c (#542). Mixed into IncusManager:

  get_node_dns(node, caller)      the resolvers and search domains of /etc/resolv.conf in the
                                  shape of Proxmox VE (search, dns1-dns3), its digest, and
                                  who owns the file: a link and its target, systemd-resolved,
                                  NetworkManager, netplan, resolvconf, cloud-init, a DHCP
                                  client of the member (dhclient, dhcpcd), or nobody
  update_node_dns(node, cfg, caller)
                                  only where nobody owns it (D26): a plain file, no manager
                                  running or configured. Else 409 INCUS_DNS_MANAGED naming it.
                                  The nameserver, search and domain lines are replaced, the
                                  rest of the file is kept
  get_node_hosts(node, caller)    /etc/hosts as text with its digest, and whether cloud-init
                                  puts it back at boot (manage_etc_hosts). A file that is no
                                  UTF-8 is shown, not written (saving what is shown would
                                  change the bytes it cannot show)
  update_node_hosts(node, text, digest, caller)
  get_node_time(node, caller)     timezone, localtime and time as Proxmox VE gives them, and
                                  NTP active and synchronized from `timedatectl show`
  update_node_time(node, tz, digest, caller)
                                  `timedatectl set-timezone`, only for a zone the member has
                                  under /usr/share/zoneinfo. The clock is never set

A network config (netplan, systemd-networkd, ifupdown, NetworkManager) is never edited: the
bridges and NICs of a member carry the traffic of the cluster.

Every read is one script of constants run as the login (no sudo), under a `timeout` of the
member's own, through _ssh_exec of incus_ssh (a name that is no member reaches nothing). It
prints its facts as @-lines and ends with @end; an answer without it was not read. A file is
read whole up to FILE_MAX: what was read is what its digest (SHA-256) is of, and a write goes
with that digest. A read that did not answer is an UnreadDict with the status and code of
that attempt, never an empty list of servers, an empty hosts file or UTC. A config of
cloud-init the login may not read (installers leave some 0600) is read once more as root
(sudo -n), its keys of resolv.conf and hosts only (CI_READ); where that fails too it stays
unread.

Every write is one script of constants as root (sudo -n for a login that is not root). What
it writes goes on its stdin, never into its line: the digest the write is bound to, the
digest of what is sent, then the text (or the zone). It reads the file (the zone) first, as
the login: one that changed since it was shown is refused before anything is sent, one that
would change nothing sends nothing. On the member, in that one command: a link or a file
that is not regular is refused, the text goes into a temp file of a random name in the same
directory, is checked against its digest, gets 0644 root:root and is synced to disk, the
managers of resolv.conf are checked once more, the file is compared with the bound digest
and only then renamed over (rename(2) onto the path, mv -T). The compare and the rename are
milliseconds apart in that command; another program that changes the file in between has
its change replaced (no lock of PegaProx binds another writer). Every exit before the
rename removes that temp file, and only it; a command the member's timeout has to kill
(SIGKILL, MEMBER_KILL after its TERM) leaves it behind as <file>.pegaprox.<random>, which
nothing reads and no later write removes. The timezone is checked under /usr/share/zoneinfo
and against the bound digest in the command that sets it.

A write whose answer was lost (no exit status, a broken channel, a time-out, an answer that
does not end as the command ends) is never sent again. It is read back once the member's own
timeout of the command has passed, counted from when the command was handed to the member
(exec_command came back after the connect), or from when the loss was seen where it never
came back: the new digest is done, the old one is not, anything else or a read back that
failed or raised is unknown (504 INCUS_WRITE_UNKNOWN) and nothing more is done. From when
the loss was seen the claim of that file stays, LOST_HOLD seconds, unless it read back as
done. Failure texts name neither the login nor an address of the member. The audit rows are
the routes' (api/nodes.py).
"""
import base64
import binascii
import hashlib
import ipaddress
import re
import shlex
import time
import unicodedata

from pegaprox.core import ha

# seconds. The member's own timeout ends a command (MEMBER_LIMIT, then MEMBER_KILL) well
# before PegaProx stops reading; a lost write is read back SETTLE after that deadline, counted
# from when the command was handed to the member (_sys_back)
READ_TIMEOUT = 30
WRITE_TIMEOUT = 30
MEMBER_LIMIT = 15
MEMBER_KILL = 3
SETTLE = 2
LOST_HOLD = 60.0

FILE_MAX = 65536            # what PegaProx reads of a file and writes into one
LINE_MAX = 4096
SEARCH_MAX = 6
SEARCH_CHARS = 256
SERVERS_MAX = 3             # dns1-dns3, as Proxmox VE (and glibc's MAXNS)
LINK_MAX = 300
CI_LINES = 16               # lines of its keys PegaProx takes of one cloud-init config
CLAIM_KIND = 'member-system'

UNREAD = 'INCUS_SYSTEM_UNREAD'
DNS_MANAGED = 'INCUS_DNS_MANAGED'
CHANGED = 'INCUS_CHANGED'
DIGEST_REQUIRED = 'INCUS_DIGEST_REQUIRED'
BAD_REQUEST = 'INCUS_BAD_REQUEST'
FILE_LINK = 'INCUS_FILE_LINK'
NOT_UTF8 = 'INCUS_FILE_NOT_UTF8'
TOO_LARGE = 'INCUS_FILE_TOO_LARGE'
NO_ZONE = 'INCUS_NO_ZONE'
BUSY = 'INCUS_SYSTEM_BUSY'
WRITE_FAILED = 'INCUS_WRITE_FAILED'
WRITE_LOST = 'INCUS_WRITE_LOST'
WRITE_UNKNOWN = 'INCUS_WRITE_UNKNOWN'
SUDO_REFUSED = 'INCUS_SSH_SUDO'
CONFINED = 'INCUS_CONFINED'

# what the commands of a write exit with before anything was replaced or set
RC_INPUT = 80               # stdin did not carry what the command reads
RC_LINK = 81                # a link, or no regular file
RC_CHANGED = 82             # not the digest the write was bound to
RC_MANAGED = 83             # a manager owns /etc/resolv.conf
RC_UNREAD = 84              # what decides could not be read
RC_TEMP = 85                # the temp file could not be made, filled or set
RC_TORN = 86                # what arrived is not what was sent
RC_RENAME = 87              # the rename failed: the file is as it was
RC_NO_ZONE = 88
RC_SET_FAILED = 89          # timedatectl set-timezone failed: read back
NOT_WRITTEN = (RC_INPUT, RC_LINK, RC_CHANGED, RC_MANAGED, RC_UNREAD, RC_TEMP, RC_TORN, RC_RENAME, RC_NO_ZONE)

EMPTY_DIGEST = hashlib.sha256(b'').hexdigest()

# the files, constants only
RESOLV = '/etc/resolv.conf'
HOSTS = '/etc/hosts'
CLOUD_CFGS = '/etc/cloud/cloud.cfg /etc/cloud/cloud.cfg.d/*.cfg'
CLOUD_DIRS = '/etc/cloud /etc/cloud/cloud.cfg.d'
NETPLAN = '/etc/netplan'
RESOLVCONF_BINS = '/sbin/resolvconf /usr/sbin/resolvconf'
ZONEINFO = '/usr/share/zoneinfo'
PROC_ONE = '/proc/1/status'     # hidden from the login where /proc is mounted with hidepid

# -- the scripts (POSIX sh, as the member's sh -c runs them) -----------------------------------

# $f: a link and its target, then what it is, its digest and its bytes (one more than PegaProx
# takes, so a larger file is seen as one)
_FILE_FACTS = rf"""if [ -L "$f" ]; then printf '@link %s\n' "$(readlink -- "$f" | tr -d '\n' | head -c {LINK_MAX})"; fi
if [ ! -e "$f" ]; then echo @absent
elif [ ! -f "$f" ]; then echo @odd
elif [ ! -r "$f" ]; then echo @unreadable
else s=$(sha256sum < "$f") || exit {RC_UNREAD}; printf '@sha %s\n' "${{s%% *}}"
b=$(head -c {FILE_MAX + 1} -- "$f" | base64 -w0) || exit {RC_UNREAD}; printf '@body %s\n' "$b"
fi
"""
# the keys of cloud-init that decide on resolv.conf and hosts, per file in the order cloud-init
# reads them (the last one wins). A directory the login may not list is unread as a file it may
# not read is (its glob would stay unexpanded and say nothing), a key in quotes as YAML has it
# ("manage_resolv_conf":) is that key, and a file with more than CI_LINES such lines says so
# (@ci_cut) instead of dropping the rest
_CI_GREP = (r'''"^[\"']?manage_(resolv_conf|etc_hosts)([^A-Za-z0-9_]|\$)'''
            r'''|^[[:space:]]*-[[:space:]]*\[?[[:space:]]*update_etc_hosts([^A-Za-z0-9_]|\$)"''')
_CI_FACTS = rf"""for d in {CLOUD_DIRS}; do if [ -d "$d" ] && ! {{ [ -r "$d" ] && [ -x "$d" ]; }}; then printf '@ci_unread %s\n' "$d"; fi; done
for c in {CLOUD_CFGS}; do
[ -f "$c" ] || continue
if [ -r "$c" ]; then grep -Ei {_CI_GREP} -- "$c" | head -n {CI_LINES + 1} | {{ n=0; while IFS= read -r l; do n=$((n + 1)); if [ "$n" -gt {CI_LINES} ]; then printf '@ci_cut %s\n' "$c"; break; fi; printf '@ci %s\t%s\n' "$c" "$l"; done; }}
else printf '@ci_unread %s\n' "$c"; fi
done
"""
# a DHCP client of the member itself (not one in a container of it: its NSpid names a second
# pid) that rewrites resolv.conf at each lease; {found} runs with its name in $n. One whose status
# is gone by then has ended; one without an NSpid line counts. Where the processes of root are
# hidden from the login (hidepid), it is not known
_DHCP_SCAN = r"""for p in /proc/[0-9]*; do {{ read -r n < "$p/comm"; }} 2>/dev/null || continue; case "$n" in dhclient*|dhcpcd*) ;; *) continue;; esac; s=$(grep '^NSpid:' "$p/status" 2>/dev/null); [ "$?" -le 1 ] || continue; set -- $s; [ "$#" -gt 2 ] || {found}; done"""
_DHCP_READ = _DHCP_SCAN.format(found=r'''printf '@dhcp %s\n' "$n"''')
_DNS_FACTS = rf"""if command -v systemctl >/dev/null 2>&1; then systemctl is-active --quiet NetworkManager 2>/dev/null; printf '@nm %s\n' "$?"; else echo '@nm none'; fi
if [ -d {NETPLAN} ]; then if [ -r {NETPLAN} ] && [ -x {NETPLAN} ]; then for y in {NETPLAN}/*.yaml; do if [ -e "$y" ]; then echo '@netplan yes'; break; fi; done; else echo '@netplan unknown'; fi; fi
for r in {RESOLVCONF_BINS}; do if [ -x "$r" ]; then printf '@resolvconf %s\n' "$r"; break; fi; done
if [ -r {PROC_ONE} ]; then {_DHCP_READ}; else echo '@dhcp unknown'; fi
"""
DNS_READ = f'f={RESOLV}\n' + _FILE_FACTS + _DNS_FACTS + _CI_FACTS + 'echo @end\n'
HOSTS_READ = f'f={HOSTS}\n' + _FILE_FACTS + _CI_FACTS + 'echo @end\n'
# as root, where the login could not read a config of cloud-init: the lines of those keys only
CI_READ = _CI_FACTS + 'echo @end\n'
TIME_READ = rf"""t=$(timedatectl show 2>&1) || {{ printf '%s\n' "$t" | tail -n 3 >&2; exit {RC_UNREAD}; }}
printf '%s\n' "$t" | grep -E '^(Timezone|NTP|NTPSynchronized|CanNTP)=' | while IFS= read -r l; do printf '@kv %s\n' "$l"; done
printf '@date %s\n' "$(date '+%s %z')"
echo @end
"""

# stdin of a file write: the digest it is bound to, the digest of the text, then the text
_WRITE_HEAD = rf"""IFS= read -r want || exit {RC_INPUT}
IFS= read -r new || exit {RC_INPUT}
case "$want$new" in *[!0-9a-f]*) exit {RC_INPUT};; esac
[ "${{#want}}" -eq 64 ] && [ "${{#new}}" -eq 64 ] || exit {RC_INPUT}
[ -L "$f" ] && exit {RC_LINK}
[ ! -e "$f" ] || [ -f "$f" ] || exit {RC_LINK}
"""
# a manager of resolv.conf, again in the command that writes it, right before the compare and the
# rename (the header is bound by the digest). cloud-init as the read takes it: a line of its key
# that is not `key:` in one of the forms read here, or a value that is neither true nor false,
# is not known
_DHCP_OWNED = _DHCP_SCAN.format(found=r"""{ printf '@managed dhcp\n@client %s\n' "$n"; exit """ + f'{RC_MANAGED}; }}')
_CI_RESOLV_KEY = r"""^(manage_resolv_conf|\"manage_resolv_conf\"|'manage_resolv_conf')[[:blank:]]*:"""
_DNS_OWNED = rf"""if command -v systemctl >/dev/null 2>&1; then systemctl is-active --quiet NetworkManager 2>/dev/null; case $? in 0) echo '@managed NetworkManager'; exit {RC_MANAGED};; 3|4) ;; *) exit {RC_UNREAD};; esac; fi
if [ -d {NETPLAN} ]; then {{ [ -r {NETPLAN} ] && [ -x {NETPLAN} ]; }} || exit {RC_UNREAD}; for y in {NETPLAN}/*.yaml; do if [ -e "$y" ]; then echo '@managed netplan'; exit {RC_MANAGED}; fi; done; fi
for r in {RESOLVCONF_BINS}; do if [ -x "$r" ]; then echo '@managed resolvconf'; exit {RC_MANAGED}; fi; done
[ -r {PROC_ONE} ] || exit {RC_UNREAD}
{_DHCP_OWNED}
for d in {CLOUD_DIRS}; do [ ! -d "$d" ] || {{ [ -r "$d" ] && [ -x "$d" ]; }} || exit {RC_UNREAD}; done
v=
for c in {CLOUD_CFGS}; do [ -f "$c" ] || continue; [ -r "$c" ] || exit {RC_UNREAD}
a=$(grep -Eic "^[\"']?manage_resolv_conf([^A-Za-z0-9_]|\$)" -- "$c"); [ $? -le 1 ] || exit {RC_UNREAD}
k=$(grep -Eic "{_CI_RESOLV_KEY}" -- "$c"); [ "$a" = "$k" ] || exit {RC_UNREAD}
l=$(grep -Ei "{_CI_RESOLV_KEY}" -- "$c" | tail -n 1); [ -z "$l" ] || v=$l; done
v=${{v#*:}}; v=${{v%%#*}}; v=$(printf %s "$v" | tr -d " \t\r\"'" | tr '[:upper:]' '[:lower:]')
case "$v" in true|yes|on|1) echo '@managed cloud-init'; exit {RC_MANAGED};; ''|false|no|off|0|null|'~') ;; *) exit {RC_UNREAD};; esac
"""
# the temp file is this write's (mktemp's random name): every exit before the rename removes it.
# A signal there is exit 1, not a code that says nothing was written: PegaProx reads back. It is
# synced before the rename, so a power cut after that leaves the old file or the new one, not an
# empty one
_WRITE_TEMP = rf"""tmp=$(mktemp "$f.pegaprox.XXXXXXXXXX") || exit {RC_TEMP}
trap 'rm -f -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM PIPE
cat > "$tmp" || exit {RC_TEMP}
got=$(sha256sum < "$tmp") || exit {RC_TEMP}
[ "${{got%% *}}" = "$new" ] || exit {RC_TORN}
chmod 0644 "$tmp" && chown 0:0 "$tmp" || exit {RC_TEMP}
sync -- "$tmp" || exit {RC_TEMP}
"""
# the rename is rename(2) onto the path (-T, GNU mv as Debian and Ubuntu have it): a
# directory that took the place of the file makes it fail, where a plain mv would move the temp
# file into it and end with 0
_WRITE_SWAP = rf"""[ -L "$f" ] && exit {RC_LINK}
if [ -e "$f" ]; then [ -f "$f" ] || exit {RC_LINK}; have=$(sha256sum < "$f") || exit {RC_UNREAD}; osz=$(wc -c < "$f") || exit {RC_UNREAD}
else have=$(printf '' | sha256sum); osz=0; fi
[ "${{have%% *}}" = "$want" ] || exit {RC_CHANGED}
mv -f -T -- "$tmp" "$f" || exit {RC_RENAME}
trap - EXIT HUP INT TERM PIPE
printf '@old_size %s\n@digest %s\n@end\n' "$osz" "$new"
"""
DNS_WRITE = f'f={RESOLV}\n' + _WRITE_HEAD + _WRITE_TEMP + _DNS_OWNED + _WRITE_SWAP
HOSTS_WRITE = f'f={HOSTS}\n' + _WRITE_HEAD + _WRITE_TEMP + _WRITE_SWAP
# stdin: the digest of the zone it is bound to, then the zone
TIME_WRITE = rf"""IFS= read -r want || exit {RC_INPUT}
IFS= read -r tz || exit {RC_INPUT}
case "$want" in *[!0-9a-f]*) exit {RC_INPUT};; esac
[ "${{#want}}" -eq 64 ] || exit {RC_INPUT}
case "$tz" in ''|-*|*..*|*[!A-Za-z0-9_+/-]*) exit {RC_INPUT};; esac
[ -f "{ZONEINFO}/$tz" ] || exit {RC_NO_ZONE}
cur=$(timedatectl show -p Timezone --value) || exit {RC_UNREAD}
have=$(printf %s "$cur" | sha256sum)
[ "${{have%% *}}" = "$want" ] || exit {RC_CHANGED}
trap 'exit 1' HUP INT TERM PIPE
timedatectl set-timezone "$tz" || exit {RC_SET_FAILED}
printf '@timezone %s\n@end\n' "$tz"
"""

_DIGEST_RE = re.compile(r'^[0-9a-f]{64}\Z')
_ZONE_RE = re.compile(r'^(?:UTC|(?:Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific|Etc)'
                      r'(?:/[A-Za-z][A-Za-z0-9_+-]{0,39}){1,2})\Z')
_LABEL_RE = re.compile(r'^(?!-)[A-Za-z0-9-]{1,63}(?<!-)\Z')
# a key of cloud-init as the scripts take it: `key:`, the key bare or in a matching pair of quotes.
# _CI_LIKE_RE is any line that starts as one; such a line of a key that is no `key:` is not known
_CI_KEY_RE = re.compile(r'''^(["']?)(manage_resolv_conf|manage_etc_hosts)\1[ \t]*:(.*)$''', re.I)
_CI_LIKE_RE = re.compile(r'''^["']?(manage_resolv_conf|manage_etc_hosts)(?![A-Za-z0-9_])''', re.I)
_CI_MODULE_RE = re.compile(r'^\s*-\s*\[?\s*update_etc_hosts(?:[^A-Za-z0-9_]|$)', re.I)
# what cloud-init takes for true and for false (a YAML bool, or 1 and 0); anything else is not known
_TRUE = ('true', 'yes', 'on', '1')
_HOSTS_TRUE = _TRUE + ('localhost', 'template')
_FALSE = ('false', 'no', 'off', '0', '', 'null', '~')

# a generator header of resolv.conf, in its first comment lines: (needle, manager, its name)
_HEADERS = (('networkmanager', 'NetworkManager', 'NetworkManager'),
            ('systemd-resolved', 'systemd-resolved', 'systemd-resolved'), ('resolvconf', 'resolvconf', 'resolvconf'),
            ('cloud-init', 'cloud-init', 'cloud-init'), ('manage-resolv-conf', 'cloud-init', 'cloud-init'),
            ('manage_resolv_conf', 'cloud-init', 'cloud-init'), ('dhcpcd', 'dhcp', 'dhcpcd'))
_LINKS = (('systemd/resolve', 'systemd-resolved'), ('networkmanager', 'NetworkManager'),
          ('resolvconf', 'resolvconf'))


def _fail(message, status, code, **extra):
    return dict({'success': False, 'error': str(message)[:400], 'http_status': status, 'code': code}, **extra)


def _bad(message, field):
    return _fail(message, 400, BAD_REQUEST, field=field)


def _digest_of(digest, what):
    """(the digest, None) a write is bound to, or (None, its 400)."""
    if digest in (None, ''):
        return None, _fail(f'A change of {what} goes with the digest of {what} as it was shown: load it and send '
                           f'its digest', 400, DIGEST_REQUIRED, field='digest')
    if not isinstance(digest, str) or not _DIGEST_RE.match(digest):
        return None, _bad('digest is the 64 hex digits of the digest of the read', 'digest')
    return digest, None


def _facts(out, ended=True):
    """{name: [values]} of the @-lines of an answer, None when it did not end with @end (ended:
    a refusal says why before its exit, without one). A banner of the login's shell may come
    first: it is no @-line, or a value before ours."""
    facts = {}
    for line in str(out or '').splitlines():
        if not line.startswith('@'):
            continue
        name, _, value = line[1:].partition(' ')
        facts.setdefault(name, []).append(value)
    return facts if 'end' in facts or not ended else None


def _last(facts, name):
    got = facts.get(name)
    return got[-1] if got else None


def _printable(text, limit=LINK_MAX):
    return ''.join(ch if ch.isprintable() else '?' for ch in str(text or ''))[:limit]


def _file_of(facts):
    """(bytes or None, digest, None) of the file a read printed, or (None, None, why).
    A file that is not there reads as empty: no bytes, the digest of none."""
    if 'absent' in facts:
        return b'', EMPTY_DIGEST, None
    if 'odd' in facts:
        return None, None, 'it is no regular file'
    if 'unreadable' in facts:
        return None, None, 'the SSH login may not read it'
    sha, body = _last(facts, 'sha'), _last(facts, 'body')
    if sha is None or body is None or not _DIGEST_RE.match(sha):
        return None, None, 'the member printed no content for it'
    try:
        data = base64.b64decode(body.encode('ascii'), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return None, None, 'what the member printed of it could not be decoded'
    if len(data) > FILE_MAX:
        return None, None, 'too large'
    if hashlib.sha256(data).hexdigest() != sha:
        return None, None, 'it changed while it was read'
    return data, sha, None


def _ci_value(raw):
    v = raw.split('#', 1)[0]
    return ''.join(ch for ch in v if ch not in ' \t\r"\'').lower()


def _cloud_init(facts, key, true):
    """(on, the file that set it, why not known or None, module) of a key of cloud-init: the
    last file that sets it wins, as cloud-init merges cloud.cfg and cloud.cfg.d; on is whether it
    is one of `true`. Not known: a config (or a directory of them) that could not be read or was
    cut, a line of the key that is no `key:`, a value neither true nor false. module: whether
    the update_etc_hosts module is listed."""
    on, where, module, odd = False, None, False, False
    for row in facts.get('ci') or ():
        path, _, line = row.partition('\t')
        if _CI_MODULE_RE.match(line):
            module = True
            continue
        m = _CI_KEY_RE.match(line)
        if m is None:
            like = _CI_LIKE_RE.match(line)
            odd = odd or bool(like and like.group(1).lower() == key)
        elif m.group(2).lower() == key:
            v = _ci_value(m.group(3))
            if v in true:
                on, where = True, path
            elif v in _FALSE:
                on, where = False, None
            else:
                odd = True
    why = None
    if facts.get('ci_unread'):
        why = 'a cloud-init config could not be read'
    elif facts.get('ci_cut'):
        why = f'a cloud-init config has more than {CI_LINES} lines of its keys'
    elif odd:
        why = f'a cloud-init config sets {key} in a form PegaProx does not read'
    return on, _printable(where, 200) if where else None, why, module


def _resolv_view(data):
    """search, dns1-dns3 of resolv.conf as glibc reads them: the first three nameservers, the
    last search or domain line."""
    servers, search = [], ''
    # lines end at a newline only, as _resolv_with and glibc take them: a U+2028 or
    # a form feed in a comment does not make the rest of it a nameserver line
    for line in data.decode('utf-8', 'replace').split('\n'):
        words = line.split()
        if not words:
            continue
        if words[0] == 'nameserver' and len(words) > 1:
            servers.append(_printable(words[1], 64))
        elif words[0] in ('search', 'domain'):
            search = _printable(' '.join(words[1:]), SEARCH_CHARS)
    out = {'search': search}
    for i, s in enumerate(servers[:SERVERS_MAX], 1):
        out[f'dns{i}'] = s
    return out


def _resolv_with(data, servers, search):
    """resolv.conf `data` with its nameserver, search and domain lines replaced by these, where
    the first of them was (else at the end); comments, options and the rest kept as they are.
    Lines end at a newline only, as glibc reads the file: a form feed, a CR or a U+2028 inside
    a kept line stays in it."""
    keep, at = [], None
    lines = data.decode('utf-8', 'surrogateescape').split('\n')
    if lines[-1] == '':
        lines.pop()
    for line in lines:
        words = line.split()
        if words and words[0] in ('nameserver', 'search', 'domain'):
            if at is None:
                at = len(keep)
            continue
        keep.append(line)
    block = ([f'search {search}'] if search else []) + [f'nameserver {s}' for s in servers]
    at = len(keep) if at is None else at
    return ('\n'.join(keep[:at] + block + keep[at:]) + '\n').encode('utf-8', 'surrogateescape')


def _header_owner(data):
    """(manager, its name) a generator header names, or (None, None)."""
    for line in data.decode('utf-8', 'replace').split('\n')[:12]:
        s = line.strip()
        if not s:
            continue
        if not s.startswith(('#', ';')):
            break
        low = s.lower()
        for needle, who, name in _HEADERS:
            if needle in low:
                return who, name
    return None, None


def _dns_owner(facts, data, node):
    """(manager or None, its text) of /etc/resolv.conf: None only where every fact that
    would tell was read and none names one."""
    link = _last(facts, 'link')
    if link is not None:
        target = _printable(link)
        who = next((w for needle, w in _LINKS if needle in target.lower()), None)
        if who:
            return who, f'{who} (it is a link to {target})'
        return 'link', f'a link (to {target})'
    if 'odd' in facts:
        return 'not-a-file', 'something else than a file (it is no regular file)'
    who, name = _header_owner(data or b'')
    if who:
        return who, f'{name} (its header says it generated the file)'
    on, where, ci_why, _module = _cloud_init(facts, 'manage_resolv_conf', _TRUE)
    if on:
        return 'cloud-init', f'cloud-init (manage_resolv_conf in {where})'
    nm, netplan = _last(facts, 'nm'), _last(facts, 'netplan')
    if nm == '0':
        return 'NetworkManager', f'NetworkManager (it runs on {node} and writes the file)'
    if netplan == 'yes':
        return 'netplan', f'netplan (the network configuration in {NETPLAN} holds the DNS servers of {node})'
    rc = _last(facts, 'resolvconf')
    if rc:
        return 'resolvconf', f'resolvconf ({_printable(rc, 64)} is installed)'
    # a DHCP client writes the servers of each lease into the file (dhclient where
    # no resolvconf takes them, dhcpcd with its hook)
    dhcp = [c for c in facts.get('dhcp') or () if c != 'unknown']
    if dhcp:
        client = _printable(dhcp[0], 32)
        return 'dhcp', f'{client} (a DHCP client that runs on {node} and writes the file at each lease)'
    unknown = []
    if ci_why:
        unknown.append(ci_why)
    if 'unknown' in (facts.get('dhcp') or ()):
        unknown.append('whether a DHCP client runs could not be read')
    if nm not in ('3', '4', 'none'):
        unknown.append('whether NetworkManager runs could not be read')
    if netplan == 'unknown':
        unknown.append(f'{NETPLAN} could not be read')
    if unknown:
        return 'unknown', f'a manager PegaProx could not rule out ({"; ".join(unknown)})'
    return None, None


def _hosts_cloud_init(facts, data):
    """(True, False or None, where) of cloud-init putting /etc/hosts back at boot: its header in
    the file, or manage_etc_hosts with the update_etc_hosts module; None when a config of
    cloud-init could not be read and neither says so."""
    for line in (data or b'').decode('utf-8', 'replace').splitlines():
        if line.lstrip().startswith('#') and 'manage_etc_hosts' in line:
            return True, 'header'
    on, where, why, module = _cloud_init(facts, 'manage_etc_hosts', _HOSTS_TRUE)
    if on and module:
        return True, where
    if why:
        return None, None
    return False, None


def _dns_body(cfg):
    """(servers, search, digest, None) of a DNS write, or (.., its 400)."""
    if not isinstance(cfg, dict):
        return None, None, None, _bad('The body is an object with search, dns1-dns3 and digest', 'body')
    servers = []
    for key in ('dns1', 'dns2', 'dns3'):
        v = cfg.get(key)
        if v is None or v == '':
            continue
        if not isinstance(v, str) or '%' in v:
            return None, None, None, _bad(f'{key} is an IPv4 or IPv6 address', key)
        try:
            servers.append(str(ipaddress.ip_address(v.strip())))
        except ValueError:
            return None, None, None, _bad(f'{key} is an IPv4 or IPv6 address', key)
    if not servers:
        return None, None, None, _bad('At least one DNS server (dns1) is needed: without one the member '
                                      'resolves nothing', 'dns1')
    search = cfg.get('search')
    search = '' if search is None else search
    if not isinstance(search, str) or len(search) > SEARCH_CHARS:
        return None, None, None, _bad(f'search is up to {SEARCH_MAX} domain names, at most {SEARCH_CHARS} '
                                      f'characters', 'search')
    names = search.split()
    if len(names) > SEARCH_MAX or not all(_hostname(n) for n in names):
        return None, None, None, _bad(f'search is up to {SEARCH_MAX} domain names (letters, digits, hyphens and '
                                      f'dots)', 'search')
    digest, bad = _digest_of(cfg.get('digest'), '/etc/resolv.conf')
    if bad:
        return None, None, None, bad
    return servers, ' '.join(names), digest, None


def _hostname(name):
    return len(name) <= 253 and all(_LABEL_RE.match(p) for p in name.split('.'))


def _utf8(data):
    try:
        (data or b'').decode('utf-8')
    except UnicodeDecodeError:
        return False
    return True


def _hosts_bytes(text):
    """(the bytes of a hosts file, None), or (None, its 400)."""
    if not isinstance(text, str) or not text.strip():
        return None, _bad('data is the whole text of /etc/hosts, not empty', 'data')
    if len(text) > FILE_MAX:
        return None, _bad(f'/etc/hosts is at most {FILE_MAX // 1024} KiB', 'data')
    for ch in text:
        if ch not in '\t\n' and unicodedata.category(ch) == 'Cc':
            return None, _bad(f'/etc/hosts takes no control character but tab and newline (found U+{ord(ch):04X})',
                              'data')
    if any(len(line) > LINE_MAX for line in text.split('\n')):
        return None, _bad(f'A line of /etc/hosts is at most {LINE_MAX} characters', 'data')
    if not text.endswith('\n'):
        text += '\n'
    try:
        data = text.encode('utf-8')
    except UnicodeEncodeError:
        return None, _bad('data is text (UTF-8)', 'data')
    if len(data) > FILE_MAX:
        return None, _bad(f'/etc/hosts is at most {FILE_MAX // 1024} KiB', 'data')
    return data, None


def _kv(facts, name):
    """The value of property `name` of `timedatectl show`, None when it was not printed."""
    for line in facts.get('kv') or ():
        k, _, v = line.partition('=')
        if k == name:
            return v.strip()
    return None


def _flag(facts, name):
    """True, False or None (not said) of a yes/no property of `timedatectl show`."""
    return {'yes': True, 'no': False}.get(_kv(facts, name))


class IncusMemberSystemMixin:
    """DNS, hosts and time of a member (see the module docstring)."""

    # -- shared ------------------------------------------------------------------------------

    def _sys_refusal(self, caller):
        """The failure dict for a caller who may not, else None: none, a portal account, one
        of another cluster (INCUS_NO_CALLER), one confined to some guests here."""
        from pegaprox.core.incus_policy import caller_refusal
        no = caller_refusal(caller, self.id)
        if no is not None:
            return no.result()
        if caller.confined:
            return _fail('Access denied: this action affects the whole cluster', 403, CONFINED)
        return None

    def _sys_unread(self, failed):
        from pegaprox.core.manager import UnreadDict
        return UnreadDict(failed['error'], status=failed['http_status'], code=failed['code'])

    def _sys_scrub(self, node, text):
        """Text of the member for an answer: one line, cut, without the login and the address."""
        from pegaprox.utils.ssh import node_login
        said = ' '.join(str(text or '').split())
        host = self.member_node_ip(node) if isinstance(node, str) else None
        for word, mark in ((host, '<address>'), (getattr(self, 'raw_host', None), '<address>'),
                           (node_login(self.config), '<login>')):
            if isinstance(word, str) and len(word) >= 2:
                said = said.replace(word, mark)
        return said[:300]

    def _sys_tail(self, node, err, out=''):
        lines = [ln.strip() for ln in str(err or '').splitlines() if ln.strip()] or \
            [ln.strip() for ln in str(out or '').splitlines() if ln.strip() and not ln.startswith('@')]
        return self._sys_scrub(node, ' '.join(lines[-2:])) or 'no output'

    def _sys_cmd(self, script, root=False):
        # the durations are numbers of this module, the script a constant of it
        return (f'{self._ssh_sudo() if root else ""}timeout -k {float(MEMBER_KILL):g} {float(MEMBER_LIMIT):g} '
                f'sh -c {shlex.quote(script)}')

    def _sys_read(self, node, script, what, root=False):
        """(facts, None) of one read-only script on member `node`, or (None, the failure dict).
        root: as root (CI_READ only)."""
        failure = {}
        with ha.reading():
            rc, out, err = self._ssh_exec(node, self._sys_cmd(script, root=root), timeout=READ_TIMEOUT,
                                          failure=failure)
        if rc == -1 and failure.get('kind'):
            status, code, why = self._ssh_failed(failure, plain=True)
            return None, _fail(f'{what} of {node} could not be read: {why}', status, code)
        facts = _facts(out) if rc == 0 else None
        if facts is None:
            if rc == 124:
                why = f'it did not answer within {READ_TIMEOUT}s'
            elif rc == -1:
                why = 'the member gave no exit status'
            else:
                why = f'exit code {rc}: {self._sys_tail(node, err, out)}'
            return None, _fail(f'{what} of {node} could not be read ({why})', 502, UNREAD)
        return facts, None

    def _sys_file(self, node, script, what):
        """(facts, bytes, digest, None) of a file read, or (.., the failure dict)."""
        facts, failed = self._sys_read(node, script, what)
        if failed:
            return None, None, None, failed
        data, digest, why = _file_of(facts)
        if why == 'too large':
            return facts, None, None, _fail(f'{what} of {node} is larger than {FILE_MAX // 1024} KiB: PegaProx '
                                            f'neither shows nor writes it', 409, TOO_LARGE)
        if why == 'it is no regular file':
            # nothing to show, nothing to write; DNS names it as its manager
            return facts, b'', None, None
        if why:
            return facts, None, None, _fail(f'{what} of {node} could not be read ({why})', 502, UNREAD)
        return facts, data, digest, None

    def _sys_ci_as_root(self, node, facts):
        """facts with the keys of cloud-init as root reads them, where a config of cloud-init
        was no read for the login and the login is not root: what root says replaces what the
        login could not say. A root read that did not answer (sudo -n refused, any failure)
        leaves facts as they are, the configs unread."""
        if not facts.get('ci_unread') or not self._ssh_sudo():
            return facts
        got, failed = self._sys_read(node, CI_READ, 'The cloud-init configuration', root=True)
        if failed:
            self.logger.debug(f"cloud-init configs of {node} stay unread: {failed['error']}")
            return facts
        return dict(facts, ci=got.get('ci') or [], ci_unread=got.get('ci_unread') or [],
                    ci_cut=got.get('ci_cut') or [])

    def _sys_claim(self, node, what):
        from pegaprox.core import incus_storage as st
        key = f'{node}/{what}'
        return key if st.claim(self.id, CLAIM_KIND, key) else None

    def _sys_release(self, key):
        from pegaprox.core import incus_storage as st
        st.release(self.id, CLAIM_KIND, key)

    def _sys_hold(self, key, noticed):
        """Keep the claim of a write whose answer was lost and that did not read back as done:
        LOST_HOLD seconds from when the loss was seen, past the member's own deadline of it."""
        from pegaprox.core import incus_storage as st
        until = noticed + LOST_HOLD
        st.hold_while(self.id, CLAIM_KIND, lambda: time.monotonic() < until, key)

    def _sys_busy(self, node, what):
        return _fail(f'Another change of {what} of {node} is under way, or the outcome of the last one is not '
                     f'settled yet: try again in a minute', 409, BUSY)

    def _sys_send(self, node, script, payload):
        """(outcome, facts, rc, err, failure) of one write command with `payload` on stdin.
        outcome: 'nothing' (no SSH: nothing went out), 'sudo' (sudo refused it), 'refused' (an
        exit code of NOT_WRITTEN), 'ok' (it answered as it ends) or 'lost' (anything else)."""
        from pegaprox.core.incus_ssh import _sudo_refused
        failure = {}
        rc, out, err = self._ssh_exec(node, self._sys_cmd(script, root=True), timeout=WRITE_TIMEOUT,
                                      failure=failure, stdin=payload)
        if rc == -1 and failure.get('kind') and not failure.get('sent'):
            return 'nothing', None, rc, err, failure
        if _sudo_refused(rc, err):
            return 'sudo', None, rc, err, failure
        if rc in NOT_WRITTEN:
            return 'refused', _facts(out, ended=False), rc, err, failure
        facts = _facts(out)
        if rc == 0 and facts is not None:
            return 'ok', facts, rc, err, failure
        return 'lost', facts, rc, err, failure

    def _sys_back(self, node, since, read):
        """What read() answers ((value, None) or (None, the failure dict)) once the member's
        own timeout of a lost command is past and what it did is final. Its deadline counts
        from `since`: when the command was handed to the member (exec_command came back after
        the connect, failure['started']: the member runs it by then), or when the loss was
        seen where exec_command never came back (it did not start after that). A read back
        that raised (a lease refused at the exit) is one that failed."""
        wait = since + MEMBER_LIMIT + MEMBER_KILL + SETTLE - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        try:
            return read()
        except Exception as e:
            self.logger.warning(f"Reading back a change on {node} failed: {type(e).__name__}")
            return None, _fail(f'the read back failed ({type(e).__name__})', 502, UNREAD)

    def _sys_nothing(self, node, what, failure):
        status, code, why = self._ssh_failed(failure, plain=True)
        return _fail(f'{what} of {node} was not changed: {why}', status, code)

    def _sys_sudo(self, node, what):
        return _fail(f'The SSH login of this cluster may not change {what} with sudo -n on {node}: nothing was '
                     f'changed', 409, SUDO_REFUSED)

    def _sys_lost_why(self, node, rc, err):
        if rc == 124:
            return 'it did not end in time (exit code 124)'
        if rc == -1:
            return 'the answer of the member was lost'
        return f'the member ended it with exit code {rc} ({self._sys_tail(node, err)})'

    def _sys_file_refused(self, node, what, rc, facts, err):
        """The failure dict of a file write the member refused before it replaced anything."""
        if rc == RC_CHANGED:
            return _fail(f'{what} of {node} changed since it was loaded: load it again and make the change on what '
                         f'it is now', 409, CHANGED)
        if rc == RC_LINK:
            return _fail(f'{what} of {node} is a link or no regular file: PegaProx does not write it', 409, FILE_LINK)
        if rc == RC_MANAGED:
            who = _printable(_last(facts, 'managed') or 'a manager', 64)
            client = _last(facts, 'client')
            name = f'{_printable(client, 32)} (a DHCP client)' if who == 'dhcp' and client else who
            return _fail(f'{what} of {node} is managed by {name}: PegaProx writes it only where it is a plain file no '
                         f'manager owns. Change the DNS servers there', 409, DNS_MANAGED, manager=who)
        if rc == RC_UNREAD:
            return _fail(f'{what} of {node} was not changed: what decides on it could not be read there '
                         f'({self._sys_tail(node, err)})', 502, UNREAD)
        if rc == RC_TORN:
            return _fail(f'{what} of {node} was not changed: what arrived there is not what PegaProx sent', 502,
                         WRITE_FAILED)
        return _fail(f'{what} of {node} was not changed: the member could not write it ({self._sys_tail(node, err)})',
                     502, WRITE_FAILED)

    def _sys_replace(self, node, what, script, read_script, want, data, held):
        """Replace file `what` of member `node` with `data`, bound to digest `want`: the answer
        {'success', 'digest', 'read_back', 'old_size'} or the failure dict. held['at'] is when a
        lost answer was seen, from then on until it reads back as done: the caller keeps the
        claim of the file for it, whatever ends the read back."""
        new = hashlib.sha256(data).hexdigest()
        outcome, facts, rc, err, failure = self._sys_send(node, script, f'{want}\n{new}\n'.encode('ascii') + data)
        if outcome == 'nothing':
            return self._sys_nothing(node, what, failure)
        if outcome == 'sudo':
            return self._sys_sudo(node, what)
        if outcome == 'refused':
            return self._sys_file_refused(node, what, rc, facts, err)
        if outcome == 'ok' and _last(facts, 'digest') == new:
            try:
                old_size = int(_last(facts, 'old_size'))
            except (TypeError, ValueError):
                old_size = None
            return {'success': True, 'digest': new, 'read_back': False, 'old_size': old_size}
        # no answer that tells: read it back once the member is surely done with it
        held['at'] = time.monotonic()
        self.logger.warning(f"The change of {what} of {node} got no clear answer "
                            f"({self._sys_lost_why(node, rc, err)}): reading it back")
        digest, failed = self._sys_back(node, failure.get('started', held['at']),
                                        lambda: self._sys_file(node, read_script, what)[2:])
        if failed is None and digest == new:
            held.pop('at', None)
            return {'success': True, 'digest': new, 'read_back': True, 'old_size': None}
        if failed is None and digest == want:
            return _fail(f'{what} of {node} was not changed: {self._sys_lost_why(node, rc, err)}, and it reads as '
                         f'before', 502, WRITE_LOST)
        said = failed['error'] if failed else 'it reads as neither the old nor the new one'
        return _fail(f'Whether {what} of {node} was changed is not known: {self._sys_lost_why(node, rc, err)}, and '
                     f'{said}. Load it again before another change', 504, WRITE_UNKNOWN)

    # -- DNS -------------------------------------------------------------------------------

    def _dns_state(self, node):
        """(state, bytes, None) of /etc/resolv.conf of `node`, or (None, None, the failure dict)."""
        facts, data, digest, failed = self._sys_file(node, DNS_READ, '/etc/resolv.conf')
        if failed:
            return None, None, failed
        facts = self._sys_ci_as_root(node, facts)
        manager, text = _dns_owner(facts, data, node)
        link = _last(facts, 'link')
        state = dict(_resolv_view(data or b''), digest=digest, exists='absent' not in facts,
                     link=_printable(link) if link is not None else None, manager=manager,
                     manager_text=text, writable=manager is None)
        return state, data, None

    # MK Dec 2026 - caller=None as the other shared methods: PegaProxManager's parameters by name and
    # place (tests/test_incus_manager_contract.py); a missing caller is refused with a 403
    def get_node_dns(self, node, *, caller=None):
        """/etc/resolv.conf of member `node` in the shape of Proxmox VE (search, dns1-dns3) with
        digest, exists, link, manager, manager_text and writable; an UnreadDict when it was
        not read."""
        refused = self._sys_refusal(caller)
        if refused:
            return self._sys_unread(refused)
        state, _data, failed = self._dns_state(node)
        return self._sys_unread(failed) if failed else state

    def update_node_dns(self, node, dns_config, *, caller=None):
        """New nameservers (dns1-dns3) and search domains for member `node`, bound to `digest` of
        the read the editor showed: only where no manager owns /etc/resolv.conf (409
        INCUS_DNS_MANAGED). The other lines of the file stay."""
        refused = self._sys_refusal(caller)
        if refused:
            return refused
        servers, search, want, bad = _dns_body(dns_config)
        if bad:
            return bad
        key = self._sys_claim(node, 'dns')
        if key is None:
            return self._sys_busy(node, '/etc/resolv.conf')
        held = {}
        try:
            state, data, failed = self._dns_state(node)
            if failed:
                return failed
            if state['manager'] is not None:
                return _fail(f'/etc/resolv.conf of {node} is managed by {state["manager_text"]}: PegaProx writes it '
                             f'only where it is a plain file no manager owns. Change the DNS servers there', 409,
                             DNS_MANAGED, manager=state['manager'])
            if state['digest'] != want:
                return _fail(f'/etc/resolv.conf of {node} changed since it was loaded: load it again and make the '
                             f'change on what it is now', 409, CHANGED)
            old = {'servers': [state[k] for k in ('dns1', 'dns2', 'dns3') if k in state], 'search': state['search']}
            new_data = _resolv_with(data or b'', servers, search)
            if len(new_data) > FILE_MAX:
                return _fail(f'/etc/resolv.conf of {node} would be larger than {FILE_MAX // 1024} KiB', 409, TOO_LARGE)
            view = _resolv_view(new_data)
            if new_data == data:
                return dict(view, success=True, message='DNS unchanged', digest=want, read_back=False,
                            changed=False, old=old, new=old)
            done = self._sys_replace(node, '/etc/resolv.conf', DNS_WRITE, DNS_READ, want, new_data, held)
            if not done.get('success'):
                return done
            self.logger.info(f"DNS of member {node} changed" + (' (read back)' if done['read_back'] else ''))
            return dict(view, success=True, message='DNS updated', digest=done['digest'],
                        read_back=done['read_back'], changed=True, old=old,
                        new={'servers': servers, 'search': search})
        finally:
            if 'at' in held:
                self._sys_hold(key, held['at'])
            self._sys_release(key)

    # -- hosts ------------------------------------------------------------------------------

    def get_node_hosts(self, node, *, caller=None):
        """/etc/hosts of member `node`: {'data' (the text), 'digest', 'exists', 'link',
        'writable', 'encoding', 'cloud_init', 'cloud_init_source', 'size'}; an UnreadDict when
        it was not read (409 INCUS_FILE_TOO_LARGE past FILE_MAX). A file that is no UTF-8
        reads with U+FFFD for what it cannot show, encoding 'not-utf-8' and writable
        false: saving that text would replace those bytes."""
        refused = self._sys_refusal(caller)
        if refused:
            return self._sys_unread(refused)
        facts, data, digest, failed = self._sys_file(node, HOSTS_READ, '/etc/hosts')
        if failed:
            return self._sys_unread(failed)
        facts = self._sys_ci_as_root(node, facts)
        link = _last(facts, 'link')
        managed, where = _hosts_cloud_init(facts, data)
        text = _utf8(data)
        return {'data': (data or b'').decode('utf-8', 'replace'), 'digest': digest,
                'exists': 'absent' not in facts, 'link': _printable(link) if link is not None else None,
                'writable': link is None and 'odd' not in facts and text,
                'encoding': 'utf-8' if text else 'not-utf-8', 'cloud_init': managed,
                'cloud_init_source': where, 'size': len(data or b'')}

    def update_node_hosts(self, node, hosts_content, digest=None, *, caller=None):
        """Replace /etc/hosts of member `node` with `hosts_content`, bound to `digest` of the read
        the editor showed. The answer names sizes and digests, never the text. It is
        read first, as DNS and time are: one that changed since, a link and a file that is no
        UTF-8 are refused before anything is sent, the text it already has sends nothing."""
        refused = self._sys_refusal(caller)
        if refused:
            return refused
        want, bad = _digest_of(digest, '/etc/hosts')
        if bad:
            return bad
        data, bad = _hosts_bytes(hosts_content)
        if bad:
            return bad
        key = self._sys_claim(node, 'hosts')
        if key is None:
            return self._sys_busy(node, '/etc/hosts')
        held = {}
        try:
            facts, old, have, failed = self._sys_file(node, HOSTS_READ, '/etc/hosts')
            if failed:
                return failed
            if _last(facts, 'link') is not None or 'odd' in facts:
                return self._sys_file_refused(node, '/etc/hosts', RC_LINK, facts, '')
            if have != want:
                return self._sys_file_refused(node, '/etc/hosts', RC_CHANGED, facts, '')
            if not _utf8(old):
                return _fail(f'/etc/hosts of {node} is not UTF-8 text: PegaProx shows it but does not write it, as '
                             f'saving what it shows would change the bytes it cannot show. Change it on {node}', 409,
                             NOT_UTF8)
            # the text the file has, as sent or with the final newline the write would add
            if hosts_content.encode('utf-8') == old or hashlib.sha256(data).hexdigest() == want:
                return {'success': True, 'message': 'Hosts unchanged', 'digest': want, 'size': len(old),
                        'read_back': False, 'changed': False, 'old': {'size': len(old), 'digest': want},
                        'new': {'size': len(old), 'digest': want}}
            done = self._sys_replace(node, '/etc/hosts', HOSTS_WRITE, HOSTS_READ, want, data, held)
            if not done.get('success'):
                return done
            self.logger.info(f"/etc/hosts of member {node} replaced" + (' (read back)' if done['read_back'] else ''))
            return {'success': True, 'message': 'Hosts updated', 'digest': done['digest'], 'size': len(data),
                    'read_back': done['read_back'], 'changed': done['digest'] != want,
                    'old': {'size': done['old_size'], 'digest': want},
                    'new': {'size': len(data), 'digest': done['digest']}}
        finally:
            if 'at' in held:
                self._sys_hold(key, held['at'])
            self._sys_release(key)

    # -- time -------------------------------------------------------------------------------

    def _time_state(self, node):
        facts, failed = self._sys_read(node, TIME_READ, 'The time settings')
        if failed:
            return None, failed
        tz = _kv(facts, 'Timezone')
        tz = None if tz is None else _printable(tz, 80)
        stamp = (_last(facts, 'date') or '').split()
        try:
            now = int(stamp[0])
            off = stamp[1]
            sign = -1 if off.startswith('-') else 1
            shift = sign * (int(off[1:3]) * 3600 + int(off[3:5]) * 60)
        except (IndexError, ValueError):
            return None, _fail(f'The time settings of {node} could not be read (the member printed no time)', 502,
                               UNREAD)
        if tz is None:
            return None, _fail(f'The time settings of {node} could not be read (timedatectl named no timezone)', 502,
                               UNREAD)
        return {'timezone': tz, 'localtime': now + shift, 'time': now,
                'digest': hashlib.sha256(tz.encode('utf-8')).hexdigest(),
                'ntp_active': _flag(facts, 'NTP'), 'ntp_synchronized': _flag(facts, 'NTPSynchronized'),
                'can_ntp': _flag(facts, 'CanNTP')}, None

    def get_node_time(self, node, *, caller=None):
        """timezone, localtime and time of member `node` as Proxmox VE gives them, digest,
        ntp_active, ntp_synchronized and can_ntp (None when timedatectl did not say); an
        UnreadDict when it was not read, never UTC."""
        refused = self._sys_refusal(caller)
        if refused:
            return self._sys_unread(refused)
        state, failed = self._time_state(node)
        return self._sys_unread(failed) if failed else state

    def update_node_time(self, node, timezone, digest=None, *, caller=None):
        """Set the timezone of member `node` with timedatectl, bound to `digest` of the zone the
        editor showed; a zone the member has under /usr/share/zoneinfo only."""
        refused = self._sys_refusal(caller)
        if refused:
            return refused
        want, bad = _digest_of(digest, 'the timezone')
        if bad:
            return bad
        if not isinstance(timezone, str) or not _ZONE_RE.match(timezone):
            return _bad('timezone is UTC or Area/City (as Europe/Vienna)', 'timezone')
        key = self._sys_claim(node, 'time')
        if key is None:
            return self._sys_busy(node, 'the timezone')
        held = {}
        try:
            state, failed = self._time_state(node)
            if failed:
                return failed
            old = state['timezone']
            if state['digest'] != want:
                return _fail(f'The timezone of {node} changed since it was loaded: load it again and make the change '
                             f'on what it is now', 409, CHANGED)
            if old == timezone:
                return {'success': True, 'message': 'Timezone unchanged', 'timezone': old, 'digest': want,
                        'read_back': False, 'changed': False, 'old': old, 'new': old}
            done = self._time_set(node, want, timezone, old, held)
            if done.get('success'):
                self.logger.info(f"Timezone of member {node} set to {timezone}"
                                 + (' (read back)' if done['read_back'] else ''))
                done.update(message='Timezone updated', timezone=timezone, changed=True, old=old, new=timezone,
                            digest=hashlib.sha256(timezone.encode('utf-8')).hexdigest())
            return done
        finally:
            if 'at' in held:
                self._sys_hold(key, held['at'])
            self._sys_release(key)

    def _time_set(self, node, want, tz, old, held):
        """Set zone `tz`, bound to digest `want` of zone `old`: the answer {'success',
        'read_back'} or the failure dict; held['at'] as for _sys_replace."""
        outcome, facts, rc, err, failure = self._sys_send(node, TIME_WRITE, f'{want}\n{tz}\n'.encode('ascii'))
        what = 'the timezone'
        if outcome == 'nothing':
            return self._sys_nothing(node, what, failure)
        if outcome == 'sudo':
            return self._sys_sudo(node, what)
        if outcome == 'refused':
            if rc == RC_NO_ZONE:
                return _fail(f'{node} has no timezone {tz} (no {ZONEINFO}/{tz} there): nothing was changed', 409,
                             NO_ZONE)
            if rc == RC_CHANGED:
                return _fail(f'The timezone of {node} changed since it was loaded: load it again and make the change '
                             f'on what it is now', 409, CHANGED)
            if rc == RC_UNREAD:
                return _fail(f'The timezone of {node} was not changed: timedatectl could not be read there '
                             f'({self._sys_tail(node, err)})', 502, UNREAD)
            return _fail(f'The timezone of {node} was not changed (exit code {rc})', 502, WRITE_FAILED)
        if outcome == 'ok' and _last(facts, 'timezone') == tz:
            return {'success': True, 'read_back': False}
        # timedatectl failed, or no answer that tells: read the zone back once the member is done
        held['at'] = time.monotonic()
        self.logger.warning(f"Setting the timezone of {node} got no clear answer "
                            f"({self._sys_lost_why(node, rc, err)}): reading it back")
        state, failed = self._sys_back(node, failure.get('started', held['at']), lambda: self._time_state(node))
        if failed is None and state['timezone'] == tz:
            held.pop('at', None)
            return {'success': True, 'read_back': True}
        if failed is None and state['timezone'] == old:
            if rc == RC_SET_FAILED:
                return _fail(f'timedatectl did not set the timezone of {node} ({self._sys_tail(node, err)}): it is '
                             f'{old} as before', 502, WRITE_FAILED)
            return _fail(f'The timezone of {node} was not changed: {self._sys_lost_why(node, rc, err)}, and it '
                         f'reads as before', 502, WRITE_LOST)
        said = failed['error'] if failed else 'it reads as neither the old nor the new one'
        return _fail(f'Whether the timezone of {node} was changed is not known: {self._sys_lost_why(node, rc, err)}, '
                     f'and {said}. Load it again before another change', 504, WRITE_UNKNOWN)
