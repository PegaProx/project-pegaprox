"""The SSH peer of the Incus tests: one sshd per cluster member on 127.0.0.1, each with its
own port and host key, and behind it a Debian 13 member as far as PegaProx's node operations
look at one: apt, the journal, the boot id, a reboot. paramiko on the wire, so the host key
policy and the login of PegaProx run as they do against a real member. No test dials
anything else over SSH.

    key = make_ssh_key()                                  # .private (OpenSSH text), .public
    with IncusSshFake(['incus-1', 'incus-2'], authorized=[key.public]) as ssh:
        ssh.port_of('incus-1')                            # every member its own port
        ssh.node_endpoints()                              # {member: {'host', 'ssh_port'}}
        ssh.set_updates('incus-1', [('openssl', '3.5.1-1', '3.5.4-1~deb13u1')])
        ssh.runs                                          # every command, see Run
    IncusSshFake(incus=fake)                             # the members of an IncusFake: a reboot
                                                          # takes the member Offline there, and its
                                                          # instances down and up again

Per member (ssh.members[name], see SshMember): host_key, boot_id, uptime, apt, internet,
upgradable (what `apt list --upgradable` shows), available (what shows after the next
`apt-get update`), reboot_required, kernel, journal, sshd, reboot_mode ('normal', 'noop' - the
command returns and nothing reboots, 'drop' - the session dies before the exit status),
sudo ('nopasswd', 'password', 'none'), upgrade_takes (seconds an upgrade holds the dpkg lock),
resolve_takes (seconds apt-get update without internet waits on DNS, holding the lists lock;
seen on Incus 7.0.2: minutes, so a client that stops reading leaves it running there),
stderr_noise (bytes an upgrade writes to stderr before its output), stderr_late ((seconds, bytes):
an upgrade prints lines on stdout alone that long, then that much on stderr).
Seeding and knobs: set_updates(member, pkgs, refreshed=False), rotate_host_key(member) (a
changed host key), reboot(member) (from outside), sshd_off/sshd_on(member) (connections are
reset), authorize(public, user, member), passwords={user: pw} (password logins, the node
shell's), hold(pattern, seconds, member) (a command that takes long), down_for and
reboot_delay (seconds), apt_error_mode ('persistent' as apt 3.0 default, 'any'), package_lists
(False: no Packages file under /var/lib/apt/lists, as on a member apt-get update never reached).
Records: runs (Run per command line, also each line typed into a shell), connections (one
per TCP connection: member, auth attempts, user, authenticated, refused), journal per
member.

The commands it knows, after `sudo [-n] [-u root]`, `env`, VAR=value, `timeout N` (it ends
a command that waits longer with 124, as coreutils does), `nice`
and `bash -c '...'` / `sh -c '...'` are unwrapped (a script may chain with ; && || and pipe
into head, tail, grep, wc; redirections 2>&1, >/dev/null, 2>/dev/null, &>/dev/null):
  id [-u|-un], whoami, hostname, uname [-r|-n|-m|-a], uptime [-s|-p], nproc, true, false, :,
  echo, printf (%s), exit N, sleep N, test/[ -f|-e FILE ], export
  ls /var/lib/apt/lists             lock, partial and the Packages files where package_lists
                                    (none until an apt-get update went through)
  cat /proc/sys/kernel/random/boot_id, /proc/uptime, /etc/os-release, /etc/hostname,
      /run/reboot-required[.pkgs] (and /var/run/...)
  command -v X, which X, type X     (apt-get, apt, dpkg only on an apt member)
  apt-get update                    root; without internet the W: lines of apt 3.0 and rc 0
                                    (Error-Mode persistent), rc 100 and E: lines with
                                    -o APT::Update::Error-Mode=any, after resolve_takes;
                                    one while one runs gets the lists lock error
  apt-get -s|--simulate|--just-print|--dry-run|--no-act (upgrade|dist-upgrade|full-upgrade)
                                    the plan, Inst/Conf lines, as any user
  apt-get [-y] (upgrade|dist-upgrade|full-upgrade)   root, -y (else "Abort." rc 1); a second
                                    one while one runs gets the dpkg lock error; no internet
                                    fails the download; a linux-image package asks for a reboot
  apt list --upgradable             with apt's CLI warning on stderr
  dpkg-query -W -f=... PKG, dpkg -s PKG, incus --version
  journalctl [-n N|--lines=N] [-o short|short-iso|short-precise|cat|json] [-u UNIT] [-p N]
             [-b] [-r] [-k] [--no-pager] [-q] [--since/--until ignored]
  systemctl reboot, reboot, shutdown -r ...   root; the member goes down after the answer
             (down_for seconds: connections reset, Offline in the IncusFake), then a new
             boot_id and uptime 0
  systemctl is-active UNIT, is-system-running, stop|start|restart incus[.service|.socket]
             (stopping it takes the instances of the member down: never do that)
  debsecan [--suite S] [--only-fixed] [--format summary|packages|bugs]   where set_debsecan
             installed it: its summary lines ("CVE-x pkg (fixed, high urgency)"); rc 1 without
             the security tracker (no internet)
Anything else is rc 127 "command not found"; a root command as a user without sudo fails as
Debian fails it. Not here: ESXi or PVE nodes, scp/sftp, port forwards.

MK Dec 2026 - Incus support, phase 3a.

Phase 4b (MK Dec 2026): a command line with section markers (`echo '---<name>---'`, as the
hardening checks and the CVE scan of Proxmox VE and XCP-ng send them) is a script the fake
answers section by section, in the order of its markers, with what a member prints there; it
does not run the shell of a section (its tools and files are not here):
  * a control id (lower case): its marker, then OK or FAIL, or nothing at all (set_cis(member,
    id=None): the check could not read, D21). A control in member.cis_needs_root (sshd -T, the
    nft ruleset) prints nothing when the script runs without root; `<id>:EVIDENCE` prints the
    evidence (set_cis_evidence). Not set: DEFAULT_CIS, then member.cis_default ('OK')
  * OS (PRETTY_NAME and VERSION_ID), KERNEL (uname -r), PVE ("N/A": no pveversion), INCUS
    (incus --version), REBOOT (yes or no), UPDATES (the Inst lines of apt-get -s
    dist-upgrade), DEBSECAN (what the Proxmox VE block prints: NOT_INSTALLED, or SUITE=, MODE=
    fixed|all, TOTAL=, TRUNCATED= past 4000 fixed or 500 all, the summary lines, NO_RESULTS),
    DEBSECAN_RC (the exit code of that debsecan: 0, 1 when it failed, 127 when it is not
    there), END; another upper case name prints nothing
  * root: a sudo before the first marker wraps the whole script (refused as sudo refuses it:
    rc 1, its text, no output), a sudo in a section is that section's (a sudo in command
    position: the word in a string or an argument is none); `timeout N` before the
    first marker against member.script_takes (seconds the script runs): past it rc 124 and
    only the sections done by then
Without the security tracker (no internet, or set_debsecan(fails=True)) debsecan prints
nothing, so the Proxmox VE block says NO_RESULTS there: that is no "no CVEs" (DEBSECAN_RC 1).
regenerate_host_keys(member, types) gives a member new host keys of every type, as ssh-keygen
-A after the old ones were removed: a pin of an old one is refused until it goes.
"""
import base64
import collections
import datetime
import hashlib
import io
import json
import re
import shlex
import socket
import struct
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional

import paramiko
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

SshKey = collections.namedtuple('SshKey', 'private public pkey')

KERNEL = '6.12.41+deb13-amd64'
INCUS_VERSION = '7.0.2-4~bpo13+1'
LOCK_TEXT = ('E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 4711 (apt-get)\n'
             'E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), is another process '
             'using it?\n')
NOT_ROOT_APT = ('E: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)\n'
                'E: Unable to lock directory /var/lib/apt/lists/\n')
NOT_ROOT_DPKG = ('E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n'
                 'E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\n')
OS_RELEASE = ('PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nNAME="Debian GNU/Linux"\nVERSION_ID="13"\n'
              'VERSION="13 (trixie)"\nVERSION_CODENAME=trixie\nDEBIAN_VERSION_FULL=13.2\nID=debian\n'
              'HOME_URL="https://www.debian.org/"\n')
PROGRAMS = {'apt-get': '/usr/bin/apt-get', 'apt': '/usr/bin/apt', 'dpkg': '/usr/bin/dpkg',
            'dpkg-query': '/usr/bin/dpkg-query', 'journalctl': '/usr/bin/journalctl',
            'systemctl': '/usr/bin/systemctl', 'reboot': '/usr/sbin/reboot', 'shutdown': '/usr/sbin/shutdown',
            'incus': '/usr/bin/incus', 'sudo': '/usr/bin/sudo', 'cat': '/usr/bin/cat', 'bash': '/usr/bin/bash',
            'sh': '/usr/bin/sh', 'id': '/usr/bin/id', 'uptime': '/usr/bin/uptime', 'uname': '/usr/bin/uname'}
APT_ONLY = ('apt-get', 'apt', 'dpkg', 'dpkg-query')
_NAME_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*=')
# MK Dec 2026 - phase 4b: the sections of a script (hardening checks, the CVE scan)
_MARKER_RE = re.compile(r'---([A-Za-z][A-Za-z0-9_.:-]*?)---')
# a sudo in command position only (the start, after ; & | ( { ! a newline, $( or a keyword of the
# shell): the word in a string, a pattern or an argument elevates nothing
_SUDO_RE = re.compile(r'(?:^|[;&|(){}!\n]|\$\(|\b(?:then|do|else|elif|if|while|until)[ \t])[ \t]*'
                      r'(?P<cmd>sudo)(?![A-Za-z0-9_.-])(?P<flags>(?:\s+-[A-Za-z-]+)*)')
_TIMEOUT_RE = re.compile(r'(?<![A-Za-z0-9_-])timeout\s+(?:-k\s+\S+\s+|--?[a-z-]+\s+)*(\d+(?:\.\d+)?)s?\b')
# a genericcloud member before any hardening (fake: unprobed, set_cis changes it per member)
DEFAULT_CIS = {'ssh_root_login': 'FAIL', 'ssh_password_auth': 'OK', 'core_dumps': 'FAIL', 'fs_modules': 'FAIL',
               'sysctl_hardening': 'FAIL', 'apparmor': 'OK', 'auditd_service': 'FAIL', 'unattended_upgrades': 'OK',
               'time_sync': 'OK', 'incus_dir_perms': 'OK', 'incus_admin_group': 'OK', 'incus_api_listen': 'OK',
               'firewall_active': 'FAIL'}
CIS_NEEDS_ROOT = ('ssh_root_login', 'ssh_password_auth', 'firewall_active')
DEBSECAN_SUITE = 'trixie'
DEBSECAN_CAPS = {'fixed': 4000, 'all': 500}      # the Proxmox VE scan block (core/manager.py)
DEBSECAN_FAILED = ('debsecan: error: could not download the vulnerability data from '
                   'https://security-tracker.debian.org/tracker/debsecan/release/1/trixie (fake)\n')


def make_ssh_key(comment='pegaprox'):
    """A fresh Ed25519 key: .private (the OpenSSH text PegaProx stores), .public (an
    authorized_keys line), .pkey (paramiko)."""
    k = ed25519.Ed25519PrivateKey.generate()
    priv = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                           serialization.NoEncryption()).decode()
    pkey = paramiko.Ed25519Key.from_private_key(io.StringIO(priv))
    return SshKey(priv, f'{pkey.get_name()} {pkey.get_base64()} {comment}', pkey)


def fingerprint(pkey):
    """SHA256:... as OpenSSH prints a key."""
    return 'SHA256:' + base64.b64encode(hashlib.sha256(pkey.asbytes()).digest()).decode().rstrip('=')


def _blob(public):
    if isinstance(public, SshKey):
        return public.pkey.get_base64()
    if isinstance(public, paramiko.PKey):
        return public.get_base64()
    parts = str(public).split()
    return parts[1] if len(parts) > 1 else parts[0]


@dataclass
class Run:
    member: str
    user: str
    command: str
    rc: int
    out: str
    err: str
    steps: list = field(default_factory=list)   # (argv, as_root) of every command the line ran
    sudo: bool = False                           # a sudo was in it
    sudo_n: bool = True                          # every sudo in it had -n
    shell: bool = False                          # typed into an interactive shell
    at: float = 0.0
    sections: list = field(default_factory=list)  # the markers of a script, in order (phase 4b)

    def ran(self, *argv):
        """Whether a step starts with argv (program names compared without their path)."""
        want = list(argv)
        for step, _ in self.steps:
            if [step[0].rsplit('/', 1)[-1]] + step[1:len(want)] == want:
                return True
        return False


class SshMember:
    def __init__(self, name, clock, uptime=86400):
        self.name = name
        self.host_key = make_ssh_key('host').pkey
        self.extra_host_keys = []   # keys of other types it offers too (regenerate_host_keys)
        self.old_host_keys = []
        self.port = None
        self.sock = None
        self.boot_id = str(uuid.uuid4())
        self.boot_at = clock()
        self.uptime0 = float(uptime)
        self.boots = 1
        self.apt = True
        self.internet = True
        self.upgradable = []        # [(package, installed, candidate, suite)]
        self.available = []         # shows after the next apt-get update
        self.reboot_required = False
        self.reboot_pkgs = []
        self.kernel = KERNEL
        self.kernel_next = None
        self.journal = []
        self.down = False
        self.sshd = True
        self.reboot_mode = 'normal'
        self.sudo = 'nopasswd'
        self.authorized = None      # {user: set of key blobs}, None = the fake's
        self.incus_running = True
        self.apt_busy = False
        self.upgrade_takes = 0.0    # seconds an upgrade holds the dpkg lock
        self.resolve_takes = 0.0    # seconds apt-get update waits on DNS without internet
        self.stderr_noise = 0       # bytes on stderr before the output of an upgrade
        self.stderr_late = None     # (seconds of stdout lines alone, then bytes on stderr) of an upgrade
        self.transports = set()
        # phase 4b: the answers of a hardening check and of a CVE scan
        self.cis = {}               # control id -> 'OK', 'FAIL' or None (no line)
        self.cis_evidence = {}
        self.cis_default = 'OK'
        self.cis_needs_root = set(CIS_NEEDS_ROOT)
        self.debsecan = None        # None: not installed; else [{cve, package, fixed, urgency, remote, obsolete}]
        self.debsecan_fails = None  # None: it fails where the member has no internet
        self.script_takes = 0.0     # seconds a script with sections runs
        # the Packages files under /var/lib/apt/lists: none until an apt-get update went through
        self.package_lists = True


class _Ctx:
    def __init__(self, member, user, root):
        self.m, self.user, self.root = member, user, root
        self.steps, self.sudo, self.sudo_n = [], False, True
        self.limit = None           # the seconds of a `timeout N` around the command
        self.after = None
        self.exited = None
        self.env = {}


class _Iface(paramiko.ServerInterface):
    def __init__(self, fake, member, rec):
        self.fake, self.m, self.rec = fake, member, rec
        self.user = None

    def get_allowed_auths(self, username):
        return 'publickey,password' if self.fake.passwords.get(username) else 'publickey'

    def check_auth_none(self, username):
        self.rec['auth'].append(('none', username, False))
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        ok = self.fake._key_ok(self.m, username, key)
        self.rec['auth'].append(('publickey', username, ok))
        if ok:
            self.user = username
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_auth_password(self, username, password):
        want = self.fake.passwords.get(username)
        ok = want is not None and password == want
        self.rec['auth'].append(('password', username, ok))
        if ok:
            self.user = username
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        # only an authenticated transport opens channels
        self.rec['authenticated'] = True
        self.rec['user'] = self.user
        return paramiko.OPEN_SUCCEEDED if kind == 'session' else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_env_request(self, channel, name, value):
        return True

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_window_change_request(self, channel, width, height, pixelwidth, pixelheight):
        return True

    def check_channel_exec_request(self, channel, command):
        text = command.decode('utf-8', 'replace') if isinstance(command, bytes) else str(command)
        threading.Thread(target=self.fake._exec, args=(self.m, self.user, channel, text), daemon=True).start()
        return True

    def check_channel_shell_request(self, channel):
        threading.Thread(target=self.fake._shell, args=(self.m, self.user, channel), daemon=True).start()
        return True


class IncusSshFake:
    def __init__(self, members=None, incus=None, user='debian', authorized=(), passwords=None, clock=None):
        self.incus = incus
        self.clock = clock or (incus.now if incus is not None else time.monotonic)
        self.user = user
        self.passwords = dict(passwords or {})
        self.authorized = {user: {_blob(k) for k in authorized}, 'root': set()}
        self.uids = {'root': 0, user: 1000}
        self.down_for = 0.3
        self.reboot_delay = 0.05
        self.apt_error_mode = 'persistent'
        self.lock = threading.RLock()
        self.runs = []
        self.connections = []
        self.holds = []             # (member or None, regex, seconds)
        self.incus_stops = []
        self._stop = threading.Event()
        self._threads = []
        names = list(members) if members is not None else (list(incus.members) if incus is not None else [])
        self.members = {}
        for n in names:
            up = (incus.members.get(n) or {}).get('_uptime', 86400) if incus is not None else 86400
            self.members[n] = SshMember(n, self.clock, uptime=up)
            self._journal_boot(self.members[n])

    # -- lifecycle -----------------------------------------------------------------

    def start(self):
        for m in self.members.values():
            self._listen(m)
        return self

    def _listen(self, m):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('127.0.0.1', 0))
        sock.listen(64)
        sock.settimeout(0.2)
        m.sock, m.port = sock, sock.getsockname()[1]
        t = threading.Thread(target=self._accept_loop, args=(m,), daemon=True)
        t.start()
        self._threads.append(t)

    def stop(self):
        self._stop.set()
        for m in self.members.values():
            self._cut(m)
            if m.sock is not None:
                try:
                    m.sock.close()
                except OSError:
                    pass

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    # -- what a test reads -------------------------------------------------------------

    def port_of(self, member):
        return self.members[member].port

    def node_endpoints(self):
        """The node_endpoints of a cluster row that sends each member's SSH to its port here."""
        return {n: {'host': '127.0.0.1', 'ssh_port': m.port} for n, m in self.members.items()}

    def known_hosts_line(self, member):
        m = self.members[member]
        return f'[127.0.0.1]:{m.port} {m.host_key.get_name()} {m.host_key.get_base64()}'

    def known_hosts_lines(self, member):
        """One known_hosts line per host key the member offers."""
        m = self.members[member]
        return [f'[127.0.0.1]:{m.port} {k.get_name()} {k.get_base64()}' for k in [m.host_key] + m.extra_host_keys]

    def host_fingerprint(self, member):
        return fingerprint(self.members[member].host_key)

    def uptime(self, member):
        m = self.members[member]
        return m.uptime0 + max(0.0, self.clock() - m.boot_at)

    def runs_on(self, member=None, shell=None):
        with self.lock:
            return [r for r in self.runs if (member is None or r.member == member)
                    and (shell is None or r.shell == shell)]

    def dials(self, member=None):
        """The TCP connections that reached the fake (to member, or to any)."""
        with self.lock:
            return [c for c in self.connections if member is None or c['member'] == member]

    def client(self, member, key=None, user=None, password=None, timeout=5.0):
        """A paramiko client logged in to member, its host key pinned (for the fake's own tests)."""
        m = self.members[member]
        c = paramiko.SSHClient()
        c.get_host_keys().add(f'[127.0.0.1]:{m.port}', m.host_key.get_name(), m.host_key)
        c.set_missing_host_key_policy(paramiko.RejectPolicy())
        c.connect('127.0.0.1', port=m.port, username=user or self.user, pkey=key.pkey if key else None,
                  password=password, allow_agent=False, look_for_keys=False, timeout=timeout,
                  banner_timeout=timeout, auth_timeout=timeout)
        return c

    # -- seeding and knobs -----------------------------------------------------------

    def authorize(self, public, user=None, member=None):
        user = user or self.user
        if member is None:
            self.authorized.setdefault(user, set()).add(_blob(public))
            return
        m = self.members[member]
        if m.authorized is None:
            m.authorized = {u: set(v) for u, v in self.authorized.items()}
        m.authorized.setdefault(user, set()).add(_blob(public))

    def set_updates(self, member, pkgs, refreshed=False):
        """pkgs: (name, installed, candidate[, suite]). refreshed=False: they show after the
        next apt-get update, as a mirror that got them since the last one."""
        rows = [tuple(p) + (() if len(p) > 3 else ('trixie-security' if not str(p[0]).startswith('incus')
                                                    else 'trixie-backports',)) for p in pkgs]
        m = self.members[member]
        with self.lock:
            if refreshed:
                m.upgradable, m.available = rows, []
            else:
                m.available = rows

    def rotate_host_key(self, member):
        """A new host key from the next connection on (a reinstalled member, or someone in
        between)."""
        m = self.members[member]
        m.host_key = make_ssh_key('host').pkey
        return m.host_key

    def regenerate_host_keys(self, member, types=('ssh-ed25519',)):
        """Every host key of the member new from the next connection on (ssh-keygen -A after
        the old keys were removed: a reinstall, `dpkg-reconfigure openssh-server`). A client
        that pinned an old one is refused (BadHostKeyException) until its pin goes. Returns
        the new keys, the first is host_key."""
        keys = [_host_key(t) for t in types]
        m = self.members[member]
        with self.lock:
            m.old_host_keys.extend([m.host_key] + m.extra_host_keys)
            m.host_key, m.extra_host_keys = keys[0], keys[1:]
        self._log(m, 'sshd', 812, 'Server listening on 0.0.0.0 port 22.')
        return keys

    def set_cis(self, member, **verdicts):
        """What the hardening checks of member print: id='OK', 'FAIL' or None (no line)."""
        for k, v in verdicts.items():
            if v not in ('OK', 'FAIL', None):
                raise ValueError(f'{k}: OK, FAIL or None')
        self.members[member].cis.update(verdicts)

    def set_cis_evidence(self, member, **texts):
        self.members[member].cis_evidence.update(texts)

    def set_debsecan(self, member, rows=(), installed=True, fails=None):
        """debsecan on member: rows of (cve, package[, fixed[, urgency[, remote[, obsolete]]]])
        or dicts; installed=False takes it away; fails=True: the security tracker does not
        answer (None: when the member has no internet)."""
        m = self.members[member]
        if not installed:
            m.debsecan = None
            return
        out = []
        for r in rows:
            if isinstance(r, dict):
                out.append(dict({'fixed': False, 'urgency': '', 'remote': False, 'obsolete': False}, **r))
                continue
            r = tuple(r) + (False, '', False, False)[len(r) - 2:]
            out.append({'cve': r[0], 'package': r[1], 'fixed': bool(r[2]), 'urgency': r[3], 'remote': bool(r[4]),
                        'obsolete': bool(r[5])})
        m.debsecan, m.debsecan_fails = out, fails

    def sshd_off(self, member):
        self.members[member].sshd = False

    def sshd_on(self, member):
        self.members[member].sshd = True

    def hold(self, pattern, seconds, member=None):
        """A command line that matches `pattern` (re.search) answers after `seconds`."""
        with self.lock:
            self.holds.append((member, re.compile(pattern), float(seconds)))

    def reboot(self, member, down_for=None):
        """The member reboots now, whatever asked it to (a crash, the console)."""
        m = self.members[member]
        self._go_down(m)
        self._later(self.down_for if down_for is None else down_for, lambda: self._come_up(m))

    # -- the wire ----------------------------------------------------------------------

    def _accept_loop(self, m):
        while not self._stop.is_set():
            try:
                conn, peer = m.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            rec = {'member': m.name, 'peer': peer, 'at': self.clock(), 'auth': [], 'user': None,
                   'authenticated': False, 'refused': False, 'host_key': fingerprint(m.host_key)}
            with self.lock:
                self.connections.append(rec)
            if m.down or not m.sshd:
                rec['refused'] = True
                _reset(conn)
                continue
            threading.Thread(target=self._serve, args=(m, conn, rec), daemon=True).start()

    def _serve(self, m, conn, rec):
        t = paramiko.Transport(conn)
        for k in [m.host_key] + m.extra_host_keys:
            t.add_server_key(k)
        try:
            t.start_server(server=_Iface(self, m, rec))
        except (paramiko.SSHException, EOFError, OSError):
            t.close()
            return
        with self.lock:
            m.transports.add(t)

    def _cut(self, m):
        with self.lock:
            ts = list(m.transports)
            m.transports.clear()
        for t in ts:
            try:
                t.close()
            except Exception:
                pass

    def _key_ok(self, m, user, key):
        keys = (m.authorized if m.authorized is not None else self.authorized).get(user) or set()
        return key.get_base64() in keys

    def _later(self, delay, fn):
        def go():
            if not self._stop.wait(delay):
                fn()
        t = threading.Thread(target=go, daemon=True)
        t.start()
        self._threads.append(t)

    def _held(self, m, command):
        for member, rx, seconds in list(self.holds):
            if (member is None or member == m.name) and rx.search(command):
                self._stop.wait(seconds)

    def _exec(self, m, user, channel, command):
        try:
            rc, out, err, after = self._run(m, user, command)
            if after == 'drop':
                # the session dies under the command: give the exec reply time to go out
                self._stop.wait(0.1)
                self._go_down(m)
                self._later(self.down_for, lambda: self._come_up(m))
                return
            noise = m.stderr_noise if 'dist-upgrade' in command and ' -s ' not in command else 0
            if noise:
                # a member that writes much to stderr before the output of the upgrade
                channel.sendall_stderr(b'W: noise\n' * (noise // 9 + 1))
            late = m.stderr_late if 'dist-upgrade' in command and ' -s ' not in command else None
            if late:
                end = time.monotonic() + late[0]
                while time.monotonic() < end and not self._stop.is_set():
                    channel.sendall(b'Progress: working\n')
                    self._stop.wait(0.25)
                channel.sendall_stderr(b'W: noise\n' * (late[1] // 9 + 1))
            if out:
                channel.sendall(out.encode())
            if err:
                channel.sendall_stderr(err.encode())
            channel.send_exit_status(rc)
        except Exception:
            after = None
        finally:
            try:
                channel.close()
            except Exception:
                pass
        if callable(after):
            after()

    def _shell(self, m, user, channel):
        root = self.uids.get(user, 1000) == 0
        prompt = f'{user}@{m.name}:~{"#" if root else "$"} '.encode()
        try:
            channel.sendall(f'Linux {m.name} {m.kernel} #1 SMP PREEMPT_DYNAMIC Debian x86_64\r\n\r\n'.encode() + prompt)
            buf = b''
            while not self._stop.is_set():
                data = channel.recv(1024)
                if not data:
                    return
                for ch in data:
                    if ch in (10, 13):
                        line, buf = buf.decode('utf-8', 'replace'), b''
                        channel.sendall(b'\r\n')
                        if line.strip() in ('exit', 'logout'):
                            channel.sendall(b'logout\r\n')
                            channel.send_exit_status(0)
                            return
                        if line.strip():
                            rc, out, err, after = self._run(m, user, line, shell=True)
                            text = (out + err).replace('\r\n', '\n').replace('\n', '\r\n')
                            channel.sendall(text.encode())
                            if after == 'drop' or callable(after):
                                if callable(after):
                                    after()
                                else:
                                    self._go_down(m)
                                    self._later(self.down_for, lambda: self._come_up(m))
                                return
                        channel.sendall(prompt)
                    elif ch == 4 and not buf:
                        channel.sendall(b'logout\r\n')
                        channel.send_exit_status(0)
                        return
                    elif ch in (8, 127):
                        if buf:
                            buf = buf[:-1]
                            channel.sendall(b'\b \b')
                    elif ch == 3:
                        buf = b''
                        channel.sendall(b'^C\r\n' + prompt)
                    else:
                        buf += bytes([ch])
                        channel.sendall(bytes([ch]))
        except Exception:
            pass
        finally:
            try:
                channel.close()
            except Exception:
                pass

    # -- reboot ------------------------------------------------------------------------

    def _go_down(self, m):
        with self.lock:
            if m.down:
                return
            m.down = True
            self._log(m, 'systemd', 1, 'Reached target reboot.target - System Reboot.')
        self._cut(m)
        if self.incus is not None and m.name in self.incus.members:
            self.incus.member_down(m.name)

    def _come_up(self, m):
        with self.lock:
            m.boot_id = str(uuid.uuid4())
            m.boot_at = self.clock()
            m.uptime0 = 0.0
            m.boots += 1
            if m.kernel_next:
                m.kernel, m.kernel_next = m.kernel_next, None
            m.reboot_required, m.reboot_pkgs = False, []
            m.incus_running = True
            self._journal_boot(m)
            m.down = False
        if self.incus is not None and m.name in self.incus.members:
            self.incus.member_up(m.name, rebooted=True)

    def _reboot_cmd(self, ctx):
        if not ctx.root:
            return 1, '', 'Call to Reboot failed: Interactive authentication required.\n'
        m = ctx.m
        self._log(m, 'systemd-logind', 812, 'The system will reboot now!')
        if m.reboot_mode == 'noop':
            return 0, '', ''
        if m.reboot_mode == 'drop':
            ctx.after = 'drop'
            return 0, '', ''

        def later():
            self._later(self.reboot_delay, lambda: self.reboot(m.name))
        ctx.after = later
        return 0, '', ''

    # -- the journal -----------------------------------------------------------------

    def _log(self, m, ident, pid, msg, prio=6):
        m.journal.append({'ts': datetime.datetime.now(datetime.timezone.utc), 'ident': ident, 'pid': pid,
                          'prio': prio, 'msg': msg, 'boot': m.boot_id})

    def _journal_boot(self, m):
        for ident, pid, msg, prio in (
                ('kernel', 0, f'Linux version {m.kernel} #1 SMP PREEMPT_DYNAMIC Debian', 5),
                ('systemd', 1, 'Started ssh.service - OpenBSD Secure Shell server.', 6),
                ('incusd', 812, 'Starting up', 6),
                ('incusd', 812, 'Cluster member is online', 6)):
            self._log(m, ident, pid, msg, prio)

    def _journalctl(self, ctx, args):
        n, fmt, unit, prio, boot_only, rev, kern = None, 'short', None, None, False, False, False
        i = 0
        while i < len(args):
            a = args[i]
            nxt = args[i + 1] if i + 1 < len(args) else ''
            if a in ('-n', '--lines'):
                n, i = nxt, i + 1
            elif a.startswith('--lines='):
                n = a.split('=', 1)[1]
            elif a.startswith('-n') and a[2:].isdigit():
                n = a[2:]
            elif a in ('-o', '--output'):
                fmt, i = nxt, i + 1
            elif a.startswith('--output='):
                fmt = a.split('=', 1)[1]
            elif a.startswith('-o') and len(a) > 2:
                fmt = a[2:]
            elif a in ('-u', '--unit'):
                unit, i = nxt, i + 1
            elif a.startswith('--unit='):
                unit = a.split('=', 1)[1]
            elif a in ('-p', '--priority'):
                prio, i = nxt, i + 1
            elif a in ('-b', '--boot'):
                boot_only = True
                if nxt in ('0', '-1', '-0'):
                    i += 1
            elif a in ('-r', '--reverse'):
                rev = True
            elif a in ('-k', '--dmesg'):
                kern, boot_only = True, True
            elif a in ('--since', '--until', '-S', '-U'):
                i += 1
            elif a.startswith(('--since=', '--until=')) or a in ('--no-pager', '-q', '--quiet', '-a', '--all',
                                                                  '-x', '--no-hostname', '--utc'):
                pass
            else:
                return 1, '', f'journalctl: unrecognized option \'{a}\'\n'
            i += 1
        if fmt not in ('short', 'short-iso', 'short-precise', 'short-iso-precise', 'cat', 'json'):
            return 1, '', f'Failed to parse output format "{fmt}".\n'
        rows = list(ctx.m.journal)
        if boot_only:
            rows = [r for r in rows if r['boot'] == ctx.m.boot_id]
        if kern:
            rows = [r for r in rows if r['ident'] == 'kernel']
        if unit:
            u = unit.split('.')[0]
            rows = [r for r in rows if r['ident'] in (u, u + 'd') or (u == 'ssh' and r['ident'] == 'sshd')]
        if prio is not None:
            try:
                rows = [r for r in rows if r['prio'] <= int(prio)]
            except ValueError:
                return 1, '', f'Failed to parse log priority: {prio}\n'
        if n is not None:
            try:
                rows = rows[-int(n):] if int(n) > 0 else []
            except ValueError:
                return 1, '', f'Failed to parse lines \'{n}\'.\n'
        if rev:
            rows = rows[::-1]
        out = []
        for r in rows:
            who = f'{r["ident"]}[{r["pid"]}]' if r['pid'] else r['ident']
            if fmt == 'cat':
                out.append(r['msg'])
            elif fmt == 'json':
                out.append(json.dumps({'__REALTIME_TIMESTAMP': str(int(r['ts'].timestamp() * 1e6)),
                                       '_HOSTNAME': ctx.m.name, 'SYSLOG_IDENTIFIER': r['ident'],
                                       '_PID': str(r['pid']), 'PRIORITY': str(r['prio']), 'MESSAGE': r['msg'],
                                       '_BOOT_ID': r['boot'].replace('-', '')}))
            else:
                if fmt == 'short-iso':
                    ts = r['ts'].strftime('%Y-%m-%dT%H:%M:%S+00:00')
                elif fmt == 'short-iso-precise':
                    ts = r['ts'].strftime('%Y-%m-%dT%H:%M:%S.%f+00:00')
                elif fmt == 'short-precise':
                    ts = r['ts'].strftime('%b %d %H:%M:%S.%f')
                else:
                    ts = r['ts'].strftime('%b %d %H:%M:%S')
                out.append(f'{ts} {ctx.m.name} {who}: {r["msg"]}')
        if not rows and fmt != 'json':
            return 0, '-- No entries --\n', ''
        return 0, ''.join(line + '\n' for line in out), ''

    # -- the shell -----------------------------------------------------------------------

    def _run(self, m, user, command, shell=False):
        """(rc, out, err, after) of one command line; after: None, 'drop' or a callable to
        run once the answer is out."""
        root = self.uids.get(user, 1000) == 0
        ctx = _Ctx(m, user, root)
        self._held(m, command)
        if _MARKER_RE.search(command):
            return self._script(m, user, command, root, shell)
        try:
            seq = _parse(_lex(command))
            rc, out, err = self._eval(ctx, seq)
        except ValueError as e:
            rc, out, err = 2, '', f'bash: line 1: syntax error: {e}\n'
        if ctx.exited is not None:
            rc = ctx.exited
        run = Run(m.name, user, command, rc, out, err, steps=ctx.steps, sudo=ctx.sudo, sudo_n=ctx.sudo_n,
                  shell=shell, at=self.clock())
        with self.lock:
            self.runs.append(run)
        return rc, out, err, ctx.after

    # -- a script with sections (MK Dec 2026, phase 4b) ------------------------------------

    def _sudo_refusal(self, m, user, words):
        """The text sudo answers a user it does not let in, None when it does."""
        if m.sudo == 'none':
            return f'{user} is not in the sudoers file.\n'
        if m.sudo == 'password':
            if '-n' in words.split() or '--non-interactive' in words:
                return 'sudo: a password is required\n'
            return ('sudo: a terminal is required to read the password; either use the -S option to read from '
                    'standard input or configure an askpass helper\nsudo: a password is required\n')
        return None

    def _script(self, m, user, command, root, shell):
        marks = list(_MARKER_RE.finditer(command))
        prefix = command[:marks[0].start()]
        sudos = list(_SUDO_RE.finditer(command))
        run = Run(m.name, user, command, 0, '', '', sudo=bool(sudos),
                  sudo_n=all('-n' in s.group('flags').split() or '--non-interactive' in s.group('flags')
                             for s in sudos),
                  shell=shell, at=self.clock(), sections=[mk.group(1) for mk in marks])
        out, err = [], ''
        wrap = next((s for s in sudos if s.start('cmd') < marks[0].start()), None)
        if wrap is not None and not root:
            refused = self._sudo_refusal(m, user, wrap.group('flags'))
            if refused:
                run.rc, run.err = 1, refused
                with self.lock:
                    self.runs.append(run)
                return 1, '', refused, None
            root = True
        limit = _TIMEOUT_RE.search(prefix)
        done, rc = len(marks), 0
        if m.script_takes:
            wait = m.script_takes
            if limit and float(limit.group(1)) < m.script_takes:
                wait = float(limit.group(1))
                done, rc = int(len(marks) * wait / m.script_takes), 124
            self._stop.wait(wait)
        state = {}
        for i, mk in enumerate(marks[:done]):
            end = marks[i + 1].start() if i + 1 < len(marks) else len(command)
            text = command[mk.end():end]
            as_root = root
            own = next((s for s in sudos if mk.end() <= s.start('cmd') < end), None)
            if own is not None and not root:
                refused = self._sudo_refusal(m, user, own.group('flags'))
                if refused:
                    out.append(f'---{mk.group(1)}---')
                    err += refused
                    continue
                as_root = True
            out.append(f'---{mk.group(1)}---')
            out.extend(self._section(m, mk.group(1), as_root, state, text))
        text_out = ''.join(line + '\n' for line in out)
        run.rc, run.out, run.err = rc, text_out, err
        with self.lock:
            self.runs.append(run)
        return rc, text_out, err, None

    def _section(self, m, name, root, state, text):
        """The lines a member prints in section `name` of a script."""
        if name[0].islower():
            base, _, sub = name.partition(':')
            verdict = m.cis[base] if base in m.cis else DEFAULT_CIS.get(base, m.cis_default)
            if verdict is None or (base in m.cis_needs_root and not root):
                return []
            if sub == 'EVIDENCE':
                return [m.cis_evidence.get(base) or f'{base}: {verdict} (fake)']
            return [verdict]
        if name == 'OS':
            return [ln for ln in OS_RELEASE.splitlines() if ln.startswith(('PRETTY_NAME=', 'VERSION_ID='))]
        if name == 'KERNEL':
            return [m.kernel]
        if name == 'PVE':
            return ['N/A']
        if name in ('INCUS', 'INCUS_VERSION'):
            return [INCUS_VERSION.split('-')[0]]
        if name == 'REBOOT':
            return ['yes' if m.reboot_required else 'no']
        if name == 'UPDATES':
            if not m.apt or not m.package_lists:
                return []
            return [f'Inst {r[0]} [{r[1]}] ({r[2]} Debian:13/{r[3]} [amd64])' for r in m.upgradable]
        if name == 'DEBSECAN':
            return self._debsecan_block(m, state)
        if name == 'DEBSECAN_RC':
            return [str(state.get('debsecan_rc', self._debsecan_rc(m)))]
        # MK Dec 2026 - phase 4b: the exit code of the apt-get -s of an UPDATES section, as the
        # Incus CVE scan prints it (a failed plan prints no Inst line); m.plan_rc sets it
        if name == 'UPDATES_RC':
            if m.apt and not m.package_lists:
                return ['96']
            return [str(getattr(m, 'plan_rc', 0 if m.apt else 127))]
        return []

    def _debsecan_rc(self, m):
        if m.debsecan is None or not m.apt:
            return 127
        fails = (not m.internet) if m.debsecan_fails is None else m.debsecan_fails
        return 1 if fails else 0

    def _debsecan_block(self, m, state):
        """What the DEBSECAN block of PegaProxManager.scan_node_packages prints."""
        rc = state['debsecan_rc'] = self._debsecan_rc(m)
        if rc == 127:
            return ['NOT_INSTALLED']
        lines = [f'SUITE={DEBSECAN_SUITE}']
        rows = [] if rc else [r for r in m.debsecan if r['fixed']]
        mode = 'fixed'
        if not rows:
            rows, mode = ([] if rc else list(m.debsecan)), 'all'
        cap = DEBSECAN_CAPS[mode]
        lines.append(f'MODE={mode}')
        if not rows:
            return lines + ['NO_RESULTS']
        lines.append(f'TOTAL={len(rows)}')
        if len(rows) > cap:
            lines.append(f'TRUNCATED={cap}')
        return lines + [_debsecan_line(r) for r in rows[:cap]]

    def _cmd_debsecan(self, ctx, args, stdin):
        m = ctx.m
        rc = self._debsecan_rc(m)
        if rc == 127:
            return 127, '', 'bash: line 1: debsecan: command not found\n'
        if rc:
            return rc, '', DEBSECAN_FAILED
        fixed = '--only-fixed' in args
        fmt = 'summary'
        for i, a in enumerate(args):
            if a == '--format' and i + 1 < len(args):
                fmt = args[i + 1]
            elif a.startswith('--format='):
                fmt = a.split('=', 1)[1]
        rows = [r for r in m.debsecan if r['fixed'] or not fixed]
        if fmt == 'packages':
            lines = sorted({r['package'] for r in rows})
        elif fmt == 'bugs':
            lines = sorted({r['cve'] for r in rows})
        elif fmt == 'summary':
            lines = [_debsecan_line(r) for r in rows]
        else:
            return 1, '', f'debsecan: error: invalid format: {fmt} (fake: summary, packages, bugs)\n'
        return 0, ''.join(ln + '\n' for ln in lines), ''

    def _eval(self, ctx, seq):
        rc, out, err = 0, '', ''
        for conn, pipe in seq:
            if (conn == '&&' and rc != 0) or (conn == '||' and rc == 0):
                continue
            rc, o, e = self._pipeline(ctx, pipe)
            out += o
            err += e
            if ctx.exited is not None:
                break
        return rc, out, err

    def _pipeline(self, ctx, pipe):
        stdin, errs, rc = '', '', 0
        for argv, redirs in pipe:
            rc, o, e = self._simple(ctx, list(argv), stdin)
            fds = {'1': 'out', '2': 'err'}
            for fd, op, target in redirs:
                if op == '>&':
                    fds[fd] = fds.get(target, 'null')
                elif op == '&>':
                    fds['1'] = fds['2'] = 'null'
                elif op in ('>', '>>'):
                    fds[fd] = 'null'
            streams = {'out': '', 'err': '', 'null': ''}
            streams[fds['1']] += o
            streams[fds['2']] += e
            stdin, errs = streams['out'], errs + streams['err']
        return rc, stdin, errs

    def _simple(self, ctx, argv, stdin):
        root = ctx.root
        while argv:
            a0 = argv[0]
            if _NAME_RE.match(a0):
                k, v = a0.split('=', 1)
                ctx.env[k] = v
                argv = argv[1:]
                continue
            if a0 in ('env', '/usr/bin/env'):
                argv = [a for a in argv[1:] if a not in ('-i', '-')]
                continue
            if a0 in ('nice', 'ionice', 'nohup', 'exec', 'stdbuf'):
                argv = argv[1:]
                while argv and argv[0].startswith('-'):
                    # -n 19 takes the next word, -n19 / -c3 / -oL carry their value
                    argv = argv[2:] if len(argv[0]) == 2 and argv[0] not in ('-t', '-a') else argv[1:]
                continue
            if a0 in ('timeout', '/usr/bin/timeout'):
                argv = argv[1:]
                while argv and argv[0].startswith('-'):
                    argv = argv[1:] if argv[0] in ('--foreground', '-v', '--verbose', '--preserve-status') \
                        else argv[2:]
                try:
                    limit = float(argv[0].rstrip('s')) if argv else None
                except ValueError:
                    limit = None
                if limit is not None:
                    ctx.limit = limit if ctx.limit is None else min(ctx.limit, limit)
                argv = argv[1:]          # the duration
                continue
            if a0 in ('sudo', '/usr/bin/sudo'):
                ctx.sudo = True
                rest, nflag = argv[1:], False
                while rest and rest[0].startswith('-'):
                    opt = rest.pop(0)
                    if opt == '--':
                        break
                    if opt == '-n' or opt == '--non-interactive':
                        nflag = True
                    elif opt in ('-u', '-g', '-C', '-h', '-p', '-U'):
                        rest = rest[1:]
                    elif opt.startswith('-') and 'n' in opt[1:] and not opt.startswith('--'):
                        nflag = True
                if not nflag:
                    ctx.sudo_n = False
                if not root:
                    who = ctx.user
                    if ctx.m.sudo == 'none':
                        return 1, '', f'{who} is not in the sudoers file.\n'
                    if ctx.m.sudo == 'password':
                        if nflag:
                            return 1, '', 'sudo: a password is required\n'
                        return 1, '', ('sudo: a terminal is required to read the password; either use the -S '
                                       'option to read from standard input or configure an askpass helper\n'
                                       'sudo: a password is required\n')
                root = True
                argv = rest
                continue
            if a0 in ('bash', 'sh', '/bin/bash', '/bin/sh', '/usr/bin/bash', '/usr/bin/sh', 'dash'):
                rest = argv[1:]
                while rest and rest[0].startswith('-') and rest[0] != '-c':
                    rest = rest[1:]
                if rest[:1] == ['-c'] and len(rest) > 1:
                    sub = _Ctx(ctx.m, ctx.user, root)
                    sub.steps, sub.env = ctx.steps, dict(ctx.env)
                    rc, out, err = self._eval(sub, _parse(_lex(rest[1])))
                    ctx.sudo = ctx.sudo or sub.sudo
                    ctx.sudo_n = ctx.sudo_n and sub.sudo_n
                    ctx.after = ctx.after or sub.after
                    return (sub.exited if sub.exited is not None else rc), out, err
                return 0, '', ''
            break
        if not argv:
            return 0, '', ''
        ctx.steps.append((list(argv), root))
        prog = argv[0].rsplit('/', 1)[-1]
        if prog in APT_ONLY and not ctx.m.apt:
            return 127, '', f'bash: line 1: {argv[0]}: command not found\n'
        handler = getattr(self, '_cmd_' + prog.replace('-', '_').replace('.', '_'), None)
        if prog == '[':
            handler = self._cmd_test
        if handler is None:
            return 127, '', f'bash: line 1: {argv[0]}: command not found\n'
        saved, ctx.root = ctx.root, root
        try:
            return handler(ctx, argv[1:], stdin)
        finally:
            ctx.root = saved

    # -- the programs --------------------------------------------------------------------

    def _cmd_true(self, ctx, args, stdin):
        return 0, '', ''

    def _cmd_false(self, ctx, args, stdin):
        return 1, '', ''

    def _cmd_export(self, ctx, args, stdin):
        for a in args:
            if '=' in a:
                k, v = a.split('=', 1)
                ctx.env[k] = v
        return 0, '', ''

    def _cmd_exit(self, ctx, args, stdin):
        try:
            ctx.exited = int(args[0]) if args else 0
        except ValueError:
            ctx.exited = 2
        return ctx.exited, '', ''

    def _cmd_echo(self, ctx, args, stdin):
        if args[:1] == ['-n']:
            return 0, ' '.join(args[1:]), ''
        return 0, ' '.join(args) + '\n', ''

    def _cmd_printf(self, ctx, args, stdin):
        if not args:
            return 1, '', 'printf: usage: printf [-v var] format [arguments]\n'
        fmt, vals = args[0], list(args[1:])
        out = fmt.replace('\\n', '\n').replace('\\t', '\t')
        while '%s' in out:
            out = out.replace('%s', vals.pop(0) if vals else '', 1)
        return 0, out.replace('%%', '%'), ''

    def _cmd_sleep(self, ctx, args, stdin):
        try:
            self._stop.wait(min(float(args[0]), 30.0))
        except (IndexError, ValueError):
            return 1, '', 'sleep: missing operand\n'
        return 0, '', ''

    def _cmd_hostname(self, ctx, args, stdin):
        return 0, ctx.m.name + '\n', ''

    def _cmd_nproc(self, ctx, args, stdin):
        cpus = ((self.incus.members.get(ctx.m.name) or {}).get('_cpus', 2)) if self.incus is not None else 2
        return 0, f'{cpus}\n', ''

    def _cmd_uname(self, ctx, args, stdin):
        parts = {'-r': ctx.m.kernel, '-n': ctx.m.name, '-m': 'x86_64', '-s': 'Linux'}
        if not args:
            return 0, 'Linux\n', ''
        if args == ['-a']:
            return 0, f'Linux {ctx.m.name} {ctx.m.kernel} #1 SMP PREEMPT_DYNAMIC Debian x86_64 GNU/Linux\n', ''
        return 0, ' '.join(parts.get(a, '') for a in args) + '\n', ''

    def _cmd_uptime(self, ctx, args, stdin):
        up = self.uptime(ctx.m.name)
        if args == ['-s']:
            boot = datetime.datetime.now() - datetime.timedelta(seconds=up)
            return 0, boot.strftime('%Y-%m-%d %H:%M:%S') + '\n', ''
        if args == ['-p']:
            return 0, f'up {int(up // 60)} minutes\n', ''
        return 0, f' {datetime.datetime.now():%H:%M:%S} up {int(up // 60)} min,  0 users,  load average: 0.10, 0.20, 0.30\n', ''

    def _cmd_id(self, ctx, args, stdin):
        uid = 0 if ctx.root else self.uids.get(ctx.user, 1000)
        name = 'root' if ctx.root else ctx.user
        flags = ''.join(a.lstrip('-') for a in args)
        if flags in ('u',):
            return 0, f'{uid}\n', ''
        if flags in ('un', 'nu'):
            return 0, f'{name}\n', ''
        return 0, f'uid={uid}({name}) gid={uid}({name}) groups={uid}({name})\n', ''

    def _cmd_df(self, ctx, args, stdin):
        # MK Dec 2026 - phase 4a: the room where an import spools, IncusFake.set_spool's knob
        # (_incus_fake_xhm); GNU df's columns, -B1/-k/-P and --output=
        unit, fields, paths, i = 1024, None, [], 0
        while i < len(args):
            a = args[i]
            if a in ('-B', '--block-size') and i + 1 < len(args):
                unit, i = int(args[i + 1].rstrip('B') or 1), i + 1
            elif a.startswith('--block-size='):
                unit = int(a.split('=', 1)[1].rstrip('B') or 1)
            elif a.startswith('-B'):
                unit = int(a[2:].rstrip('B') or 1)
            elif a.startswith('--output='):
                fields = a.split('=', 1)[1].split(',')
            elif a in ('-k',):
                unit = 1024
            elif a in ('-P', '--portability', '-l', '--local', '-x'):
                pass
            elif a.startswith('-'):
                return 1, '', f"df: invalid option -- '{a.lstrip('-')[:1]}'\n"
            else:
                paths.append(a)
            i += 1
        rows = []
        for path in paths or ['/']:
            if self.incus is not None and path.startswith('/var/lib/incus/backups'):
                dev, total, used, avail, mount = self.incus.spool_df(ctx.m.name, path)
            elif self.incus is not None:
                dev, total, used, avail, mount = self.incus.spool_df(ctx.m.name, '/')
            else:
                dev, total, used, avail, mount = '/dev/sda1', 25149710336, 2944364544, 22205345792, '/'
            pct = f'{-(-used * 100 // max(1, used + avail))}%'
            cols = {'source': dev, 'size': str(-(-total // unit)), 'used': str(-(-used // unit)),
                    'avail': str(avail // unit), 'pcent': pct, 'target': mount, 'fstype': 'ext4'}
            rows.append(cols)
        heads = {'source': 'Filesystem', 'size': '1B-blocks' if unit == 1 else '1K-blocks' if unit == 1024
                 else f'{unit}B-blocks', 'used': 'Used', 'avail': 'Avail' if fields else 'Available',
                 'pcent': 'Use%', 'target': 'Mounted on', 'fstype': 'Type'}
        order = fields or ['source', 'size', 'used', 'avail', 'pcent', 'target']
        if any(f not in heads for f in order):
            return 1, '', f"df: '{next(f for f in order if f not in heads)}': not a valid field for --output\n"
        out = [' '.join(heads[f] for f in order)] + [' '.join(r[f] for f in order) for r in rows]
        return 0, '\n'.join(out) + '\n', ''

    def _cmd_whoami(self, ctx, args, stdin):
        return 0, ('root' if ctx.root else ctx.user) + '\n', ''

    def _file(self, ctx, path):
        m = ctx.m
        files = {'/proc/sys/kernel/random/boot_id': m.boot_id + '\n',
                 '/proc/uptime': f'{self.uptime(m.name):.2f} {self.uptime(m.name) * 1.7:.2f}\n',
                 '/etc/os-release': OS_RELEASE, '/usr/lib/os-release': OS_RELEASE,
                 '/etc/hostname': m.name + '\n', '/etc/debian_version': '13.2\n'}
        if m.reboot_required:
            for d in ('/run', '/var/run'):
                files[f'{d}/reboot-required'] = '*** System restart required ***\n'
                files[f'{d}/reboot-required.pkgs'] = ''.join(p + '\n' for p in m.reboot_pkgs)
        return files.get(path)

    def _cmd_cat(self, ctx, args, stdin):
        if not args:
            return 0, stdin, ''
        out, err, rc = '', '', 0
        for a in args:
            text = self._file(ctx, a)
            if text is None:
                rc, err = 1, err + f'cat: {a}: No such file or directory\n'
            else:
                out += text
        return rc, out, err

    def _cmd_ls(self, ctx, args, stdin):
        # MK Dec 2026 - only the package lists of apt, as get_node_apt_updates asks for them
        if [a.rstrip('/') for a in args] != ['/var/lib/apt/lists']:
            return 2, '', f"ls: cannot access '{' '.join(args)}': No such file or directory (fake)\n"
        names = ['lock', 'partial']
        if ctx.m.package_lists:
            names += [f'deb.debian.org_debian_dists_trixie_{c}_binary-amd64_Packages' for c in ('main', 'contrib')]
        return 0, ''.join(n + '\n' for n in sorted(names)), ''

    def _cmd_test(self, ctx, args, stdin):
        args = [a for a in args if a != ']']
        neg = args[:1] == ['!']
        if neg:
            args = args[1:]
        if len(args) == 2 and args[0] in ('-f', '-e', '-r', '-s'):
            ok = self._file(ctx, args[1]) is not None
        elif len(args) == 2 and args[0] in ('-n', '-z'):
            ok = bool(args[1]) == (args[0] == '-n')
        elif len(args) == 2 and args[0] == '-x':
            ok = (args[1] in PROGRAMS.values() and (args[1].rsplit('/', 1)[-1] not in APT_ONLY or ctx.m.apt)) or (
                args[1] == '/usr/bin/debsecan' and self._which(ctx, 'debsecan') is not None)
        else:
            return 2, '', 'test: the fake knows -f -e -r -s -x -n -z only\n'
        return (0 if ok != neg else 1), '', ''

    def _which(self, ctx, name):
        if name in APT_ONLY and not ctx.m.apt:
            return None
        if name == 'debsecan':
            return '/usr/bin/debsecan' if ctx.m.debsecan is not None and ctx.m.apt else None
        return PROGRAMS.get(name)

    def _cmd_command(self, ctx, args, stdin):
        if args[:1] in (['-v'], ['-V']) and len(args) > 1:
            path = self._which(ctx, args[1])
            return (0, path + '\n', '') if path else (1, '', '')
        return self._simple(ctx, list(args), stdin) if args else (0, '', '')

    def _cmd_which(self, ctx, args, stdin):
        paths = [self._which(ctx, a) for a in args]
        return (0 if all(paths) else 1), ''.join(p + '\n' for p in paths if p), ''

    def _cmd_type(self, ctx, args, stdin):
        out, rc = '', 0
        for a in args:
            p = self._which(ctx, a)
            if p:
                out += f'{a} is {p}\n'
            else:
                rc = 1
        return rc, out, '' if rc == 0 else f'bash: type: {args[-1]}: not found\n'

    def _cmd_head(self, ctx, args, stdin):
        n = _count(args, 10)
        return 0, ''.join(stdin.splitlines(True)[:n]), ''

    def _cmd_tail(self, ctx, args, stdin):
        n = _count(args, 10)
        lines = stdin.splitlines(True)
        return 0, ''.join(lines[-n:] if n else []), ''

    def _cmd_wc(self, ctx, args, stdin):
        if '-l' in args:
            return 0, f'{stdin.count(chr(10))}\n', ''
        return 0, f'{len(stdin.split())}\n', ''

    def _cmd_grep(self, ctx, args, stdin):
        flags, pats = set(), []
        for a in args:
            if a.startswith('-') and len(a) > 1 and not pats:
                flags.update(a[1:])
            else:
                pats.append(a)
        if not pats:
            return 2, '', 'Usage: grep [OPTION]... PATTERNS [FILE]...\n'
        pat = re.escape(pats[0]) if 'F' in flags else pats[0]
        rx = re.compile(pat, re.I if 'i' in flags else 0)
        hits = [ln for ln in stdin.splitlines(True) if bool(rx.search(ln)) != ('v' in flags)]
        rc = 0 if hits else 1
        if 'q' in flags:
            return rc, '', ''
        if 'c' in flags:
            return rc, f'{len(hits)}\n', ''
        return rc, ''.join(hits), ''

    def _cmd_incus(self, ctx, args, stdin):
        if args[:1] in (['--version'], ['version']):
            return 0, INCUS_VERSION.split('-')[0] + '\n', ''
        return 1, '', 'Error: the fake runs no incus command but --version (fake)\n'

    def _cmd_dpkg_query(self, ctx, args, stdin):
        pkgs = [a for a in args if not a.startswith('-')]
        fmt = next((a.split('=', 1)[1] for a in args if a.startswith(('-f=', '--showformat='))), None)
        if fmt is None and '-f' in args:
            fmt = args[args.index('-f') + 1]
            pkgs = [p for p in pkgs if p != fmt]
        known = self._installed(ctx.m)
        out = ''
        for p in pkgs:
            if p not in known:
                return 1, out, f'dpkg-query: no packages found matching {p}\n'
            line = (fmt or '${Package}\t${Version}\n').replace('${Package}', p).replace('${Version}', known[p])
            out += line.replace('\\n', '\n')
        return 0, out, ''

    def _cmd_dpkg(self, ctx, args, stdin):
        if args[:1] in (['-s'], ['--status']) and len(args) > 1:
            known = self._installed(ctx.m)
            if args[1] not in known:
                return 1, '', f'dpkg-query: package \'{args[1]}\' is not installed and no information is available\n'
            return 0, f'Package: {args[1]}\nStatus: install ok installed\nVersion: {known[args[1]]}\n', ''
        return 2, '', 'dpkg: the fake knows -s only\n'

    def _installed(self, m):
        known = {'incus': INCUS_VERSION, 'openssh-server': '1:10.0p1-7', 'linux-image-amd64': KERNEL.split('+')[0],
                 'apt': '3.0.3'}
        for p in m.upgradable + m.available:
            known.setdefault(p[0], p[1])
        return known

    # apt ---------------------------------------------------------------------------------

    def _apt_opts(self, args):
        opts, sub, rest = {'yes': False, 'simulate': False, 'quiet': 0, 'o': {}}, None, []
        i = 0
        while i < len(args):
            a = args[i]
            if a in ('-y', '--yes', '--assume-yes'):
                opts['yes'] = True
            elif a in ('-s', '--simulate', '--just-print', '--dry-run', '--recon', '--no-act'):
                opts['simulate'] = True
            elif a in ('-q', '--quiet'):
                opts['quiet'] += 1
            elif a == '-qq':
                opts['quiet'] += 2
            elif a == '-o' and i + 1 < len(args):
                k, _, v = args[i + 1].partition('=')
                opts['o'][k] = v
                i += 1
            elif a.startswith('-o') and '=' in a:
                k, _, v = a[2:].partition('=')
                opts['o'][k] = v
            elif a.startswith('-'):
                pass
            elif sub is None:
                sub = a
            else:
                rest.append(a)
            i += 1
        return opts, sub, rest

    def _cmd_apt_get(self, ctx, args, stdin):
        opts, sub, rest = self._apt_opts(args)
        m = ctx.m
        if sub == 'update':
            if not ctx.root:
                return 100, '', NOT_ROOT_APT
            if m.apt_busy:
                return 100, '', LOCK_TEXT.replace('dpkg/lock-frontend', 'apt/lists/lock')
            self._log(m, 'apt-get', 4711, 'apt-get update')
            if not m.internet and m.resolve_takes:
                # it waits on the resolver with the lists lock held; `timeout N` ends it first
                with self.lock:
                    m.apt_busy = True
                try:
                    if ctx.limit is not None and ctx.limit < m.resolve_takes:
                        self._stop.wait(ctx.limit)
                        return 124, '', ''
                    self._stop.wait(m.resolve_takes)
                finally:
                    with self.lock:
                        m.apt_busy = False
            if not m.internet:
                out = ('Ign:1 http://deb.debian.org/debian trixie InRelease\n'
                       'Err:1 http://deb.debian.org/debian trixie InRelease\n'
                       "  Temporary failure resolving 'deb.debian.org'\nReading package lists...\n")
                mode = opts['o'].get('APT::Update::Error-Mode') or self.apt_error_mode
                kind = 'E' if mode == 'any' else 'W'
                err = (f"{kind}: Failed to fetch http://deb.debian.org/debian/dists/trixie/InRelease  Temporary "
                       f"failure resolving 'deb.debian.org'\n"
                       f"{kind}: Some index files failed to download. They have been ignored, or old ones used "
                       f"instead.\n")
                return (100 if kind == 'E' else 0), out, err
            with self.lock:
                for p in m.available:
                    m.upgradable = [u for u in m.upgradable if u[0] != p[0]] + [p]
                m.available = []
                m.package_lists = True
            return 0, ('Hit:1 http://deb.debian.org/debian trixie InRelease\n'
                       'Hit:2 http://deb.debian.org/debian trixie-updates InRelease\n'
                       'Hit:3 http://deb.debian.org/debian-security trixie-security InRelease\n'
                       'Hit:4 http://deb.debian.org/debian trixie-backports InRelease\n'
                       'Reading package lists...\n'), ''
        if sub in ('upgrade', 'dist-upgrade', 'full-upgrade'):
            return self._apt_upgrade(ctx, opts, sub)
        if sub is None:
            return 100, '', 'E: No operation given\n'
        return 100, '', f'E: Invalid operation {sub} (fake: it knows update and the upgrades)\n'

    def _plan(self, rows):
        head = ('Reading package lists...\nBuilding dependency tree...\nReading state information...\n'
                'Calculating upgrade...\n')
        if rows:
            head += 'The following packages will be upgraded:\n  ' + ' '.join(r[0] for r in rows) + '\n'
        return head + f'{len(rows)} upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n'

    def _apt_upgrade(self, ctx, opts, sub):
        m = ctx.m
        rows = list(m.upgradable)
        if opts['simulate']:
            lines = self._plan(rows)
            for r in rows:
                lines += f'Inst {r[0]} [{r[1]}] ({r[2]} Debian:13/{r[3]} [amd64])\n'
            for r in rows:
                lines += f'Conf {r[0]} ({r[2]} Debian:13/{r[3]} [amd64])\n'
            return 0, lines, ''
        if not ctx.root:
            return 100, '', NOT_ROOT_DPKG
        with self.lock:
            if m.apt_busy:
                return 100, '', LOCK_TEXT
            m.apt_busy = True
        try:
            out = self._plan(rows)
            if rows and not opts['yes']:
                return 1, out + 'Do you want to continue? [Y/n] Abort.\n', ''
            if rows and not m.internet:
                first = rows[0]
                return 100, out, (f"E: Failed to fetch http://deb.debian.org/debian/pool/main/{first[0][0]}/{first[0]}/"
                                  f"{first[0]}_{first[2]}_amd64.deb  Temporary failure resolving 'deb.debian.org'\n"
                                  'E: Unable to fetch some archives, maybe run apt-get update or try with '
                                  '--fix-missing?\n')
            self._log(m, 'apt-get', 4711, f'apt-get {sub}')
            if m.upgrade_takes:
                self._stop.wait(m.upgrade_takes)
            for r in rows:
                out += (f'Preparing to unpack .../{r[0]}_{r[2]}_amd64.deb ...\nUnpacking {r[0]} ({r[2]}) over '
                        f'({r[1]}) ...\n')
            for r in rows:
                out += f'Setting up {r[0]} ({r[2]}) ...\n'
                if r[0].startswith('linux-image'):
                    m.reboot_required = True
                    m.reboot_pkgs.append(r[0])
                    m.kernel_next = f'{r[2].split("-")[0]}+deb13-amd64'
            with self.lock:
                m.upgradable = []
            return 0, out, ''
        finally:
            m.apt_busy = False

    def _cmd_apt(self, ctx, args, stdin):
        opts, sub, rest = self._apt_opts(args)
        if sub == 'list' and '--upgradable' in args:
            err = '' if opts['quiet'] else '\nWARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n\n'
            out = '' if opts['quiet'] >= 2 else 'Listing...\n'
            for r in ctx.m.upgradable:
                out += f'{r[0]}/{r[3]} {r[2]} amd64 [upgradable from: {r[1]}]\n'
            return 0, out, err
        if sub in ('update', 'upgrade', 'dist-upgrade', 'full-upgrade'):
            return self._cmd_apt_get(ctx, args, stdin)
        return 100, '', f'E: Invalid operation {sub} (fake)\n'

    # systemd -----------------------------------------------------------------------------

    def _cmd_systemctl(self, ctx, args, stdin):
        words = [a for a in args if not a.startswith('-')]
        if not words:
            return 1, '', 'systemctl: the fake needs a command\n'
        verb, units = words[0], words[1:]
        if verb == 'reboot':
            return self._reboot_cmd(ctx)
        if verb == 'is-system-running':
            return 0, 'running\n', ''
        if verb == 'is-active':
            out, rc = '', 0
            for u in units:
                up = ctx.m.incus_running if u.split('.')[0] == 'incus' else True
                out += ('active' if up else 'inactive') + '\n'
                rc = rc or (0 if up else 3)
            return rc, out, ''
        if verb in ('stop', 'start', 'restart') and units and all(u.split('.')[0] == 'incus' for u in units):
            if not ctx.root:
                return 1, '', f'Failed to {verb} {units[0]}: Interactive authentication required.\n'
            name = ctx.m.name
            if verb == 'stop':
                ctx.m.incus_running = False
                self.incus_stops.append((name, list(units)))
                if self.incus is not None and name in self.incus.members:
                    self.incus.member_down(name)
            else:
                ctx.m.incus_running = True
                if self.incus is not None and name in self.incus.members:
                    self.incus.member_up(name, rebooted=False)
            return 0, '', ''
        return 1, '', f'systemctl {verb}: not in the fake (fake)\n'

    def _cmd_reboot(self, ctx, args, stdin):
        return self._reboot_cmd(ctx)

    def _cmd_shutdown(self, ctx, args, stdin):
        if '-r' in args or '--reboot' in args:
            return self._reboot_cmd(ctx)
        return 1, '', 'shutdown: the fake reboots, it does not power off (fake)\n'

    def _cmd_journalctl(self, ctx, args, stdin):
        return self._journalctl(ctx, args)


# ---------------------------------------------------------------------------
# a small shell grammar: words, ; && || | and redirections
# ---------------------------------------------------------------------------

def _lex(text):
    lx = shlex.shlex(str(text).replace('\n', ';'), posix=True, punctuation_chars=';&|<>')
    lx.whitespace_split = True
    return list(lx)


def _parse(tokens):
    """[(connector, [(argv, [(fd, op, target)])])] of a command line."""
    seq, conn, pipe, cur, redirs = [], None, [], [], []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t in (';', '&&', '||', '&', ';;'):
            pipe.append((cur, redirs))
            seq.append((conn, pipe))
            conn, pipe, cur, redirs = (t if t in ('&&', '||') else ';'), [], [], []
        elif t == '|':
            pipe.append((cur, redirs))
            cur, redirs = [], []
        elif t in ('>', '>>', '>&', '&>', '<', '<<', '&>>'):
            fd = cur.pop() if cur and cur[-1] in ('1', '2') else ('0' if t.startswith('<') else '1')
            if i + 1 >= len(tokens):
                raise ValueError(f'nothing after {t}')
            redirs.append((fd, '&>' if t == '&>>' else t, tokens[i + 1]))
            i += 1
        elif t.startswith(('(', ')', '$(', '`')) or '$(' in t or '`' in t:
            raise ValueError(f'the fake shell has no {t!r}')
        else:
            cur.append(t)
        i += 1
    pipe.append((cur, redirs))
    seq.append((conn, pipe))
    return [(c, [(a, r) for a, r in p if a or r]) for c, p in seq if any(a for a, _ in p)]


def _debsecan_line(r):
    """debsecan's summary format: "CVE pkg (notes)", every note optional."""
    notes = [n for n, on in (('fixed', r['fixed']), ('remotely exploitable', r['remote']),
                             (f'{r["urgency"]} urgency', r['urgency']), ('obsolete', r['obsolete'])) if on]
    return f'{r["cve"]} {r["package"]}' + (f' ({", ".join(notes)})' if notes else '')


def _host_key(kind):
    if kind in ('ssh-ed25519', 'ed25519'):
        return make_ssh_key('host').pkey
    if kind in ('ecdsa-sha2-nistp256', 'ecdsa'):
        return paramiko.ECDSAKey.generate()
    if kind in ('ssh-rsa', 'rsa'):
        return paramiko.RSAKey.generate(2048)
    raise ValueError(f'host key type {kind}')


def _count(args, default):
    for i, a in enumerate(args):
        if a == '-n' and i + 1 < len(args):
            return int(args[i + 1].lstrip('+-') or default)
        if a.startswith('-n') and a[2:].isdigit():
            return int(a[2:])
        if a.startswith('-') and a[1:].isdigit():
            return int(a[1:])
    return default


def _reset(conn):
    try:
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
        conn.close()
    except OSError:
        pass
