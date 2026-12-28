# -*- coding: utf-8 -*-
"""
Incus member hardening - Layer 5
The hardening checks and the package scan of an Incus member over SSH, read only.

MK Dec 2026 - Incus support, phase 4b (#542). Mixed into IncusManager:

  _CIS_CHECKS, _effective_profile, check_node_hardening(node, verbose, profile, controls)
                 the control set incus-debian-cis of a Debian member (D21): each control
                 is OK or FAIL only from what it read, a control that was not read is
                 None, never FAIL. Nothing is applied or rolled back
  scan_node_packages(node)
                 the pending updates and, where debsecan is installed, the CVEs of a
                 member, in the shape of the Proxmox VE scan, bounded in size

Every read goes through _ssh_exec of incus_ssh (a name that is no member reaches nothing),
one command per call: a script of constants, the checks as root (sudo -n for a login that
is not root) and the scan as the login, each under a `timeout` of the member's own. The
script prints a marker per section (---<id>---) as on XCP-ng and Proxmox VE. A check that
cannot read (no permission, no tool) prints nothing there, and its control is None, as is
one whose section never came back. No SSH, a sudo that wants a password, a scan cut short:
a failure with the code of that attempt, never a result of nothing found.
"""
import re
import shlex
from datetime import datetime

from pegaprox.core import ha

INCUS_PROFILE = 'incus-debian-cis'

# seconds; the member's own timeout ends the script a little before PegaProx stops reading
HARDENING_TIMEOUT = 60
SCAN_TIMEOUT = 120
SCRIPT_GRACE = 10

EVIDENCE_MAX = 2000
OUTPUT_MAX = 2 << 20        # what a scan reads of the member's answer
CVES_MAX = 4000             # the debsecan caps of Proxmox VE: 4000 fixed, 500 all (member side)
PACKAGES_MAX = 2000
LINE_MAX = 4096

HARDENING_FAILED = 'INCUS_HARDENING_FAILED'
SCAN_INCOMPLETE = 'INCUS_SCAN_INCOMPLETE'
SUDO_REFUSED = 'INCUS_SSH_SUDO'
NO_APT_RC = (97, 127)

_SYSCTL = ('net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.all.accept_redirects=0 '
           'net.ipv4.conf.all.secure_redirects=0 net.ipv4.conf.all.accept_source_route=0 '
           'net.ipv4.tcp_syncookies=1 net.ipv4.icmp_echo_ignore_broadcasts=1 kernel.randomize_va_space=2 '
           'kernel.dmesg_restrict=1 kernel.kptr_restrict=2 fs.protected_hardlinks=1 fs.protected_symlinks=1')
_FS_MODULES = 'cramfs freevxfs hfs hfsplus jffs2'
_TIME_UNITS = 'chrony systemd-timesyncd ntpsec ntp openntpd'
# MK Dec 2026 - sshd -T without -C prints the settings of no Match block: with one in the
# config, what a connection gets is not what it says, so an OK is not decided (None). Only
# sshd_config and sshd_config.d/*.conf are read for one: an Include of anything else may
# hold a Match block too, and decides nothing either
_SSHD_MATCH = (r"""if [ -r /etc/ssh/sshd_config ]; then m=$(grep -Eihs '^[[:space:]]*Match[[:space:]]' """
               r"""/etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf); i=$(grep -Eihs """
               r"""'^[[:space:]]*Include([[:space:]]|=)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf """
               r"""| grep -Eiv '^[[:space:]]*Include([[:space:]]+|[[:space:]]*=[[:space:]]*)"""
               r"""(/etc/ssh/)?sshd_config\.d/\*\.conf[[:space:]]*$'); m="$m$i"; else m=unread; fi; """)
_SSHD_MATCH_EVIDENCE = (r"""grep -EHis '^[[:space:]]*(Match[[:space:]]|Include([[:space:]]|=))' /etc/ssh/sshd_config """
                        r"""/etc/ssh/sshd_config.d/*.conf""")
_SSHD_UNDECIDED = ('sshd -T could not be read, or sshd_config has Match blocks or includes a file outside '
                   'sshd_config.d/*.conf (see the evidence): sshd -T without -C does not show the settings of '
                   'a Match block, and an included file is not searched for one, so what a connection gets is '
                   'not checked')

# MK Dec 2026 - the checks of a Debian member of an Incus cluster, read only (D21). Each
# prints OK or FAIL from what it read, and nothing when it could not read. 'evidence' runs
# with verbose=1 for the audit report. No published benchmark: the set PegaProx checks on an
# Incus member, named incus-debian-cis. send_redirects and ip_forward are left out of the
# sysctl set, a member routes for its bridges.
_CIS_CHECKS = {
    'ssh_root_login': {
        'title': 'SSH refuses a root login with a password',
        'check': r"""v=$(sshd -T 2>/dev/null | awk '$1=="permitrootlogin"{print $2; exit}'); """ + _SSHD_MATCH
                 + r"""case "$v" in no|prohibit-password|without-password|forced-commands-only) [ -z "$m" ] && echo OK;; '') ;; *) echo FAIL;; esac""",
        'evidence': r"""sshd -T 2>/dev/null | grep -E '^permitrootlogin '; """ + _SSHD_MATCH_EVIDENCE,
        'undecided': _SSHD_UNDECIDED,
    },
    'ssh_password_auth': {
        'title': 'SSH takes no password logins',
        'check': r"""t=$(sshd -T 2>/dev/null); p=$(printf '%s\n' "$t" | awk '$1=="passwordauthentication"{print $2; exit}'); k=$(printf '%s\n' "$t" | awk '$1=="kbdinteractiveauthentication"{print $2; exit}'); """ + _SSHD_MATCH
                 + r"""if [ -z "$p" ]; then :; elif [ "$p" = no ] && [ "$k" != yes ]; then [ -z "$m" ] && echo OK; else echo FAIL; fi""",
        'evidence': r"""sshd -T 2>/dev/null | grep -E '^(passwordauthentication|kbdinteractiveauthentication|usepam) '; """
                    + _SSHD_MATCH_EVIDENCE,
        'undecided': _SSHD_UNDECIDED,
    },
    'core_dumps': {
        'title': 'Core dumps are restricted (fs.suid_dumpable 0, a hard core limit of 0)',
        'check': r"""d=$(sysctl -n fs.suid_dumpable 2>/dev/null); if [ -n "$d" ]; then if [ "$d" = 0 ] && grep -Eqs '^[[:space:]]*\*[[:space:]]+hard[[:space:]]+core[[:space:]]+0' /etc/security/limits.conf /etc/security/limits.d/*.conf; then echo OK; else echo FAIL; fi; fi""",
        'evidence': r"""echo "fs.suid_dumpable = $(sysctl -n fs.suid_dumpable 2>/dev/null)"; grep -hEs '^[[:space:]]*\*[[:space:]]+hard[[:space:]]+core' /etc/security/limits.conf /etc/security/limits.d/*.conf""",
    },
    'fs_modules': {
        'title': 'Rare file system modules cannot be loaded (' + _FS_MODULES.replace(' ', ', ') + ')',
        'check': r"""c=$(modprobe --showconfig 2>/dev/null); if [ -n "$c" ]; then f=0; for m in """ + _FS_MODULES + r"""; do printf '%s\n' "$c" | grep -Eq "^install $m (/usr)?/bin/(false|true)( |\$)" || f=1; grep -q "^$m " /proc/modules 2>/dev/null && f=1; done; [ $f = 0 ] && echo OK || echo FAIL; fi""",
        'evidence': r"""modprobe --showconfig 2>/dev/null | grep -E '^(install|blacklist) (""" + _FS_MODULES.replace(' ', '|')
                    + r""")( |$)'; grep -E '^(""" + _FS_MODULES.replace(' ', '|')
                    + r""") ' /proc/modules 2>/dev/null | sed 's/^/loaded: /'""",
    },
    'sysctl_hardening': {
        'title': 'Kernel and network sysctl values are hardened',
        'check': r"""bad=0; miss=0; for kv in """ + _SYSCTL + r"""; do k=${kv%%=*}; want=${kv#*=}; have=$(sysctl -n "$k" 2>/dev/null); if [ -z "$have" ]; then miss=1; elif [ "$have" != "$want" ]; then bad=1; fi; done; if [ $bad = 1 ]; then echo FAIL; elif [ $miss = 0 ]; then echo OK; fi""",
        'evidence': r"""for kv in """ + _SYSCTL + r"""; do k=${kv%%=*}; echo "$k = $(sysctl -n "$k" 2>/dev/null) (wanted ${kv#*=})"; done""",
    },
    'apparmor': {
        'title': 'AppArmor is enabled in the kernel',
        'check': r"""if [ -d /sys/module ]; then if [ -e /sys/module/apparmor/parameters/enabled ]; then e=$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null); case "$e" in Y) echo OK;; N) echo FAIL;; esac; else echo FAIL; fi; fi""",
        'evidence': r'''echo "enabled: $(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)"; echo "apparmor.service: $(systemctl is-active apparmor 2>/dev/null)"''',
    },
    'auditd_service': {
        'title': 'The audit daemon runs',
        'check': r"""s=$(systemctl is-active auditd 2>/dev/null); case "$s" in active) echo OK;; '') ;; *) echo FAIL;; esac""",
        'evidence': r'''echo "auditd: $(systemctl is-active auditd 2>/dev/null)"''',
    },
    'unattended_upgrades': {
        'title': 'Security updates are installed automatically (unattended-upgrades)',
        'check': r"""if command -v apt-config >/dev/null 2>&1; then s=$(dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null); v=$(apt-config dump 2>/dev/null | sed -n 's/^APT::Periodic::Unattended-Upgrade "\([^"]*\)";$/\1/p' | tail -n 1); t=$(systemctl is-active apt-daily-upgrade.timer 2>/dev/null); if [ "$s" != 'install ok installed' ]; then echo FAIL; elif [ -n "$v" ] && [ "$v" != 0 ] && [ "$t" = active ]; then echo OK; else echo FAIL; fi; fi""",
        'evidence': r'''dpkg-query -W -f='${Package} ${Status}\n' unattended-upgrades 2>/dev/null; apt-config dump 2>/dev/null | grep -E '^APT::Periodic::(Update-Package-Lists|Unattended-Upgrade) '; echo "apt-daily-upgrade.timer: $(systemctl is-active apt-daily-upgrade.timer 2>/dev/null)"''',
    },
    'time_sync': {
        'title': 'A time synchronization service runs',
        'check': r"""if command -v systemctl >/dev/null 2>&1; then s=0; for u in """ + _TIME_UNITS + r"""; do [ "$(systemctl is-active "$u" 2>/dev/null)" = active ] && s=1; done; [ $s = 1 ] && echo OK || echo FAIL; fi""",
        'evidence': r"""for u in """ + _TIME_UNITS + r"""; do echo "$u: $(systemctl is-active "$u" 2>/dev/null)"; done; timedatectl show -p NTPSynchronized 2>/dev/null""",
    },
    'incus_dir_perms': {
        'title': 'The Incus directory and its keys belong to root and are not writable by others',
        'check': r"""o=$(stat -c '%U %a' /var/lib/incus 2>/dev/null); if [ -n "$o" ]; then m=${o#* }; f=0; { [ "${o%% *}" = root ] && [ $(( 0$m & 022 )) -eq 0 ]; } || f=1; for k in /var/lib/incus/server.key /var/lib/incus/cluster.key; do if [ -e "$k" ]; then [ "$(stat -c '%U %a' "$k" 2>/dev/null)" = 'root 600' ] || f=1; fi; done; [ $f = 0 ] && echo OK || echo FAIL; fi""",
        'evidence': r"""stat -c '%n %U:%G %a' /var/lib/incus /var/lib/incus/server.key /var/lib/incus/cluster.key 2>/dev/null""",
    },
    'incus_admin_group': {
        'title': 'No account is in the incus-admin group (full control of Incus over its local socket)',
        # MK Dec 2026 - a member by the group's list or by its primary GID in passwd, which
        # the list does not name; a passwd that cannot be read decides nothing
        'check': r"""g=$(getent group incus-admin 2>/dev/null); r=$?; if [ $r = 2 ]; then echo OK; elif [ $r = 0 ]; then n=$(printf '%s' "$g" | cut -d: -f3); if pw=$(getent passwd 2>/dev/null); then u=$(printf '%s\n' "$pw" | awk -F: -v g="$n" '$4==g{print $1}'); [ -z "$(printf '%s' "$g" | cut -d: -f4)" ] && [ -z "$u" ] && echo OK || echo FAIL; fi; fi""",
        'evidence': r"""getent group incus-admin incus 2>/dev/null; n=$(getent group incus-admin 2>/dev/null | cut -d: -f3); [ -n "$n" ] && getent passwd 2>/dev/null | awk -F: -v g="$n" '$4==g{print "primary group of " $1}'""",
    },
    'incus_api_listen': {
        'title': 'The Incus API listens on a set address, not on every address of the member',
        'check': r"""if command -v ss >/dev/null 2>&1; then l=$(ss -Hltnp 2>/dev/null | grep '"incusd"' | awk '{print $4}'); if [ -n "$l" ]; then printf '%s\n' "$l" | grep -Eq '^(\*|0\.0\.0\.0|\[::\]):' && echo FAIL || echo OK; fi; fi""",
        'evidence': r"""ss -Hltnp 2>/dev/null | grep '"incusd"' | awk '{print "incusd listens on " $4}'""",
    },
    'firewall_active': {
        'title': 'A host firewall drops what it does not allow (an nftables input policy drop, or firewalld)',
        'check': r"""r=$(nft list ruleset 2>/dev/null); c=$?; if [ $c = 0 ]; then if printf '%s\n' "$r" | grep -Eq 'hook input .*policy drop'; then echo OK; elif [ "$(systemctl is-active firewalld 2>/dev/null)" = active ]; then echo OK; else echo FAIL; fi; fi""",
        'evidence': r'''nft list ruleset 2>/dev/null | grep -E 'hook input'; echo "firewalld: $(systemctl is-active firewalld 2>/dev/null)"''',
    },
}

# the CVE scan: the sections of the Proxmox VE scan block, and the exit codes of debsecan and
# apt-get with them (debsecan without the security tracker prints nothing, apt-get that failed
# prints no Inst line: neither is "nothing found")
_SCAN_SCRIPT = '\n'.join((
    "echo '---OS---'",
    "grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release 2>/dev/null",
    "echo '---KERNEL---'",
    "uname -r",
    "echo '---INCUS---'",
    "incus --version 2>/dev/null",
    "echo '---REBOOT---'",
    "if [ -f /run/reboot-required ] || [ -f /var/run/reboot-required ]; then echo yes; else echo no; fi",
    "echo '---DEBSECAN---'",
    "RC=127",
    "if command -v debsecan >/dev/null 2>&1; then "
    "SUITE=$(grep '^VERSION_CODENAME=' /etc/os-release 2>/dev/null | cut -d= -f2); "
    "echo \"SUITE=$SUITE\"; "
    "FULL=$(debsecan ${SUITE:+--suite \"$SUITE\"} --only-fixed 2>/dev/null); RC=$?; MODE=fixed; CAP=4000; "
    "if [ $RC = 0 ] && [ -z \"$FULL\" ]; then FULL=$(debsecan ${SUITE:+--suite \"$SUITE\"} 2>/dev/null); RC=$?; "
    "MODE=all; CAP=500; fi; "
    "echo \"MODE=$MODE\"; "
    "if [ -n \"$FULL\" ]; then TOTAL=$(printf '%s\\n' \"$FULL\" | grep -c '^CVE-\\|^TEMP-'); echo \"TOTAL=$TOTAL\"; "
    "if [ \"$TOTAL\" -gt \"$CAP\" ]; then echo \"TRUNCATED=$CAP\"; fi; printf '%s\\n' \"$FULL\" | head -n \"$CAP\"; "
    "else echo NO_RESULTS; fi; "
    "else echo NOT_INSTALLED; fi",
    "echo '---DEBSECAN_RC---'",
    "echo \"$RC\"",
    "echo '---UPDATES---'",
    # no Packages file: apt-get update never went through, and the plan says "0 upgraded"
    "if ls /var/lib/apt/lists 2>/dev/null | grep -q _Packages; then "
    f"P=$(LC_ALL=C apt-get -s -q dist-upgrade 2>/dev/null); A=$?; printf '%s\\n' \"$P\" | grep '^Inst ' | head -n {PACKAGES_MAX + 1}; "
    "else A=96; fi",
    "echo '---UPDATES_RC---'",
    "echo \"$A\"",
    "echo '---END---'",
))
_SCAN_SECTIONS = ('OS', 'KERNEL', 'INCUS', 'REBOOT', 'DEBSECAN', 'DEBSECAN_RC', 'UPDATES', 'UPDATES_RC', 'END')

# Inst libssl3t64 [3.5.1-1] (3.5.4-1~deb13u1 Debian-Security:13/stable-security [amd64])
_INST = re.compile(r'^Inst (\S+) (?:\[([^\]]*)\] )?\((\S+)(?: (.*?))?(?: \[([^\]]*)\])?\)')
_CRITICAL_PKGS = ('kernel', 'linux-image', 'openssl', 'libssl', 'openssh', 'sudo', 'glibc', 'libc6', 'incus')


def _hd_sections(text, known):
    """{marker: [lines]} of a script's answer; only the markers of `known` count (a line of
    output that looks like another one is a line)."""
    out, cur = {}, None
    for line in str(text or '').splitlines():
        s = line.strip()
        if len(s) > 6 and s.startswith('---') and s.endswith('---') and s[3:-3] in known:
            cur = s[3:-3]
            out.setdefault(cur, [])
            continue
        if cur is not None and cur != 'END':
            out[cur].append(line[:LINE_MAX])
    return out


def _hd_verdict(lines):
    for line in lines:
        if line.strip() in ('OK', 'FAIL'):
            return line.strip() == 'OK'
    return None


def _hd_int(lines):
    for line in lines:
        s = line.strip()
        if s.isdigit():
            return int(s)
    return None


class IncusHardeningMixin:
    """The hardening checks of an Incus member (see the module docstring)."""

    _CIS_CHECKS = _CIS_CHECKS

    @staticmethod
    def _effective_profile(profile):
        """The control set that ran, whatever was asked: this manager has one."""
        return INCUS_PROFILE

    def _hd_ssh(self, node, cmd, timeout, what):
        """(rc, out, err, failure or None) of one read-only script on member `node`."""
        from pegaprox.core.incus_ssh import _sudo_refused, node_login
        failure = {}
        with ha.reading():
            rc, out, err = self._ssh_exec(node, cmd, timeout=timeout, failure=failure)
        if rc == -1:
            status, code, why = self._ssh_failed(failure)
            return rc, out, err, {'success': False, 'code': code, 'http_status': status,
                                  'error': f'The {what} of {node} could not run: {why}'[:400]}
        if _sudo_refused(rc, err):
            return rc, out, err, {'success': False, 'code': SUDO_REFUSED, 'http_status': 409,
                                  'error': f'{node_login(self.config)} may not run the {what} with sudo -n on {node}'}
        return rc, out, err, None

    def check_node_hardening(self, node_name, verbose=False, profile=None, controls=None):
        """{control: True | False | None} of member `node_name`; verbose: {control: {'status',
        'evidence', 'command', 'title'[, 'not_checked']}}. controls: these ids only (others
        are left out). A failure dict when the checks could not run at all (no SSH, a sudo
        that wants a password, nothing came back): never a FAIL for what was not read."""
        from pegaprox.core.incus_ssh import _first_errors
        checks = self._CIS_CHECKS
        if controls is not None:
            want = {c for c in controls if isinstance(c, str)}
            checks = {cid: spec for cid, spec in checks.items() if cid in want}
        if not checks:
            return {}
        parts = []
        for cid, spec in checks.items():
            parts.append(f"echo '---{cid}---'")
            parts.append(f"{{ {spec['check']}; }}")
            if verbose and spec.get('evidence'):
                parts.append(f"echo '---{cid}:EVIDENCE---'")
                # a capture cut inside a line would carry the next marker on it
                parts.append(f"{{ {spec['evidence']}; }} 2>&1 | head -c {EVIDENCE_MAX}; echo")
        parts.append("echo '---END---'")
        limit = HARDENING_TIMEOUT - SCRIPT_GRACE
        cmd = f"{self._ssh_sudo()}timeout -k 5 {limit} sh -c {shlex.quote(chr(10).join(parts))}"
        rc, out, err, failed = self._hd_ssh(node_name, cmd, HARDENING_TIMEOUT, 'hardening checks')
        if failed:
            return failed
        known = set(checks) | {f'{cid}:EVIDENCE' for cid in checks} | {'END'}
        sections = _hd_sections(out, known)
        if not sections:
            return {'success': False, 'code': HARDENING_FAILED, 'http_status': 502,
                    'error': f'The hardening checks did not run on {node_name} (exit code {rc}): '
                             f'{_first_errors(err, out)}'[:400]}
        # why a control has no verdict: its section never came, or it came without one
        if rc == 124:
            missing = f'The checks did not end within {limit}s on the member: this one was not reached'
        elif 'END' not in sections:
            missing = 'The answer of the member ended before this control'
        else:
            missing = 'No output came back for this control'
        results = {}
        for cid, spec in checks.items():
            lines = sections.get(cid)
            status = _hd_verdict(lines) if lines is not None else None
            if not verbose:
                results[cid] = status
                continue
            extra = [ln for ln in (lines or []) if ln.strip() and ln.strip() not in ('OK', 'FAIL')]
            evidence = '\n'.join(extra + [ln for ln in sections.get(f'{cid}:EVIDENCE', []) if ln.strip()])
            row = {'status': status, 'evidence': evidence[:EVIDENCE_MAX], 'command': spec['check'],
                   'title': spec['title']}
            if status is None:
                row['not_checked'] = missing if lines is None else spec.get('undecided') or \
                    'The check printed neither OK nor FAIL: it could not read what it checks'
            results[cid] = row
        return results

    def scan_node_packages(self, node_name):
        """The package scan of member `node_name` in the shape of the Proxmox VE scan
        (node, timestamp, os, kernel, pve_version '', reboot_required, debsecan_available,
        cves, packages, cve_count, suite, cve_mode, cve_total, cve_truncated, security_count,
        total_count), plus incus_version, debsecan_installed, packages_truncated, and
        cve_error where debsecan is installed and did not answer (debsecan_available is
        false then: not checked). {'node', 'error', 'code', 'http_status'} when the scan
        did not come back whole."""
        from pegaprox.core.incus_ssh import APT_FAILED, APT_NO_LISTS, NO_LISTS, NOT_APT, _first_errors, _no_apt, \
            _no_lists

        def failure(error, code, status):
            return {'node': node_name, 'error': str(error)[:400], 'code': code, 'http_status': status}
        stale = self._ssh_state('_incus_apt_stale').get(node_name)
        if stale:
            # the lists of before are there: a plan from them is no current one (get_node_apt_updates)
            return failure(f'The package lists of {node_name} could not be refreshed ({stale}): its pending updates '
                           'and CVEs are not known until a refresh goes through', APT_FAILED, 502)
        limit = SCAN_TIMEOUT - SCRIPT_GRACE
        cmd = (f"command -v apt-get >/dev/null 2>&1 || exit {NO_APT_RC[0]}; "
               f"timeout -k 5 {limit} sh -c {shlex.quote(_SCAN_SCRIPT)}")
        rc, out, err, failed = self._hd_ssh(node_name, cmd, SCAN_TIMEOUT, 'package scan')
        if failed:
            return failure(failed['error'], failed['code'], failed['http_status'])
        cut = len(out) > OUTPUT_MAX
        sections = _hd_sections(out[:OUTPUT_MAX], set(_SCAN_SECTIONS))
        if not sections and rc in NO_APT_RC:
            return failure(_no_apt(node_name), NOT_APT, 409)
        if rc == 124 or cut or 'END' not in sections:
            said = (f'did not finish within {limit}s' if rc == 124 else
                    f'answered more than {OUTPUT_MAX >> 20} MiB' if cut else
                    f'ended before it was through (exit code {rc}): {_first_errors(err)}')
            return failure(f'The package scan of {node_name} {said}; nothing of it is shown', SCAN_INCOMPLETE, 502)
        apt_rc = _hd_int(sections.get('UPDATES_RC', []))
        if apt_rc in NO_APT_RC:
            return failure(_no_apt(node_name), NOT_APT, 409)
        if apt_rc == NO_LISTS:
            return failure(_no_lists(node_name), APT_NO_LISTS, 409)
        if apt_rc != 0:
            # a plan that failed is no member without pending updates
            return failure(f'apt-get -s dist-upgrade on {node_name} ended with exit code '
                           f'{apt_rc if apt_rc is not None else "unknown"}: its pending updates are not known',
                           APT_FAILED, 502)
        result = {'node': node_name, 'timestamp': datetime.now().isoformat(), 'os': '', 'kernel': '',
                  'pve_version': '', 'incus_version': '', 'reboot_required': False, 'debsecan_available': False,
                  'debsecan_installed': False, 'cves': [], 'packages': [], 'cve_count': 0, 'suite': '',
                  'cve_mode': '', 'cve_total': 0, 'cve_truncated': False, 'security_count': 0, 'total_count': 0,
                  'packages_truncated': False}
        for line in sections.get('OS', []):
            if line.startswith('PRETTY_NAME='):
                result['os'] = line.split('=', 1)[1].strip().strip('"')[:200]
        result['kernel'] = next((ln.strip()[:200] for ln in sections.get('KERNEL', []) if ln.strip()), '')
        result['incus_version'] = next((ln.strip()[:64] for ln in sections.get('INCUS', []) if ln.strip()), '')
        result['reboot_required'] = any(ln.strip() == 'yes' for ln in sections.get('REBOOT', []))
        _hd_packages(result, sections.get('UPDATES', []))
        _hd_cves(result, sections.get('DEBSECAN', []), _hd_int(sections.get('DEBSECAN_RC', [])))
        self._hd_history(node_name, result)
        result['cve_count'] = len(result['cves'])
        result['total_count'] = len(result['packages'])
        result['security_count'] = sum(1 for p in result['packages'] if p['security'])
        return result

    def _hd_history(self, node, result):
        """first_seen and fix_type of each CVE, as on Proxmox VE, kept in one transaction. A
        CVE is marked resolved only after a whole read of every finding: not when debsecan did
        not answer or its list was cut, and not from the fixed-only list (cve_mode 'fixed'),
        which leaves out what has no fix yet."""
        if not result['debsecan_available']:
            return
        upgradable = {p['name'] for p in result['packages']}
        for cve in result['cves']:
            cve['fix_type'] = 'apt' if cve['package'] in upgradable else 'none'
        try:
            from pegaprox.core.db import get_db
            db = get_db()
            first = db.record_cves(self.id, node, [(c['cve'], c['package'], c['urgency']) for c in result['cves']])
            for cve in result['cves']:
                cve['first_seen'] = first.get(cve['cve'])
            if not result['cve_truncated'] and result['cve_mode'] == 'all':
                db.mark_cves_resolved(self.id, node, {c['cve'] for c in result['cves']})
        except Exception as e:
            self.logger.warning(f"[CVE] the CVE history of {node} was not kept: {e}")


def _hd_packages(result, lines):
    rows = result['packages']
    for line in lines:
        m = _INST.match(line.strip())
        if not m:
            continue
        if len(rows) >= PACKAGES_MAX:
            result['packages_truncated'] = True
            break
        pkg, rest = m.group(1), m.group(4) or ''
        security = 'security' in rest.lower()
        severity = ('critical' if security and any(k in pkg for k in _CRITICAL_PKGS)
                    else 'security' if security else 'normal')
        rows.append({'name': pkg[:200], 'current': (m.group(2) or '')[:200], 'available': m.group(3)[:200],
                     'source': rest[:200], 'security': security, 'severity': severity})


def _hd_cves(result, lines, rc):
    """The debsecan block. Its CVEs count only when debsecan answered (exit code 0)."""
    if rc == 127 or any(ln.strip() == 'NOT_INSTALLED' for ln in lines):
        return
    result['debsecan_installed'] = True
    if rc != 0:
        result['cve_error'] = (f'debsecan did not answer (exit code {rc if rc is not None else "unknown"}): '
                               'the Debian security tracker could not be read from this member, its CVEs '
                               'are not known')
        return
    result['debsecan_available'] = True
    seen = set()
    for line in lines:
        s = line.strip()
        if s.startswith('SUITE='):
            result['suite'] = s.split('=', 1)[1].strip()[:64]
        elif s.startswith('MODE='):
            result['cve_mode'] = s.split('=', 1)[1].strip()[:16]
        elif s.startswith('TOTAL='):
            total = s.split('=', 1)[1].strip()
            result['cve_total'] = int(total) if total.isdigit() else 0
        elif s.startswith('TRUNCATED='):
            result['cve_truncated'] = True
        elif s.startswith('CVE-'):
            if len(result['cves']) >= CVES_MAX:
                result['cve_truncated'] = True
                continue
            # "CVE pkg" or "CVE pkg (fixed, remotely exploitable, high urgency, obsolete)"
            head, _, notes = s.partition('(')
            parts = head.split()
            if len(parts) < 2 or (parts[0], parts[1]) in seen:
                continue
            seen.add((parts[0], parts[1]))
            flags = [n.strip().lower() for n in notes.rstrip(')').split(',') if n.strip()]
            urgency = next((n[:-len(' urgency')].strip() for n in flags if n.endswith(' urgency')), '') or 'unknown'
            flags = [n for n in flags if not n.endswith(' urgency')]
            result['cves'].append({'cve': parts[0][:64], 'package': parts[1][:200], 'urgency': urgency[:32],
                                   'status': ', '.join(flags)[:200], 'fixed': 'fixed' in flags,
                                   'remote': 'remotely exploitable' in flags, 'obsolete': 'obsolete' in flags})
