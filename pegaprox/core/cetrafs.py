# -*- coding: utf-8 -*-
"""cetrafs, a shared-disk filesystem for Proxmox VE through its own storage plugin - MK Dec 2026

Highly experimental in PegaProx and not recommended for production use (docs/cetrafs.md).
The nodes of a volume coordinate through atomic SCSI COMPARE AND WRITE on the LUN alone; the
kernel module is out of tree and DKMS builds it for kernels 7.0 to 7.3 only. The plugin
(storage type `cetrafs`) is always shared and always mounts with nofilelock.

Everything here is pure: the node scripts, how their answers are read, the checks of what a
caller sends and the status items. Nothing logs in to a node; the routes (api/cetrafs.py) do.

Three scripts:

  STATUS   reads only, as root: packages, apt source and keyring, dkms, the module and its
           parameters, the plugin file, the mounts with the three lines of each one's
           /proc/fs/cetrafs/<dev>/info (never the device: with queue_if_no_path a read of it
           can hang), the cetrafs sections of storage.cfg and, through the OCFS2 probe's own
           reader, what the node boots next. key=value lines between a header and an end
           line; parse_status() reads them strictly.
  INSTALL  the signed apt source with the pinned key, the headers, the three packages. The
           key's fingerprint is checked before anything is written. No modprobe.
  CAW      modprobe cetrafs when it is not loaded, then caw-probe.cetra on one device. The
           device comes on stdin.
"""

import re
import shlex

from pegaprox.core import ocfs2_kernels, ocfs2_probe

REPO_DEFAULT = 'https://cetrafs.com/apt-registry'
KEY_DEFAULT = 'https://cetrafs.com/apt-registry/cetrafs.asc'
KEY_FINGERPRINT = '55B345703869995CB9BE8FD738911A78339C4A37'
SUITE = 'trixie'
PVE_MIN = 9
# the series DKMS builds for (BUILD_EXCLUSIVE_KERNEL_MIN 7.0, _MAX 7.3.999 in dkms.conf)
KERNEL_MIN = (7, 0)
KERNEL_MAX = (7, 3)

PACKAGES = ('cetrafs-dkms', 'cetrafs-tools', 'pve-storage-cetrafs')
# patches pve-manager's index.html.tpl: PegaProx never installs it, the status only reads it
UI_PACKAGE = 'pve-storage-cetrafs-ui'
PLUGIN_FILE = '/usr/share/perl5/PVE/Storage/Custom/CetraFSPlugin.pm'
KEYRING = '/etc/apt/keyrings/pegaprox-cetrafs.gpg'
SOURCE_FILE = '/etc/apt/sources.list.d/pegaprox-cetrafs.sources'

STATUS_TIMEOUT = 60
STATUS_OUT_MAX = 128 * 1024
INSTALL_TIMEOUT = 900
CAW_TIMEOUT = 200
CAW_LINES_MAX = 40
CAW_LINE_MAX = 300

HEADER = '~~pp-cetrafs 1'
SENTINEL = '~~end pp-cetrafs'

ITEMS = {
    'cetrafs_experimental': 'info',
    'cetrafs_kernel_unsupported': 'critical',
    'cetrafs_next_kernel_unsupported': 'warning',
    'cetrafs_module_missing': 'critical',
    'cetrafs_plugin_missing': 'warning',
    'cetrafs_mount_stopped': 'critical',
    'cetrafs_corruptions': 'critical',
}
# what a caller without cluster.admin reads instead of the text, which names kernels and devices
PUBLIC_TEXT = {
    'cetrafs_experimental': 'cetrafs is highly experimental in PegaProx and not recommended for production use.',
    'cetrafs_kernel_unsupported': 'A node of a cetrafs storage runs a kernel cetrafs is not built for.',
    'cetrafs_next_kernel_unsupported': 'A node of a cetrafs storage boots a kernel next that has no cetrafs module.',
    'cetrafs_module_missing': 'A node of a cetrafs storage has no cetrafs module for its running kernel.',
    'cetrafs_plugin_missing': 'A node has no cetrafs storage plugin.',
    'cetrafs_mount_stopped': 'A cetrafs mount has stopped; every I/O on it fails.',
    'cetrafs_corruptions': 'cetrafs found damaged metadata on a volume.',
}
_RANK = {'critical': 3, 'warning': 2, 'info': 0}

# the reasons a stopped mount names in its info (the plugin's own table)
STOP_REASONS = ('lease', 'fenced', 'error', 'device_gone', 'corruption', 'manual')

# A device has to be named the same on every node and across boots. The plugin refuses
# /dev/sdX and /dev/dm-N as well; this is stricter: by-id links of a LUN or a multipath
# map, or a device-mapper name, and a charset nothing in a shell reads twice
_DEV_BYID = re.compile(r'/dev/disk/by-id/(?:wwn-|scsi-|dm-uuid-mpath-|dm-name-)[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}')
_DEV_MAPPER = re.compile(r'/dev/mapper/[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}')
# a volume of a PVE iscsi storage, e.g. san:0.0.1.scsi-36001405...
_BASE = re.compile(r'[A-Za-z][A-Za-z0-9._-]{0,63}:[A-Za-z0-9][A-Za-z0-9._:-]{0,199}')
_FPR = re.compile(r'[0-9A-F]{40}')
# what reaches the install script; api/cetrafs.py runs the SSRF guard on top
_URL = re.compile(r'https?://[A-Za-z0-9._~:/-]{1,290}')
_KREL = re.compile(r'[0-9][A-Za-z0-9.+_~-]{0,63}')
_STORAGE_ID = re.compile(r'[A-Za-z][A-Za-z0-9._-]{0,99}')
_NODE = re.compile(r'[A-Za-z0-9][A-Za-z0-9.-]{0,62}')
_PKG_VERSION = re.compile(r'[A-Za-z0-9.+:~_-]{1,64}')
_DEVNAME = re.compile(r'[A-Za-z0-9._:-]{1,64}')
_INT = re.compile(r'[0-9]{1,9}')


# ---------------------------------------------------------------------------
# what a caller sends
# ---------------------------------------------------------------------------

def check_device(value):
    """The device path as given, or ValueError: /dev/disk/by-id/{wwn,scsi,dm-uuid-mpath,dm-name}-...
    or /dev/mapper/<name>. Never /dev/sdX or /dev/dm-N, which differ between nodes and boots."""
    if not isinstance(value, str) or len(value) > 256:
        raise ValueError('the device is a path of up to 256 characters')
    if '..' in value or value == '/dev/mapper/control' or \
            not (_DEV_BYID.fullmatch(value) or _DEV_MAPPER.fullmatch(value)):
        raise ValueError('the device needs a stable path: /dev/disk/by-id/wwn-..., scsi-..., dm-uuid-mpath-..., '
                         'dm-name-... or /dev/mapper/<name>; kernel names such as /dev/sdX or /dev/dm-N differ '
                         'between nodes and boots')
    return value


def check_base(value):
    """A volume of a PVE iscsi storage ('<storage>:<lun volume>'), or ValueError."""
    if not isinstance(value, str) or not _BASE.fullmatch(value) or '..' in value:
        raise ValueError("base is the volume of an iscsi storage, '<storage>:<volume>'")
    return value


def check_fingerprint(value):
    """40 hex digits, upper case; the spaces of the usual groups of four may be left in."""
    fpr = value.replace(' ', '').upper() if isinstance(value, str) else ''
    if not _FPR.fullmatch(fpr):
        raise ValueError('the key fingerprint is 40 hex digits')
    return fpr


def ack_given(body):
    # only a real true: "true", 1 or "yes" from a form are not an acknowledgement
    return isinstance(body, dict) and body.get('experimental_ack') is True


def create_refusal(body):
    """(status, error, code) that refuses a storage create of type cetrafs, or None. Exactly one
    of cetrafs-device and base, the device through check_device(), and the acknowledgement."""
    if not ack_given(body):
        return 409, ('cetrafs is highly experimental in PegaProx and not recommended for production use; '
                     'send experimental_ack: true to add the storage anyway'), 'cetrafs_experimental_needs_ack'
    dev, base = body.get('cetrafs-device'), body.get('base')
    if bool(dev) == bool(base):
        return 400, "a cetrafs storage needs exactly one of 'cetrafs-device' or 'base'", 'cetrafs_source'
    try:
        if dev:
            check_device(dev)
        else:
            check_base(base)
    except ValueError as e:
        return 400, str(e), 'cetrafs_source'
    return None


# ---------------------------------------------------------------------------
# kernels
# ---------------------------------------------------------------------------

def kernel_series(release):
    """(major, minor) of a kernel release, None for anything that is not one."""
    if not isinstance(release, str) or not _KREL.fullmatch(release):
        return None
    ser = ocfs2_kernels.series(release)
    if not ser:
        return None
    major, minor = ser.split('.')
    return int(major), int(minor)


def kernel_supported(release):
    """True for a release of 7.0 to 7.3, False for any other string, None when unknown."""
    if release is None:
        return None
    ser = kernel_series(release)
    return ser is not None and KERNEL_MIN <= ser <= KERNEL_MAX


# ---------------------------------------------------------------------------
# the install script
# ---------------------------------------------------------------------------

INSTALL_SCRIPT = r"""set -uo pipefail
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
REPO_URL=__REPO_URL__
KEY_URL=__KEY_URL__
KEY_FPR=__KEY_FPR__
FORCE=__FORCE__
SUITE=__SUITE__
KEYRING=__KEYRING__
SRC=__SOURCE_FILE__
PLUGIN=__PLUGIN_FILE__
PKGS='__PACKAGES__'

_installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'; }
_version() { dpkg-query -W -f='${Version}' "$1" 2>/dev/null || echo '?'; }
# "cetrafs/<version>, <kernel>, <arch>: installed", older dkms "cetrafs, <version>, ..."
_built() {
  command -v dkms >/dev/null 2>&1 || return 1
  timeout 60 dkms status -m cetrafs 2>/dev/null | grep -F ", $1, " | grep -q ': installed'
}
_cand() { apt-cache policy "$1" 2>/dev/null | awk '/Candidate:/ { print $2; exit }'; }

pv=$(pveversion 2>/dev/null | grep -oE 'pve-manager/[0-9]+' | grep -oE '[0-9]+$' | head -n 1)
[ -n "${pv:-}" ] || { echo 'PP_ERR not-a-proxmox-node'; exit 3; }
[ "$pv" -ge __PVE_MIN__ ] || { echo "PP_ERR pve-too-old pve$pv"; exit 3; }

# DKMS builds the module for 7.0 to 7.3 only; on another kernel nothing is installed at all
kr=$(uname -r)
case $kr in
  7.[0-3]|7.[0-3][!0-9]*) ;;
  *) echo "PP_ERR kernel-unsupported ${kr//[![:graph:]]/?}"; exit 3 ;;
esac

all=1
for p in $PKGS; do _installed "$p" || all=0; done
if [ "$FORCE" != 1 ] && [ "$all" = 1 ] && [ -f "$PLUGIN" ] && _built "$kr"; then
  echo "PP_OK already_installed $(_version cetrafs-dkms) $kr"; exit 0
fi

# the same repository under another Signed-By stops every apt-get update of the node
for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
  [ -f "$f" ] && [ "$f" != "$SRC" ] || continue
  if grep -qiE '^[^#]*cetrafs' "$f" 2>/dev/null; then echo "PP_ERR other-source ${f##*/}"; exit 3; fi
done

command -v curl >/dev/null 2>&1 || { echo 'PP_ERR curl-missing'; exit 3; }
command -v gpg >/dev/null 2>&1 || { echo 'PP_ERR gpg-missing'; exit 3; }
tmp=$(mktemp -d /tmp/pp-cetrafs-XXXXXXXX) || { echo 'PP_ERR no-temp-dir'; exit 4; }
trap 'rm -rf "$tmp"' EXIT

# the key over HTTPS into the temp dir, and its fingerprint checked before anything is
# written: one primary key, the pinned one. A second key in the same file would be trusted
# by the keyring as much as the first
if ! curl -fsSL --proto '=https' --tlsv1.2 --max-time 60 --max-filesize 1048576 -o "$tmp/key" "$KEY_URL"; then
  echo 'PP_ERR key-fetch-failed'; exit 4
fi
mkdir -m 700 "$tmp/gnupg"
info=$(gpg --batch --no-tty --homedir "$tmp/gnupg" --with-colons --show-keys "$tmp/key" 2>/dev/null) \
  || { echo 'PP_ERR key-unreadable'; exit 4; }
npub=$(printf '%s\n' "$info" | awk -F: '$1 == "pub" { n++ } END { print n + 0 }')
fpr=$(printf '%s\n' "$info" | awk -F: '$1 == "pub" { p = 1; next } p && $1 == "fpr" { print toupper($10); exit }')
[ "$npub" = 1 ] || { echo "PP_ERR key-not-single $npub"; exit 4; }
[ "$fpr" = "$KEY_FPR" ] || { echo "PP_ERR key-fingerprint-mismatch ${fpr:-none}"; exit 4; }

if grep -q -- '-----BEGIN PGP PUBLIC KEY BLOCK-----' "$tmp/key"; then
  gpg --batch --no-tty --homedir "$tmp/gnupg" --yes --dearmor --output "$tmp/keyring.gpg" "$tmp/key" 2>/dev/null \
    || { echo 'PP_ERR key-dearmor-failed'; exit 4; }
else
  cp "$tmp/key" "$tmp/keyring.gpg"
fi
# what this run writes goes again when it stops before any package came in; a keyring or
# source of an earlier install stays, its packages need it
had_key=0; [ -e "$KEYRING" ] && had_key=1
had_src=0; [ -e "$SRC" ] && had_src=1
_undo() { [ "$had_src" = 1 ] || rm -f "$SRC"; [ "$had_key" = 1 ] || rm -f "$KEYRING"; }
# the end of apt's log goes with an error, the temp dir does not outlive the script
_tail() { tail -n 8 "$tmp/apt.log" 2>/dev/null | cut -c1-200 | tr -cd '[:print:]\n' | sed 's/^/apt: /'; }
install -d -m 0755 /etc/apt/keyrings
install -m 0644 "$tmp/keyring.gpg" "$KEYRING" || { _undo; echo 'PP_ERR keyring-write-failed'; exit 4; }

# a signed deb822 source, never an unsigned one
cat > "$tmp/src" <<EOF
Types: deb
URIs: $REPO_URL
Suites: $SUITE
Components: main
Signed-By: $KEYRING
EOF
install -m 0644 "$tmp/src" "$SRC" || { _undo; echo 'PP_ERR source-write-failed'; exit 4; }

# another repository of the node may fail its update (no subscription): what counts is
# whether apt has our packages now
apt-get update -o Acquire::Retries=2 >"$tmp/apt.log" 2>&1 || true
c=$(_cand cetrafs-dkms)
if [ -z "$c" ] || [ "$c" = '(none)' ]; then _undo; _tail; echo 'PP_ERR repo-unreadable'; exit 5; fi

hdr="proxmox-headers-$kr"
if ! _installed "$hdr"; then
  c=$(_cand "$hdr")
  if [ -z "$c" ] || [ "$c" = '(none)' ]; then _undo; echo "PP_ERR headers-missing $hdr"; exit 5; fi
  apt-get install -y --no-install-recommends "$hdr" >>"$tmp/apt.log" 2>&1 \
    || { _undo; _tail; echo "PP_ERR headers-install-failed $hdr"; exit 5; }
fi

# dkms only recommends a compiler, and recommends stay out here (cetrafs-dkms would pull
# proxmox-default-headers, the headers of another kernel): without gcc the build stops at its
# first file
if ! command -v gcc >/dev/null 2>&1; then
  apt-get install -y --no-install-recommends gcc >>"$tmp/apt.log" 2>&1
  command -v gcc >/dev/null 2>&1 || { _undo; _tail; echo 'PP_ERR apt-install-failed gcc'; exit 5; }
fi

# the first errors of the build say why, its last lines only that make gave up
_mlog() {
  m=$(ls -t /var/lib/dkms/cetrafs/*/build/make.log 2>/dev/null | head -n 1)
  [ -n "$m" ] || return 0
  { grep -m 6 -E 'error:|not found|fatal' "$m" || tail -n 6 "$m"; } 2>/dev/null \
    | cut -c1-200 | tr -cd '[:print:]\n' | sed 's/^/apt: /'
}

# the DKMS build runs in the postinst of cetrafs-dkms; the checks below tell what came of it.
# A build that fails there leaves the package half-configured, and every later apt run of the
# node would stop on it: it goes again, the tools and the plugin stay for the next try
apt-get install -y --no-install-recommends $PKGS >>"$tmp/apt.log" 2>&1
for p in $PKGS; do
  _installed "$p" && continue
  if [ "$p" = cetrafs-dkms ] && dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -qE 'half-configured|unpacked'; then
    _mlog
    apt-get remove -y cetrafs-dkms >>"$tmp/apt.log" 2>&1 || true
    echo "PP_ERR dkms-build-failed $kr"; exit 6
  fi
  _tail
  echo "PP_ERR apt-install-failed $p"; exit 5
done
_built "$kr" || { _tail; echo "PP_ERR dkms-build-failed $kr"; exit 6; }
[ -f "$PLUGIN" ] || { echo 'PP_ERR plugin-missing'; exit 6; }

# PVE loads the storage plugins at start. A reload restarts the daemon in place, the way
# pve-manager's own trigger does; a restart would stop the whole unit (KillMode=control-group),
# tasks of the node such as a migration or a backup with it
systemctl reload-or-try-restart pvedaemon pveproxy >/dev/null 2>&1 || true
echo "PP_OK installed $(_version cetrafs-dkms) $kr"
"""


def install_script(repo_url=REPO_DEFAULT, key_url=KEY_DEFAULT, fingerprint=KEY_FINGERPRINT, force=False):
    """The install script with its values in, each checked here once more whatever the caller
    did: a URL of the strict charset (the key's over https), the fingerprint as 40 hex digits.
    ValueError for anything else."""
    if not isinstance(repo_url, str) or not _URL.fullmatch(repo_url):
        raise ValueError('the repository URL has characters an install script does not take')
    if not isinstance(key_url, str) or not _URL.fullmatch(key_url) or not key_url.startswith('https://'):
        raise ValueError('the signing key is fetched over https only')
    fpr = check_fingerprint(fingerprint)
    values = {
        'REPO_URL': shlex.quote(repo_url), 'KEY_URL': shlex.quote(key_url), 'KEY_FPR': fpr,
        'FORCE': '1' if force is True else '0', 'SUITE': SUITE, 'KEYRING': KEYRING,
        'SOURCE_FILE': SOURCE_FILE, 'PLUGIN_FILE': PLUGIN_FILE, 'PACKAGES': ' '.join(PACKAGES),
        'PVE_MIN': str(PVE_MIN),
    }
    text = INSTALL_SCRIPT
    for key, val in values.items():
        text = text.replace(f'__{key}__', val)
    left = re.search(r'__[A-Z_]+__', text)
    if left:
        raise ValueError(f'{left.group(0)} has no value in the install script')
    return text


_INSTALL_ERRORS = {
    'not-a-proxmox-node': 'not a Proxmox VE node',
    'pve-too-old': 'cetrafs needs Proxmox VE 9',
    'kernel-unsupported': 'the running kernel is not 7.0 to 7.3: nothing was installed',
    'other-source': 'another apt source names cetrafs already; remove it first, two sources of one repository '
                    'with different keys stop apt-get update',
    'curl-missing': 'curl is not installed',
    'gpg-missing': 'gpg is not installed',
    'key-fetch-failed': 'the signing key could not be fetched over https',
    'key-unreadable': 'the signing key could not be read',
    'key-not-single': 'the key file holds more or less than one key',
    'key-fingerprint-mismatch': 'the signing key has another fingerprint than the pinned one: nothing was written',
    'key-dearmor-failed': 'the signing key could not be converted',
    'keyring-write-failed': 'the keyring could not be written',
    'source-write-failed': 'the apt source could not be written',
    'repo-unreadable': 'apt does not offer cetrafs-dkms from the repository',
    'headers-missing': 'apt has no kernel headers for the running kernel, which the DKMS build needs',
    'headers-install-failed': 'the kernel headers could not be installed',
    'apt-install-failed': 'apt-get install failed',
    'dkms-build-failed': 'DKMS did not build cetrafs for the running kernel',
    'plugin-missing': 'the storage plugin file is missing after the install',
    'no-temp-dir': 'no temporary directory on the node',
}


def install_result(rc, out):
    """{'success', 'already_installed', 'version', 'kernel', 'error_code', 'error'} of one node's
    install answer, plus 'log' (the end of apt's log the script prints with an error). Only the
    last PP_ line counts; a line nobody printed is no success."""
    raw = str(out or '').splitlines()
    lines = [ln.strip() for ln in raw if ln.startswith(('PP_OK ', 'PP_ERR '))]
    res = {'success': False, 'already_installed': False, 'version': None, 'kernel': None,
           'error_code': None, 'error': None,
           'log': [ln[5:].strip()[:200] for ln in raw if ln.startswith('apt: ')][-8:]}
    last = lines[-1].split() if lines else []
    if rc == 0 and len(last) == 4 and last[0] == 'PP_OK' and last[1] in ('installed', 'already_installed'):
        ver, kern = last[2], last[3]
        res.update(success=True, already_installed=last[1] == 'already_installed',
                   version=ver if _PKG_VERSION.fullmatch(ver) else None,
                   kernel=kern if _KREL.fullmatch(kern) else None)
        return res
    if len(last) >= 2 and last[0] == 'PP_ERR' and last[1] in _INSTALL_ERRORS:
        res.update(error_code=last[1], error=_INSTALL_ERRORS[last[1]])
        return res
    res.update(error_code='unexpected', error='the node did not finish the install' if rc in (124, 255)
               else f'the install script ended with exit code {rc} and no result')
    return res


# ---------------------------------------------------------------------------
# the status script
# ---------------------------------------------------------------------------

def _boot_reader():
    """The _boot function of the OCFS2 probe as it is, or '' when it is not there. It reads
    the pins of proxmox-boot-tool and GRUB's default and environment; parse_boot() and
    next_boot() read its lines. Only taken when it calls nothing else of that probe."""
    m = re.search(r'^_boot\(\) \{\n.*?^\}\n', getattr(ocfs2_probe, '_HEALTH_FUNCS', '') or '', re.S | re.M)
    if not m:
        return ''
    body = m.group(0)
    if set(re.findall(r'(?<![\w${])(_[a-z][a-z0-9_]*)\b', body)) - {'_boot'}:
        return ''
    return body


BOOT_FUNCTION = _boot_reader()

_STATUS_BODY = r"""export LC_ALL=C
_p() { local v=${2//[![:print:]]/?}; printf '%s=%s\n' "$1" "${v:0:600}"; }
echo '__HEADER__'
pv=$(pveversion 2>/dev/null | grep -oE 'pve-manager/[0-9]+' | grep -oE '[0-9]+$' | head -n 1)
_p pve "${pv:--}"
_p kernel "$(uname -r 2>/dev/null)"
for p in __ALL_PACKAGES__; do
  v=-
  if dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed'; then
    v=$(dpkg-query -W -f='${Version}' "$p" 2>/dev/null); v=${v:-?}
  fi
  _p "pkg.$p" "$v"
done
src=none
if [ -f __SOURCE_FILE__ ]; then
  src=pegaprox
elif grep -qisE '^[^#]*cetrafs' /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources 2>/dev/null; then
  src=other
fi
_p source "$src"
if [ -s __KEYRING__ ]; then _p keyring yes; else _p keyring no; fi
if [ -f __PLUGIN_FILE__ ]; then _p plugin yes; else _p plugin no; fi
if command -v dkms >/dev/null 2>&1; then
  o=$(timeout 20 dkms status -m cetrafs 2>/dev/null); rc=$?
  _p dkms_rc "$rc"
  while IFS= read -r l; do [ -n "$l" ] && _p dkms "$l"; done < <(printf '%s\n' "$o" | head -n 64)
else
  _p dkms_rc absent
fi
if [ -d /sys/module/cetrafs ]; then
  _p module yes
  v=-; [ -r /sys/module/cetrafs/version ] && IFS= read -r v < /sys/module/cetrafs/version
  _p module_version "${v:--}"
  for k in stale_secs hb_interval_secs; do
    v=-; [ -r "/sys/module/cetrafs/parameters/$k" ] && IFS= read -r v < "/sys/module/cetrafs/parameters/$k"
    _p "param.$k" "${v:--}"
  done
else
  _p module no
fi
# the info of a mount answers without device I/O; the device itself is never read here
o=$(timeout 10 findmnt -rn -t cetrafs -o MAJ:MIN,TARGET 2>/dev/null); rc=$?
_p mounts_rc "$rc"
n=0; seen=' '
while read -r mm tgt; do
  [ -n "$mm" ] || continue
  n=$((n + 1)); [ "$n" -le 64 ] || break
  d=$(readlink "/sys/dev/block/$mm" 2>/dev/null); d=${d##*/}
  _p mount "${d:--} $tgt"
  [ -n "$d" ] || continue
  # a bind of the mount (an LXC mount point) is a row of its own on the same device
  case $seen in *" $d "*) continue ;; esac
  seen="$seen$d "
  i=$(timeout 5 grep -E '^(fenced|stopped|corruptions):' "/proc/fs/cetrafs/$d/info" 2>/dev/null)
  _p info_rc "$d $?"
  while IFS=': ' read -r k v; do [ -n "$k" ] && _p info "$d $k ${v%% *}"; done <<< "$i"
done <<< "$o"
# a node without the plugin skips these sections: storage.cfg itself still names them
if [ -r /etc/pve/storage.cfg ]; then
  o=$(timeout 5 sed -n 's/^cetrafs:[[:space:]]*//p' /etc/pve/storage.cfg 2>/dev/null); rc=$?
  _p cfg_rc "$rc"
  while IFS= read -r l; do [ -n "$l" ] && _p cfg "$l"; done < <(printf '%s\n' "$o" | head -n 64)
else
  _p cfg_rc absent
fi
"""

_STATUS_BOOT = r"""# what the node boots next, read by the OCFS2 probe's own function
export -f _boot
o=$(timeout -k 2 20 bash -c _boot 2>/dev/null); rc=$?
_p boot_rc "$rc"
while IFS= read -r l; do [ -n "$l" ] && _p boot "$l"; done < <(printf '%s\n' "$o" | head -n 80)
"""


def _status_script():
    text = _STATUS_BODY
    for key, val in (('HEADER', HEADER), ('ALL_PACKAGES', ' '.join(PACKAGES + (UI_PACKAGE,))),
                     ('SOURCE_FILE', SOURCE_FILE), ('KEYRING', KEYRING), ('PLUGIN_FILE', PLUGIN_FILE)):
        text = text.replace(f'__{key}__', val)
    if BOOT_FUNCTION:
        text = BOOT_FUNCTION + text + _STATUS_BOOT
    return text + f"echo '{SENTINEL}'\n"


STATUS_SCRIPT = _status_script()

_SINGLE = frozenset({'pve', 'kernel', 'source', 'keyring', 'plugin', 'module', 'module_version', 'dkms_rc',
                     'mounts_rc', 'cfg_rc', 'boot_rc', 'param.stale_secs', 'param.hb_interval_secs'}
                    | {f'pkg.{p}' for p in PACKAGES + (UI_PACKAGE,)})
_MULTI = frozenset(('dkms', 'mount', 'info', 'info_rc', 'cfg', 'boot'))
_MULTI_MAX = {'dkms': 64, 'mount': 64, 'info': 192, 'info_rc': 64, 'cfg': 64, 'boot': 80}
_KEY = re.compile(r'[a-z][a-z0-9_.-]{0,47}')


class Unreadable(ValueError):
    """An answer that is not the status script's: the node's facts are all unknown."""


def parse_answer(out):
    """(single, multi) of a status answer: {key: value} of the keys that come once, {key: [value]}
    of those that repeat. Unknown keys and lines that are no key=value are left out; a single
    key that comes twice is left out too, it says nothing. Unreadable for an answer without its
    header or its end line: a cut answer would read as a node with fewer mounts than it has."""
    lines = str(out or '').split('\n')
    start = None
    for i, ln in enumerate(lines):
        if ln.rstrip('\r') == HEADER:
            start = i
    if start is None:
        raise Unreadable('the answer has no header')
    tail = [ln.rstrip('\r') for ln in lines[start + 1:]]
    while tail and not tail[-1].strip():
        tail.pop()
    if not tail or tail[-1] != SENTINEL or tail.count(SENTINEL) != 1:
        raise Unreadable('the answer did not come to its end')
    single, multi, twice = {}, {k: [] for k in _MULTI}, set()
    for ln in tail[:-1]:
        key, sep, val = ln.partition('=')
        if not sep or not _KEY.fullmatch(key):
            continue
        if key in _SINGLE:
            if key in single:
                twice.add(key)
            single[key] = val
        elif key in _MULTI:
            multi[key].append(val)
    for key in twice:
        single.pop(key, None)
    for key, vals in multi.items():
        if len(vals) > _MULTI_MAX[key]:
            multi[key] = None
    return single, multi


def _flag(value):
    return {'yes': True, 'no': False}.get(value)


def _int(value, hi=10 ** 9):
    if isinstance(value, str) and _INT.fullmatch(value):
        n = int(value)
        return n if n <= hi else None
    return None


# cetrafs/0.11.1, 7.0.14-26-pve, x86_64: installed   (dkms 3)
# cetrafs, 0.11.1, 7.0.14-26-pve, x86_64: installed  (dkms 2)
# a warning in brackets may follow the state
_DKMS = re.compile(r'cetrafs(?:/| ?, ?)([A-Za-z0-9.+~_-]{1,64}), ([0-9][A-Za-z0-9.+_~-]{0,63}), '
                   r'([A-Za-z0-9_]{1,16}): (added|built|installed)(?: \(.{0,200}\))?')


def parse_dkms(lines):
    """[{'version', 'kernel', 'arch', 'state', 'warning'}] of `dkms status -m cetrafs` lines; a
    line that says nothing about a kernel (only added) or is no dkms line is left out."""
    out = []
    for ln in lines or ():
        m = _DKMS.fullmatch(ln.strip()) if isinstance(ln, str) else None
        if m:
            out.append({'version': m.group(1), 'kernel': m.group(2), 'arch': m.group(3), 'state': m.group(4),
                        'warning': '(' in ln})
    return out


def dkms_installed_for(builds, kernel):
    """True when DKMS installed cetrafs for `kernel`, False when not, None when unknown."""
    if builds is None or not kernel:
        return None
    return any(b['kernel'] == kernel and b['state'] == 'installed' for b in builds)


def parse_info(lines):
    """{dev: {'fenced' bool|None, 'stopped' str|None, 'corruptions' int|None}} of the info
    lines '<dev> <field> <value>'. A field read twice with two values is unknown; the same
    value twice is one mount seen through a bind of it (findmnt lists a row for each)."""
    out, seen, odd = {}, {}, set()
    for ln in lines or ():
        parts = ln.split(' ') if isinstance(ln, str) else []
        if len(parts) != 3 or not _DEVNAME.fullmatch(parts[0]) or parts[1] not in ('fenced', 'stopped', 'corruptions'):
            continue
        dev, field, val = parts
        d = out.setdefault(dev, {'fenced': None, 'stopped': None, 'corruptions': None})
        if field == 'fenced':
            v = _flag(val)
        elif field == 'corruptions':
            v = _int(val)
        else:
            v = val if re.fullmatch(r'[a-z_]{1,32}', val) else None
        key = (dev, field)
        if key in seen and (seen[key] != v or v is None):
            odd.add(key)
        seen.setdefault(key, v)
        d[field] = None if key in odd else v
    return out


def _mounts(multi, single):
    """[{'device', 'target', 'fenced', 'stopped', 'corruptions'}] or None when not known."""
    if _int(single.get('mounts_rc')) not in (0, 1) or multi.get('mount') is None or multi.get('info') is None \
            or multi.get('info_rc') is None:
        return None
    info = parse_info(multi['info'])
    read = {}
    for ln in multi['info_rc']:
        parts = ln.split(' ')
        if len(parts) == 2 and _DEVNAME.fullmatch(parts[0]):
            read[parts[0]] = _int(parts[1])
    out = []
    for ln in multi['mount']:
        dev, _sp, target = ln.partition(' ')
        if not target.startswith('/') or not re.fullmatch(r'[\x21-\x7e]{1,4096}', target):
            return None
        if dev == '-' or not _DEVNAME.fullmatch(dev):
            out.append({'device': None, 'target': target, 'fenced': None, 'stopped': None, 'corruptions': None})
            continue
        # grep says 1 for an info without these lines, 2 for none to read: both unknown
        got = info.get(dev) if read.get(dev) == 0 else None
        got = got or {'fenced': None, 'stopped': None, 'corruptions': None}
        out.append(dict(got, device=dev, target=target))
    return out


def _package(value):
    if value == '-':
        return {'installed': False, 'version': None}
    if isinstance(value, str) and _PKG_VERSION.fullmatch(value):
        return {'installed': True, 'version': value}
    return {'installed': None, 'version': None}


def _boot(multi, single):
    rc = _int(single.get('boot_rc'))
    lines = multi.get('boot')
    if rc is None or lines is None:
        return ocfs2_kernels.next_boot(None)
    sec = {'state': 'ok' if rc == 0 else 'failed', 'rc': rc, 'lines': list(lines)}
    return ocfs2_kernels.next_boot(ocfs2_probe.parse_boot(sec))


def unreadable(node, error):
    return {'node': node, 'readable': False, 'error': error}


def node_facts(node, out):
    """What the status script of `node` said, every field None where it did not say it."""
    try:
        single, multi = parse_answer(out)
    except Unreadable as e:
        return unreadable(node, str(e))
    kernel = single.get('kernel') if _KREL.fullmatch(single.get('kernel') or '') else None
    dkms_rc = single.get('dkms_rc')
    if dkms_rc == 'absent':
        builds = []
    elif _int(dkms_rc) == 0 and multi.get('dkms') is not None:
        builds = parse_dkms(multi['dkms'])
    else:
        builds = None
    nb = _boot(multi, single)
    nxt = nb.get('kernel')
    cfg = None
    if single.get('cfg_rc') == 'absent':
        cfg = []
    elif _int(single.get('cfg_rc')) == 0 and multi.get('cfg') is not None:
        cfg = sorted({c for c in multi['cfg'] if _STORAGE_ID.fullmatch(c)})
    mod = _flag(single.get('module'))
    mv = single.get('module_version')
    return {
        'node': node, 'readable': True, 'error': None,
        'pve_major': _int(single.get('pve'), 99),
        'kernel': kernel,
        'kernel_supported': kernel_supported(kernel),
        'next_kernel': nxt,
        'next_kernel_source': nb.get('source') or 'unknown',
        'next_kernel_supported': kernel_supported(nxt),
        'packages': {p: _package(single.get(f'pkg.{p}')) for p in PACKAGES + (UI_PACKAGE,)},
        'apt_source': single.get('source') if single.get('source') in ('pegaprox', 'other', 'none') else None,
        'keyring': _flag(single.get('keyring')),
        'plugin': _flag(single.get('plugin')),
        'dkms': {
            'readable': builds is not None,
            'tool': None if dkms_rc is None else dkms_rc != 'absent',
            'builds': builds,
            'running': dkms_installed_for(builds, kernel),
            'next': dkms_installed_for(builds, nxt),
        },
        'module': {
            'loaded': mod,
            'version': mv if mod and isinstance(mv, str) and _PKG_VERSION.fullmatch(mv) else None,
        },
        'params': {
            'stale_secs': _int(single.get('param.stale_secs')) if mod else None,
            'hb_interval_secs': _int(single.get('param.hb_interval_secs')) if mod else None,
        },
        'mounts': _mounts(multi, single),
        'storage_cfg': cfg,
    }


# ---------------------------------------------------------------------------
# the status items
# ---------------------------------------------------------------------------

def _norm(path):
    p = str(path or '').rstrip('/')
    return p or '/'


def storage_entry(e):
    """The parts of a PVE storage entry of type cetrafs the status reads, None for another."""
    if not isinstance(e, dict) or e.get('type') != 'cetrafs' or not _STORAGE_ID.fullmatch(str(e.get('storage') or '')):
        return None
    sid = e['storage']
    nodes = sorted({n.strip() for n in str(e.get('nodes') or '').split(',') if n.strip()})
    return {
        'storage': sid,
        'device': e.get('cetrafs-device') if isinstance(e.get('cetrafs-device'), str) else None,
        'base': e.get('base') if isinstance(e.get('base'), str) else None,
        'path': e.get('path') if isinstance(e.get('path'), str) and e['path'].startswith('/') else f'/mnt/pve/{sid}',
        'nodes': nodes or None,
        'disabled': str(e.get('disable', '0')).strip() in ('1', 'true', 'yes', 'on'),
        'source': 'api',
    }


def item(code, node=None, storage=None, text='', **args):
    return {'code': code, 'severity': ITEMS[code], 'node': node, 'storage': storage, 'text': text, 'args': args}


def _in_use(f):
    if not f.get('readable'):
        return False
    pk = f.get('packages') or {}
    return bool(f.get('plugin') or (f.get('module') or {}).get('loaded')
                or any((pk.get(p) or {}).get('installed') for p in PACKAGES))


def evaluate(cluster_nodes, facts, storages):
    """{'state', 'in_use', 'items', 'unknown', 'storages'} of a cluster.

    cluster_nodes {node: online}, facts {node: node_facts()} (a node left out is unknown),
    storages the PVE storage entries of type cetrafs, None when the list could not be read.
    A storage that only the storage.cfg of a node names (PVE skips a type it has no plugin
    for, so the API may not list it) counts too, on every node. What could not be read goes
    into unknown and never counts as fine: state is 'ok' only when everything was read."""
    unknown, items = [], []

    def unk(node, what, why):
        e = {'node': node, 'what': what, 'why': why}
        if e not in unknown:
            unknown.append(e)

    nodes = sorted(cluster_nodes or {})
    known = {}
    if storages is None:
        unk(None, 'storages', 'Proxmox VE did not list the storages')
    for e in storages or ():
        s = storage_entry(e)
        if s:
            known[s['storage']] = s
    for n in nodes:
        f = facts.get(n)
        if not f or not f.get('readable'):
            unk(n, 'node', (f or {}).get('error') or 'no answer')
            continue
        if f.get('storage_cfg') is None:
            unk(n, 'storage.cfg', 'the cetrafs sections of storage.cfg could not be read')
        for sid in f.get('storage_cfg') or ():
            if sid not in known:
                known[sid] = {'storage': sid, 'device': None, 'base': None, 'path': f'/mnt/pve/{sid}',
                              'nodes': None, 'disabled': False, 'source': 'storage.cfg'}
    used = sorted(known.values(), key=lambda s: s['storage'])
    by_node = {}
    for s in used:
        if s['disabled']:
            continue
        for n in (s['nodes'] or nodes):
            if n in cluster_nodes:
                by_node.setdefault(n, []).append(s['storage'])
    in_use = bool(used) or any(_in_use(f) for f in facts.values() if isinstance(f, dict))
    if in_use:
        items.append(item('cetrafs_experimental', text=PUBLIC_TEXT['cetrafs_experimental']))

    for n in nodes:
        f = facts.get(n) or {}
        if not f.get('readable'):
            continue
        sids = by_node.get(n) or []
        if sids:
            _node_items(n, f, sids, items, unk)
        # a node no cetrafs storage is for needs no plugin: Proxmox VE skipping the section
        # there is what the storage's node list asks for
        if in_use and sids:
            if f.get('plugin') is False:
                items.append(item('cetrafs_plugin_missing', node=n,
                                  text=f'{n} has no cetrafs storage plugin: Proxmox VE there skips the cetrafs '
                                       f'sections of storage.cfg.', storages=sids))
            elif f.get('plugin') is None:
                unk(n, 'plugin', 'whether the storage plugin is installed could not be read')
        _mount_items(n, f, used, items, unk)

    worst = max((_RANK[i['severity']] for i in items), default=0)
    if worst == 3:
        state = 'critical'
    elif worst == 2:
        state = 'warning'
    elif unknown:
        state = 'unknown'
    else:
        state = 'ok' if in_use else 'unused'
    return {'state': state, 'in_use': in_use, 'items': items, 'unknown': unknown, 'storages': used}


def _node_items(n, f, sids, items, unk):
    kern, names = f.get('kernel'), ', '.join(sids)
    if f.get('kernel_supported') is False:
        items.append(item('cetrafs_kernel_unsupported', node=n,
                          text=f'{n} runs kernel {kern}: cetrafs is built for 7.0 to 7.3 only, so the node cannot '
                               f'mount {names}.', kernel=kern, storages=sids))
    elif f.get('kernel_supported') is None:
        unk(n, 'kernel', 'the running kernel could not be read')
    loaded = (f.get('module') or {}).get('loaded')
    built = (f.get('dkms') or {}).get('running')
    if loaded is True or built is True:
        pass
    elif loaded is False and built is False:
        items.append(item('cetrafs_module_missing', node=n,
                          text=f'{n} has no cetrafs module for its running kernel {kern}: it cannot mount {names}.',
                          kernel=kern, storages=sids))
    else:
        unk(n, 'module', 'whether a cetrafs module exists for the running kernel could not be read')
    nxt = f.get('next_kernel')
    if nxt and nxt != kern:
        if f.get('next_kernel_supported') is False:
            items.append(item('cetrafs_next_kernel_unsupported', node=n,
                              text=f'{n} boots kernel {nxt} next, which cetrafs is not built for: after that '
                                   f'reboot it cannot mount {names}. Keep the running kernel pinned with '
                                   f'proxmox-boot-tool kernel pin.',
                              kernel=nxt, reason='outside_range', storages=sids))
        elif (f.get('dkms') or {}).get('next') is False:
            items.append(item('cetrafs_next_kernel_unsupported', node=n,
                              text=f'{n} boots kernel {nxt} next and DKMS has not built cetrafs for it: keep the '
                                   f'running kernel pinned until dkms status lists cetrafs as installed for {nxt}.',
                              kernel=nxt, reason='not_built', storages=sids))


def _mount_items(n, f, used, items, unk):
    mounts = f.get('mounts')
    if mounts is None:
        unk(n, 'mounts', 'the cetrafs mounts could not be read')
        return
    paths = {_norm(s['path']): s['storage'] for s in used}
    for m in mounts:
        sid = paths.get(_norm(m.get('target')))
        dev = m.get('device')
        if m.get('fenced') is None:
            unk(n, 'mount', f"the state of the cetrafs mount on {m.get('target')} could not be read")
        elif m['fenced']:
            reason = m.get('stopped') if m.get('stopped') in STOP_REASONS else 'unknown'
            items.append(item('cetrafs_mount_stopped', node=n, storage=sid,
                              text=f"The cetrafs mount of {dev} on {n} ({m.get('target')}) has stopped ({reason}): "
                                   f"every I/O on it fails until it is mounted again.",
                              device=dev, target=m.get('target'), reason=reason))
        if (m.get('corruptions') or 0) > 0:
            items.append(item('cetrafs_corruptions', node=n, storage=sid,
                              text=f"cetrafs counted {m['corruptions']} corruption(s) on {dev} on {n}: see the kernel "
                                   f"log of the node and check the volume with fsck.cetra.",
                              device=dev, target=m.get('target'), count=m['corruptions']))


# ---------------------------------------------------------------------------
# what a caller without cluster.admin sees
# ---------------------------------------------------------------------------

_PUBLIC_ARGS = ('reason', 'count', 'storages')


def public_view(answer):
    """The status without kernels, versions, devices, paths or errors: codes, nodes,
    storages and fixed texts, as the OCFS2 status gives such a caller."""
    nodes = {}
    for n, f in (answer.get('nodes') or {}).items():
        if not f.get('readable'):
            nodes[n] = {'readable': False}
            continue
        pk = f.get('packages') or {}
        nodes[n] = {
            'readable': True,
            'packages': {p: (pk.get(p) or {}).get('installed') for p in PACKAGES},
            'plugin': f.get('plugin'),
            'module_loaded': (f.get('module') or {}).get('loaded'),
            'kernel_supported': f.get('kernel_supported'),
            'mounts': None if f.get('mounts') is None else len(f['mounts']),
        }
    return {
        'state': answer.get('state'),
        'in_use': answer.get('in_use'),
        'experimental': True,
        'items': [{'code': i['code'], 'severity': i['severity'], 'node': i.get('node'), 'storage': i.get('storage'),
                   'text': PUBLIC_TEXT[i['code']],
                   'args': {k: v for k, v in (i.get('args') or {}).items() if k in _PUBLIC_ARGS}}
                  for i in answer.get('items') or ()],
        'unknown': [{'node': u.get('node'), 'what': u.get('what')} for u in answer.get('unknown') or ()],
        'storages': [{'storage': s['storage'], 'nodes': s.get('nodes'), 'disabled': s.get('disabled'),
                      'source': s.get('source')} for s in answer.get('storages') or ()],
        'nodes': nodes,
        'details': False,
    }


# ---------------------------------------------------------------------------
# the CAW check
# ---------------------------------------------------------------------------

CAW_SCRIPT = r"""set -uo pipefail
export LC_ALL=C
IFS= read -r DEV || { echo 'PP_ERR no-device'; exit 3; }
# checked by PegaProx already; once more where it is used
case $DEV in /dev/disk/by-id/*|/dev/mapper/*) ;; *) echo 'PP_ERR device-path'; exit 3 ;; esac
case $DEV in *[!A-Za-z0-9_.:/-]*|*..*) echo 'PP_ERR device-path'; exit 3 ;; esac
[ -b "$DEV" ] || { echo 'PP_ERR device-missing'; exit 3; }
command -v caw-probe.cetra >/dev/null 2>&1 || { echo 'PP_ERR tools-missing'; exit 3; }
if [ ! -d /sys/module/cetrafs ]; then
  timeout 60 modprobe cetrafs >/dev/null 2>&1 || { echo 'PP_ERR module-missing'; exit 3; }
fi
echo 'PP_PROBE'
timeout 120 caw-probe.cetra "$DEV" 2>&1 | head -n __LINES__ | cut -c1-__WIDTH__
echo "PP_PROBE_RC ${PIPESTATUS[0]}"
""".replace('__LINES__', str(CAW_LINES_MAX)).replace('__WIDTH__', str(CAW_LINE_MAX))

_CAW_ERRORS = {
    'no-device': 'no device reached the node',
    'device-path': 'the device path was refused on the node',
    'device-missing': 'the node has no block device at that path',
    'tools-missing': 'caw-probe.cetra is not installed on the node (cetrafs-tools)',
    'module-missing': 'the cetrafs module could not be loaded on the node',
}
CAW_RESULTS = {0: 'yes', 1: 'no', 2: 'unknown'}


def caw_result(rc, out):
    """{'caw': 'yes' | 'no' | 'unknown', 'probe_rc', 'lines', 'error_code', 'error'}: exit 0 of
    caw-probe.cetra is atomic CAW, 1 none (one node only), anything else could not be told."""
    res = {'caw': 'unknown', 'probe_rc': None, 'lines': [], 'error_code': None, 'error': None}
    text = str(out or '')
    lines = text.splitlines()
    if 'PP_PROBE' not in lines:
        last = next((ln.split() for ln in reversed(lines) if ln.startswith('PP_ERR ')), [])
        code = last[1] if len(last) >= 2 and last[1] in _CAW_ERRORS else 'unexpected'
        res.update(error_code=code, error=_CAW_ERRORS.get(code) or (
            'the node did not answer in time' if rc in (124, 255) else f'the check ended with exit code {rc}'))
        return res
    body = lines[lines.index('PP_PROBE') + 1:]
    end = [ln for ln in body if ln.startswith('PP_PROBE_RC ')]
    shown = [ln for ln in body if not ln.startswith('PP_PROBE_RC ')]
    res['lines'] = [re.sub(r'[\x00-\x1f\x7f]', '?', ln)[:CAW_LINE_MAX] for ln in shown[:CAW_LINES_MAX]]
    prc = _int(end[-1].split(' ', 1)[1]) if len(end) == 1 else None
    res['probe_rc'] = prc
    if rc == 0 and prc in CAW_RESULTS:
        res['caw'] = CAW_RESULTS[prc]
    elif prc == 124:
        res.update(error_code='probe-timeout', error='caw-probe.cetra did not finish in 120 s')
    return res
