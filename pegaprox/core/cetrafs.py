# -*- coding: utf-8 -*-
"""cetrafs, a shared-disk filesystem, as datastores PegaProx mounts itself - MK Dec 2026

Highly experimental in PegaProx and not recommended for production use (docs/cetrafs.md).
The nodes of a volume coordinate through atomic SCSI COMPARE AND WRITE on the LUN alone; the
kernel module is out of tree and DKMS builds it for kernels 7.0 to 7.3 only.

PegaProx mounts a cetrafs volume the way it mounts its OCFS2 datastores: a unit per datastore
on each node of it (pegaprox-cetrafs@<storeid>, from the node bundle in packaging/cetrafs),
and Proxmox VE sees a plain directory storage on the mount (is_mountpoint, shared). No storage
plugin: backup tools that refuse custom storage types see a directory storage, and a node
waits for its own unclean registration in that unit instead of in pvestatd. Storages of the
upstream plugin's type `cetrafs` made outside PegaProx are only reported, never written.

Everything here is pure: the node scripts, how their answers are read, the checks of what a
caller sends and the status items. Nothing logs in to a node; the routes (api/cetrafs.py) and
the datastore flows (core/cetrafs_flows.py) do.

The scripts:

  STATUS   reads only, as root: packages, apt source and keyring, dkms, the module and its
           parameters, the mounts with the three lines of each one's /proc/fs/cetrafs/<dev>/info
           and the node lines of its cluster file (never the device: with queue_if_no_path a
           read of it can hang), the node bundle's
           stamp, the datastore confs and the state of their units, whether the module watches
           a row of this node, the cetrafs sections of storage.cfg and, through the OCFS2
           probe's own reader, what the node boots next. key=value lines between a header and
           an end line; parse_answer() reads them strictly.
  INSTALL  the signed apt source with the pinned key, the headers, cetrafs-dkms and
           cetrafs-tools, then proxmox-default-headers for the kernels updates bring. The
           key's fingerprint is checked before anything is written. No modprobe. The route
           sends the node bundle right after it (BUNDLE).
  BUNDLE   writes the node bundle from a manifest on stdin, to its fixed paths only.
  NODE     one datastore on one node: check, up, start, stop, drop (stdin says which).
  CAW      modprobe cetrafs when it is not loaded, then caw-probe.cetra on one device. The
           device comes on stdin.
"""

import base64
import collections
import hashlib
import logging
import os
import re
import shlex

from pegaprox.core import ocfs2_eval, ocfs2_kernels, ocfs2_probe

REPO_DEFAULT = 'https://cetrafs.com/apt-registry'
KEY_DEFAULT = 'https://cetrafs.com/apt-registry/cetrafs.asc'
KEY_FINGERPRINT = '55B345703869995CB9BE8FD738911A78339C4A37'
SUITE = 'trixie'
PVE_MIN = 9
# the series DKMS builds for (BUILD_EXCLUSIVE_KERNEL_MIN 7.0, _MAX 7.3.999 in dkms.conf)
KERNEL_MIN = (7, 0)
KERNEL_MAX = (7, 3)

PACKAGES = ('cetrafs-dkms', 'cetrafs-tools')
# follows the default kernel, so a kernel update brings its headers: installed after the
# packages when apt brings nothing but headers with them, never deciding the install
# (install_result reads what came of it)
DEFAULT_HEADERS = 'proxmox-default-headers'
# the upstream storage plugin and the package that patches pve-manager's index.html.tpl for
# it: PegaProx installs neither, the status only reads whether a node has them
PLUGIN_PACKAGE = 'pve-storage-cetrafs'
UI_PACKAGE = 'pve-storage-cetrafs-ui'
READ_PACKAGES = PACKAGES + (PLUGIN_PACKAGE, UI_PACKAGE)
PLUGIN_FILE = '/usr/share/perl5/PVE/Storage/Custom/CetraFSPlugin.pm'
KEYRING = '/etc/apt/keyrings/pegaprox-cetrafs.gpg'
SOURCE_FILE = '/etc/apt/sources.list.d/pegaprox-cetrafs.sources'

STATUS_TIMEOUT = 90
STATUS_OUT_MAX = 256 * 1024
INSTALL_TIMEOUT = 900
# the build for the newest kernel after the headers (42 s on a lab node), inside INSTALL_TIMEOUT
BUILD_TIMEOUT = 300
CAW_TIMEOUT = 200
CAW_LINES_MAX = 40
CAW_LINE_MAX = 300
BUNDLE_TIMEOUT = 60
CHECK_TIMEOUT = 60
# the unit's start allows 300 s (device wait and the module's watch of an unclean row)
UP_TIMEOUT = 360
STOP_TIMEOUT = 180
DROP_TIMEOUT = 60

HEADER = '~~pp-cetrafs 1'
SENTINEL = '~~end pp-cetrafs'

# the node bundle and the datastores
CONF_DIR = '/etc/pegaprox/cetrafs'
BUNDLE_CONF = CONF_DIR + '/bundle.conf'
MOUNT_BASE = '/mnt/pve'
MOUNT_SCRIPT = '/usr/lib/pegaprox/cetrafs-mount'
UNIT_FILE = '/etc/systemd/system/pegaprox-cetrafs@.service'
# the shipped bundle: file in packaging/cetrafs, its path on the node, its mode there
BUNDLE_FILES = (
    ('cetrafs-mount', MOUNT_SCRIPT, 0o755),
    ('pegaprox-cetrafs@.service', UNIT_FILE, 0o644),
)
BUNDLE_FORMAT = 1
CONF_FORMAT = 1
CONF_HEADER = '# Managed by PegaProx: written by its cetrafs datastore routes, do not edit.'
BUNDLE_HEADER = '# Managed by PegaProx: the cetrafs node bundle installed here, do not edit.'
BUNDLE_FILE_MAX = 64 * 1024
# a datastore cannot have this name: its .conf would be the bundle stamp
RESERVED_STOREIDS = ('bundle',)
SNAPSHOT_MODES = ('qcow2', 'volume-chain')
SNAPSHOT_DEFAULT = 'qcow2'
PREALLOC_MODES = ('off', 'metadata', 'falloc', 'full')
# each image with its full length from the start, as Proxmox VE makes qcow2 on a directory
PREALLOC_DEFAULT = 'metadata'
CONFS_MAX = 64

ITEMS = {
    'cetrafs_experimental': 'info',
    'cetrafs_kernel_unsupported': 'critical',
    'cetrafs_next_kernel_unsupported': 'warning',
    'cetrafs_module_missing': 'critical',
    'cetrafs_version_mixed': 'warning',
    'cetrafs_mount_missing': 'critical',
    'cetrafs_mount_waiting': 'warning',
    'cetrafs_scripts_outdated': 'warning',
    'cetrafs_mount_stopped': 'critical',
    'cetrafs_mount_hung': 'critical',
    'cetrafs_paths_down': 'critical',
    'cetrafs_paths_degraded': 'warning',
    'cetrafs_corruptions': 'critical',
    'cetrafs_plugin_storage': 'info',
}
# what a caller without cluster.admin reads instead of the text, which names kernels and devices
PUBLIC_TEXT = {
    'cetrafs_experimental': 'cetrafs is highly experimental in PegaProx and not recommended for production use.',
    'cetrafs_kernel_unsupported': 'A node of a cetrafs datastore runs a kernel cetrafs is not built for.',
    'cetrafs_next_kernel_unsupported': 'A node of a cetrafs datastore boots a kernel next that has no cetrafs module.',
    'cetrafs_module_missing': 'A node of a cetrafs datastore has no cetrafs module for its running kernel.',
    'cetrafs_version_mixed': 'The nodes of a cetrafs datastore run different cetrafs module versions.',
    'cetrafs_mount_missing': 'A node of a cetrafs datastore has not mounted it.',
    'cetrafs_mount_waiting': 'A node of a cetrafs datastore is still mounting it; it mounts within about 2 minutes.',
    'cetrafs_scripts_outdated': 'A node of a cetrafs datastore has no node scripts of this PegaProx version.',
    'cetrafs_mount_stopped': 'A cetrafs mount has stopped; every I/O on it fails.',
    'cetrafs_mount_hung': 'The info of a cetrafs mount did not answer in time: the I/O of its device may hang.',
    'cetrafs_paths_down': 'No path of the multipath device under a cetrafs mount works.',
    'cetrafs_paths_degraded': 'A path of the multipath device under a cetrafs mount is down.',
    'cetrafs_corruptions': 'cetrafs found damaged metadata on a volume.',
    'cetrafs_plugin_storage': 'A storage of the upstream cetrafs plugin type is configured; PegaProx does not '
                              'manage it.',
}
_RANK = {'critical': 3, 'warning': 2, 'info': 0}

# the reasons a stopped mount names in its info (the plugin's own table)
STOP_REASONS = ('lease', 'fenced', 'error', 'device_gone', 'corruption', 'manual')

# A device has to be named the same on every node and across boots: by-id links of a LUN or
# a multipath map, or a device-mapper name, and a charset nothing in a shell reads twice.
# /dev/sdX and /dev/dm-N differ between nodes and boots
_DEV_BYID = re.compile(r'/dev/disk/by-id/(?:wwn-|scsi-|dm-uuid-mpath-|dm-name-)[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}')
_DEV_MAPPER = re.compile(r'/dev/mapper/[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}')
_FPR = re.compile(r'[0-9A-F]{40}')
# what reaches the install script; api/cetrafs.py runs the SSRF guard on top
_URL = re.compile(r'https?://[A-Za-z0-9._~:/-]{1,290}')
_KREL = re.compile(r'[0-9][A-Za-z0-9.+_~-]{0,63}')
_STORAGE_ID = re.compile(r'[A-Za-z][A-Za-z0-9._-]{0,99}')
# a datastore: what PVE takes as a storage id and a unit instance and a file name take as well
# the storage id format of Proxmox VE: lower case only
STOREID_RE = re.compile(r'[a-z][a-z0-9_.-]{0,62}[a-z0-9]')
UUID_RE = re.compile(r'[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}')
_NODE = re.compile(r'[A-Za-z0-9][A-Za-z0-9.-]{0,62}')
_PKG_VERSION = re.compile(r'[A-Za-z0-9.+:~_-]{1,64}')
_DEVNAME = re.compile(r'[A-Za-z0-9._:-]{1,64}')
_INT = re.compile(r'[0-9]{1,9}')
_SHA = re.compile(r'[0-9a-f]{64}')
_TRUE = ('1', 'yes', 'true', 'on')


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


def check_storeid(value):
    """A datastore id PVE, systemd and the conf file name all take, or ValueError."""
    if not isinstance(value, str) or not STOREID_RE.fullmatch(value) or value in RESERVED_STOREIDS:
        raise ValueError('the storage id starts with a letter, ends with a letter or digit, has 2 to 64 of '
                         'letters, digits, ".", "_" and "-", and is not "bundle"')
    return value


def check_uuid(value):
    if not isinstance(value, str) or not UUID_RE.fullmatch(value):
        raise ValueError('a cetrafs volume UUID is 8-4-4-4-12 hex digits')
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


def add_params(body):
    """({storage, device, nodes (list or None), snapshot_mode, preallocation, uuid}, None) of the
    body of a datastore add, or (None, (status, error, code)). nodes left out is None: the flow
    takes every online node that has the module for its running kernel. uuid (optional): the
    volume the caller means, as the LUN list or the format named it; None when not said."""
    if not ack_given(body):
        return None, (409, 'cetrafs is highly experimental in PegaProx and not recommended for production use; '
                           'send experimental_ack: true to add the datastore anyway', 'cetrafs_experimental_needs_ack')

    def bad(msg):
        return None, (400, msg, 'cetrafs_bad_request')
    try:
        sid = check_storeid(body.get('storage'))
        dev = check_device(body.get('device'))
    except ValueError as e:
        return bad(str(e))
    nodes = body.get('nodes')
    if nodes is not None:
        if not isinstance(nodes, list) or not nodes or len(nodes) > 512 or \
                not all(isinstance(n, str) and _NODE.fullmatch(n) for n in nodes):
            return bad('nodes is a list of node names')
        nodes = sorted(set(nodes))
    mode = body.get('snapshot_mode', SNAPSHOT_DEFAULT)
    if mode not in SNAPSHOT_MODES:
        return bad('snapshot_mode is qcow2 (snapshots inside the qcow2) or volume-chain')
    pre = body.get('preallocation', PREALLOC_DEFAULT)
    if pre not in PREALLOC_MODES:
        return bad('preallocation is one of ' + ', '.join(PREALLOC_MODES))
    # PVE makes each overlay of a volume chain with the storage's preallocation, so every
    # snapshot would reserve the whole virtual size once more
    if mode == 'volume-chain' and pre in ('falloc', 'full'):
        return bad(f'preallocation {pre} does not go with volume-chain snapshots: each snapshot would reserve '
                   f'the whole disk again; take metadata or off')
    uuid = body.get('uuid')
    if uuid is not None:
        try:
            uuid = check_uuid(uuid).lower()
        except ValueError as e:
            return bad(f'uuid: {e}')
    return {'storage': sid, 'device': dev, 'nodes': nodes, 'snapshot_mode': mode, 'preallocation': pre,
            'uuid': uuid}, None


def mountpoint(sid):
    return f'{MOUNT_BASE}/{check_storeid(sid)}'


def unit_name(sid):
    return f'pegaprox-cetrafs@{check_storeid(sid)}.service'


def conf_path(sid):
    return f'{CONF_DIR}/{check_storeid(sid)}.conf'


def datastore_conf(sid, device, uuid):
    """/etc/pegaprox/cetrafs/<sid>.conf, the text cetrafs-mount reads, byte for byte."""
    sid, device, uuid = check_storeid(sid), check_device(device), check_uuid(uuid)
    return '\n'.join([CONF_HEADER, f'FORMAT={CONF_FORMAT}', f'STORAGE={sid}', f'DEVICE={device}', f'UUID={uuid}',
                      f'MOUNTPOINT={mountpoint(sid)}']) + '\n'


def storage_body(sid, nodes, snapshot_mode, preallocation):
    """The body of the PVE storage create: a shared directory storage on the mount, qcow2, the
    nodes of the datastore. snapshot-as-volume-chain only when that mode was asked for."""
    if snapshot_mode not in SNAPSHOT_MODES or preallocation not in PREALLOC_MODES:
        raise ValueError('snapshot mode or preallocation unknown')
    if not nodes or not all(isinstance(n, str) and _NODE.fullmatch(n) for n in nodes):
        raise ValueError('a datastore needs its nodes')
    body = {'storage': check_storeid(sid), 'type': 'dir', 'path': mountpoint(sid), 'content': 'images',
            'is_mountpoint': 'yes', 'shared': 1, 'preallocation': preallocation, 'format': 'qcow2',
            'nodes': ','.join(sorted(set(nodes)))}
    if snapshot_mode == 'volume-chain':
        body['snapshot-as-volume-chain'] = 1
    return body


def snapshot_mode_of(entry):
    v = str((entry or {}).get('snapshot-as-volume-chain', '0')).strip().lower()
    return 'volume-chain' if v in _TRUE else 'qcow2'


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
# the node bundle
# ---------------------------------------------------------------------------

class BundleError(ValueError):
    """The node bundle of this install cannot be read: a file missing, too large, not ASCII,
    without its version line, or with another version than the rest."""


_VERSION_LINE = re.compile(r'^(?:#|//) PegaProx cetrafs node bundle ([0-9]{1,6})$', re.M)


def packaging_dir():
    """packaging/cetrafs of this install, found as ocfs2_files.packaging_dir() finds its own:
    next to the pegaprox package in a checkout, in /usr/lib/pegaprox/packaging from the deb,
    /usr/libexec/pegaprox/packaging from the rpm, /app/packaging in the image."""
    return os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                        'packaging', 'cetrafs')


def _sha256(data):
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode('utf-8')).hexdigest()


def bundle():
    """{'version': int, 'sha256': hex, 'files': [{'path', 'mode', 'sha256', 'data' (bytes)}]}
    of the node scripts and units this PegaProx ships. BundleError when one is missing, lacks
    its version line within its first three lines or carries another version than the rest."""
    files, versions = [], set()
    for src, path, mode in BUNDLE_FILES:
        try:
            with open(os.path.join(packaging_dir(), src), 'rb') as fh:
                data = fh.read(BUNDLE_FILE_MAX + 1)
        except OSError:
            raise BundleError(f'packaging/cetrafs/{src} is not part of this install')
        if len(data) > BUNDLE_FILE_MAX:
            raise BundleError(f'packaging/cetrafs/{src} is larger than a node script is')
        try:
            text = data.decode('ascii')
        except UnicodeDecodeError:
            raise BundleError(f'packaging/cetrafs/{src} is not plain ASCII')
        m = _VERSION_LINE.search('\n'.join(text.split('\n')[:3]))
        if not m:
            raise BundleError(f'packaging/cetrafs/{src} has no version line')
        versions.add(int(m.group(1)))
        files.append({'path': path, 'mode': mode, 'sha256': _sha256(data), 'data': data})
    if len(versions) != 1:
        raise BundleError('the shipped cetrafs node scripts carry different versions: '
                          + ', '.join(map(str, sorted(versions))))
    files.sort(key=lambda f: f['path'])
    digest = _sha256(''.join(f"{f['path']} {f['mode']:04o} {f['sha256']}\n" for f in files))
    return {'version': versions.pop(), 'sha256': digest, 'files': files}


def shipped():
    """{'version', 'sha256'} of the bundle this PegaProx ships, None when it cannot be read."""
    try:
        b = bundle()
    except BundleError:
        return None
    return {'version': b['version'], 'sha256': b['sha256']}


def bundle_stamp(b=None):
    """/etc/pegaprox/cetrafs/bundle.conf: the version and sha256 of the bundle written with
    it, which the status script reads."""
    b = b or bundle()
    return '\n'.join([BUNDLE_HEADER, f'FORMAT={BUNDLE_FORMAT}', f"VERSION={b['version']}",
                      f"SHA256={b['sha256']}"]) + '\n'


def bundle_manifest(b=None):
    """The stdin of BUNDLE_SCRIPT: every file of the bundle, the stamp last."""
    b = b or bundle()
    records = [(f['path'], f['mode'], f['data']) for f in b['files']]
    records.append((BUNDLE_CONF, 0o644, bundle_stamp(b).encode('ascii')))
    lines = [f'pegaprox-cetrafs-bundle {BUNDLE_FORMAT}']
    for path, mode, data in records:
        lines.append(f"file {path} {mode:04o} {_sha256(data)} {base64.b64encode(data).decode('ascii')}")
    lines.append(f'end {len(records)}')
    return '\n'.join(lines) + '\n'


# the writer of the bundle. The paths and modes it takes are its own list, the same as
# BUNDLE_FILES and the stamp; every record is checked before the first file is written, a
# file goes to a temporary name next to its place and is renamed over the old one, and the
# stamp comes last, after systemd read a changed unit file
BUNDLE_SCRIPT = r"""set -uo pipefail
export LC_ALL=C
umask 022
# a test puts the node under another root; nothing on a node sets it
ROOT=${PEGAPROX_CETRAFS_ROOT:-}
STAMP=__BUNDLE_CONF__
UNIT=__UNIT_FILE__
_err() { echo "PP_ERR $1"; exit "${2:-3}"; }
IFS= read -r head || _err no-manifest
[ "$head" = 'pegaprox-cetrafs-bundle __FORMAT__' ] || _err manifest-format
tmp=$(mktemp -d /tmp/pp-cetrafs-bundle-XXXXXXXX) || _err no-temp-dir 4
trap 'rm -rf "$tmp"' EXIT
n=0; end=
paths=(); modes=()
while IFS= read -r line; do
  case $line in
    'end '*) end=${line#end }; break ;;
    'file '*) ;;
    *) _err manifest-format ;;
  esac
  read -r _f p m s b x <<< "$line"
  [ -z "${x:-}" ] || _err manifest-format
  case "$p $m" in
    '__MOUNT_SCRIPT__ 0755'|"$UNIT 0644"|"$STAMP 0644") ;;
    *) _err path-refused ;;
  esac
  [[ $s =~ ^[0-9a-f]{64}$ ]] || _err manifest-format
  n=$((n + 1))
  [ "$n" -le 3 ] || _err manifest-format
  printf '%s' "$b" | base64 -d > "$tmp/$n" 2>/dev/null || _err manifest-format
  got=$(sha256sum < "$tmp/$n") || _err manifest-format
  [ "${got%% *}" = "$s" ] || _err checksum
  paths+=("$p"); modes+=("$m")
done
if [ "$n" -eq 0 ] || [ "$end" != "$n" ]; then _err manifest-cut; fi
[ "${paths[$((n - 1))]}" = "$STAMP" ] || _err manifest-format
changed=0; reload=0
_put() {
  local i=$1 p=$2 m=$3 t d w
  t=$ROOT$p; d=${t%/*}
  if [ -L "$t" ] || [ -L "$d" ]; then _err "link-refused $p"; fi
  install -d -m 0755 "$d" || _err "write-failed $p" 5
  if [ -f "$t" ] && cmp -s "$tmp/$i" "$t" && [ "$(stat -c %a "$t" 2>/dev/null)" = "${m#0}" ]; then
    echo "unchanged $p"
    return 0
  fi
  w=$(mktemp "$d/.pp-cetrafs.XXXXXXXX") || _err "write-failed $p" 5
  if ! cat "$tmp/$i" > "$w" || ! chmod "$m" "$w"; then rm -f "$w"; _err "write-failed $p" 5; fi
  if [ "$(id -u)" = 0 ]; then chown 0:0 "$w" || { rm -f "$w"; _err "write-failed $p" 5; }; fi
  mv -f "$w" "$t" || { rm -f "$w"; _err "write-failed $p" 5; }
  echo "written $p"
  changed=$((changed + 1))
  [ "$p" != "$UNIT" ] || reload=1
}
for ((i = 1; i < n; i++)); do _put "$i" "${paths[$((i - 1))]}" "${modes[$((i - 1))]}"; done
# a stamp that is not this bundle's yet: an earlier run may have written the unit and stopped
# before its reload, and with the same bytes now _put above would not ask for one
if [ "$reload" = 0 ] && ! cmp -s "$tmp/$n" "$ROOT$STAMP"; then reload=1; fi
if [ "$reload" = 1 ]; then
  systemctl daemon-reload >/dev/null 2>&1 || _err daemon-reload-failed 5
fi
_put "$n" "$STAMP" 0644
echo "PP_OK bundle $changed"
"""
for _k, _v in (('BUNDLE_CONF', BUNDLE_CONF), ('UNIT_FILE', UNIT_FILE), ('MOUNT_SCRIPT', MOUNT_SCRIPT),
               ('FORMAT', str(BUNDLE_FORMAT))):
    BUNDLE_SCRIPT = BUNDLE_SCRIPT.replace(f'__{_k}__', _v)

_BUNDLE_ERRORS = {
    'no-manifest': 'no manifest reached the node',
    'manifest-format': 'the manifest is not one this writer reads',
    'manifest-cut': 'the manifest did not come to its end',
    'path-refused': 'the manifest names a path the writer does not write',
    'checksum': 'a file of the bundle did not arrive as it was sent',
    'link-refused': 'a file of the bundle or its directory is a symbolic link on the node',
    'write-failed': 'a file of the bundle could not be written',
    'daemon-reload-failed': 'systemd did not reload its units',
    'no-temp-dir': 'no temporary directory on the node',
}


def bundle_result(rc, out, b=None):
    """{'ok', 'version', 'changed', 'error_code', 'error'} of the writer's answer."""
    lines = [ln.strip() for ln in str(out or '').splitlines() if ln.startswith(('PP_OK ', 'PP_ERR '))]
    last = lines[-1].split() if lines else []
    res = {'ok': False, 'version': None, 'changed': None, 'error_code': None, 'error': None}
    if rc == 0 and len(last) == 3 and last[:2] == ['PP_OK', 'bundle'] and _int(last[2]) is not None:
        res.update(ok=True, changed=_int(last[2]), version=(b or {}).get('version'))
        return res
    if len(last) >= 2 and last[0] == 'PP_ERR' and last[1] in _BUNDLE_ERRORS:
        res.update(error_code=last[1], error=_BUNDLE_ERRORS[last[1]])
        return res
    res.update(error_code='unexpected', error='the node did not answer in time' if rc in (124, 255)
               else f'the bundle writer ended with exit code {rc} and no result')
    return res


# ---------------------------------------------------------------------------
# the install script
# ---------------------------------------------------------------------------

INSTALL_SCRIPT = r"""set -uo pipefail
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
REPO_URL=__REPO_URL__
KEY_URL=__KEY_URL__
KEY_FPR=__KEY_FPR__
FORCE=__FORCE__
KEEP=__KEEP__
SUITE=__SUITE__
KEYRING=__KEYRING__
SRC=__SOURCE_FILE__
PKGS=(__PACKAGES__)
DEFAULT_HEADERS=__DEFAULT_HEADERS__
BOOT_DIR=/boot
MODULES_DIR=/lib/modules
START=$(date +%s)

_installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'; }
_version() { dpkg-query -W -f='${Version}' "$1" 2>/dev/null || echo '?'; }
# "cetrafs/<version>, <kernel>, <arch>: installed", older dkms "cetrafs, <version>, ..."
_built() {
  command -v dkms >/dev/null 2>&1 || return 1
  timeout 60 dkms status -m cetrafs 2>/dev/null | grep -F ", $1, " | grep -q ': installed'
}
_cand() { apt-cache policy "$1" 2>/dev/null | awk '/Candidate:/ { print $2; exit }'; }

# the newest kernel, the one the node boots next unless a pin says otherwise, gets its build
# when it is newer than the running one and its headers came after it: the headers of Proxmox
# VE run no DKMS hook, and the postinst of a DKMS package builds the running kernel and the
# newest one only when their headers are there. Only cetrafs, in the version built for the
# running kernel (an autoinstall would build every DKMS module of the node), and only in what
# is left of the install's time. Never decides the install: what came of it is a PP_NOTE line
_newest() {
  local k f v left
  k=$(for f in "$BOOT_DIR"/vmlinuz-*; do [ -e "$f" ] && printf '%s\n' "${f##*/vmlinuz-}"; done | sort -V | tail -n 1)
  case $k in 7.[0-3]|7.[0-3][!0-9]*) ;; *) return 0 ;; esac
  [ "$k" != "$kr" ] && [ "$(printf '%s\n' "$kr" "$k" | sort -V | tail -n 1)" = "$k" ] || return 0
  [ -e "$MODULES_DIR/$k/build/include" ] || return 0
  # the two reads of dkms below take up to a minute each: with less than that and a minute of a
  # build left of the install's time, no build is tried
  left=$(( __INSTALL_TIMEOUT__ - 60 - $(date +%s) + START ))
  [ "$left" -ge 180 ] || { echo "PP_NOTE not-built ${k//[![:graph:]]/?}"; return 0; }
  _built "$k" && return 0
  v=$(timeout 60 dkms status -m cetrafs -k "$kr" 2>/dev/null | grep ': installed' \
      | sed -nE 's#^cetrafs(/|, )([^,]+), .*#\2#p' | head -n 1)
  case $v in ''|*[!A-Za-z0-9.+~_-]*) v= ;; esac
  left=$(( __INSTALL_TIMEOUT__ - 60 - $(date +%s) + START ))
  [ "$left" -gt __BUILD_TIMEOUT__ ] && left=__BUILD_TIMEOUT__
  if [ -n "$v" ] && [ "$left" -ge 60 ]; then
    timeout "$left" dkms install -m cetrafs -v "$v" -k "$k" >>"$1" 2>&1
  fi
  if _built "$k"; then echo "PP_NOTE built ${k//[![:graph:]]/?}"; else echo "PP_NOTE not-built ${k//[![:graph:]]/?}"; fi
  return 0
}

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
for p in "${PKGS[@]}"; do _installed "$p" || all=0; done
if [ "$FORCE" != 1 ] && [ "$all" = 1 ] && _built "$kr"; then
  # nothing is fetched or installed on this way: a node without the default headers gets
  # them with force, after the key check
  if _installed "$DEFAULT_HEADERS"; then echo "PP_NOTE default-headers present"; else echo "PP_NOTE default-headers missing"; fi
  _newest /dev/null
  echo "PP_OK already_installed $(_version cetrafs-dkms) $kr"; exit 0
fi

# the same repository under another Signed-By stops every apt-get update of the node
for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
  if [ ! -f "$f" ] || [ "$f" = "$SRC" ]; then continue; fi
  if grep -qiE '^[^#]*cetrafs' "$f" 2>/dev/null; then echo "PP_ERR other-source ${f##*/}"; exit 3; fi
done

command -v curl >/dev/null 2>&1 || { echo 'PP_ERR curl-missing'; exit 3; }
command -v gpg >/dev/null 2>&1 || { echo 'PP_ERR gpg-missing'; exit 3; }
tmp=$(mktemp -d /tmp/pp-cetrafs-XXXXXXXX) || { echo 'PP_ERR no-temp-dir'; exit 4; }
trap 'rm -rf "$tmp"' EXIT

# the key over HTTPS into the temp dir, and its fingerprint checked before anything is
# written: one primary key, the pinned one. A second key in the same file would be trusted
# by the keyring as much as the first
if ! curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 3 --tlsv1.2 --max-time 60 --max-filesize 1048576 \
     -o "$tmp/key" "$KEY_URL"; then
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
# a caller who is no global admin installs from the defaults only: a source or key a global admin
# chose for this node stays as it is, nothing of it is replaced by them
if [ "$KEEP" = 1 ]; then
  if { [ -e "$SRC" ] && ! grep -qxF "URIs: $REPO_URL" "$SRC"; } || { [ -e "$KEYRING" ] && ! cmp -s "$tmp/keyring.gpg" "$KEYRING"; }; then
    echo 'PP_ERR managed-source-other'; exit 3
  fi
fi
# what this run writes goes again when it stops before any package came in; a keyring or
# source of an earlier install gets its earlier content back, its packages need it. One that is
# there and cannot be saved first stops the run before anything is written: the undo would take
# it away as a file of this run
had_key=0
if [ -e "$KEYRING" ]; then
  cp -p "$KEYRING" "$tmp/keyring.before" || { echo 'PP_ERR keyring-write-failed'; exit 4; }
  had_key=1
fi
had_src=0
if [ -e "$SRC" ]; then
  cp -p "$SRC" "$tmp/src.before" || { echo 'PP_ERR source-write-failed'; exit 4; }
  had_src=1
fi
_undo() {
  if [ "$had_src" = 1 ]; then cp -p "$tmp/src.before" "$SRC"; else rm -f "$SRC"; fi
  if [ "$had_key" = 1 ]; then cp -p "$tmp/keyring.before" "$KEYRING"; else rm -f "$KEYRING"; fi
}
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
# the version apt would install has to come from this source: Signed-By binds the pinned key
# to it, not apt's choice between sources, and another one (a mirror, a proxy) may offer
# cetrafs as well, even the same version. apt fetches a version from the first source it lists
# for it, so that one has to be ours; the dpkg status of an installed version is no source
_origin() {
  apt-cache policy "$1" 2>/dev/null | awk -v url="${REPO_URL%/}" '
    /^  Candidate:/ { cand = $2; next }
    /^ [*][*][*] / { ver = $2; next }
    /^     [^ ]/ { ver = $1; next }
    /^        [0-9]/ {
      if (ver != cand || seen || $2 == "/var/lib/dpkg/status") next
      u = $2; sub(/[/]$/, "", u); seen = 1; ok = (u == url)
    }
    END { exit ok ? 0 : 1 }'
}
for p in "${PKGS[@]}"; do
  _origin "$p" || { _undo; echo "PP_ERR other-origin $p"; exit 5; }
done

hdr="proxmox-headers-$kr"
if ! _installed "$hdr"; then
  c=$(_cand "$hdr")
  if [ -z "$c" ] || [ "$c" = '(none)' ]; then _undo; echo "PP_ERR headers-missing $hdr"; exit 5; fi
  apt-get install -y --no-install-recommends "$hdr" >>"$tmp/apt.log" 2>&1 \
    || { _undo; _tail; echo "PP_ERR headers-install-failed $hdr"; exit 5; }
fi

# dkms only recommends a compiler, and recommends stay out here (cetrafs-dkms would pull
# proxmox-default-headers before its build, and a failed build for another kernel would fail
# the install; they come after it): without gcc the build stops at its first file
if ! command -v gcc >/dev/null 2>&1; then
  apt-get install -y --no-install-recommends gcc >>"$tmp/apt.log" 2>&1
  command -v gcc >/dev/null 2>&1 || { _undo; _tail; echo 'PP_ERR apt-install-failed gcc'; exit 5; }
fi

# the first errors of the build say why, its last lines only that make gave up
_mlog() {
  m=$(find /var/lib/dkms/cetrafs -path '*/build/make.log' -printf '%T@ %p\n' 2>/dev/null | sort -rn \
      | head -n 1 | cut -d' ' -f2-)
  # no build ran (a prerequisite failed first): the end of apt's log says why
  [ -n "$m" ] || { _tail; return 0; }
  { grep -m 6 -E 'error:|not found|fatal' "$m" || tail -n 6 "$m"; } 2>/dev/null \
    | cut -c1-200 | tr -cd '[:print:]\n' | sed 's/^/apt: /'
}

# the DKMS build runs in the postinst of cetrafs-dkms; the checks below tell what came of it.
# A build that fails there leaves the package half-configured, and every later apt run of the
# node would stop on it: it goes again, the tools stay for the next try
prev=
if _installed cetrafs-dkms && _built "$kr"; then prev=$(_version cetrafs-dkms); fi
apt-get install -y --no-install-recommends "${PKGS[@]}" >>"$tmp/apt.log" 2>&1
for p in "${PKGS[@]}"; do
  _installed "$p" && continue
  if [ "$p" = cetrafs-dkms ] && dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -qE 'half-configured|unpacked'; then
    _mlog
    # a node that had a working build gets its version back, so its next mount or boot still
    # has a module; only a first install takes the package out
    if [ -n "$prev" ] && [ "$prev" != '?' ] \
       && apt-get install -y --allow-downgrades --no-install-recommends "cetrafs-dkms=$prev" >>"$tmp/apt.log" 2>&1 \
       && _installed cetrafs-dkms && _built "$kr"; then
      echo "PP_NOTE restored ${prev//[![:graph:]]/?}"
    else
      apt-get remove -y cetrafs-dkms >>"$tmp/apt.log" 2>&1 || true
      dpkg-query -W -f='${Status}' cetrafs-dkms 2>/dev/null | grep -qE 'half-configured|unpacked' \
        && echo 'apt: cetrafs-dkms is still half-configured: dpkg --remove cetrafs-dkms before the next apt run'
    fi
    echo "PP_ERR dkms-build-failed $kr"; exit 6
  fi
  # nothing of cetrafs came in: what this run wrote goes again, as on every earlier stop
  came=0
  for q in "${PKGS[@]}"; do
    dpkg-query -W -f='${Status}' "$q" 2>/dev/null | grep -qE ' (installed|unpacked|half-installed|half-configured)$' && came=1
  done
  [ "$came" = 1 ] || _undo
  _tail
  echo "PP_ERR apt-install-failed $p"; exit 5
done
_built "$kr" || { _tail; echo "PP_ERR dkms-build-failed $kr"; exit 6; }

# proxmox-default-headers follow the default kernel, so a kernel update brings its headers in
# the same apt run and DKMS builds cetrafs while the kernel is set up; without them the next
# kernel boots without the module. After the build for the running kernel: they decide nothing
# of the install, what came of them is a PP_NOTE line. Only when apt would bring nothing but
# headers with them: on a node whose kernel is behind the repository they upgraded the kernel
# meta package and brought the newer kernel along (lab, 21.12.2026), and the install of a
# storage never picks the kernel a node boots next (held)
if _installed "$DEFAULT_HEADERS"; then dh=present
else
  c=$(_cand "$DEFAULT_HEADERS")
  # an apt run of them is never cut short (a package left half-installed stops every later apt
  # run of the node): with less than five minutes left of the install's time they stay out
  left=$(( __INSTALL_TIMEOUT__ - 60 - $(date +%s) + START ))
  if [ -z "$c" ] || [ "$c" = '(none)' ]; then dh=unavailable
  elif [ "$left" -lt 300 ]; then dh=late
  elif ! sim=$(timeout 120 apt-get -s install -y --no-install-recommends "$DEFAULT_HEADERS" 2>>"$tmp/apt.log"); then dh=failed
  else
    # every package the run would touch but the headers; grep reads it all (a -q would leave
    # awk to a SIGPIPE, and pipefail would take that for no match)
    other=$(printf '%s\n' "$sim" | awk '$1 == "Inst" || $1 == "Remv" || $1 == "Purg" { print $2 }' \
            | grep -vE '^(proxmox-default-headers|proxmox-headers-[0-9]+[.][0-9]+([.][0-9]+-[0-9]+-pve)?)$' || true)
    # the simulation took its time as well: what is left is read again before the real run
    left=$(( __INSTALL_TIMEOUT__ - 60 - $(date +%s) + START ))
    if [ -n "$other" ]; then dh=held
    elif [ "$left" -lt 300 ]; then dh=late
    elif apt-get install -y --no-install-recommends "$DEFAULT_HEADERS" >>"$tmp/apt.log" 2>&1 && _installed "$DEFAULT_HEADERS"; then
      dh=installed
    else dh=failed
    fi
  fi
fi
echo "PP_NOTE default-headers $dh"
_newest "$tmp/apt.log"
echo "PP_OK installed $(_version cetrafs-dkms) $kr"
"""


def install_script(repo_url=REPO_DEFAULT, key_url=KEY_DEFAULT, fingerprint=KEY_FINGERPRINT, force=False,
                   keep=False):
    """The install script with its values in, each checked here once more whatever the caller
    did: a URL of the strict charset (the key's over https), the fingerprint as 40 hex digits.
    keep: the caller is no global admin, so a managed source or key of another choice on a node
    stays (managed-source-other). ValueError for anything else."""
    if not isinstance(repo_url, str) or not _URL.fullmatch(repo_url):
        raise ValueError('the repository URL has characters an install script does not take')
    if not isinstance(key_url, str) or not _URL.fullmatch(key_url) or not key_url.startswith('https://'):
        raise ValueError('the signing key is fetched over https only')
    fpr = check_fingerprint(fingerprint)
    values = {
        'REPO_URL': shlex.quote(repo_url), 'KEY_URL': shlex.quote(key_url), 'KEY_FPR': fpr,
        'FORCE': '1' if force is True else '0', 'SUITE': SUITE, 'KEYRING': KEYRING,
        'SOURCE_FILE': SOURCE_FILE, 'PACKAGES': ' '.join(PACKAGES), 'PVE_MIN': str(PVE_MIN),
        'DEFAULT_HEADERS': DEFAULT_HEADERS, 'BUILD_TIMEOUT': str(BUILD_TIMEOUT),
        'INSTALL_TIMEOUT': str(INSTALL_TIMEOUT), 'KEEP': '1' if keep is True else '0',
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
    'other-origin': 'apt would take a cetrafs package from another source than the one with the pinned key: '
                    'remove that source or lower its priority',
    'managed-source-other': 'a global admin set another cetrafs repository or key on this node: only a global '
                            'admin replaces it',
    'headers-missing': 'apt has no kernel headers for the running kernel, which the DKMS build needs',
    'headers-install-failed': 'the kernel headers could not be installed',
    'apt-install-failed': 'apt-get install failed',
    'dkms-build-failed': 'DKMS did not build cetrafs for the running kernel',
    'no-temp-dir': 'no temporary directory on the node',
}


_HEADER_STATES = frozenset(('present', 'installed', 'missing', 'held', 'late', 'unavailable', 'failed'))


def _notes(raw):
    """(default_headers, built, not_built) of the PP_NOTE lines: the state of
    proxmox-default-headers (None when the node said none) and the newest kernel DKMS was
    built for after them, or failed to be."""
    state, built, failed = None, [], []
    for ln in raw:
        parts = ln.split()
        if len(parts) != 3 or parts[0] != 'PP_NOTE':
            continue
        if parts[1] == 'default-headers' and parts[2] in _HEADER_STATES:
            state = parts[2]
        elif parts[1] in ('built', 'not-built') and _KREL.fullmatch(parts[2]):
            (built if parts[1] == 'built' else failed).append(parts[2])
    return state, built[-2:], failed[-2:]


def _restored(raw):
    """The version a failed upgrade went back to, None when it did not."""
    got = None
    for ln in raw:
        parts = ln.split()
        if len(parts) == 3 and parts[:2] == ['PP_NOTE', 'restored'] and _PKG_VERSION.fullmatch(parts[2]):
            got = parts[2]
    return got


def install_result(rc, out):
    """{'success', 'already_installed', 'version', 'kernel', 'error_code', 'error'} of one node's
    install answer, plus 'log' (the end of apt's log the script prints with an error) and what
    came of proxmox-default-headers: 'default_headers' (present, installed, unavailable or
    failed; held when apt would bring more than headers with them, a newer kernel; late when
    too little of the install's time was left for an apt run of them; missing on
    a node that was installed already and fetched nothing; None when the node said nothing),
    'built_also' and 'not_built' (the newest kernel, built or not), and 'restored' (the version
    a failed upgrade went back to). Only the last PP_OK or PP_ERR line counts; a line nobody
    printed is no success."""
    raw = str(out or '').splitlines()
    lines = [ln.strip() for ln in raw if ln.startswith(('PP_OK ', 'PP_ERR '))]
    state, built, failed = _notes(ln.strip() for ln in raw)
    res = {'success': False, 'already_installed': False, 'version': None, 'kernel': None,
           'error_code': None, 'error': None,
           'log': [ln[5:].strip()[:200] for ln in raw if ln.startswith('apt: ')][-8:],
           'default_headers': state, 'built_also': built, 'not_built': failed,
           'restored': _restored(ln.strip() for ln in raw)}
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
if not BOOT_FUNCTION:
    # the status then says nothing of the next kernel, and every node reads as unknown there
    logging.getLogger(__name__).warning('[cetrafs] the boot reader of the OCFS2 probe was not found: '
                                        'no next kernel is read')

# The module reads a block of the device for the info of a mount, so while the I/O of the device
# hangs (a path that is down and queues) that read waits with it, where no signal ends it: on a
# real node a status of 90 s, the node unreadable. _info waits INFO_WAIT seconds for it and then
# says hung, leaving the reader behind with nothing of the script open (stdin, stdout and stderr
# point elsewhere), so the answer of the node is not held up. The cluster file of a mount (the
# nodes the module sees on the volume) is read the same way: _info <dev> <file> <ERE> <lines>.
INFO_WAIT = 5
# all info and cluster reads of one status answer together, well inside STATUS_TIMEOUT: past it a
# mount is said as not read
INFO_BUDGET = 40
# MK Dec 2026 - node lines of one cluster file the status takes (the read stops one past, which
# then reads as too many), and of all mounts of a node together: the answer stays far below
# STATUS_OUT_MAX, where a cut one would make the whole node unreadable
CLUSTER_ROWS = 64
CLUSTER_MAX = 512
INFO_FUNCTION = r"""_info() {
  local fd line st
  INFO=; INFO_RC=-
  exec {fd}< <(exec </dev/null 2>/dev/null
    timeout -k 1 __WAIT__ grep -m "$4" -E -- "$3" "/proc/fs/cetrafs/$1/$2"
    echo "PP_INFO_RC $?")
  while :; do
    IFS= read -r -t __READ__ -u "$fd" line; st=$?
    if [ "$st" -gt 128 ]; then INFO_RC=hung; break; fi
    [ "$st" = 0 ] || break
    case $line in "PP_INFO_RC "*) INFO_RC=${line#PP_INFO_RC }; break ;; esac
    INFO+="$line"$'\n'
  done
  exec {fd}<&-
}
""".replace('__WAIT__', str(INFO_WAIT)).replace('__READ__', str(INFO_WAIT + 1))

_STATUS_BODY = r"""export LC_ALL=C
_p() { local v=${2//[![:print:]]/?}; printf '%s=%s\n' "$1" "${v:0:600}"; }
# a node line of a cluster file as the answer carries it, "<id> <key=value>... [this]": only the
# keys the status reads (the uuid stays on the node), and "bad" for a word that is no key=value
_crow() {
  local rest w words this=''
  CROW=${1#node }; CROW=${CROW%%:*}
  rest=${1#*: }
  case $rest in *' (this node)') rest=${rest% (this node)}; this=' this' ;; esac
  read -ra words <<< "$rest"
  for w in "${words[@]}"; do
    case $w in
      state=*|label=*|last_seen=*|departure=*|stale=*) CROW+=" $w" ;;
      *=*) ;;
      *) CROW+=' bad' ;;
    esac
  done
  CROW+=$this
}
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
# the module the running kernel would load, built by DKMS or put there by hand
v=$(timeout 10 modinfo -F version cetrafs 2>/dev/null | head -n 1)
_p module_file "${v:--}"
# the device itself is never read here; the info of a mount is read by _info, which does not
# wait for one whose path hangs
o=$(timeout 10 findmnt -rn -t cetrafs -o MAJ:MIN,TARGET 2>/dev/null); rc=$?
_p mounts_rc "$rc"
n=0; seen=' '; t0=$SECONDS; cn=0
while read -r mm tgt; do
  [ -n "$mm" ] || continue
  # one row past the 64 the answer takes: the list then reads as too long, unknown, never as
  # complete without the rows it left out
  n=$((n + 1)); if [ "$n" -gt 64 ]; then _p mount "- overflow"; break; fi
  d=$(readlink "/sys/dev/block/$mm" 2>/dev/null); d=${d##*/}
  _p mount "${d:--} $tgt"
  [ -n "$d" ] || continue
  # a bind of the mount (an LXC mount point) is a row of its own on the same device
  case $seen in *" $d "*) continue ;; esac
  seen="$seen$d "
  # a multipath map under the mount: how many of its paths work, from the map's status in the
  # kernel (no I/O on the device). With no path left its I/O waits while the map queues and then
  # fails, and cetrafs itself still calls the mount fine (lab, 21.12.2026)
  # A read that failed or said nothing gives no line: that is no map without paths
  if grep -qs '^mpath-' "/sys/block/$d/dm/uuid"; then
    if st=$(timeout 5 dmsetup status --target multipath "$(cat "/sys/block/$d/dm/name" 2>/dev/null)" 2>/dev/null) \
       && [ -n "$st" ]; then
      _p paths "$d $(grep -oE '[0-9]+:[0-9]+ A' <<< "$st" | wc -l) $(grep -oE '[0-9]+:[0-9]+ [AF]' <<< "$st" | wc -l)"
    fi
  fi
  # the info reads share one budget: past it a mount is said as not read (unknown), so that
  # many hanging ones do not take the whole answer past the status deadline
  if [ $((SECONDS - t0)) -ge __INFO_BUDGET__ ]; then _p info_rc "$d late"; continue; fi
  _info "$d" info '^(fenced|stopped|corruptions):' 16
  _p info_rc "$d $INFO_RC"
  while IFS=': ' read -r k v; do [ -n "$k" ] && _p info "$d $k ${v%% *}"; done <<< "$INFO"
  # the nodes of the volume as the module sees them, the same way and in the same budget; not
  # after an info that hung, this read would only wait for the device as well
  case $INFO_RC in hung|124|137) continue ;; esac
  if [ $((SECONDS - t0)) -ge __INFO_BUDGET__ ]; then _p cluster_rc "$d late"; continue; fi
  _info "$d" cluster '^node [0-9]{1,4}: ' __CLUSTER_READ__
  rows=()
  while IFS= read -r l; do [ -n "$l" ] || continue; _crow "$l"; rows+=("$CROW"); done <<< "$INFO"
  if [ $((cn + ${#rows[@]})) -gt __CLUSTER_MAX__ ]; then _p cluster_rc "$d more"; continue; fi
  cn=$((cn + ${#rows[@]}))
  _p cluster_rc "$d $INFO_RC"
  for l in "${rows[@]}"; do _p cluster "$d $l"; done
done <<< "$o"
# the node's own clock, after its cluster files: the last_seen of their rows is read against it
# (not a browser's), and a heartbeat during the reads stays before it
_p now "$(date +%s)"
# PegaProx's own: the stamp of the node bundle, the datastore confs and their units
if [ -f __BUNDLE_CONF__ ]; then
  bv=$(sed -n 's/^VERSION=//p' __BUNDLE_CONF__ 2>/dev/null | head -n 1)
  bs=$(sed -n 's/^SHA256=//p' __BUNDLE_CONF__ 2>/dev/null | head -n 1)
  _p bundle "${bv:--} ${bs:--}"
else
  _p bundle none
fi
for f in __BUNDLE_PATHS__; do
  if [ -f "$f" ]; then _p bundle_file "$f yes"; else _p bundle_file "$f no"; fi
done
ids=()
if [ -d __CONF_DIR__ ]; then
  for f in __CONF_DIR__/*.conf; do
    [ -f "$f" ] || continue
    id=${f##*/}; id=${id%.conf}
    [ "$id" != bundle ] || continue
    [[ $id =~ ^[a-z][a-z0-9_.-]{0,62}[a-z0-9]$ ]] || continue
    if [ "${#ids[@]}" -ge __CONFS_MAX__ ]; then _p confs_more yes; break; fi
    ids+=("$id")
    c=()
    for k in STORAGE DEVICE UUID MOUNTPOINT; do
      v=$(sed -n "s/^$k=//p" "$f" 2>/dev/null | head -n 1); v=${v//[![:graph:]]/?}
      c+=("${v:--}")
    done
    _p conf "$id ${c[*]}"
  done
fi
_p confs_rc 0
if [ "${#ids[@]}" -gt 0 ]; then
  us=(); for id in "${ids[@]}"; do us+=("pegaprox-cetrafs@$id.service"); done
  o=$(timeout 15 systemctl show -p Id,ActiveState,UnitFileState -- "${us[@]}" 2>/dev/null); rc=$?
  _p units_rc "$rc"
  id=; a=; e=
  while IFS= read -r l; do
    case $l in
      Id=*) id=${l#Id=} ;;
      ActiveState=*) a=${l#ActiveState=} ;;
      UnitFileState=*) e=${l#UnitFileState=} ;;
      '') [ -z "$id" ] || _p unit "$id ${a:--} ${e:--}"; id=; a=; e= ;;
    esac
  done <<< "$o"$'\n'
fi
# a mount of a volume this node left uncleanly waits while the module watches its row; the
# last of these kernel lines says whether that is still going on
k=$(timeout 10 dmesg 2>/dev/null); rc=$?
if [ "$rc" = 0 ]; then
  l=$(printf '%s\n' "$k" | grep -E 'cetrafs.*(watching it [0-9]+ ?s|re-attached|mounted OK|mount success|unmounted)' | tail -n 1)
  case $l in *'watching it'*) _p watching yes ;; *) _p watching no ;; esac
else
  _p watching -
fi
# the cetrafs sections of the upstream plugin: a node without it skips them, storage.cfg
# itself still names them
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
    # the default headers are read with the packages, as pkg.<name>, but are no package of cetrafs
    for key, val in (('HEADER', HEADER), ('ALL_PACKAGES', ' '.join(READ_PACKAGES + (DEFAULT_HEADERS,))),
                     ('SOURCE_FILE', SOURCE_FILE), ('KEYRING', KEYRING), ('PLUGIN_FILE', PLUGIN_FILE),
                     ('BUNDLE_CONF', BUNDLE_CONF), ('CONF_DIR', CONF_DIR), ('CONFS_MAX', str(CONFS_MAX)),
                     ('BUNDLE_PATHS', ' '.join(p for _s, p, _m in BUNDLE_FILES)),
                     ('INFO_BUDGET', str(INFO_BUDGET)), ('CLUSTER_READ', str(CLUSTER_ROWS + 1)),
                     ('CLUSTER_MAX', str(CLUSTER_MAX))):
        text = text.replace(f'__{key}__', val)
    text = INFO_FUNCTION + text
    if BOOT_FUNCTION:
        text = BOOT_FUNCTION + text + _STATUS_BOOT
    return text + f"echo '{SENTINEL}'\n"


STATUS_SCRIPT = _status_script()

_SINGLE = frozenset({'pve', 'kernel', 'source', 'keyring', 'plugin', 'module', 'module_version', 'module_file',
                     'dkms_rc', 'mounts_rc', 'cfg_rc', 'boot_rc', 'param.stale_secs', 'param.hb_interval_secs',
                     'bundle', 'confs_rc', 'confs_more', 'units_rc', 'watching', 'now'}
                    | {f'pkg.{p}' for p in READ_PACKAGES + (DEFAULT_HEADERS,)})
_MULTI = frozenset(('dkms', 'mount', 'info', 'info_rc', 'paths', 'cfg', 'boot', 'bundle_file', 'conf', 'unit',
                    'cluster', 'cluster_rc'))
_MULTI_MAX = {'dkms': 64, 'mount': 64, 'info': 192, 'info_rc': 64, 'paths': 64, 'cfg': 64, 'boot': 80, 'bundle_file': 8,
              'conf': CONFS_MAX, 'unit': CONFS_MAX, 'cluster': CLUSTER_MAX, 'cluster_rc': 64}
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


_NODE_CLOCK = re.compile(r'[1-9][0-9]{9,10}')


def _epoch(value):
    """Seconds since the epoch as a node said them (10 or 11 digits), None for anything else."""
    return int(value) if isinstance(value, str) and _NODE_CLOCK.fullmatch(value) else None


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


# the keys of a node line of /proc/fs/cetrafs/<dev>/cluster the status keeps (_crow in the script)
_CLUSTER_KEYS = frozenset(('state', 'label', 'last_seen', 'departure', 'stale'))
_CLUSTER_LABEL = re.compile(r'[A-Za-z0-9._:-]{0,64}')
_CLUSTER_WORD = re.compile(r'[A-Za-z_]{1,32}')
_EPOCH = re.compile(r'[0-9]{1,12}')


def _cluster_row(words):
    """{id, label, state, stale, departure, last_seen, this} of one node line '<id> <key=value>...
    [this]', None for a line of another shape."""
    if not words or not re.fullmatch(r'[0-9]{1,4}', words[0]):
        return None
    this = len(words) > 1 and words[-1] == 'this'
    kv = {}
    for w in words[1:len(words) - 1 if this else len(words)]:
        k, sep, v = w.partition('=')
        if not sep or k not in _CLUSTER_KEYS or k in kv:
            return None
        kv[k] = v
    state, label, dep = kv.get('state'), kv.get('label'), kv.get('departure')
    if state is None or not _CLUSTER_WORD.fullmatch(state) or label is None or not _CLUSTER_LABEL.fullmatch(label) \
            or dep is None or not _CLUSTER_WORD.fullmatch(dep):
        return None
    seen = kv.get('last_seen')
    return {'id': int(words[0]), 'label': label, 'state': state, 'stale': _flag(kv.get('stale')), 'departure': dep,
            'last_seen': int(seen) if seen is not None and _EPOCH.fullmatch(seen) else None, 'this': this}


def parse_cluster(lines, rcs):
    """{dev: [row] or None} of the cluster lines '<dev> <id> <key=value>... [this]' and their read
    lines '<dev> <rc>'. Rows only where the read ended with 0; a node line of another shape is
    left out, and more than CLUSTER_ROWS node lines or an id said twice make the rows of that
    device unknown (MK Dec 2026)."""
    read = {}
    for ln in rcs or ():
        parts = ln.split(' ') if isinstance(ln, str) else []
        if len(parts) == 2 and _DEVNAME.fullmatch(parts[0]):
            # a device read twice says nothing
            read[parts[0]] = parts[1] == '0' and parts[0] not in read
    rows, count, odd = {}, {}, set()
    for ln in lines or ():
        parts = ln.split(' ') if isinstance(ln, str) else []
        if len(parts) < 2 or not _DEVNAME.fullmatch(parts[0]):
            continue
        dev = parts[0]
        count[dev] = count.get(dev, 0) + 1
        row = _cluster_row(parts[1:])
        if row is None:
            continue
        got = rows.setdefault(dev, [])
        if any(r['id'] == row['id'] for r in got):
            odd.add(dev)
        got.append(row)
    return {dev: sorted(rows.get(dev, []), key=lambda r: r['id'])
            if ok and dev not in odd and count.get(dev, 0) <= CLUSTER_ROWS else None
            for dev, ok in read.items()}


def _mounts(multi, single):
    """[{'device', 'target', 'fenced', 'stopped', 'corruptions', 'hung', 'paths', 'cluster'}] or None
    when not known; hung: the info of the mount did not answer within INFO_WAIT seconds, or its read
    was ended by the timeout there; paths: {'active', 'total'} of a multipath map under it, None for
    another device or when not said; cluster: the nodes the module sees on the volume
    (parse_cluster), None when not read."""
    if _int(single.get('mounts_rc')) not in (0, 1) or multi.get('mount') is None or multi.get('info') is None \
            or multi.get('info_rc') is None:
        return None
    info = parse_info(multi['info'])
    read, hung = {}, set()
    for ln in multi['info_rc']:
        parts = ln.split(' ')
        if len(parts) == 2 and _DEVNAME.fullmatch(parts[0]):
            read[parts[0]] = _int(parts[1])
            # past the reader's wait, or ended by timeout at 5 s (124, 137 after its kill):
            # a read that waited that long is waiting for its device as well
            if parts[1] in ('hung', '124', '137'):
                hung.add(parts[0])
    paths = {}
    for ln in multi.get('paths') or ():
        parts = ln.split(' ')
        if len(parts) == 3 and _DEVNAME.fullmatch(parts[0]):
            a, t = _int(parts[1]), _int(parts[2])
            if a is not None and t is not None and 0 <= a <= t <= 64:
                paths[parts[0]] = {'active': a, 'total': t}
    # a cluster list past its cap leaves every mount's rows unknown, never some of them
    clusters = {} if multi.get('cluster') is None or multi.get('cluster_rc') is None else \
        parse_cluster(multi['cluster'], multi['cluster_rc'])
    out = []
    for ln in multi['mount']:
        dev, _sp, target = ln.partition(' ')
        if not target.startswith('/') or not re.fullmatch(r'[\x21-\x7e]{1,4096}', target):
            return None
        if dev == '-' or not _DEVNAME.fullmatch(dev):
            out.append({'device': None, 'target': target, 'fenced': None, 'stopped': None, 'corruptions': None,
                        'hung': False, 'paths': None, 'cluster': None})
            continue
        # grep says 1 for an info without these lines, 2 for none to read: both unknown
        got = info.get(dev) if read.get(dev) == 0 else None
        got = got or {'fenced': None, 'stopped': None, 'corruptions': None}
        out.append(dict(got, device=dev, target=target, hung=dev in hung, paths=paths.get(dev),
                        cluster=clusters.get(dev)))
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


def _bundle(single, multi):
    """{'present', 'version', 'sha256'} of the stamp and the files, None when not said."""
    stamp, files = single.get('bundle'), multi.get('bundle_file')
    if stamp is None or files is None:
        return None
    have = {}
    for ln in files:
        path, _sp, flag = ln.rpartition(' ')
        have[path] = _flag(flag)
    if any(have.get(p) is None for _s, p, _m in BUNDLE_FILES):
        return None
    if stamp == 'none':
        return {'present': False, 'version': None, 'sha256': None}
    ver, _sp, sha = stamp.partition(' ')
    present = all(have[p] for _s, p, _m in BUNDLE_FILES)
    return {'present': present, 'version': _int(ver, 999999), 'sha256': sha if _SHA.fullmatch(sha) else None}


def _confs(single, multi):
    """{storeid: {'storage', 'device', 'uuid', 'mountpoint'}} of the datastore confs, None
    when they could not be read. A value the conf does not carry in its form is None."""
    if _int(single.get('confs_rc')) != 0 or multi.get('conf') is None or single.get('confs_more') == 'yes':
        return None
    out = {}
    for ln in multi['conf']:
        parts = ln.split(' ')
        if len(parts) != 5 or not STOREID_RE.fullmatch(parts[0]) or parts[0] in out:
            continue
        sid, st, dev, uuid, mp = parts
        try:
            dev = check_device(dev)
        except ValueError:
            dev = None
        out[sid] = {'storage': st if STOREID_RE.fullmatch(st) else None, 'device': dev,
                    'uuid': uuid if UUID_RE.fullmatch(uuid) else None,
                    'mountpoint': mp if re.fullmatch(r'/mnt/pve/[A-Za-z0-9_.-]{1,64}', mp) else None}
    return out


_UNIT_ID = re.compile(r'pegaprox-cetrafs@([a-z][a-z0-9_.-]{0,62}[a-z0-9])\.service')
_ACTIVE = ('active', 'activating', 'deactivating', 'inactive', 'failed', 'reloading', 'maintenance', 'refreshing')


def _units(single, multi, confs):
    """{storeid: {'active', 'enabled'}} of the units of the confs, None when not read."""
    if confs is None:
        return None
    if not confs:
        return {}
    if _int(single.get('units_rc')) != 0 or multi.get('unit') is None:
        return None
    out = {}
    for ln in multi['unit']:
        parts = ln.split(' ')
        m = _UNIT_ID.fullmatch(parts[0]) if len(parts) == 3 else None
        if not m:
            continue
        act = parts[1] if parts[1] in _ACTIVE else None
        en = parts[2] if re.fullmatch(r'[a-z-]{1,32}', parts[2]) else None
        out[m.group(1)] = {'active': act, 'enabled': en}
    return out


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
    mf = single.get('module_file')
    confs = _confs(single, multi)
    return {
        'node': node, 'readable': True, 'error': None,
        'pve_major': _int(single.get('pve'), 99),
        # seconds since the epoch on the node when it answered; None when it said nothing sane
        'read_at': _epoch(single.get('now')),
        'kernel': kernel,
        'kernel_supported': kernel_supported(kernel),
        'next_kernel': nxt,
        'next_kernel_source': nb.get('source') or 'unknown',
        'next_kernel_supported': kernel_supported(nxt),
        'packages': {p: _package(single.get(f'pkg.{p}')) for p in READ_PACKAGES},
        # whether a kernel update brings its headers along, which DKMS needs (the install's step 8)
        'default_headers': {True: 'present', False: 'missing'}.get(
            _package(single.get(f'pkg.{DEFAULT_HEADERS}'))['installed']),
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
            # what modinfo finds for the running kernel: '-' is none, a missing line unknown
            'file': None if mf is None else mf != '-',
            'file_version': mf if isinstance(mf, str) and mf != '-' and _PKG_VERSION.fullmatch(mf) else None,
        },
        'params': {
            'stale_secs': _int(single.get('param.stale_secs')) if mod else None,
            'hb_interval_secs': _int(single.get('param.hb_interval_secs')) if mod else None,
        },
        'mounts': _mounts(multi, single),
        'bundle': _bundle(single, multi),
        'confs': confs,
        'units': _units(single, multi, confs),
        'watching': _flag(single.get('watching')),
        'storage_cfg': cfg,
    }


def module_ready(f):
    """True when the node has a cetrafs module for its running kernel (loaded, built by DKMS or
    one modinfo finds), False when it has none, None when that could not be told."""
    if not isinstance(f, dict) or not f.get('readable'):
        return None
    mod, built = f.get('module') or {}, (f.get('dkms') or {}).get('running')
    if mod.get('loaded') is True or built is True or mod.get('file') is True:
        return True
    if mod.get('loaded') is False and built is False and mod.get('file') is False:
        return False
    return None


def running_version(f):
    """The version of the module the node runs, or would load: None when not known."""
    mod = (f or {}).get('module') or {}
    return mod.get('version') if mod.get('loaded') else mod.get('file_version')


def bundle_current(f, ship):
    """True when the node has the bundle PegaProx ships, False when not, None when unknown."""
    b = (f or {}).get('bundle')
    if b is None or ship is None:
        return None
    return bool(b['present'] and b['version'] == ship['version'] and b['sha256'] == ship['sha256'])


# ---------------------------------------------------------------------------
# the status items
# ---------------------------------------------------------------------------

def _norm(path):
    p = str(path or '').rstrip('/')
    return p or '/'


def _nodes_of(entry):
    nodes = sorted({n.strip() for n in str(entry.get('nodes') or '').split(',') if n.strip()})
    return nodes or None


def _disabled(entry):
    return str(entry.get('disable', '0')).strip().lower() in _TRUE


def plugin_entry(e):
    """A PVE storage of the upstream plugin's type, the parts the status reports, None for another."""
    if not isinstance(e, dict) or e.get('type') != 'cetrafs' or not _STORAGE_ID.fullmatch(str(e.get('storage') or '')):
        return None
    sid = e['storage']
    return {
        'storage': sid,
        'path': e.get('path') if isinstance(e.get('path'), str) and e['path'].startswith('/') else f'/mnt/pve/{sid}',
        'nodes': _nodes_of(e),
        'disabled': _disabled(e),
        'source': 'api',
    }


def datastore_entry(e, named):
    """The PegaProx datastore a PVE storage entry is, None when it is none: a directory storage
    whose id and path a conf on some node names. named {storeid: [(node, conf)]}."""
    if not isinstance(e, dict) or e.get('type') != 'dir':
        return None
    sid = e.get('storage')
    if not isinstance(sid, str) or not STOREID_RE.fullmatch(sid) or sid in RESERVED_STOREIDS:
        return None
    path = _norm(e.get('path'))
    match = [(n, c) for n, c in named.get(sid) or () if c.get('storage') == sid and c.get('mountpoint') == path]
    if path != f'{MOUNT_BASE}/{sid}' or not match:
        return None
    devices = sorted({c['device'] for _n, c in match if c.get('device')})
    uuids = sorted({c['uuid'] for _n, c in match if c.get('uuid')})
    return {
        'storage': sid,
        'path': path,
        'nodes': _nodes_of(e),
        'disabled': _disabled(e),
        'device': devices[0] if len(devices) == 1 else None,
        'uuid': uuids[0] if len(uuids) == 1 else None,
        'snapshot_mode': snapshot_mode_of(e),
        'preallocation': str(e.get('preallocation') or '').strip() or PREALLOC_DEFAULT,
        'confs_on': sorted({n for n, _c in match}),
    }


def item(code, node=None, storage=None, text='', **args):
    return {'code': code, 'severity': ITEMS[code], 'node': node, 'storage': storage, 'text': text, 'args': args}


def _in_use(f):
    if not f.get('readable'):
        return False
    pk = f.get('packages') or {}
    return bool(f.get('plugin') or (f.get('module') or {}).get('loaded') or f.get('confs')
                or any((pk.get(p) or {}).get('installed') for p in PACKAGES + (PLUGIN_PACKAGE,)))


def evaluate(cluster_nodes, facts, storages, ship=None):
    """{'state', 'in_use', 'items', 'unknown', 'datastores', 'plugin_storages', 'orphans'} of a
    cluster.

    cluster_nodes {node: online}, facts {node: node_facts()} (a node left out is unknown),
    storages every PVE storage entry the cluster API lists, None when the list could not be
    read, ship what shipped() says of the bundle of this PegaProx. A datastore is a directory
    storage that the conf of a node names with its id and path. A storage of type cetrafs
    (the upstream plugin) is reported, from the API and from the storage.cfg of the nodes,
    which names it where PVE skips a type it has no plugin for. What could not be read goes
    into unknown and never counts as fine: state is 'ok' only when everything was read, and
    a node nobody read says nothing worse than unknown."""
    unknown, items = [], []

    def unk(node, what, why):
        e = {'node': node, 'what': what, 'why': why}
        if e not in unknown:
            unknown.append(e)

    nodes = sorted(cluster_nodes or {})
    readable = {}
    for n in nodes:
        f = facts.get(n)
        if not f or not f.get('readable'):
            unk(n, 'node', (f or {}).get('error') or 'no answer')
        else:
            readable[n] = f
    if storages is None:
        unk(None, 'storages', 'Proxmox VE did not list the storages')
    named = {}
    for n, f in readable.items():
        if f.get('confs') is None:
            unk(n, 'confs', 'the cetrafs datastore confs could not be read')
            continue
        for sid, c in f['confs'].items():
            named.setdefault(sid, []).append((n, c))
    datastores, plugin = [], {}
    for e in storages or ():
        d = datastore_entry(e, named)
        if d:
            datastores.append(d)
        p = plugin_entry(e)
        if p:
            plugin[p['storage']] = p
    for n, f in readable.items():
        if f.get('storage_cfg') is None:
            unk(n, 'storage.cfg', 'the cetrafs sections of storage.cfg could not be read')
        for sid in f.get('storage_cfg') or ():
            if sid not in plugin:
                plugin[sid] = {'storage': sid, 'path': f'/mnt/pve/{sid}', 'nodes': None, 'disabled': False,
                               'source': 'storage.cfg'}
    datastores.sort(key=lambda d: d['storage'])
    plugin_storages = sorted(plugin.values(), key=lambda s: s['storage'])
    ours = {d['storage'] for d in datastores}
    orphans = [] if storages is None else [
        {'storage': sid, 'nodes': sorted({n for n, _c in got})} for sid, got in sorted(named.items())
        if sid not in ours]
    in_use = bool(datastores or plugin_storages or orphans) or any(_in_use(f) for f in readable.values())
    if in_use:
        items.append(item('cetrafs_experimental', text=PUBLIC_TEXT['cetrafs_experimental']))
    for p in plugin_storages:
        items.append(item('cetrafs_plugin_storage', storage=p['storage'],
                          text=f"{p['storage']} is a storage of the upstream cetrafs plugin type. PegaProx does not "
                               f"manage it, and Veeam and Commvault do not back up VMs on custom storage types; a "
                               f"cetrafs datastore of PegaProx is a directory storage instead.",
                          source=p['source']))
    if datastores and ship is None:
        unk(None, 'bundle', 'the cetrafs node bundle of this PegaProx could not be read')

    by_node = {}
    for d in datastores:
        if d['disabled']:
            continue
        for n in (d['nodes'] or nodes):
            if n in cluster_nodes:
                by_node.setdefault(n, []).append(d)
    paths = {_norm(s['path']): s['storage'] for s in plugin_storages}
    paths.update({d['path']: d['storage'] for d in datastores})
    for n in nodes:
        f = readable.get(n)
        if f is None:
            continue
        ds = by_node.get(n) or []
        if ds:
            sids = [d['storage'] for d in ds]
            _node_items(n, f, sids, items, unk)
            _bundle_items(n, f, sids, ship, items, unk)
            for d in ds:
                _datastore_items(n, f, d, items, unk)
        _mount_items(n, f, paths, items, unk)
    for d in datastores:
        if not d['disabled']:
            _version_items(d, [n for n in (d['nodes'] or nodes) if n in readable], readable, items)

    worst = max((_RANK[i['severity']] for i in items), default=0)
    if worst == 3:
        state = 'critical'
    elif worst == 2:
        state = 'warning'
    elif unknown:
        state = 'unknown'
    else:
        state = 'ok' if in_use else 'unused'
    return {'state': state, 'in_use': in_use, 'items': items, 'unknown': unknown, 'datastores': datastores,
            'plugin_storages': plugin_storages, 'orphans': orphans}


def _node_items(n, f, sids, items, unk):
    kern, names = f.get('kernel'), ', '.join(sids)
    if f.get('kernel_supported') is False:
        items.append(item('cetrafs_kernel_unsupported', node=n,
                          text=f'{n} runs kernel {kern}: cetrafs is built for 7.0 to 7.3 only, so the node cannot '
                               f'mount {names}.', kernel=kern, storages=sids))
    elif f.get('kernel_supported') is None:
        unk(n, 'kernel', 'the running kernel could not be read')
    ready = module_ready(f)
    if ready is False:
        items.append(item('cetrafs_module_missing', node=n,
                          text=f'{n} has no cetrafs module for its running kernel {kern}: it cannot mount {names}.',
                          kernel=kern, storages=sids))
    elif ready is None:
        unk(n, 'module', 'whether a cetrafs module exists for the running kernel could not be read')
    nxt = f.get('next_kernel')
    if not nxt:
        # the boot entry could not be read: whether the next boot keeps cetrafs is not known
        unk(n, 'next_kernel', 'the kernel the node boots next could not be read')
    elif nxt != kern and f.get('next_kernel_supported') is not False and (f.get('dkms') or {}).get('next') is None:
        unk(n, 'next_kernel', f'whether DKMS built cetrafs for the next kernel {nxt} could not be read')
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
                                   f'running kernel pinned, install proxmox-headers-{nxt} and run dkms autoinstall -k '
                                   f'{nxt} (on Proxmox VE, headers installed after their kernel build nothing by '
                                   f'themselves).',
                              kernel=nxt, reason='not_built', storages=sids))


def _bundle_items(n, f, sids, ship, items, unk):
    b = f.get('bundle')
    if b is None:
        unk(n, 'bundle', 'the cetrafs node scripts of the node could not be read')
        return
    if ship is None:
        return
    names = ', '.join(sids)
    if not b['present']:
        items.append(item('cetrafs_scripts_outdated', node=n,
                          text=f'{n} has no cetrafs node scripts of PegaProx (or not all of them): its unit cannot '
                               f'mount {names} at the next boot. Update the node scripts.',
                          reason='missing', have=None, want=ship['version'], storages=sids))
    elif b['version'] != ship['version']:
        items.append(item('cetrafs_scripts_outdated', node=n,
                          text=f"{n} has the cetrafs node scripts of bundle {b['version']}, this PegaProx ships "
                               f"{ship['version']}. Update the node scripts.",
                          reason='version', have=b['version'], want=ship['version'], storages=sids))
    elif b['sha256'] != ship['sha256']:
        items.append(item('cetrafs_scripts_outdated', node=n,
                          text=f"{n} has cetrafs node scripts of bundle {b['version']} that differ from the ones "
                               f"this PegaProx ships. Update the node scripts.",
                          reason='changed', have=b['version'], want=ship['version'], storages=sids))


def _datastore_items(n, f, d, items, unk):
    """Whether the node has mounted the datastore, or is still at it."""
    sid, confs = d['storage'], f.get('confs')
    if confs is None:
        return
    c = confs.get(sid)
    if not c or c.get('storage') != sid or c.get('mountpoint') != d['path']:
        items.append(item('cetrafs_mount_missing', storage=sid, node=n,
                          text=f'{n} is a node of {sid} in Proxmox VE but has no cetrafs conf for it: PegaProx did not '
                               f'set the datastore up there. Remove the datastore and add it again with this node.',
                          reason='no_conf', unit=None))
        return
    mounts = f.get('mounts')
    if mounts is None:
        return
    if any(_norm(m.get('target')) == d['path'] for m in mounts):
        return
    units = f.get('units')
    u = units.get(sid) if units is not None else None
    if u is None or u.get('active') is None:
        unk(n, 'unit', f'the state of the unit of {sid} could not be read')
        return
    if u['active'] == 'activating':
        reg = f.get('watching') is True
        items.append(item('cetrafs_mount_waiting', storage=sid, node=n,
                          text=(f'{n} is still mounting {sid}: this node left the volume uncleanly, and the module '
                                f'watches its row for 2 minutes before it mounts; guests on {sid} start after that.'
                                if reg else
                                f'{n} is still mounting {sid}: its unit waits for the device; it mounts within '
                                f'about 2 minutes or fails.'),
                          reason='registration' if reg else 'starting', unit='activating'))
        return
    failed = u['active'] == 'failed'
    off = f" and {u['enabled']}" if u.get('enabled') and u['enabled'] != 'enabled' else ''
    items.append(item('cetrafs_mount_missing', storage=sid, node=n,
                      text=(f'{sid} is not mounted on {n}: its unit failed (journalctl -u pegaprox-cetrafs@{sid} '
                            f'says why); guests there cannot use the datastore.' if failed else
                            f"{sid} is not mounted on {n} and its unit is {u['active']}{off}: guests there cannot "
                            f"use the datastore."),
                      reason='unit_failed' if failed else 'not_mounted', unit=u['active']))


def _version_items(d, dnodes, readable, items):
    vers = {}
    for n in dnodes:
        v = running_version(readable[n])
        if v:
            vers[n] = v
    if len(set(vers.values())) > 1:
        listed = ', '.join(f'{n} {v}' for n, v in sorted(vers.items()))
        items.append(item('cetrafs_version_mixed', storage=d['storage'],
                          text=f"The nodes of {d['storage']} run different cetrafs module versions ({listed}). Bring "
                               f"them to one version; a node installed by hand without the apt source gets no "
                               f"updates.",
                          versions=dict(sorted(vers.items())), nodes=sorted(vers)))


def _mount_items(n, f, paths, items, unk):
    mounts = f.get('mounts')
    if mounts is None:
        unk(n, 'mounts', 'the cetrafs mounts could not be read')
        return
    for m in mounts:
        sid = paths.get(_norm(m.get('target')))
        dev = m.get('device')
        if m.get('hung'):
            # its info waits for the device: the guests on it stand still, and past the lease of the
            # node the mount stops itself (105 s with the defaults)
            items.append(item('cetrafs_mount_hung', node=n, storage=sid,
                              text=f"The cetrafs mount of {dev} on {n} ({m.get('target')}) did not answer within "
                                   f"{INFO_WAIT} s: the I/O on the device may hang, for example while a path to the "
                                   f"LUN is down and queues, and its guests then stand still. If that lasts past the "
                                   f"lease of the node (105 s with the defaults), the mount stops itself.",
                              device=dev, target=m.get('target')))
        elif m.get('fenced') is None:
            unk(n, 'mount', f"the state of the cetrafs mount on {m.get('target')} could not be read")
        elif m['fenced']:
            reason = m.get('stopped') if m.get('stopped') in STOP_REASONS else 'unknown'
            items.append(item('cetrafs_mount_stopped', node=n, storage=sid,
                              text=f"The cetrafs mount of {dev} on {n} ({m.get('target')}) has stopped ({reason}): "
                                   f"every I/O on it fails until it is mounted again.",
                              device=dev, target=m.get('target'), reason=reason))
        p = m.get('paths')
        # a map the kernel read gives with no path at all fails its I/O the same way
        if isinstance(p, dict):
            if p['active'] == 0:
                items.append(item('cetrafs_paths_down', node=n, storage=sid,
                                  text=f"No path of the multipath device {dev} under the cetrafs mount on {n} "
                                       f"({m.get('target')}) works: its I/O waits while the map queues and then "
                                       f"fails, while cetrafs still calls the mount fine. If that lasts past the "
                                       f"lease of the node (105 s with the defaults), the mount stops itself.",
                                  device=dev, target=m.get('target'), active=0, total=p['total']))
            elif p['active'] < p['total']:
                items.append(item('cetrafs_paths_degraded', node=n, storage=sid,
                                  text=f"{p['active']} of {p['total']} paths of the multipath device {dev} under the "
                                       f"cetrafs mount on {n} ({m.get('target')}) work: one failure more and its "
                                       f"I/O waits or fails.",
                                  device=dev, target=m.get('target'), active=p['active'], total=p['total']))
        if m.get('corruptions') is None and m.get('fenced') is not None and not m.get('hung'):
            # an info without its counter is not one with none
            unk(n, 'mount', f"the corruption counter of the cetrafs mount on {m.get('target')} could not be read")
        if (m.get('corruptions') or 0) > 0:
            items.append(item('cetrafs_corruptions', node=n, storage=sid,
                              text=f"cetrafs counted {m['corruptions']} corruption(s) on {dev} on {n}: see the kernel "
                                   f"log of the node and check the volume with fsck.cetra.",
                              device=dev, target=m.get('target'), count=m['corruptions']))


# ---------------------------------------------------------------------------
# what a caller without cluster.admin sees
# ---------------------------------------------------------------------------

_PUBLIC_ARGS = ('reason', 'count', 'storages', 'unit', 'nodes', 'source', 'active', 'total')


def public_view(answer):
    """The status without kernels, versions, devices, paths or errors: codes, nodes,
    storages and fixed texts, as the OCFS2 status gives such a caller. The mounts are a count
    here, so the nodes their modules see come per storage (cluster: {storage: rows or None}),
    for the mounts of a datastore or a plugin storage only."""
    nodes = {}
    ship = answer.get('bundle')
    # MK Dec 2026 - which storage a mount is, by its path, without naming the path
    paths = {_norm(s.get('path')): s['storage'] for s in answer.get('plugin_storages') or () if s.get('path')}
    paths.update({_norm(d.get('path')): d['storage'] for d in answer.get('datastores') or () if d.get('path')})
    # a volume another cluster mounts as well names its nodes too, under labels that may be the
    # names of nodes here. A row goes out when its label is a node of the storage; where a node read
    # its own row ("this"), only that slot is it, and a label said twice that no node read as its
    # own is nobody's here. Left: a node of another cluster under the name of one of the storage's
    # nodes that is not in the file at all (the full answer has them all)
    here = set(answer.get('nodes') or ())
    of = {s['storage']: set(s.get('nodes') or here) & here
          for s in list(answer.get('plugin_storages') or ()) + list(answer.get('datastores') or ())}
    mine = {}
    for n, f in (answer.get('nodes') or {}).items():
        for m in (f.get('mounts') or ()) if f.get('readable') else ():
            sid = paths.get(_norm(m.get('target')))
            for r in m.get('cluster') or ():
                if sid and r.get('this') is True and r.get('label') == n:
                    mine.setdefault(sid, {})[n] = r.get('id')

    def rows_of(sid, rows):
        if rows is None:
            return None
        said = collections.Counter(r.get('label') for r in rows)
        own = mine.get(sid, {})
        return [r for r in rows if r.get('label') in of.get(sid, ())
                and (own[r['label']] == r.get('id') if r['label'] in own else said[r['label']] == 1)]
    for n, f in (answer.get('nodes') or {}).items():
        if not f.get('readable'):
            nodes[n] = {'readable': False}
            continue
        pk = f.get('packages') or {}
        mounts = f.get('mounts')
        nodes[n] = {
            'readable': True,
            'packages': {p: (pk.get(p) or {}).get('installed') for p in READ_PACKAGES},
            'default_headers': f.get('default_headers'),
            'read_at': f.get('read_at'),
            'plugin': f.get('plugin'),
            'module_loaded': (f.get('module') or {}).get('loaded'),
            'module_ready': module_ready(f),
            'kernel_supported': f.get('kernel_supported'),
            'bundle_current': bundle_current(f, ship),
            'datastores': None if f.get('confs') is None else sorted(f['confs']),
            'mounts': None if mounts is None else len(mounts),
            'cluster': None if mounts is None else {
                sid: rows_of(sid, m.get('cluster')) for m in mounts
                for sid in [paths.get(_norm(m.get('target')))] if sid},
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
        'datastores': [{'storage': d['storage'], 'nodes': d.get('nodes'), 'disabled': d.get('disabled'),
                        'snapshot_mode': d.get('snapshot_mode'), 'preallocation': d.get('preallocation')}
                       for d in answer.get('datastores') or ()],
        'plugin_storages': [{'storage': s['storage'], 'nodes': s.get('nodes'), 'disabled': s.get('disabled'),
                             'source': s.get('source')} for s in answer.get('plugin_storages') or ()],
        'orphans': [{'storage': o['storage'], 'nodes': o.get('nodes')} for o in answer.get('orphans') or ()],
        'bundle': None if not ship else {'version': ship.get('version')},
        'nodes': nodes,
        'details': False,
    }


# ---------------------------------------------------------------------------
# one datastore on one node
# ---------------------------------------------------------------------------

# stdin: "<action> <storeid>", then for check the device, for up the conf text. Every answer
# ends in one PP_OK or PP_ERR line; check says what it found in key=value lines before it,
# a failed start the last lines of the unit's journal ("log: "), a busy stop who holds the
# mount ("holder: ")
NODE_SCRIPT = r"""set -uo pipefail
export LC_ALL=C
umask 022
# a test puts the node under another root and its own commands first; nothing on a node sets these
ROOT=${PEGAPROX_CETRAFS_ROOT:-}
PATH=${PEGAPROX_CETRAFS_PATH:-/usr/sbin:/usr/bin:/sbin:/bin}
export PATH
STOREID_RX='^[a-z][a-z0-9_.-]{0,62}[a-z0-9]$'
DEVICE_RX='^/dev/(disk/by-id/(wwn-|scsi-|dm-uuid-mpath-|dm-name-)[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}|mapper/[A-Za-z0-9][A-Za-z0-9_.:-]{0,127})$'
UUID_RX='^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$'
_err() { echo "PP_ERR $1"; exit "${2:-3}"; }
_p() { local v=${2//[![:print:]]/?}; printf '%s=%s\n' "$1" "${v:0:300}"; }
IFS=' ' read -r ACTION ID REST || _err no-request
[ -z "${REST:-}" ] || _err no-request
if ! [[ ${ID:-} =~ $STOREID_RX ]] || [ "$ID" = bundle ]; then _err bad-id; fi
UNIT="pegaprox-cetrafs@$ID.service"
MP=/mnt/pve/$ID
DIR=$ROOT__CONF_DIR__
CONF=$DIR/$ID.conf
MOUNT=$ROOT__MOUNT_SCRIPT__

is_block() { [ "$(stat -L -c %F -- "$1" 2>/dev/null)" = 'block special file' ]; }
fstype_at() { findmnt -rn -o FSTYPE --mountpoint "$MP" 2>/dev/null | head -n 1; }
journal() {
  timeout 10 journalctl -b -u "$UNIT" -n 12 -o cat --no-pager 2>/dev/null | cut -c1-300 \
    | tr -cd '[:print:]\n' | sed 's/^/log: /'
}
holders() {
  timeout -k 2 15 fuser -vm "$MP" 2>&1 | head -n 20 | cut -c1-200 | tr -cd '[:print:]\n' | sed 's/^/holder: /'
}
mounted() { [ "$(fstype_at)" = cetrafs ]; }
props() { timeout 10 udevadm info --query=property --name="$1" 2>/dev/null; }
# the volume at the mount point is the one of the conf (its UUID): 0 it is, 1 another one is
# mounted there, 2 not told (no UUID to compare)
ours() {
  local want src u
  want=$(sed -n 's/^UUID=//p' "$CONF" 2>/dev/null | head -n 1)
  src=$(findmnt -rn -o SOURCE --mountpoint "$MP" 2>/dev/null | head -n 1)
  [ -n "$want" ] && [ -n "$src" ] || return 2
  u=$(props "$src" | sed -n 's/^ID_FS_UUID=//p' | head -n 1)
  [ -n "$u" ] || return 2
  [ "${u,,}" = "${want,,}" ] && return 0
  return 1
}

do_check() {
  local dev d pr fs uu l
  IFS= read -r dev || dev=
  if ! [[ $dev =~ $DEVICE_RX ]] || [[ $dev == *..* ]] || [ "$dev" = /dev/mapper/control ]; then _err device-path; fi
  d=
  if [ -e "$ROOT$dev" ]; then d=$(readlink -f -- "$ROOT$dev"); fi
  if [ -n "$d" ] && is_block "$d"; then
    _p device yes
    _p kname "${d##*/}"
    pr=$(props "${d#"$ROOT"}")
    if ! printf '%s\n' "$pr" | grep -q '^ID_FS_TYPE='; then
      # udev names a cetrafs volume once cetrafs-tools is there; a device it saw before gets one more look
      timeout 15 udevadm trigger --action=change -- "${d#"$ROOT"}" >/dev/null 2>&1 || true
      timeout 25 udevadm settle -t 20 >/dev/null 2>&1 || true
      pr=$(props "${d#"$ROOT"}")
    fi
    fs=$(printf '%s\n' "$pr" | sed -n 's/^ID_FS_TYPE=//p' | head -n 1)
    uu=$(printf '%s\n' "$pr" | sed -n 's/^ID_FS_UUID=//p' | head -n 1)
    _p fstype "${fs:--}"
    _p uuid "${uu:--}"
    if [[ $uu =~ $UUID_RX ]] && [ -e "$ROOT/dev/disk/by-uuid/$uu" ]; then
      l=$(readlink -f -- "$ROOT/dev/disk/by-uuid/$uu")
      if [ "$l" = "$d" ]; then _p link same; else _p link other; fi
    else
      _p link none
    fi
    # mounted anywhere on this node: a source of the mount table that ends at the same device
    # node (a multipath map is listed by its /dev/mapper name)
    l=
    while read -r src tgt; do
      case $src in /dev/*) ;; *) continue ;; esac
      if [ "$(readlink -f -- "$ROOT$src" 2>/dev/null)" = "$d" ]; then l=$tgt; break; fi
    done < <(timeout 10 findmnt -rn -o SOURCE,TARGET 2>/dev/null)
    _p used_at "${l:--}"
  else
    _p device no
  fi
  l=$(fstype_at); _p mp "${l:--}"
  if [ -e "$CONF" ]; then _p conf yes; else _p conf no; fi
  l=$(timeout 10 systemctl is-active "$UNIT" 2>/dev/null); _p unit "${l:--}"
  echo 'PP_OK check'
}

do_up() {
  local text line k v seen=' ' tmp
  text=$(head -c 4096)
  while IFS= read -r line; do
    case $line in ''|'#'*) continue ;; esac
    k=${line%%=*}; v=${line#*=}
    case $seen in *" $k "*) _err conf-invalid ;; esac
    seen="$seen$k "
    case $k in
      FORMAT) [ "$v" = 1 ] || _err conf-invalid ;;
      STORAGE) [ "$v" = "$ID" ] || _err conf-invalid ;;
      DEVICE) if ! [[ $v =~ $DEVICE_RX ]] || [[ $v == *..* ]] || [ "$v" = /dev/mapper/control ]; then _err conf-invalid; fi ;;
      UUID) [[ $v =~ $UUID_RX ]] || _err conf-invalid ;;
      MOUNTPOINT) [ "$v" = "$MP" ] || _err conf-invalid ;;
      *) _err conf-invalid ;;
    esac
  done <<< "$text"
  [ "$seen" = ' FORMAT STORAGE DEVICE UUID MOUNTPOINT ' ] || _err conf-invalid
  [ -x "$MOUNT" ] || _err bundle-missing
  if [ -L "$DIR" ] || [ -L "$CONF" ]; then _err conf-dir; fi
  install -d -m 0755 "$DIR" || _err conf-dir 5
  tmp=$(mktemp "$DIR/.$ID.XXXXXXXX") || _err write-failed 5
  if ! printf '%s\n' "$text" > "$tmp" || ! chmod 0644 "$tmp" || ! mv -f "$tmp" "$CONF"; then
    rm -f "$tmp"; _err write-failed 5
  fi
  systemctl enable "$UNIT" >/dev/null 2>&1 || { journal; _err enable-failed 5; }
  do_start
}

do_start() {
  local rc=0 o=0
  [ -f "$CONF" ] || _err conf-missing
  timeout 330 systemctl start "$UNIT" >/dev/null 2>&1 || rc=$?
  # a start that failed counts only when the volume of the conf is what is mounted there: the
  # mount helper refuses another volume, and that refusal must not read as done. One that did
  # nothing because the unit ran already counts unless another volume than the conf's is
  # mounted there (a unit of an earlier conf of this id)
  if mounted; then
    ours || o=$?
    if [ "$o" = 0 ] || { [ "$rc" = 0 ] && [ "$o" = 2 ]; }; then echo "PP_OK mounted"; return 0; fi
    [ "$o" = 1 ] && echo "log: another cetrafs volume than the one of the conf is mounted at $MP"
  fi
  journal
  _err "start-failed $rc" 5
}

do_stop() {
  local was
  was=$(timeout 10 systemctl is-active "$UNIT" 2>/dev/null)
  timeout 150 systemctl stop "$UNIT" >/dev/null 2>&1 || true
  # a stop the mount refused leaves the unit failed, and systemd runs no ExecStop for a failed
  # unit again: once nothing holds the mount any more, the same unmount runs from here, still
  # without -l or -f. Only for a unit that was not active: an active one had its ExecStop just
  # now, and with the mount still busy a second unmount waits its 90 s again, past the deadline
  # of the step (on a real node the stop took 180 s and the remove never learned who held it).
  # Not for one that was activating or deactivating either: systemctl stop ran or finished its
  # ExecStop just now as well
  if mounted && { [ "$was" = failed ] || [ "$was" = inactive ]; }; then
    timeout 150 "$MOUNT" stop "$ID" >/dev/null 2>&1 || true
    timeout 30 systemctl reset-failed "$UNIT" >/dev/null 2>&1 || true
  fi
  if mounted; then holders; _err still-mounted 5; fi
  echo 'PP_OK stopped'
}

do_drop() {
  if mounted; then holders; _err mounted 5; fi
  timeout 30 systemctl disable "$UNIT" >/dev/null 2>&1 || true
  timeout 30 systemctl reset-failed "$UNIT" >/dev/null 2>&1 || true
  if [ "$(timeout 10 systemctl is-enabled "$UNIT" 2>/dev/null)" = enabled ]; then _err disable-failed 5; fi
  rm -f -- "$CONF" || _err write-failed 5
  echo 'PP_OK dropped'
}

case ${ACTION:-} in
  check) do_check ;;
  up) do_up ;;
  start) do_start ;;
  stop) do_stop ;;
  drop) do_drop ;;
  *) _err no-request ;;
esac
""".replace('__CONF_DIR__', CONF_DIR).replace('__MOUNT_SCRIPT__', MOUNT_SCRIPT)

NODE_ACTIONS = ('check', 'up', 'start', 'stop', 'drop')
_NODE_ERRORS = {
    'no-request': 'the node got no request it knows',
    'bad-id': 'the node refused the datastore id',
    'device-path': 'the node refused the device path',
    'conf-invalid': 'the node refused the datastore conf',
    'bundle-missing': 'the node has no cetrafs node scripts of PegaProx: update the node scripts first',
    'conf-dir': '/etc/pegaprox/cetrafs is a symbolic link or cannot be made',
    'write-failed': 'the datastore conf could not be written',
    'enable-failed': 'the unit of the datastore could not be enabled',
    'conf-missing': 'the node has no conf for the datastore',
    'start-failed': 'the unit of the datastore did not mount it',
    'still-mounted': 'the datastore stays mounted: something on the node still uses it',
    'mounted': 'the datastore is still mounted on the node',
    'disable-failed': 'the unit of the datastore could not be disabled',
}
_CHECK_KEYS = ('device', 'kname', 'fstype', 'uuid', 'link', 'used_at', 'mp', 'conf', 'unit')


def node_request(action, sid, payload=''):
    """The stdin of NODE_SCRIPT for one action on one datastore."""
    if action not in NODE_ACTIONS:
        raise ValueError(f'{action} is no action of the node script')
    first = f'{action} {check_storeid(sid)}\n'
    if action == 'check':
        return first + check_device(payload) + '\n'
    if action == 'up':
        return first + payload
    return first


def node_result(rc, out):
    """{'ok', 'result', 'error_code', 'error', 'facts', 'log', 'holders'} of a NODE_SCRIPT answer:
    the last PP_ line counts, the key=value lines of a check are its facts."""
    raw = [ln.rstrip('\r') for ln in str(out or '').splitlines()]
    res = {'ok': False, 'result': None, 'error_code': None, 'error': None, 'facts': {},
           'log': [ln[5:].strip()[:300] for ln in raw if ln.startswith('log: ')][-12:],
           'holders': [ln[8:].strip()[:200] for ln in raw if ln.startswith('holder: ')][:20]}
    for ln in raw:
        k, sep, v = ln.partition('=')
        if sep and k in _CHECK_KEYS and k not in res['facts']:
            res['facts'][k] = v
    pp = [ln.split() for ln in raw if ln.startswith(('PP_OK ', 'PP_ERR '))]
    last = pp[-1] if pp else []
    if rc == 0 and len(last) == 2 and last[0] == 'PP_OK' and last[1] in ('check', 'mounted', 'stopped', 'dropped'):
        res.update(ok=True, result=last[1])
        return res
    if len(last) >= 2 and last[0] == 'PP_ERR' and last[1] in _NODE_ERRORS:
        res.update(error_code=last[1], error=_NODE_ERRORS[last[1]])
        return res
    res.update(error_code='unexpected', error='the node did not answer in time' if rc in (124, 255)
               else f'the node script ended with exit code {rc} and no result')
    return res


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


# ---------------------------------------------------------------------------
# the LUNs of a guided add
# ---------------------------------------------------------------------------

# MK Dec 2026 - an admin picks a LUN from what the nodes see, never types a device: the read
# lists the multipath maps and the SCSI disks of every node with what keeps each from taking a
# cetrafs volume, and PegaProx picks the stable path. It reads the way the OCFS2 LUN list does
# (the frame and bounded reader of its probe, its pvs reader and its parsers), but takes plain
# SCSI disks too: the lab LUN is seen over two iSCSI sessions without multipath

LUNS_HEADER = '~~pp-cetrafs-luns 1'
LUNS_SENTINEL = '~~end pp-cetrafs-luns'
LUNS_TIMEOUT = 120
# devices (maps and SCSI disks) and by-id links one read takes of a node; past them that node's
# list says it was cut, and a LUN it does not name is not known there
LUN_DEVS_MAX = 2048
LUN_LINKS_MAX = 16384
LUN_CONFS_MAX = CONFS_MAX
# the signatures of every device of a node share this budget; past it a device reads as late
LUN_SIG_BUDGET = 50
LUNS_MAX = 1024
GIB = 1024 ** 3
LUN_MIN_BYTES = 2 * GIB
# -M of mkfs.cetra: the nodes a volume is made for, one 1 GiB block group each at least
MKFS_NODES_MIN = 2
MKFS_NODES_MAX = 64
CETRAFS_ID = '/usr/lib/udev/cetrafs_id'
WWID_RE = re.compile(r'[0-9A-Za-z][0-9A-Za-z._:-]{1,127}')
LABEL_RE = re.compile(r'[A-Za-z0-9_.-]{1,32}')
_LINK_NAME = re.compile(r'(?:wwn-|scsi-|dm-uuid-mpath-)[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}')
_KNAME = re.compile(r'(?:sd[a-z]{1,4}|dm-[0-9]{1,6})')
_MAJMIN = re.compile(r'[0-9]{1,5}:[0-9]{1,8}')

_LUN_FUNCS = r'''# MK Dec 2026 - the devices a cetrafs LUN can be, from sysfs, the udev database and the by-id
# links: nothing in _cluns opens a device. Multipath maps with their paths, and every SCSI disk
# (a LUN seen over two iSCSI sessions without multipath is two of them)
_cudev() {
  local l k w
  [ -r "$ROOT/run/udev/data/b$2" ] || return 0
  while IFS= read -r l; do
    case $l in
      E:ID_SERIAL=*|E:ID_FS_TYPE=*|E:ID_FS_UUID=*|E:ID_FS_LABEL=*|E:ID_PART_TABLE_TYPE=*)
        k=${l#E:}; w=${k#*=}; k=${k%%=*}
        printf 'udev %s %s %s\n' "$1" "$k" "${w//[![:graph:]]/?}" ;;
    esac
  done < "$ROOT/run/udev/data/b$2"
}
_cluns() {
  local b n u dev sz nm st wid h s p r c t d f id dv uu k l mm x cnt=0
  while IFS= read -r l; do
    cnt=$((cnt + 1))
    if [ "$cnt" -gt __LINKS_MAX__ ]; then echo 'more links'; break; fi
    printf 'link %s\n' "${l//[![:print:]]/?}"
  done < <(find "$ROOT/dev/disk/by-id" -maxdepth 1 -type l \( -name 'wwn-*' -o -name 'scsi-*' -o -name 'dm-uuid-mpath-*' \) \
             ! -name '*-part[0-9]*' -printf '%f %l\n' 2>/dev/null)
  cnt=0
  for b in "$ROOT"/sys/block/dm-* "$ROOT"/sys/block/sd*; do
    [ -d "$b" ] || continue
    n=${b##*/}
    u=
    case $n in dm-*) _v "$b/dm/uuid"; u=$v; case $u in mpath-*) ;; *) continue ;; esac ;; esac
    cnt=$((cnt + 1))
    if [ "$cnt" -gt __DEVS_MAX__ ]; then echo 'more devices'; break; fi
    _v "$b/dev"; dev=$v; _v "$b/size"; sz=$v
    case $n in
      dm-*)
        _v "$b/dm/name"; nm=$v
        printf 'map %s %s %s %s %s\n' "$n" "${u#mpath-}" "$dev" "$sz" "$nm"
        for s in "$b"/slaves/*; do
          [ -e "$s" ] || continue
          s=${s##*/}; printf 'slave %s %s\n' "$n" "${s//[![:graph:]]/?}"
        done ;;
      *)
        _v "$b/device/state"; st=$v; _v "$b/device/wwid"; wid=$v
        printf 'disk %s %s %s %s %s\n' "$n" "$dev" "$sz" "$st" "$wid"
        _t "$b/device/vendor"; printf 'vendor %s %s\n' "$n" "$v"
        _t "$b/device/model"; printf 'model %s %s\n' "$n" "$v"
        for p in "$b/$n"[0-9]*; do
          [ -e "$p" ] || continue
          p=${p##*/}; printf 'part %s %s\n' "$n" "${p//[![:graph:]]/?}"
        done ;;
    esac
    _cudev "$n" "$dev"
    for h in "$b"/holders/*; do
      [ -e "$h" ] || continue
      h=${h##*/}; printf 'holder %s %s\n' "$n" "${h//[![:graph:]]/?}"
    done
  done
  # an OCFS2 heartbeat region of any cluster on a device, whatever its signature reads
  for r in "$ROOT"/sys/kernel/config/cluster/*/heartbeat/*/dev; do
    [ -f "$r" ] || continue
    _v "$r"; c=${r%/heartbeat/*}; c=${c##*/}
    printf 'region %s %s\n' "$v" "${c//[![:graph:]]/?}"
  done
  for s in "$ROOT"/sys/class/iscsi_session/session*; do
    [ -d "$s" ] || continue
    _v "$s/targetname"; t=$v
    for d in "$s"/device/target*/*/block/*; do
      [ -e "$d" ] || continue
      d=${d##*/}; printf 'target %s %s\n' "${d//[![:graph:]]/?}" "$t"
    done
  done
  while read -r _ _ mm _; do printf 'mnt %s\n' "${mm//[![:graph:]]/?}"; done < "$ROOT/proc/self/mountinfo"
  # a swap on a multipath map is listed by its /dev/mapper name: the device it leads to counts
  while read -r x _; do
    [ "$x" = Filename ] && continue
    printf 'swap %s\n' "${x//[![:graph:]]/?}"
    r=$(readlink -f -- "$ROOT$x" 2>/dev/null) && [ -n "$r" ] && printf 'swap %s\n' "${r//[![:graph:]]/?}"
  done < "$ROOT/proc/swaps"
  # the datastore confs of PegaProx here, with the device each one's path leads to
  cnt=0
  for f in "$ROOT"__CONF_DIR__/*.conf; do
    [ -f "$f" ] || continue
    id=${f##*/}; id=${id%.conf}
    [ "$id" != bundle ] || continue
    cnt=$((cnt + 1))
    if [ "$cnt" -gt __CONFS_MAX__ ]; then echo 'more confs'; break; fi
    dv=$(sed -n 's/^DEVICE=//p' "$f" 2>/dev/null | head -n 1)
    uu=$(sed -n 's/^UUID=//p' "$f" 2>/dev/null | head -n 1)
    k=-
    case $dv in /dev/*) if t=$(readlink -f -- "$ROOT$dv" 2>/dev/null); then k=${t##*/}; fi ;; esac
    printf 'conf %s %s %s %s\n' "${id//[![:graph:]]/?}" "${dv//[![:graph:]]/?}" "${uu//[![:graph:]]/?}" "${k//[![:graph:]]/?}"
  done
  echo 'done'
}
# the signatures of every map and every SCSI disk that is no path of a map, each read bounded
# (a device whose I/O waits leaves its reader behind and reads as hanging)
_csigs() {
  local b n h u cnt=0 stop=$((SECONDS + __SIG_BUDGET__)) id=$ROOT__CETRAFS_ID__
  if [ -x "$id" ]; then echo 'tool yes'; else echo 'tool no'; fi
  for b in "$ROOT"/sys/block/dm-* "$ROOT"/sys/block/sd*; do
    [ -d "$b" ] || continue
    n=${b##*/}
    case $n in
      dm-[0-9]*) _v "$b/dm/uuid"; case $v in mpath-*) ;; *) continue ;; esac ;;
      sd[a-z]*)
        u=
        for h in "$b"/holders/dm-*; do
          [ -e "$h" ] || continue
          _v "$ROOT/sys/block/${h##*/}/dm/uuid"
          case $v in mpath-*) u=1 ;; esac
        done
        [ -z "$u" ] || continue
        _v "$b/device/state"
        if [ "$v" != running ]; then printf 'down %s\n' "$n"; continue; fi ;;
      *) continue ;;
    esac
    cnt=$((cnt + 1))
    if [ "$cnt" -gt __DEVS_MAX__ ] || [ "$SECONDS" -ge "$stop" ]; then printf 'late %s\n' "$n"; continue; fi
    printf 'dev %s\n' "$n"
    _bnd wipefs 6 wipefs -n -- "$ROOT/dev/$n"
    _bnd blkid 6 blkid -p -o export -- "$ROOT/dev/$n"
    if [ -x "$id" ]; then _bnd cid 6 "$id" "$ROOT/dev/$n"; fi
  done
  echo 'done'
}
'''

# (name, seconds, byte cap, function), run as the OCFS2 probe runs its sections
_LUN_SECTIONS = (
    ('luns', 40, 2 * 1024 * 1024, '_cluns'),
    # MK Dec 2026 - a device started at the end of the budget still gets its three reads of 6 s each:
    # a section ended by its timeout leaves the signatures of every LUN of the node unread
    ('sigs', LUN_SIG_BUDGET + 3 * 6 + 4, 2 * 1024 * 1024, '_csigs'),
    ('pvs', 40, 256 * 1024, '_pvs'),
)
LUNS_OUT_MAX = sum(s[2] for s in _LUN_SECTIONS) + 128 * 1024


def _luns_script():
    funcs = _LUN_FUNCS
    for key, val in (('LINKS_MAX', LUN_LINKS_MAX), ('DEVS_MAX', LUN_DEVS_MAX), ('CONFS_MAX', LUN_CONFS_MAX),
                     ('SIG_BUDGET', LUN_SIG_BUDGET), ('CONF_DIR', CONF_DIR), ('CETRAFS_ID', CETRAFS_ID)):
        funcs = funcs.replace(f'__{key}__', str(val))
    # _pvs and _pv_list of the OCFS2 LUN list come with its other readers; only they run here
    body = ocfs2_probe._script(_LUN_SECTIONS, funcs + ocfs2_probe._FULL_FUNCS, LUNS_HEADER, LUNS_SENTINEL,
                               LUNS_TIMEOUT)
    return ('# a test puts the node under another root and its own commands first; nothing on a node sets these\n'
            'ROOT=${PEGAPROX_CETRAFS_ROOT:-}\nPATH=${PEGAPROX_CETRAFS_PATH:-/usr/sbin:/usr/bin:/sbin:/bin}\n'
            'export ROOT PATH\n' + body)


LUNS_SCRIPT = _luns_script()


def _lun_lines(lines):
    """What _cluns printed, read strictly; a line of another shape raises (the node reads as not
    readable then), but a by-id link of an odd name is left out."""
    Odd = ocfs2_probe._Odd
    f = {'links': [], 'maps': {}, 'disks': {}, 'udev': {}, 'regions': {}, 'targets': {}, 'mounted': set(),
         'swaps': set(), 'confs': [], 'cut': False}
    done = False
    for line in lines:
        if done:
            raise Odd('after the end')
        parts = line.split(' ')
        kind = parts[0]
        if kind == 'link':
            if len(parts) == 3 and _LINK_NAME.fullmatch(parts[1]):
                target = parts[2].rsplit('/', 1)[-1]
                if _KNAME.fullmatch(target):
                    f['links'].append((parts[1], target))
        elif kind == 'map' and len(parts) == 6:
            dm, wwid = parts[1], parts[2]
            if not re.fullmatch(r'dm-[0-9]{1,6}', dm) or dm in f['maps']:
                raise Odd('map')
            f['maps'][dm] = {'wwid': wwid if WWID_RE.fullmatch(wwid) else None,
                             'dev': parts[3] if _MAJMIN.fullmatch(parts[3]) else None,
                             'size': int(parts[4]) * 512 if re.fullmatch(r'[0-9]{1,18}', parts[4]) else None,
                             'name': parts[5] if re.fullmatch(r'[A-Za-z0-9_.:@+-]{1,128}', parts[5]) else None,
                             'slaves': [], 'holders': []}
        elif kind == 'slave' and len(parts) == 3 and parts[1] in f['maps']:
            if _KNAME.fullmatch(parts[2]):
                f['maps'][parts[1]]['slaves'].append(parts[2])
        elif kind == 'disk' and len(parts) == 6:
            sd = parts[1]
            if not re.fullmatch(r'sd[a-z]{1,4}', sd) or sd in f['disks']:
                raise Odd('disk')
            f['disks'][sd] = {'dev': parts[2] if _MAJMIN.fullmatch(parts[2]) else None,
                              'size': int(parts[3]) * 512 if re.fullmatch(r'[0-9]{1,18}', parts[3]) else None,
                              'state': None if parts[4] == '-' else parts[4][:32], 'vpd': parts[5][:160],
                              'vendor': '', 'model': '', 'parts': [], 'holders': []}
        elif kind in ('vendor', 'model') and len(parts) >= 2 and parts[1] in f['disks']:
            val = ' '.join(parts[2:]).strip()
            f['disks'][parts[1]][kind] = '' if val == '-' else val[:64]
        elif kind == 'part' and len(parts) == 3 and parts[1] in f['disks']:
            f['disks'][parts[1]]['parts'].append(parts[2][:32])
        elif kind == 'holder' and len(parts) == 3:
            dev = f['maps'].get(parts[1]) or f['disks'].get(parts[1])
            if dev is None:
                raise Odd('holder')
            dev['holders'].append(parts[2][:32])
        elif kind == 'udev' and len(parts) == 4:
            f['udev'].setdefault(parts[1], {})[parts[2]] = parts[3][:256]
        elif kind == 'region' and len(parts) == 3:
            f['regions'].setdefault(parts[1], []).append(parts[2][:64])
        elif kind == 'target' and len(parts) == 3:
            f['targets'].setdefault(parts[1], set()).add(parts[2][:256])
        elif kind == 'mnt' and len(parts) == 2:
            f['mounted'].add(parts[1])
        elif kind == 'swap' and len(parts) == 2:
            f['swaps'].add(parts[1].rsplit('/', 1)[-1])
        elif kind == 'conf' and len(parts) == 5:
            f['confs'].append({'storage': parts[1] if STOREID_RE.fullmatch(parts[1]) else None,
                               'device': parts[2], 'uuid': parts[3] if UUID_RE.fullmatch(parts[3]) else None,
                               'kname': parts[4] if _KNAME.fullmatch(parts[4]) else None})
        elif kind == 'more' and len(parts) == 2:
            f['cut'] = True
        elif line == 'done':
            done = True
        else:
            raise Odd(kind[:20])
    if not done:
        raise Odd('the list did not end')
    return f


def _kv(lines):
    """{KEY: value} of KEY=value lines; anything else is left out (cetrafs_id prints what udev
    imports)."""
    out = {}
    for ln in lines:
        k, sep, v = ln.partition('=')
        if sep and re.fullmatch(r'[A-Z_]{1,32}', k):
            out[k] = v.strip()[:256]
    return out


def _sig_lines(lines):
    """({kname: {'wipefs', 'blkid', 'cid'}}, late, down, tool) of what _csigs printed. Each read
    is {'state': 'ok' | 'hanging' | 'failed', ...}; 'cid' is None where cetrafs_id did not run."""
    P = ocfs2_probe
    devs, late, down, tool, cur, buf, done = {}, set(), set(), None, None, [], False

    def close():
        if cur is None:
            return
        tags = {ln.split(' ', 1)[0] for ln in buf}
        if tags - {'wipefs', 'blkid', 'cid'}:
            raise P._Odd('signature lines')
        res = {}
        for tag in ('wipefs', 'blkid', 'cid'):
            mine = [ln for ln in buf if ln.split(' ', 1)[0] == tag]
            if not mine:
                res[tag] = None
                continue
            out, how = P._bnd_lines(mine, tag)
            if how[0] != 'rc':
                res[tag] = {'state': how[0], 'rows': [], 'values': {}}
            elif tag == 'wipefs':
                res[tag] = ({'state': 'ok', 'rows': P.parse_wipefs_lines(out), 'values': {}} if how[1] == 0
                            else {'state': 'failed', 'rows': [], 'values': {}})
            elif tag == 'blkid':
                res[tag] = ({'state': 'ok', 'rows': [], 'values': P.parse_blkid_lines(out) if how[1] == 0 else {}}
                            if how[1] in (0, 2) else {'state': 'failed', 'rows': [], 'values': {}})
            elif how[1] >= 124:
                # MK Dec 2026 - a timeout, a helper that cannot run (126, 127) or a signal: no answer,
                # never "no cetrafs here"
                res[tag] = {'state': 'failed', 'rows': [], 'values': {}}
            else:
                # any other exit: what cetrafs_id said is all there is (no cetrafs without its type)
                res[tag] = {'state': 'ok', 'rows': [], 'values': _kv(out) if how[1] == 0 else {}}
        if res['wipefs'] is None or res['blkid'] is None:
            raise P._Odd('a read is missing')
        devs[cur] = res

    for line in lines:
        if done:
            raise P._Odd('after the end')
        if line in ('tool yes', 'tool no') and tool is None:
            tool = line == 'tool yes'
        elif line.startswith('dev '):
            close()
            cur, buf = line[4:], []
            if not _KNAME.fullmatch(cur) or cur in devs:
                raise P._Odd('device')
        elif line.startswith(('late ', 'down ')):
            close()
            cur, buf = None, []
            if _KNAME.fullmatch(line[5:]):
                (late if line.startswith('late ') else down).add(line[5:])
        elif line == 'done':
            close()
            cur, done = None, True
        elif cur is not None:
            buf.append(line)
        else:
            raise P._Odd(line[:20])
    if not done:
        raise P._Odd('the list did not end')
    return devs, late, down, tool


def lun_unreadable(node, error):
    return {'node': node, 'readable': False, 'error': error}


def lun_facts(node, out):
    """What the LUN read of `node` said: the maps, disks and links (luns), their signatures
    (sigs: None when that part was not read) and the LVM PVs (pvs, as the OCFS2 probe parses
    them). readable False when the device list itself could not be read."""
    P = ocfs2_probe
    sections, error = P.split_answer(out, LUNS_HEADER, LUNS_SENTINEL)
    if error:
        return lun_unreadable(node, error)
    sec = sections.get('luns')
    if sec is None or sec['state'] != 'ok':
        return lun_unreadable(node, f'its block devices could not be read: {P._why(sec)}')
    try:
        f = _lun_lines(sec['lines'])
    except P._Odd as e:
        return lun_unreadable(node, f'a line of its block devices could not be read ({e})')
    f.update(node=node, readable=True, error=None, sigs=None, late=set(), down=set(), tool=None)
    sec = sections.get('sigs')
    if sec is not None and sec['state'] == 'ok':
        try:
            f['sigs'], f['late'], f['down'], f['tool'] = _sig_lines(sec['lines'])
        except P._Odd:
            f['sigs'] = None
    f['sigs_error'] = None if f['sigs'] is not None else P._why(sec) if (sec or {}).get('state') != 'ok' \
        else 'a line of it could not be read'
    f['pvs'] = P.parse_pvs(sections.get('pvs'))
    f['cut'] = f['cut'] or bool(f['late'])
    return f


def _disk_wwid(d, udev):
    """The WWID of a SCSI disk the way multipath names its map (udev's ID_SERIAL), or from the
    designator the kernel read (naa. and eui. as scsi_id turns them into one)."""
    s = (udev or {}).get('ID_SERIAL')
    if s and WWID_RE.fullmatch(s):
        return s
    v = d.get('vpd') or ''
    for pre, lead in (('naa.', '3'), ('eui.', '2')):
        if v.startswith(pre) and re.fullmatch(r'[0-9a-fA-F]{8,64}', v[len(pre):]):
            return lead + v[len(pre):].lower()
    return None


def _sig_view(sigs, devs):
    """{'read', 'types', 'pttype', 'label', 'cetrafs', 'uuid', 'clabel'} of the reads of devs
    (the map, or the paths of a disk): read once one of them was; a type on any counts."""
    out = {'read': False, 'types': set(), 'pttype': None, 'label': None, 'cetrafs': False, 'uuid': None,
           'clabel': None, 'cid': False}
    for d in devs:
        s = (sigs or {}).get(d)
        if not s or s['wipefs']['state'] != 'ok' or s['blkid']['state'] != 'ok' or \
                (s.get('cid') is not None and s['cid']['state'] != 'ok'):
            continue
        out['read'] = True
        b = s['blkid']['values']
        out['types'] |= {r['type'] for r in s['wipefs']['rows']} | ({b['TYPE']} if b.get('TYPE') else set())
        out['pttype'] = out['pttype'] or b.get('PTTYPE')
        out['label'] = out['label'] or b.get('LABEL')
        c = (s.get('cid') or {}).get('values') or {}
        if s.get('cid') is not None:
            out['cid'] = True
        if c.get('ID_FS_TYPE') == 'cetrafs' or b.get('TYPE') == 'cetrafs':
            out['cetrafs'] = True
            u = c.get('ID_FS_UUID') or b.get('UUID')
            out['uuid'] = out['uuid'] or (u.lower() if u and UUID_RE.fullmatch(u) else None)
            lab = c.get('ID_FS_LABEL') or b.get('LABEL')
            out['clabel'] = out['clabel'] or (lab if lab and LABEL_RE.fullmatch(lab) else None)
    return out


def _pick_path(e, wwid, names):
    """The stable path of a LUN on one node: the by-id link of its multipath map, else the wwn
    (or scsi) link of its disk; None when the node has none."""
    if e['kind'] == 'map':
        want = f'dm-uuid-mpath-{wwid}'
        return f'/dev/disk/by-id/{want}' if want in names.get(e['dm'], ()) else None
    have = sorted({n for d in e['paths'] for n in names.get(d, ())})
    wwn = [n for n in have if n.startswith('wwn-')]
    pick = wwn[0] if len(wwn) == 1 else f'scsi-{wwid}' if f'scsi-{wwid}' in have else \
        next((n for n in have if n.startswith('scsi-')), None)
    if not pick:
        return None
    try:
        return check_device(f'/dev/disk/by-id/{pick}')
    except ValueError:
        return None


def _node_luns(f, only_ids=False):
    """{wwid: what one node has of that LUN}: its map and paths, or its disks, with what holds,
    mounts, partitions or marks any of them. only_ids: the map or disks of each, nothing more
    (the WWIDs alone, without the reads per LUN)."""
    maps, disks, udev = f['maps'], f['disks'], f['udev']
    names = {}
    for name, k in f['links']:
        names.setdefault(k, set()).add(name)
    in_map = {s for m in maps.values() for s in m['slaves']}
    out = {}
    for dm, m in sorted(maps.items()):
        if m['wwid'] and m['wwid'] not in out:
            out[m['wwid']] = {'kind': 'map', 'dm': dm, 'paths': sorted(m['slaves']), 'stray': []}
    for sd in sorted(disks):
        if sd in in_map:
            continue
        w = _disk_wwid(disks[sd], udev.get(sd))
        if not w:
            continue
        e = out.setdefault(w, {'kind': 'disk', 'dm': None, 'paths': [], 'stray': []})
        (e['stray'] if e['kind'] == 'map' else e['paths']).append(sd)
    if only_ids:
        return out
    pvs = f.get('pvs') or {}
    # the volume groups by device, once per node: a node with many LUNs and many PVs
    vg_of = {}
    for pv in pvs.get('pvs', ()) if pvs.get('state') == 'ok' else ():
        vg_of.setdefault(pv['dev'], set()).add(pv['vg'] or '-')
    for w, e in out.items():
        m = maps.get(e['dm']) if e['dm'] else None
        devs = ([e['dm']] if e['dm'] else []) + e['paths'] + e['stray']
        e['devs'] = devs
        own = [disks[d] for d in e['paths'] + e['stray'] if d in disks]
        sizes = {m['size']} if m else {d['size'] for d in own}
        e['sizes'] = sizes
        e['vendor'] = next((d['vendor'] for d in own if d['vendor']), '')
        e['model'] = next((d['model'] for d in own if d['model']), '')
        e['links'] = sorted({n for d in devs for n in names.get(d, ())})
        e['path'] = _pick_path(e, w, names)
        holders = set(m['holders']) if m else set()
        for d in e['paths'] + e['stray']:
            holders |= {h for h in (disks.get(d) or {}).get('holders', ()) if h != e['dm']}
        e['holders'] = sorted(holders)
        e['parts'] = sorted({p for d in own for p in d['parts']})
        nums = {x['dev'] for x in ([m] if m else []) + own if x.get('dev')}
        e['mounted'] = bool(nums & f['mounted'])
        e['swap'] = bool(set(devs) & f['swaps'])
        e['regions'] = sorted({c for d in devs for c in f['regions'].get(d, ())})
        e['targets'] = sorted({t for d in e['paths'] + e['stray'] for t in f['targets'].get(d, ())})
        e['down'] = sorted(d for d in e['paths'] if (disks.get(d) or {}).get('state') not in ('running', None))
        names_of = set(devs) | ({m['name']} if m and m['name'] else set())
        e['vgs'] = sorted({vg for d in names_of for vg in vg_of.get(d, ())}) if pvs.get('state') == 'ok' else None
        read_on = [e['dm']] if e['kind'] == 'map' else [d for d in e['paths'] if d not in f['down']]
        e['sig'] = _sig_view(f['sigs'], read_on) if f['sigs'] is not None else None
        e['sig_late'] = bool(set(read_on) & f['late'])
        u = [udev.get(d) or {} for d in devs]
        e['udev_cetrafs'] = next((x for x in u if x.get('ID_FS_TYPE') == 'cetrafs'), None)
        e['udev_pttype'] = next((x['ID_PART_TABLE_TYPE'] for x in u if x.get('ID_PART_TABLE_TYPE')), None)
    return out


# the reasons a LUN cannot be picked, and the warnings that do not keep it from being picked
LUN_REASONS = {
    'node_unreadable': 'The node could not be read.',
    'list_cut': 'The list of the node was cut: whether it sees the LUN was not read.',
    'not_seen': 'The node does not see the LUN.',
    'local_disk': 'Only one node sees it: a local disk, or a LUN the other nodes do not see.',
    'no_stable_path': 'The node has no stable by-id link for the LUN.',
    'path_differs': 'The nodes name the LUN under different stable paths: multipath on some of them only.',
    'size_unknown': 'The size of the LUN could not be read.',
    'size_differs': 'The nodes see different sizes: a node has not rescanned the LUN.',
    'too_small': 'The LUN is smaller than 2 GiB.',
    'mounted': 'The LUN is mounted, or swap, on the node.',
    'holders': 'Something on the node holds the LUN (LVM, device-mapper, a multipath map of a path).',
    'partitions': 'The LUN has partitions or a partition table.',
    'signature': 'The LUN carries a filesystem or another signature.',
    'lvm_pv': 'The LUN is an LVM physical volume.',
    'ocfs2': 'The LUN holds OCFS2 or carries an OCFS2 heartbeat region.',
    'ocfs2_domain': 'The LUN belongs to an OCFS2 domain of PegaProx.',
    'used_elsewhere': 'Another cluster of PegaProx uses the LUN.',
    'others_unread': 'The storages of another cluster of PegaProx could not be read.',
    'in_storage_cfg': 'A storage of this cluster names the LUN.',
    'pve_iscsi': 'The LUN sits on the target of an iSCSI storage that hands its LUNs to guests.',
    'datastore': 'The LUN is a cetrafs datastore of PegaProx already.',
    'state_differs': 'Some nodes read a cetrafs volume on the LUN, others do not.',
    'uuid_differs': 'The nodes read different cetrafs volumes on the LUN.',
    'tools_missing': 'The node has no cetrafs-tools: whether the LUN holds a cetrafs volume cannot be read there.',
    'signature_unread': 'The signatures of the LUN could not be read on the node.',
    'pvs_unread': 'The LVM physical volumes of the node could not be read.',
}
LUN_WARNINGS = {
    'no_multipath': 'The node sees the LUN over two or more paths without multipath: no failover.',
    'single_path': 'The multipath map of the LUN has one path on the node: no failover.',
    'path_down': 'A path of the LUN is down on the node.',
    'path_outside_map': 'A path of the LUN is outside its multipath map on the node.',
    'few_writers': 'The LUN is too small for a volume every node of the cluster can write to.',
    'pve_iscsi': 'The LUN sits on the target of an iSCSI storage of this cluster.',
}
LUN_STATES = ('cetrafs', 'empty', 'blocked')


def _why_item(code, node, text):
    return {'code': code, 'node': node, 'text': text}


def _gib(n):
    return f'{n / GIB:.1f} GiB'


def lun_list(nodes, facts, storages=(), rows=(), ocfs2_luns=(), foreign=None, unread_clusters=(),
             cluster_size=0, only=None):
    """(luns, truncated) of the LUNs the nodes see, as GET .../cetrafs/luns answers them.

    nodes the picked ones, facts {node: lun_facts()}; storages the storage list of this cluster;
    rows [{'here', 'storage', 'device', 'uuid', 'where'}] of the cetrafs datastores PegaProx keeps
    (here: of this cluster; where: how another one may be named); ocfs2_luns the WWIDs of every
    OCFS2 domain of PegaProx, foreign {wwid: where else it is named} (ocfs2_flows.foreign_luns),
    unread_clusters the clusters whose storages could not be read; cluster_size the number of
    nodes of the cluster; only one WWID, the one a format asks for, when given. A LUN is cetrafs (a volume no datastore of PegaProx uses, the same on
    every node: ready to add), empty (no signature on any node: it can be formatted) or blocked
    (reasons say why)."""
    nodes = sorted(set(nodes))
    per = {n: _node_luns(facts[n]) if (facts.get(n) or {}).get('readable') else None for n in nodes}
    wwids = sorted({w for v in per.values() if v for w in v if only is None or w == only})
    cut = any((facts.get(n) or {}).get('cut') for n in nodes)
    texts = [(e, ' '.join(str(v) for k, v in e.items() if k != 'digest').lower())
             for e in storages or () if isinstance(e, dict)]
    out = []
    for wwid in wwids:
        reasons, warnings = [], []
        seen = [n for n in nodes if per[n] and wwid in per[n]]
        lun = {'wwid': wwid, 'size': 0, 'vendor': '', 'model': '', 'path': '', 'multipath': False,
               'seen_on': seen, 'state': 'blocked', 'uuid': None, 'label': None, 'max_writers': None,
               'reasons': reasons, 'warnings': warnings}
        for n in nodes:
            f = facts.get(n) or {}
            if not f.get('readable'):
                reasons.append(_why_item('node_unreadable', n, f"{n} could not be read: {f.get('error') or 'no answer'}."))
            elif wwid not in per[n]:
                if f.get('cut'):
                    reasons.append(_why_item('list_cut', n, f'The list of {n} was cut: whether it sees {wwid} was '
                                                            f'not read.'))
                elif len(seen) > 1:
                    reasons.append(_why_item('not_seen', n, f'{n} does not see {wwid}.'))
        if len(seen) == 1:
            reasons.append(_why_item('local_disk', None, f'Only {seen[0]} sees {wwid}: a local disk, or a LUN the '
                                                         f'other nodes do not see. cetrafs needs one LUN that every '
                                                         f'node of the datastore sees.'))
        ents = {n: per[n][wwid] for n in seen}
        first = ents[seen[0]] if seen else {}
        lun['vendor'] = next((e['vendor'] for e in ents.values() if e['vendor']), '')
        lun['model'] = next((e['model'] for e in ents.values() if e['model']), '')
        lun['multipath'] = bool(ents) and all(e['kind'] == 'map' for e in ents.values())
        paths = {e['path'] for e in ents.values()}
        for n, e in ents.items():
            if e['path'] is None:
                reasons.append(_why_item('no_stable_path', n, f'{n} has no stable by-id link for {wwid}.'))
        if len(paths - {None}) == 1 and None not in paths:
            lun['path'] = paths.pop()
        elif len(paths - {None}) > 1:
            reasons.append(_why_item('path_differs', None,
                                     f"The nodes name {wwid} under different stable paths "
                                     f"({', '.join(sorted(paths - {None}))}): use multipath on every node or on none."))
        sizes = set().union(*(e['sizes'] for e in ents.values())) if ents else set()
        if None in sizes:
            reasons.append(_why_item('size_unknown', None, f'The size of {wwid} could not be read on every node.'))
        elif len(sizes) > 1:
            reasons.append(_why_item('size_differs', None,
                                     f"{wwid} has different sizes on the nodes "
                                     f"({', '.join(_gib(s) for s in sorted(sizes))}): a node has not rescanned it."))
        elif sizes:
            lun['size'] = sizes.pop()
            lun['max_writers'] = min(MKFS_NODES_MAX, lun['size'] // GIB)
            if lun['size'] < LUN_MIN_BYTES:
                reasons.append(_why_item('too_small', None, f'{wwid} has {_gib(lun["size"])}: cetrafs needs 2 GiB '
                                                            f'at least, one 1 GiB block group per writing node.'))
        found = {}
        for n, e in ents.items():
            f = facts[n]
            if e['mounted'] or e['swap']:
                reasons.append(_why_item('mounted', n, f"{wwid} is {'swap' if e['swap'] else 'mounted'} on {n}."))
            if e['holders']:
                reasons.append(_why_item('holders', n, f"{wwid} is held by {', '.join(e['holders'][:5])} on {n}."))
            pt = (e['sig'] or {}).get('pttype') or e['udev_pttype']
            if e['parts'] or pt:
                reasons.append(_why_item('partitions', n, f"{wwid} has " + (
                    f"the partitions {', '.join(e['parts'][:5])}" if e['parts'] else f'a {pt} partition table') +
                    f' on {n}.'))
            if e['regions']:
                reasons.append(_why_item('ocfs2', n, f"{wwid} carries an OCFS2 heartbeat region of the cluster "
                                                     f"{', '.join(e['regions'])} on {n}."))
            if e['vgs'] is None:
                reasons.append(_why_item('pvs_unread', n, f'The LVM physical volumes of {n} could not be read.'))
            elif e['vgs']:
                reasons.append(_why_item('lvm_pv', n, f"{wwid} is in the volume group {', '.join(e['vgs'])} on {n}."))
            s = e['sig']
            if s is None or not s['read'] or e['sig_late']:
                why = 'not read in time' if e['sig_late'] else f.get('sigs_error') or (
                    'every path of it is down' if e['down'] and len(e['down']) == len(e['paths']) and
                    e['kind'] == 'disk' else 'the read hangs or failed')
                reasons.append(_why_item('signature_unread', n, f'The signatures of {wwid} on {n} could not be read '
                                                                f'({why}).'))
                continue
            types = s['types'] - {'cetrafs'}
            if 'ocfs2' in types:
                reasons.append(_why_item('ocfs2', n, f"{wwid} holds an OCFS2"
                                                     f"{' labelled ' + s['label'] if s['label'] else ''} on {n}."))
            if 'LVM2_member' in types and not e['vgs']:
                reasons.append(_why_item('lvm_pv', n, f'{wwid} is an LVM physical volume on {n}.'))
            rest = sorted(t for t in types if t not in ('ocfs2', 'LVM2_member') and t not in ocfs2_eval.PTTYPES)
            if rest:
                reasons.append(_why_item('signature', n, f"{wwid} carries {', '.join(rest)} on {n}"
                                                         f"{' (labelled ' + s['label'] + ')' if s['label'] else ''}."))
            if s['label'] and not s['cetrafs'] and not lun['label']:
                lun['label'] = s['label'][:64]
            cet = s['cetrafs'] or bool(not s['cid'] and e['udev_cetrafs'])
            if not s['cid'] and not cet:
                # without cetrafs_id this node cannot read a cetrafs volume: its "nothing found" is no answer
                reasons.append(_why_item('tools_missing', n, f'{n} has no cetrafs-tools: whether {wwid} holds a '
                                                             f'cetrafs volume cannot be read there. Install cetrafs on '
                                                             f'it first.'))
                continue
            if cet:
                u = s['uuid'] or ((e['udev_cetrafs'] or {}).get('ID_FS_UUID') or '').lower() or None
                found[n] = (u, s['clabel'] or (e['udev_cetrafs'] or {}).get('ID_FS_LABEL'))
            else:
                found[n] = None
        # what the nodes read of a cetrafs volume
        vols = {v[0] for v in found.values() if v}
        if found and any(found.values()) and not all(found.values()):
            on = sorted(n for n, v in found.items() if v)
            reasons.append(_why_item('state_differs', None, f"{', '.join(on)} read a cetrafs volume on {wwid}, "
                                                            f"{', '.join(sorted(set(found) - set(on)))} do not."))
        elif len(vols) > 1 or None in vols:
            reasons.append(_why_item('uuid_differs', None, f'The nodes read different cetrafs volumes on {wwid}, or '
                                                           f'one without its UUID.'))
        elif vols:
            lun['uuid'] = vols.pop()
            lab = next((v[1] for v in found.values() if v and v[1]), None)
            lun['label'] = lab if lab and LABEL_RE.fullmatch(str(lab)) else None
        # who uses it: this cluster's storages, PegaProx's datastores, OCFS2, other clusters
        names = {wwid.lower()} | {f'/dev/disk/by-id/{x}'.lower() for e in ents.values() for x in e['links']}
        for e, text in texts:
            sid = e.get('storage') or '?'
            if any(x in text for x in names):
                reasons.append(_why_item('in_storage_cfg', None, f'The storage {sid} of this cluster names {wwid}.'))
            if e.get('type') == 'iscsi' and e.get('target') in {t for x in ents.values() for t in x['targets']}:
                content = {c.strip() for c in str(e.get('content') or '').split(',') if c.strip()}
                (reasons if 'images' in content else warnings).append(_why_item(
                    'pve_iscsi', None, f"{wwid} sits on the target {e.get('target')} of the iSCSI storage {sid}"
                                       f"{', which hands its LUNs to guests' if 'images' in content else ''}."))
        paths_of = {f'/dev/disk/by-id/{x}' for e in ents.values() for x in e['links']}
        kn = {(n, d) for n, e in ents.items() for d in e['devs']}
        for n in seen:
            for c in facts[n]['confs']:
                if (n, c['kname']) in kn or c['device'] in paths_of or (c['uuid'] and c['uuid'].lower() == lun['uuid']):
                    reasons.append(_why_item('datastore', n, f"{wwid} is the cetrafs datastore {c['storage'] or '?'} "
                                                             f"of PegaProx: {n} has its conf."))
        for r in rows or ():
            if r.get('device') in paths_of or (lun['uuid'] and str(r.get('uuid') or '').lower() == lun['uuid']):
                if r.get('here'):
                    reasons.append(_why_item('datastore', None, f"{wwid} is the cetrafs datastore {r.get('storage')} "
                                                                f"of PegaProx in this cluster."))
                else:
                    reasons.append(_why_item('used_elsewhere', None, f"{wwid} is the cetrafs datastore "
                                                                     f"{r.get('where')}."))
        if wwid in set(ocfs2_luns or ()):
            reasons.append(_why_item('ocfs2_domain', None, f'{wwid} is a LUN of an OCFS2 domain of PegaProx: '
                                                           f'{(foreign or {}).get(wwid) or "in its database"}.'))
        elif foreign and wwid in foreign:
            reasons.append(_why_item('used_elsewhere', None, f'{wwid} is in use elsewhere: {foreign[wwid]}.'))
        if unread_clusters:
            reasons.append(_why_item('others_unread', None,
                                     f"The storages of {', '.join(unread_clusters[:5])} could not be read: whether "
                                     f"another cluster of PegaProx uses {wwid} is not known."))
        # what does not keep it from being picked
        for n, e in ents.items():
            if e['kind'] == 'disk' and len(e['paths']) > 1:
                warnings.append(_why_item('no_multipath', n, f"{n} sees {wwid} over {len(e['paths'])} paths without "
                                                             f"multipath: a path that fails is not taken over by the "
                                                             f"other one."))
            if e['kind'] == 'map' and len(e['paths']) < 2:
                warnings.append(_why_item('single_path', n, f"The multipath map of {wwid} has {len(e['paths'])} "
                                                            f"path(s) on {n}: no failover."))
            if e['down']:
                warnings.append(_why_item('path_down', n, f"{', '.join(e['down'])} of {wwid} is down on {n}."))
            if e['stray']:
                warnings.append(_why_item('path_outside_map', n, f"{', '.join(e['stray'])} of {wwid} is outside its "
                                                                 f"multipath map on {n}."))
        if lun['max_writers'] is not None and cluster_size and lun['max_writers'] < cluster_size and \
                lun['size'] >= LUN_MIN_BYTES:
            warnings.append(_why_item('few_writers', None, f"{_gib(lun['size'])} make room for {lun['max_writers']} "
                                                           f"writing nodes, the cluster has {cluster_size}."))
        # one item per code, node and text is enough
        for items in (reasons, warnings):
            uniq, keep = set(), []
            for i in items:
                if (i['code'], i['node'], i['text']) not in uniq:
                    uniq.add((i['code'], i['node'], i['text']))
                    keep.append(i)
            items[:] = keep
        if reasons:
            lun['uuid'] = lun['uuid'] if not any(r['code'] in ('uuid_differs', 'state_differs') for r in reasons) \
                else None
        else:
            lun['state'] = 'cetrafs' if lun['uuid'] else 'empty'
        out.append(lun)
    rank = {s: i for i, s in enumerate(LUN_STATES)}
    out.sort(key=lambda x: (rank[x['state']], -x['size'], x['wwid']))
    truncated = cut or len(out) > LUNS_MAX
    return out[:LUNS_MAX], truncated


def lun_wwids(facts):
    """The WWIDs the readable nodes of facts see."""
    return sorted({w for f in facts.values() if (f or {}).get('readable') for w in _node_luns(f, only_ids=True)})


# ---------------------------------------------------------------------------
# the format of one empty LUN, and the volume read back
# ---------------------------------------------------------------------------

# MK Dec 2026 - mkfs.cetra on one node with the guards of the OCFS2 format (core/ocfs2_steps.py,
# its mkfs step): the WWID behind the path, the size the read saw, the first and last 16 MiB
# zero, and right before mkfs no holder, partition, mount, swap, LVM PV, signature or OCFS2
# heartbeat region on the device or any path of it; then the same device behind the same path.
# A dry run (-n) first, never -f, stdin from /dev/null. The device comes first on the command
# line: mkfs.cetra takes no option before it (exit 2)
FORMAT_CHECK_BUDGET = 150
FORMAT_DRY_RUN = 120
FORMAT_MKFS_RUN = 600
# two dry runs: the first one counts the Block Groups for -M
FORMAT_TIMEOUT = FORMAT_CHECK_BUDGET + 2 * FORMAT_DRY_RUN + FORMAT_MKFS_RUN + 30
UUID_TIMEOUT = 90
FORMAT_LOG_MAX = 30
# the exit codes of mkfs.cetra
MKFS_EXIT = {0: 'ok', 1: 'failed', 2: 'bad arguments', 3: 'the device is unusable or in use'}


def _borrowed(text, name):
    """The shell function `name` as the OCFS2 scripts have it, '' when it is not there."""
    m = re.search(rf'^{re.escape(name)}\(\) \{{\n.*?^\}}\n', text or '', re.S | re.M)
    return m.group(0) if m else ''


def _bounded_reader():
    from pegaprox.core import ocfs2_steps
    return _borrowed(getattr(ocfs2_steps, '_FRAME', ''), '_bounded')


# what the format and the read share: the request on stdin, the device behind the path and the
# disks of the same WWID on this node
_LUN_STEP = r"""set -uo pipefail
export LC_ALL=C
umask 022
# a test puts the node under another root and its own commands first; nothing on a node sets these
ROOT=${PEGAPROX_CETRAFS_ROOT:-}
PATH=${PEGAPROX_CETRAFS_PATH:-/usr/sbin:/usr/bin:/sbin:/bin}
export PATH
WWID_RX='^[0-9A-Za-z][0-9A-Za-z._:-]{1,127}$'
DEVICE_RX='^/dev/disk/by-id/(wwn-|scsi-|dm-uuid-mpath-)[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}$'
CID=$ROOT__CETRAFS_ID__
_err() { echo "PP_ERR $1"; exit "${2:-3}"; }
_safe() { local s=${1//[![:print:]]/?}; printf '%s' "${s:0:300}"; }
_log() {
  local l n=0
  while IFS= read -r l; do
    [ -n "$l" ] || continue
    n=$((n + 1)); [ "$n" -le __LOG_MAX__ ] || break
    printf 'log: %s\n' "$(_safe "$l")"
  done
}
OUT=
RC=0
CUT=0
# the bounded reader of the OCFS2 steps
# shellcheck disable=SC2034 # CUT: the format reads it, the read back does not
__BOUNDED__
KEYS=' __KEYS__ '
declare -A IN=()
n=0
while IFS= read -r line; do
  n=$((n + 1)); [ "$n" -le 8 ] || _err bad-request
  k=${line%%=*}; v=${line#*=}
  [ "$k" != "$line" ] || _err bad-request
  case $KEYS in *" $k "*) ;; *) _err bad-request ;; esac
  [ -z "${IN[$k]+x}" ] || _err bad-request
  IN[$k]=$v
done
for k in $KEYS; do [ -n "${IN[$k]+x}" ] || _err bad-request; done
WWID=${IN[WWID]}; DEV=${IN[DEVICE]}
[[ $WWID =~ $WWID_RX ]] || _err bad-request
if ! [[ $DEV =~ $DEVICE_RX ]] || [[ $DEV == *..* ]]; then _err device-path; fi
# K: the block device behind a by-id link, only one directly under /dev
_kname() {
  local d
  K=
  [ -L "$ROOT$1" ] || return 1
  d=$(readlink -f -- "$ROOT$1") || return 1
  K=${d##*/}
  [ "$d" = "$ROOT/dev/$K" ] && [ "$(stat -L -c %F -- "$d" 2>/dev/null)" = 'block special file' ]
}
# the WWID of a SCSI disk as multipath names its map: udev's ID_SERIAL, else the kernel's naa or eui
_serial() {
  local dev='' l='' w=''
  IFS= read -r dev 2>/dev/null < "$ROOT/sys/block/$1/dev" || true
  if [ -n "$dev" ] && [ -r "$ROOT/run/udev/data/b$dev" ]; then
    while IFS= read -r l; do case $l in E:ID_SERIAL=*) w=${l#E:ID_SERIAL=}; break ;; esac; done < "$ROOT/run/udev/data/b$dev"
  fi
  if [ -z "$w" ]; then
    l=; IFS= read -r l 2>/dev/null < "$ROOT/sys/block/$1/device/wwid" || true
    case $l in naa.*) w=3${l#naa.} ;; eui.*) w=2${l#eui.} ;; esac
  fi
  printf '%s' "$w"
}
_bytes() {
  local s=
  IFS= read -r s 2>/dev/null < "$ROOT/sys/block/$1/size" || true
  case $s in ''|*[!0-9]*) echo 0 ;; *) echo $((s * 512)) ;; esac
}
_kname "$DEV" || _err device-missing
DEVS=("$K")
case $K in
  dm-[0-9]*)
    u=; IFS= read -r u 2>/dev/null < "$ROOT/sys/block/$K/dm/uuid" || true
    [ "$u" = "mpath-$WWID" ] || _err wwid-differs
    for s in "$ROOT/sys/block/$K/slaves/"*; do [ -e "$s" ] && DEVS+=("${s##*/}"); done ;;
  sd[a-z]*)
    [ "$(_serial "$K")" = "$WWID" ] || _err wwid-differs ;;
  *) _err device-missing ;;
esac
# every SCSI disk of this WWID here: the other path without multipath, a path outside the map
for b in "$ROOT/sys/block/sd"*; do
  [ -e "$b" ] || continue
  s=${b##*/}
  case " ${DEVS[*]} " in *" $s "*) continue ;; esac
  [ "$(_serial "$s")" = "$WWID" ] && DEVS+=("$s")
done
"""

_FORMAT_BODY = r"""SIZE=${IN[SIZE]}; M=${IN[NODES]}; LABEL=${IN[LABEL]}
[[ $SIZE =~ ^[1-9][0-9]{0,17}$ ]] || _err bad-request
[[ $M =~ ^([2-9]|[1-5][0-9]|6[0-4])$ ]] || _err bad-request
[ -z "$LABEL" ] || [[ $LABEL =~ ^[A-Za-z0-9_.-]{1,32}$ ]] || _err bad-request
CHECK_BUDGET=__BUDGET__
FIRST=$K
echo 'step check'
command -v mkfs.cetra >/dev/null 2>&1 || _err tools-missing
HAVE=$(_bytes "$K")
printf 'dev %s %s\n' "$K" "$HAVE"
[ "$HAVE" = "$SIZE" ] || _err size-differs
[ "$HAVE" -ge 33554432 ] || _err size-differs
HITS=0
_hit() { printf 'hit %s\n' "$(_safe "$*")"; HITS=$((HITS + 1)); }
# the slow reads first, so that what tells whether something uses the LUN is looked at last
# shellcheck disable=SC2317,SC2329 # through _bounded
_zero() {
  local o
  # cmp says "differ" for data and "EOF" for a read that broke off (the size is checked above):
  # only the first is a LUN that held data
  o=$(dd if="$1" bs=1M iflag=direct,skip_bytes,count_bytes skip="$2" count=16777216 status=none |
    cmp -n 16777216 - /dev/zero 2>&1) && return 0
  case $o in *differ*) return 1 ;; *) return 3 ;; esac
}
for at in head tail; do
  off=0
  [ "$at" = tail ] && off=$((HAVE - 16777216))
  _bounded 40 _zero "$ROOT$DEV" "$off"
  case $RC in
    0) ;;
    1) _hit "$at: not zero" ;;
    124) _hit "$at: the read hangs" ;;
    *) _hit "$at: the read failed" ;;
  esac
done
nums=()
for d in "${DEVS[@]}"; do
  for h in "$ROOT/sys/block/$d/holders/"*; do
    [ -e "$h" ] || continue
    h=${h##*/}
    # the map holds its own paths
    if [ "$h" = "$K" ] && [ "$d" != "$K" ]; then continue; fi
    _hit "holder $h of $d"
  done
  for p in "$ROOT/sys/block/$d/$d"[0-9]*; do
    [ -e "$p" ] || continue
    _hit "partition ${p##*/}"
  done
  n=; IFS= read -r n 2>/dev/null < "$ROOT/sys/block/$d/dev" || true
  [ -n "$n" ] && nums+=("$n")
done
# a mount or swap under any name counts: by device number and kernel name
while read -r _ _ mm _; do
  for n in "${nums[@]}"; do
    [ "$mm" = "$n" ] && _hit "mounted $mm"
  done
done < "$ROOT/proc/self/mountinfo"
while read -r sw _; do
  [ "$sw" = Filename ] && continue
  # by its name and by the device its path leads to (a map is listed as /dev/mapper/<name>)
  rs=$(readlink -f -- "$ROOT$sw" 2>/dev/null) || rs=
  for d in "${DEVS[@]}"; do
    if [ "${sw##*/}" = "$d" ] || [ "${rs##*/}" = "$d" ]; then _hit "swap $sw"; fi
  done
done < "$ROOT/proc/swaps"
_bounded 30 pvs --readonly --noheadings -o pv_name
[ "$RC" = 0 ] || _err unreadable
[ "$CUT" = 0 ] || _err unreadable
while read -r pv; do
  [ -n "$pv" ] || continue
  r=$(readlink -f -- "$ROOT$pv" 2>/dev/null) || r=$pv
  for d in "${DEVS[@]}"; do
    [ "${r##*/}" = "$d" ] && _hit "lvm-pv $pv"
  done
done <<< "$OUT"
# mkfs.cetra writes over what it does not know: these are the guard
_bounded 30 wipefs -n -- "$ROOT$DEV"
[ "$RC" = 0 ] || _err unreadable
if [ -n "${OUT//[[:space:]]/}" ]; then
  _hit "signature wipefs"
  printf '%s' "$OUT" | _log
fi
_bounded 30 blkid -p -o export -- "$ROOT$DEV"
case $RC in
  2) ;;
  0) _hit "signature blkid $(printf '%s' "$OUT" | sed -n 's/^TYPE=//p' | head -n 1)" ;;
  *) _err unreadable ;;
esac
if [ -x "$CID" ]; then
  _bounded 30 "$CID" "$ROOT$DEV"
  # a timeout, a helper that cannot run (126, 127) or a signal says nothing of the LUN
  if [ "$RC" -ge 124 ]; then _err unreadable; fi
  if printf '%s\n' "$OUT" | grep -q '^ID_FS_TYPE=cetrafs$'; then _hit "signature cetrafs"; fi
fi
for r in "$ROOT"/sys/kernel/config/cluster/*/heartbeat/*/dev; do
  [ -f "$r" ] || continue
  v=; IFS= read -r v 2>/dev/null < "$r" || true
  [ -n "$v" ] || continue
  for d in "${DEVS[@]}"; do
    [ "$v" = "$d" ] && _hit "ocfs2 heartbeat region on $d"
  done
done
[ "$HITS" = 0 ] || _err refused
# the last look: the same device behind the same link with the size the read saw, and time left
{ _kname "$DEV" && [ "$K" = "$FIRST" ]; } || _err changed
[ "$(_bytes "$K")" = "$SIZE" ] || _err changed
[ "$SECONDS" -le "$CHECK_BUDGET" ] || _err too-slow
echo 'step dry'
# -M is the size of the node registry for the life of the volume (growfs.cetra keeps it): room
# for as many nodes as the volume has Block Groups to write to, 64 at most, so that a node the
# cluster gets later mounts it too. The first dry run counts them; M of the request when it says
# no count
rc=0
out=$(timeout -k 10 __DRY__ mkfs.cetra "$ROOT$DEV" -M __SLOTS__ -n </dev/null 2>&1) || rc=$?
printf 'dry rc %s\n' "$rc"
printf '%s\n' "$out" | _log
[ "$rc" = 0 ] || _err dry-failed 1
bgs=$(printf '%s\n' "$out" | sed -n 's/.*[^A-Za-z]BGs: *\([0-9][0-9]*\).*/\1/p' | head -n 1)
if [[ $bgs =~ ^[0-9]{1,9}$ ]] && [ "$bgs" -ge 2 ]; then
  M=$bgs
  [ "$M" -le __SLOTS__ ] || M=__SLOTS__
fi
printf 'slots %s\n' "$M"
if [ "$M" != __SLOTS__ ]; then
  rc=0
  out=$(timeout -k 10 __DRY__ mkfs.cetra "$ROOT$DEV" -M "$M" -n </dev/null 2>&1) || rc=$?
  printf 'dry rc %s\n' "$rc"
  printf '%s\n' "$out" | _log
  [ "$rc" = 0 ] || _err dry-failed 1
fi
echo 'step mkfs'
rc=0
if [ -n "$LABEL" ]; then
  out=$(timeout -k 10 __MKFS__ mkfs.cetra "$ROOT$DEV" -M "$M" -L "$LABEL" </dev/null 2>&1) || rc=$?
else
  out=$(timeout -k 10 __MKFS__ mkfs.cetra "$ROOT$DEV" -M "$M" </dev/null 2>&1) || rc=$?
fi
printf 'mkfs rc %s\n' "$rc"
printf '%s\n' "$out" | tail -n 20 | _log
[ "$rc" = 0 ] || _err mkfs-failed 1
timeout 25 udevadm settle -t 20 >/dev/null 2>&1 || true
echo 'PP_OK formatted'
"""

# every node of the format reads the new volume: a node udev told nothing yet gets a change event
# for the device, then udev settles and cetrafs_id (or udev's database) says the volume
_UUID_BODY = r"""timeout 15 udevadm trigger --action=change -- "/dev/$K" >/dev/null 2>&1 || true
timeout 25 udevadm settle -t 20 >/dev/null 2>&1 || true
if [ -x "$CID" ]; then
  _bounded 30 "$CID" "$ROOT$DEV"
  if [ "$RC" -ge 124 ]; then _err unreadable; fi
else
  _bounded 15 udevadm info --query=property --name="/dev/$K"
  [ "$RC" = 0 ] || _err unreadable
fi
fs=$(printf '%s' "$OUT" | sed -n 's/^ID_FS_TYPE=//p' | head -n 1)
uu=$(printf '%s' "$OUT" | sed -n 's/^ID_FS_UUID=//p' | head -n 1)
lb=$(printf '%s' "$OUT" | sed -n 's/^ID_FS_LABEL=//p' | head -n 1)
# a label may be "-" itself: none is an empty value
printf 'fstype=%s\nuuid=%s\nlabel=%s\n' "$(_safe "${fs:--}")" "$(_safe "${uu:--}")" "$(_safe "$lb")"
l=none
if [[ $uu =~ ^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$ ]] && \
   [ -e "$ROOT/dev/disk/by-uuid/$uu" ]; then
  if [ "$(readlink -f -- "$ROOT/dev/disk/by-uuid/$uu")" = "$ROOT/dev/$K" ]; then l=same; else l=other; fi
fi
printf 'link=%s\n' "$l"
echo 'PP_OK read'
"""


def _lun_step(keys, body):
    reader = _bounded_reader()
    if not reader:
        return None
    text = _LUN_STEP + body
    for key, val in (('BOUNDED', reader), ('KEYS', ' '.join(keys)), ('CETRAFS_ID', CETRAFS_ID),
                     ('LOG_MAX', FORMAT_LOG_MAX), ('BUDGET', FORMAT_CHECK_BUDGET), ('DRY', FORMAT_DRY_RUN),
                     ('MKFS', FORMAT_MKFS_RUN), ('SLOTS', MKFS_NODES_MAX)):
        text = text.replace(f'__{key}__', str(val))
    return text


# None when the bounded reader of the OCFS2 steps is not there: the format then refuses to run
FORMAT_SCRIPT = _lun_step(('WWID', 'DEVICE', 'SIZE', 'NODES', 'LABEL'), _FORMAT_BODY)
UUID_SCRIPT = _lun_step(('WWID', 'DEVICE'), _UUID_BODY)
if FORMAT_SCRIPT is None:
    logging.getLogger(__name__).warning('[cetrafs] the bounded reader of the OCFS2 steps was not found: '
                                        'PegaProx formats no cetrafs LUN')

_FORMAT_ERRORS = {
    'bad-request': 'the node refused the format request',
    'device-path': 'the node refused the device path',
    'device-missing': 'the node has no block device behind that path',
    'wwid-differs': 'the device behind the path has another WWID on the node',
    'size-differs': 'the LUN has another size on the node than the read saw',
    'tools-missing': 'mkfs.cetra is not installed on the node (cetrafs-tools)',
    'unreadable': 'pvs, wipefs, blkid or cetrafs_id did not answer on the node',
    'refused': 'the LUN is in use or not empty on the node',
    'changed': 'the device behind the path changed while it was checked',
    'too-slow': 'the checks took too long to format inside the wait of PegaProx',
    'dry-failed': 'the dry run of mkfs.cetra failed',
    'mkfs-failed': 'mkfs.cetra failed',
}
# the step of the answer an error of the node belongs to
_FORMAT_STEP = dict({c: 'check' for c in _FORMAT_ERRORS}, **{'dry-failed': 'dry', 'mkfs-failed': 'mkfs'})


def mkfs_nodes(cluster_size):
    """The -M a format sends: the nodes of the cluster, 2 to 64. The node takes the Block Groups
    its first dry run counts instead (64 at most), and this one only when that run names none."""
    return max(MKFS_NODES_MIN, min(MKFS_NODES_MAX, int(cluster_size or 0)))


def format_params(wwid, body):
    """({wwid, nodes, label}, None) of a format request, or (None, (status, error, code))."""
    if not ack_given(body):
        return None, (409, 'cetrafs is highly experimental in PegaProx and not recommended for production use; '
                           'send experimental_ack: true to format the LUN anyway', 'cetrafs_experimental_needs_ack')

    def bad(msg):
        return None, (400, msg, 'cetrafs_bad_request')
    if not isinstance(wwid, str) or not WWID_RE.fullmatch(wwid):
        return bad('This is not a WWID')
    nodes = body.get('nodes')
    if not isinstance(nodes, list) or not nodes or len(nodes) > 512 or \
            not all(isinstance(n, str) and _NODE.fullmatch(n) for n in nodes):
        return bad('nodes is a list of the node names the LUN was picked for')
    label = body.get('label')
    if label is not None and (not isinstance(label, str) or not LABEL_RE.fullmatch(label)):
        return bad('label: 1 to 32 of letters, digits, "_", "." and "-"')
    # typed as the list shows it: a slip of the finger formats nothing
    if body.get('confirm') != wwid:
        return bad('confirm: type the WWID of the LUN, exactly as the list shows it')
    return {'wwid': wwid, 'nodes': sorted(set(nodes)), 'label': label}, None


def format_request(wwid, device, size, m, label=None):
    """The stdin of FORMAT_SCRIPT."""
    if not WWID_RE.fullmatch(wwid or ''):
        raise ValueError('not a WWID')
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        raise ValueError('the size of the LUN is a number of bytes')
    if not isinstance(m, int) or not MKFS_NODES_MIN <= m <= MKFS_NODES_MAX:
        raise ValueError(f'-M is {MKFS_NODES_MIN} to {MKFS_NODES_MAX}')
    if label is not None and not LABEL_RE.fullmatch(label):
        raise ValueError('not a label')
    dev = check_device(device)
    if not dev.startswith('/dev/disk/by-id/') or dev.startswith('/dev/disk/by-id/dm-name-'):
        raise ValueError('PegaProx formats through the by-id path it picked')
    return f'WWID={wwid}\nDEVICE={dev}\nSIZE={size}\nNODES={m}\nLABEL={label or ""}\n'


def uuid_request(wwid, device):
    if not WWID_RE.fullmatch(wwid or ''):
        raise ValueError('not a WWID')
    return f'WWID={wwid}\nDEVICE={check_device(device)}\n'


# "128 zone groups", "zone groups: 128", "zone_groups=128", the same for block groups; and the
# summary of mkfs.cetra 0.11, "ZGs: 16, BGs: 39, BG size: 262144 blocks (1024 MiB)"
_GROUPS = {k: re.compile(rf'(?i)\b(?:([0-9]{{1,9}})\s+{k}[ _-]?groups?\b|{k}[ _-]?groups?\s*[:=]\s*([0-9]{{1,9}})|'
                         rf'{k[0]}gs\s*:\s*([0-9]{{1,9}}))')
           for k in ('zone', 'block')}
# what the format tells an admin when a LUN held data at either end
ZERO_ADVICE = ('the LUN held data: PegaProx formats only a LUN whose first and last 16 MiB are zero. Clear the '
               'LUN on the storage system (or delete it there and create it new), then read the LUNs again')


def _groups(lines, kind):
    """The count of the last line that says one: a second dry run says what mkfs.cetra makes."""
    got = None
    for ln in lines:
        m = _GROUPS[kind].search(ln)
        if m:
            got = int(next(g for g in m.groups() if g))
    return got


def format_result(rc, out):
    """{'ok', 'step', 'error_code', 'error', 'formatted', 'hits', 'log', 'dry_rc', 'mkfs_rc',
    'zone_groups', 'block_groups', 'slots'} of a FORMAT_SCRIPT answer. formatted: True once
    mkfs.cetra said 0, False where it never ran or refused before writing (exit 2 and 3), None
    where it may have written (a failure, a timeout, an answer without its result line).
    slots: the -M the node took, None before it said one."""
    raw = [ln.rstrip('\r') for ln in str(out or '').splitlines()]
    steps = [ln[5:] for ln in raw if ln.startswith('step ')]
    res = {'ok': False, 'step': steps[-1] if steps and steps[-1] in ('check', 'dry', 'mkfs') else 'check',
           'error_code': None, 'error': None, 'formatted': False, 'hits': [ln[4:][:300] for ln in raw
                                                                             if ln.startswith('hit ')][:20],
           'log': [ln[5:].strip()[:300] for ln in raw if ln.startswith('log: ')][-FORMAT_LOG_MAX:],
           'dry_rc': None, 'mkfs_rc': None, 'zone_groups': None, 'block_groups': None, 'slots': None}
    for ln in raw:
        m = re.fullmatch(r'(dry|mkfs) rc ([0-9]{1,3})', ln)
        if m:
            res[f'{m.group(1)}_rc'] = int(m.group(2))
        m = re.fullmatch(r'slots ([0-9]{1,2})', ln)
        if m and MKFS_NODES_MIN <= int(m.group(1)) <= MKFS_NODES_MAX:
            res['slots'] = int(m.group(1))
    dry = []
    if 'step dry' in raw:
        tail = raw[raw.index('step dry') + 1:]
        dry = [ln[5:] for ln in (tail[:tail.index('step mkfs')] if 'step mkfs' in tail else tail)
               if ln.startswith('log: ')]
    res['zone_groups'], res['block_groups'] = _groups(dry, 'zone'), _groups(dry, 'block')
    if res['step'] == 'mkfs':
        mrc = res['mkfs_rc']
        res['formatted'] = True if mrc == 0 else False if mrc in (2, 3) else None
    pp = [ln.split() for ln in raw if ln.startswith(('PP_OK ', 'PP_ERR '))]
    last = pp[-1] if pp else []
    if rc == 0 and last == ['PP_OK', 'formatted'] and res['mkfs_rc'] == 0:
        res.update(ok=True, step='mkfs', formatted=True)
        return res
    if len(last) == 2 and last[0] == 'PP_ERR' and last[1] in _FORMAT_ERRORS:
        code = last[1]
        res.update(error_code=code, step=_FORMAT_STEP[code], error=_FORMAT_ERRORS[code])
        if code == 'refused' and res['hits']:
            res['error'] += ': ' + '; '.join(res['hits'][:5])
            if any(h in ('head: not zero', 'tail: not zero') for h in res['hits']):
                res['error'] += '. ' + ZERO_ADVICE[0].upper() + ZERO_ADVICE[1:]
        elif code in ('dry-failed', 'mkfs-failed'):
            r = res[f"{res['step']}_rc"]
            res['error'] += f" (exit {r}: {MKFS_EXIT.get(r, 'killed at its time limit' if r in (124, 137) else '?')})"
        return res
    # MK Dec 2026 - no result line: the login broke off or timed out once the script ran, and the
    # lines that came say nothing of what came after them. Whether mkfs.cetra wrote is not known,
    # unless it said its exit before
    said = res['step'] == 'mkfs' and res['mkfs_rc'] in (0, 2, 3)
    res.update(error_code='unexpected', formatted=res['formatted'] if said else None,
               error='the node did not answer in time' if rc in (124, 255) else
               f'the format script ended with exit code {rc} and no result')
    return res


def uuid_result(rc, out):
    """{'ok', 'fstype', 'uuid', 'label', 'link', 'error_code', 'error'} of a UUID_SCRIPT answer."""
    raw = [ln.rstrip('\r') for ln in str(out or '').splitlines()]
    kv = {}
    for ln in raw:
        k, sep, v = ln.partition('=')
        if sep and k in ('fstype', 'uuid', 'label', 'link') and k not in kv:
            kv[k] = v
    uuid = kv.get('uuid')
    res = {'ok': False, 'fstype': None if kv.get('fstype') in (None, '-') else kv['fstype'][:32],
           'uuid': uuid.lower() if uuid and UUID_RE.fullmatch(uuid) else None,
           'label': kv.get('label') if kv.get('label') and LABEL_RE.fullmatch(kv['label']) else None,
           'link': kv.get('link') if kv.get('link') in ('same', 'other', 'none') else None,
           'error_code': None, 'error': None}
    pp = [ln.split() for ln in raw if ln.startswith(('PP_OK ', 'PP_ERR '))]
    last = pp[-1] if pp else []
    if rc == 0 and last == ['PP_OK', 'read']:
        res['ok'] = True
        return res
    if len(last) == 2 and last[0] == 'PP_ERR' and last[1] in _FORMAT_ERRORS:
        res.update(error_code=last[1], error=_FORMAT_ERRORS[last[1]])
        return res
    res.update(error_code='unexpected', error='the node did not answer in time' if rc in (124, 255) else
               f'the read ended with exit code {rc} and no result')
    return res
