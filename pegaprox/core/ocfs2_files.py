# -*- coding: utf-8 -*-
"""What PegaProx writes to the nodes of an OCFS2 domain, byte for byte - MK Nov 2026

Pure functions: checked values in, the exact text of a node file out. Nothing here logs in
anywhere or reads the database; a job hands in what ocfs2_state keeps and sends the result
through the node installer (packaging/ocfs2/ocfs2-install). Every value is checked again
here with the patterns of ocfs2_state, whoever checked it before: these strings end up in
files that run as root at every boot.

  cluster.conf      /etc/ocfs2/cluster.conf in the layout `o2cb add-heartbeat` writes it
                    (cluster, then the regions in the order given, then the nodes by number,
                    a tab before each key, an empty line after each stanza): the o2cb tool
                    rewrites what it finds the same way, so the sha256 - the domain's
                    generation - stays what PegaProx computed
  o2cb defaults     /etc/default/o2cb as o2cb.init writes it on enable and disable, all
                    seven keys, so a stop and start of o2cb leaves the same bytes behind.
                    Neither file carries a PegaProx header: the tools that rewrite them
                    would drop it, and the hash with it
  configfs text     the running cluster as the mount script and the verify step read it
                    from configfs, in one canonical text; its sha256 goes into domain.conf
  domain.conf       /etc/pegaprox/ocfs2/domain.conf for the SAN unit, the gate, the mount
                    script and the apt hook
  <storeid>.conf    one datastore for its mount unit
  fstab line        the /etc/fstab entry of a datastore; the installer puts a marker line
                    in front of it
  bundle            the node scripts and units of packaging/ocfs2: one version, which every
                    file carries in its version line, and one sha256 over all of them
  manifest          the stdin of the installer; parse_install() reads its answer

The paths and modes the installer accepts are its own fixed list; ALLOWED here is the same
list, and a test holds the two together.
"""

import base64
import hashlib
import ipaddress
import os
import re

from pegaprox.core import nodejobs
from pegaprox.core import ocfs2_state as S

CONF_FORMAT = 1
MANIFEST_FORMAT = 1

CLUSTER_CONF = '/etc/ocfs2/cluster.conf'
O2CB_DEFAULTS = '/etc/default/o2cb'
CONF_DIR = '/etc/pegaprox/ocfs2'
# the installer's copy of /etc/fstab from before the first PegaProx entry
FSTAB_ORIG = '/etc/fstab.pegaprox-orig'
DOMAIN_CONF = CONF_DIR + '/domain.conf'
BUNDLE_CONF = CONF_DIR + '/bundle.conf'
MOUNT_BASE = '/mnt/pve'
BY_ID = '/dev/disk/by-id/dm-uuid-mpath-'
# names a datastore cannot have: its .conf would be one of these
RESERVED_STOREIDS = ('domain', 'bundle')

O2NET_PORT = 7777
# the o2cb timeouts every domain gets; the threshold is the domain's own
IDLE_TIMEOUT_MS = 60000
KEEPALIVE_DELAY_MS = 2000
RECONNECT_DELAY_MS = 2000
LOCALALLOC_MIN_MB = 1

HEADER = '# Managed by PegaProx: written by its OCFS2 jobs, do not edit.'

# the shipped bundle: file in packaging/ocfs2, its path on the node, its mode there
BUNDLE_FILES = (
    ('ocfs2-san', '/usr/lib/pegaprox/ocfs2-san', 0o755),
    ('ocfs2-mount', '/usr/lib/pegaprox/ocfs2-mount', 0o755),
    ('ocfs2-gate', '/usr/lib/pegaprox/ocfs2-gate', 0o755),
    ('ocfs2-retry', '/usr/lib/pegaprox/ocfs2-retry', 0o755),
    ('ocfs2-apt-hook', '/usr/lib/pegaprox/ocfs2-apt-hook', 0o755),
    ('pegaprox-ocfs2-san.service', '/etc/systemd/system/pegaprox-ocfs2-san.service', 0o644),
    ('pegaprox-ocfs2@.service', '/etc/systemd/system/pegaprox-ocfs2@.service', 0o644),
    ('pegaprox-ocfs2-gate.service', '/etc/systemd/system/pegaprox-ocfs2-gate.service', 0o644),
    ('pegaprox-ocfs2-retry.service', '/etc/systemd/system/pegaprox-ocfs2-retry.service', 0o644),
    ('pegaprox-ocfs2-retry.timer', '/etc/systemd/system/pegaprox-ocfs2-retry.timer', 0o644),
    ('o2cb.service.d-50-pegaprox.conf', '/etc/systemd/system/o2cb.service.d/50-pegaprox.conf', 0o644),
    ('ocfs2.service.d-50-pegaprox.conf', '/etc/systemd/system/ocfs2.service.d/50-pegaprox.conf', 0o644),
    ('sysctl-90-pegaprox-ocfs2.conf', '/etc/sysctl.d/90-pegaprox-ocfs2.conf', 0o644),
    ('apt-90-pegaprox-ocfs2', '/etc/apt/apt.conf.d/90-pegaprox-ocfs2', 0o644),
)
INSTALLER = 'ocfs2-install'
RENDERED = {CLUSTER_CONF: 0o644, O2CB_DEFAULTS: 0o644, DOMAIN_CONF: 0o644, BUNDLE_CONF: 0o644}
ALLOWED = dict(RENDERED, **{path: mode for _src, path, mode in BUNDLE_FILES})

_VERSION_LINE = re.compile(r'^(?:#|//) PegaProx OCFS2 node bundle ([0-9]{1,6})$', re.M)
BUNDLE_FILE_MAX = 256 * 1024
INSTALL_TIMEOUT = 120
INSTALL_OUT_MAX = 64 * 1024
INSTALL_HEADER = '~~pp-ocfs2-install 1'
INSTALL_SENTINEL = re.compile(r'^~~end pp-ocfs2-install (ok|refused|failed) ([0-9]{1,6})$')
# 128 records of the installer, 1 MiB for one of them, 8 MiB in all
MANIFEST_RECORDS_MAX = 128
MANIFEST_LINE_MAX = 1024 * 1024
MANIFEST_MAX = 8 * 1024 * 1024

_PKG = re.compile(r'[a-z0-9][a-z0-9+.-]{0,63}')
_IQN = re.compile(r'iqn\.[0-9]{4}-[0-9]{2}\.[A-Za-z0-9.-]+(?::[A-Za-z0-9.:_-]{1,200})?'
                  r'|eui\.[0-9A-Fa-f]{16}|naa\.[0-9A-Fa-f]{16,32}')
_LABEL = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}')


class Ocfs2FilesError(ValueError):
    """A value PegaProx will not write to a node, or a shipped file that is not right."""

    def __init__(self, message, field=None):
        super().__init__(message)
        self.field = field


def _err(message, field=None):
    raise Ocfs2FilesError(message, field)


# ---------------------------------------------------------------------------
# single values
# ---------------------------------------------------------------------------

def check_name(name):
    if not isinstance(name, str) or not S.NAME_RE.fullmatch(name):
        _err('the cluster name is pp and 10 lowercase letters or digits', 'name')
    return name


def check_wwid(wwid):
    if not isinstance(wwid, str) or not S.WWID_RE.fullmatch(wwid):
        _err('that is no WWID', 'wwid')
    return wwid


def check_storeid(storeid):
    if not isinstance(storeid, str) or not S.STOREID_RE.fullmatch(storeid):
        _err('that is no storage id PegaProx mounts a datastore under', 'storeid')
    if storeid in RESERVED_STOREIDS:
        _err(f'{storeid} is a name PegaProx keeps for itself in {CONF_DIR}', 'storeid')
    return storeid


def check_node(node):
    if not isinstance(node, str) or not S.NODE_RE.fullmatch(node):
        _err('that is no node name', 'node')
    return node


def check_threshold(threshold):
    if type(threshold) is not int or not S.THRESHOLD_MIN <= threshold <= S.THRESHOLD_MAX:
        _err(f'the heartbeat threshold is a whole number from {S.THRESHOLD_MIN} to {S.THRESHOLD_MAX}',
             'threshold')
    return threshold


def check_region(region):
    out = S.canonical_uuid(region)
    if out is None:
        _err('a heartbeat region is a UUID', 'regions')
    return out


def check_ipv4(ip):
    """A unicast IPv4 in its written form: o2net and configfs take nothing else."""
    try:
        addr = ipaddress.IPv4Address(ip) if isinstance(ip, str) else None
    except ValueError:
        addr = None
    if addr is None or str(addr) != ip or addr.is_unspecified or addr.is_loopback or addr.is_multicast \
            or addr.is_reserved:
        _err('o2net needs a unicast IPv4 address of each node', 'ip')
    return ip


def check_sha256(value, field):
    if not isinstance(value, str) or not S.GENERATION_RE.fullmatch(value):
        _err(f'{field} is a sha256 in hex', field)
    return value


def check_size(value, field='size_bytes'):
    # below 10^18 bytes the scripts' arithmetic stays inside 64 bits
    if type(value) is not int or not 1 <= value < 10 ** 18:
        _err(f'{field} is a size in bytes', field)
    return value


def check_label(label):
    if not isinstance(label, str) or not _LABEL.fullmatch(label):
        _err('a volume label is up to 64 letters, digits, dots, dashes or underscores', 'label')
    return label


def check_package(name):
    if not isinstance(name, str) or not _PKG.fullmatch(name):
        _err('that is no Debian package name', 'packages')
    return name


def check_target(target):
    """('iqn', 'portal') from (iqn, portal), 'iqn@portal' or {'iqn', 'portal'}; the portal is
    IPv4:port or [IPv6]:port, as iscsiadm -p takes it."""
    if isinstance(target, dict):
        target = (target.get('iqn'), target.get('portal'))
    elif isinstance(target, str) and target.count('@') == 1:
        target = tuple(target.split('@'))
    if not isinstance(target, (tuple, list)) or len(target) != 2:
        _err('an iSCSI target is its IQN and a portal', 'targets')
    iqn, portal = target
    if not isinstance(iqn, str) or not _IQN.fullmatch(iqn):
        _err('that is no iSCSI target name', 'targets')
    # the pattern the node scripts read TARGETS with comes first: ipaddress alone takes a
    # zone id (fe80::1%eth0) with anything in it, a comma or a line end included
    if not isinstance(portal, str) or not S.TARGET_RE.fullmatch(f'{iqn}@{portal}'):
        _err('an iSCSI portal is an address and a port', 'targets')
    host, _sep, port = portal.rpartition(':')
    ok = port.isdigit() and 1 <= int(port) <= 65535 and str(int(port)) == port
    try:
        if host.startswith('[') and host.endswith(']'):
            ok = ok and isinstance(ipaddress.ip_address(host[1:-1]), ipaddress.IPv6Address)
        else:
            ok = ok and str(ipaddress.IPv4Address(host)) == host
    except ValueError:
        ok = False
    if not ok:
        _err('an iSCSI portal is an address and a port', 'targets')
    return iqn, portal


def device_path(wwid):
    """The one way PegaProx names a LUN on a node."""
    return BY_ID + check_wwid(wwid)


def mountpoint(storeid):
    return f'{MOUNT_BASE}/{check_storeid(storeid)}'


def datastore_conf_path(storeid):
    return f'{CONF_DIR}/{check_storeid(storeid)}.conf'


def mount_unit(storeid):
    return f'pegaprox-ocfs2@{check_storeid(storeid)}.service'


def sha256(text):
    data = text.encode('utf-8') if isinstance(text, str) else bytes(text)
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# o2cb
# ---------------------------------------------------------------------------

def _members(nodes):
    """[(number, name, ip)] sorted by number, every value checked, no number, name or
    address twice."""
    out = []
    for n in nodes or ():
        if not isinstance(n, dict):
            _err('a node is {node, number, ip}', 'nodes')
        number = n.get('number')
        if type(number) is not int or not 0 <= number <= S.NUMBER_MAX:
            _err(f'an o2cb node number is 0 to {S.NUMBER_MAX}', 'nodes')
        out.append((number, check_node(n.get('node')), check_ipv4(n.get('ip'))))
    if not out:
        _err('a domain has nodes', 'nodes')
    for i, what in ((0, 'number'), (1, 'name'), (2, 'address')):
        if len({m[i] for m in out}) != len(out):
            _err(f'two nodes of the domain have the same {what}', 'nodes')
    return sorted(out)


def _regions(regions):
    out = [check_region(r) for r in regions or ()]
    if len(set(out)) != len(out):
        _err('a heartbeat region is there twice', 'regions')
    if len(out) > S.HB_LUNS_MAX:
        _err(f'o2cb takes at most {S.HB_LUNS_MAX} heartbeat regions', 'regions')
    return out


def cluster_conf(name, nodes, regions):
    """/etc/ocfs2/cluster.conf of a global-heartbeat domain. `nodes` as ocfs2_state keeps them
    ([{'node', 'number', 'ip'}], any order), `regions` the UUIDs of the heartbeat LUNs in the
    order o2cb learnt them (the order of the domain's hb_luns)."""
    name = check_name(name)
    members = _members(nodes)
    lines = ['cluster:', f'\tname = {name}', '\theartbeat_mode = global', f'\tnode_count = {len(members)}', '']
    for r in _regions(regions):
        lines += ['heartbeat:', f'\tcluster = {name}', f'\tregion = {r}', '']
    for number, node, ip in members:
        lines += ['node:', f'\tcluster = {name}', f'\tnumber = {number}', f'\tip_port = {O2NET_PORT}',
                  f'\tip_address = {ip}', f'\tname = {node}', '']
    return '\n'.join(lines) + '\n'


# o2cb.init's write_sysconfig, comments and all: start and stop rewrite the file this way
_O2CB_DEFAULTS = """#
# This is a configuration file for automatic startup of the O2CB
# driver.  It is generated by running /etc/init.d/o2cb configure.
# On Debian based systems the preferred method is running
# 'dpkg-reconfigure ocfs2-tools'.
#

# O2CB_ENABLED: 'true' means to load the driver on boot.
O2CB_ENABLED=true

# O2CB_STACK: The name of the cluster stack backing O2CB.
O2CB_STACK=o2cb

# O2CB_BOOTCLUSTER: If not empty, the name of a cluster to start.
O2CB_BOOTCLUSTER={name}

# O2CB_HEARTBEAT_THRESHOLD: Iterations before a node is considered dead.
O2CB_HEARTBEAT_THRESHOLD={threshold}

# O2CB_IDLE_TIMEOUT_MS: Time in ms before a network connection is considered dead.
O2CB_IDLE_TIMEOUT_MS={idle}

# O2CB_KEEPALIVE_DELAY_MS: Max time in ms before a keepalive packet is sent
O2CB_KEEPALIVE_DELAY_MS={keepalive}

# O2CB_RECONNECT_DELAY_MS: Min time in ms between connection attempts
O2CB_RECONNECT_DELAY_MS={reconnect}

"""


def o2cb_defaults(name, threshold):
    """/etc/default/o2cb, which o2cb.init sources as root: only checked numbers and the
    checked cluster name go in."""
    return _O2CB_DEFAULTS.format(name=check_name(name), threshold=check_threshold(threshold),
                                 idle=IDLE_TIMEOUT_MS, keepalive=KEEPALIVE_DELAY_MS, reconnect=RECONNECT_DELAY_MS)


def configfs_text(name, threshold, nodes, regions):
    """The cluster as o2cb puts it into configfs once online, in the canonical text the node
    scripts compute from /sys/kernel/config/cluster/<name> (ocfs2-mount, the verify step):
    regions sorted, nodes by number."""
    name = check_name(name)
    lines = [f'cluster {name}', 'mode global', f'dead_threshold {check_threshold(threshold)}',
             f'idle_timeout_ms {IDLE_TIMEOUT_MS}', f'keepalive_delay_ms {KEEPALIVE_DELAY_MS}',
             f'reconnect_delay_ms {RECONNECT_DELAY_MS}']
    lines += [f'node {number} {node} {ip} {O2NET_PORT}' for number, node, ip in _members(nodes)]
    lines += [f'region {r}' for r in sorted(_regions(regions))]
    return '\n'.join(lines) + '\n'


# ---------------------------------------------------------------------------
# PegaProx's own files
# ---------------------------------------------------------------------------

def _list(values, check, field, low, high):
    out = [check(v) for v in values or ()]
    if not low <= len(out) <= high:
        _err(f'{field} has {low} to {high} entries', field)
    if len(set(out)) != len(out):
        _err(f'an entry of {field} is there twice', field)
    return out


def domain_conf(name, hb_wwids, targets=(), *, ha_maintenance=True, conf_sha256, configfs_sha256, held=()):
    """/etc/pegaprox/ocfs2/domain.conf. targets: the iSCSI targets the SAN unit logs in, as
    check_target takes them (none for FC); held: the packages the apt hook guards besides
    ocfs2-tools."""
    if not isinstance(ha_maintenance, bool):
        _err('ha_maintenance is true or false', 'ha_maintenance')
    wwids = _list(hb_wwids, check_wwid, 'hb_wwids', 1, S.HB_LUNS_MAX)
    tgts = _list(targets, lambda t: '@'.join(check_target(t)), 'targets', 0, 16)
    pkgs = _list(held, check_package, 'held', 0, 64)
    lines = [HEADER, f'FORMAT={CONF_FORMAT}', f'CLUSTER={check_name(name)}', f"HB_WWIDS={','.join(wwids)}",
             f"TARGETS={','.join(tgts)}", f'HA_MAINTENANCE={1 if ha_maintenance else 0}',
             f"CONF_SHA256={check_sha256(conf_sha256, 'conf_sha256')}",
             f"CONFIGFS_SHA256={check_sha256(configfs_sha256, 'configfs_sha256')}", f"HELD={','.join(pkgs)}"]
    return '\n'.join(lines) + '\n'


def datastore_conf(storeid, *, wwid, fs_uuid, cluster, min_size):
    """/etc/pegaprox/ocfs2/<storeid>.conf. min_size: the bytes the device must have at least,
    the size of the filesystem."""
    uuid = S.canonical_uuid(fs_uuid)
    if uuid is None:
        _err('fs_uuid is not a UUID', 'fs_uuid')
    lines = [HEADER, f'FORMAT={CONF_FORMAT}', f'STOREID={check_storeid(storeid)}', f'WWID={check_wwid(wwid)}',
             f'UUID={uuid}', f'CLUSTER={check_name(cluster)}', f'MOUNTPOINT={mountpoint(storeid)}',
             f'MIN_SIZE={check_size(min_size, "min_size")}']
    return '\n'.join(lines) + '\n'


FSTAB_OPTIONS = ('_netdev', 'noauto', 'noatime', 'nointr', 'errors=remount-ro', 'localalloc={la}',
                 'x-systemd.requires=o2cb.service', 'x-systemd.after=o2cb.service',
                 'x-systemd.before=pve-guests.service', 'x-systemd.before=pve-ha-lrm.service')


def fstab_line(storeid, wwid, localalloc_mb):
    """The /etc/fstab entry of a datastore, without line end. noauto keeps it out of
    remote-fs.target (its unit mounts it), the before= options order its mount unit ahead
    of the guests, so systemd stops them first at shutdown."""
    if type(localalloc_mb) is not int or not LOCALALLOC_MIN_MB <= localalloc_mb <= S.LOCALALLOC_MAX_MB:
        _err(f'localalloc is {LOCALALLOC_MIN_MB} to {S.LOCALALLOC_MAX_MB} MB', 'localalloc_mb')
    opts = ','.join(FSTAB_OPTIONS).format(la=localalloc_mb)
    return f'{device_path(wwid)} {mountpoint(storeid)} ocfs2 {opts} 0 0'


_FSTAB_RE = re.compile(r'(/dev/disk/by-id/dm-uuid-mpath-(\S+)) (/mnt/pve/(\S+)) ocfs2 (\S+) 0 0')


def _fstab_fields(storeid, line):
    m = _FSTAB_RE.fullmatch(line) if isinstance(line, str) else None
    if not m or m.group(4) != storeid:
        _err(f'that is no fstab entry of {storeid}', 'fstab')
    la = re.fullmatch(','.join(re.escape(o) for o in FSTAB_OPTIONS).replace(re.escape('{la}'), '([0-9]+)'),
                      m.group(5))
    if not la or fstab_line(storeid, m.group(2), int(la.group(1))) != line:
        _err(f'the fstab entry of {storeid} has options other than PegaProx sets', 'fstab')
    return line


# ---------------------------------------------------------------------------
# whole domains and datastores, from the rows of ocfs2_state
# ---------------------------------------------------------------------------

def domain_files(domain, targets=(), *, ha_maintenance=True, held=()):
    """{path: text} of cluster.conf, /etc/default/o2cb and domain.conf for `domain` as
    ocfs2_state.get_domain() returns it. Every heartbeat LUN needs its region by now: the
    files describe a domain whose heartbeat LUNs are formatted."""
    if not isinstance(domain, dict):
        _err('a domain is a dict', 'domain')
    luns = domain.get('hb_luns') or []
    if not luns or any(not isinstance(lun, dict) or not lun.get('region') for lun in luns):
        _err('every heartbeat LUN needs its region before the domain files can be written', 'hb_luns')
    name, threshold, nodes = domain.get('name'), domain.get('threshold'), domain.get('nodes')
    regions = [lun['region'] for lun in luns]
    conf = cluster_conf(name, nodes, regions)
    cfs = configfs_text(name, threshold, nodes, regions)
    return {
        CLUSTER_CONF: conf,
        O2CB_DEFAULTS: o2cb_defaults(name, threshold),
        DOMAIN_CONF: domain_conf(name, [lun['wwid'] for lun in luns], targets, ha_maintenance=ha_maintenance,
                                 conf_sha256=sha256(conf), configfs_sha256=sha256(cfs), held=held),
    }


def generation(domain):
    """The sha256 of the domain's cluster.conf: what ocfs2_domains.generation holds."""
    return sha256(cluster_conf(domain.get('name'), domain.get('nodes'),
                               [lun.get('region') for lun in domain.get('hb_luns') or []]))


def datastore_files(cluster, datastore):
    """({path: text}, fstab line) of one datastore row of ocfs2_state in the domain named
    `cluster`. MIN_SIZE is the size the datastore row records."""
    if not isinstance(datastore, dict):
        _err('a datastore is a dict', 'datastore')
    sid = datastore.get('storeid')
    conf = datastore_conf(sid, wwid=datastore.get('wwid'), fs_uuid=datastore.get('fs_uuid'), cluster=cluster,
                          min_size=datastore.get('size_bytes'))
    return {datastore_conf_path(sid): conf}, fstab_line(sid, datastore.get('wwid'), datastore.get('localalloc_mb'))


# ---------------------------------------------------------------------------
# the shipped bundle
# ---------------------------------------------------------------------------

def packaging_dir():
    """packaging/ocfs2 of this install: next to the pegaprox package in a checkout, in
    /usr/lib/pegaprox/packaging from the deb, /usr/libexec/pegaprox/packaging from the rpm,
    /app/packaging in the image."""
    return os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                        'packaging', 'ocfs2')


def _read_shipped(name):
    path = os.path.join(packaging_dir(), name)
    try:
        with open(path, 'rb') as fh:
            data = fh.read(BUNDLE_FILE_MAX + 1)
    except OSError:
        _err(f'packaging/ocfs2/{name} is not part of this install', 'bundle')
    if len(data) > BUNDLE_FILE_MAX:
        _err(f'packaging/ocfs2/{name} is larger than a node script is', 'bundle')
    return data


def bundle():
    """{'version': int, 'sha256': hex, 'files': [{'path', 'mode', 'sha256', 'data' (bytes)}]}
    of the node scripts and units this PegaProx ships. Ocfs2FilesError when one is missing,
    lacks its version line or carries another version than the rest."""
    files, versions = [], set()
    for src, path, mode in BUNDLE_FILES:
        data = _read_shipped(src)
        try:
            text = data.decode('ascii')
        except UnicodeDecodeError:
            _err(f'packaging/ocfs2/{src} is not plain ASCII', 'bundle')
        m = _VERSION_LINE.search('\n'.join(text.split('\n')[:3]))
        if not m:
            _err(f'packaging/ocfs2/{src} has no version line', 'bundle')
        versions.add(int(m.group(1)))
        files.append({'path': path, 'mode': mode, 'sha256': sha256(data), 'data': data})
    if len(versions) != 1:
        _err('the shipped node scripts carry different versions: ' + ', '.join(map(str, sorted(versions))), 'bundle')
    files.sort(key=lambda f: f['path'])
    digest = sha256(''.join(f"{f['path']} {f['mode']:04o} {f['sha256']}\n" for f in files))
    return {'version': versions.pop(), 'sha256': digest, 'files': files}


def bundle_stamp(b=None):
    """/etc/pegaprox/ocfs2/bundle.conf: the version and sha256 of the bundle installed with
    it, which the status probe reads with the other .conf files there."""
    b = b or bundle()
    return '\n'.join([HEADER, f'FORMAT={CONF_FORMAT}', f"VERSION={b['version']}", f"SHA256={b['sha256']}"]) + '\n'


def bundle_files(b=None):
    """{path: bytes} of the whole bundle plus its stamp, for manifest()."""
    b = b or bundle()
    out = {f['path']: f['data'] for f in b['files']}
    out[BUNDLE_CONF] = bundle_stamp(b).encode('ascii')
    return out


def installer_script():
    """The text of the node installer, run through NodeShell.run with a manifest as data."""
    data = _read_shipped(INSTALLER)
    if not data.startswith(b'#!/bin/bash\n'):
        _err('packaging/ocfs2/ocfs2-install is not the installer', 'bundle')
    return data.decode('ascii')


# ---------------------------------------------------------------------------
# the manifest and the answer to it
# ---------------------------------------------------------------------------

def mode_of(path):
    """The mode the installer writes `path` with, None for a path it refuses."""
    if path in ALLOWED:
        return ALLOWED[path]
    if isinstance(path, str) and path.startswith(CONF_DIR + '/') and path.endswith('.conf'):
        sid = path[len(CONF_DIR) + 1:-5]
        if S.STOREID_RE.fullmatch(sid) and sid not in RESERVED_STOREIDS:
            return 0o644
    return None


def manifest(files=None, removals=(), fstab_set=None, fstab_remove=(), check=False, releases=(), fstab_orig=False):
    """The stdin of the installer. files {path: str|bytes} to write (the mode is the one the
    installer's list gives the path), removals [path], fstab_set {storeid: fstab_line()},
    fstab_remove [storeid]; check=True only compares. releases [path] are removals that
    leave a file PegaProx did not write in place ("foreign") instead of failing on it.
    fstab_orig=True adds a last record for FSTAB_ORIG: with no PegaProx entry left in
    /etc/fstab, the copy goes where it matches the file (a teardown sends it, for a copy an
    older run left behind).
    Returns (text, keys): keys are what each answer line names, in order, for
    parse_install()."""
    records, keys = [], []
    for path in sorted(files or {}):
        mode = mode_of(path)
        if mode is None:
            _err(f'{path!r} is not a path the node installer writes', 'files')
        data = files[path]
        data = data.encode('utf-8') if isinstance(data, str) else bytes(data)
        if len(data) > BUNDLE_FILE_MAX:
            _err(f'{path} is larger than the installer takes', 'files')
        records.append(f"file {path} {mode:04o} {sha256(data)} {base64.b64encode(data).decode('ascii')}")
        keys.append(path)
    for path in removals or ():
        if mode_of(path) is None:
            _err(f'{path!r} is not a path the node installer removes', 'removals')
        records.append(f'remove {path}')
        keys.append(path)
    for path in releases or ():
        if mode_of(path) is None:
            _err(f'{path!r} is not a path the node installer removes', 'releases')
        records.append(f'release {path}')
        keys.append(path)
    for sid in sorted(fstab_set or {}):
        line = _fstab_fields(check_storeid(sid), (fstab_set or {})[sid])
        records.append(f'fstab-set {sid} {line}')
        keys.append(f'fstab {sid}')
    for sid in fstab_remove or ():
        records.append(f'fstab-remove {check_storeid(sid)}')
        keys.append(f'fstab {sid}')
    if fstab_orig:
        records.append('fstab-orig')
        keys.append('fstab-orig')
    if len(set(keys)) != len(keys):
        _err('the manifest would name one file or fstab entry twice', 'files')
    if not records:
        _err('a manifest without records changes nothing', 'files')
    if len(records) > MANIFEST_RECORDS_MAX or max(len(r) for r in records) >= MANIFEST_LINE_MAX:
        _err('the manifest is larger than the installer takes', 'files')
    text = '\n'.join([f'pegaprox-ocfs2-manifest {MANIFEST_FORMAT}', 'mode check' if check else 'mode apply']
                     + records + [f'end {len(records)}']) + '\n'
    if len(text) > MANIFEST_MAX:
        _err('the manifest is larger than the installer takes', 'files')
    return text, keys


_ANSWER = re.compile(r'^(written|unchanged|same|differs|missing|restored|removed|absent|present|foreign) '
                     r'(/[A-Za-z0-9@._/-]{1,200}?)( original-kept)?$')
_ANSWER_FSTAB = re.compile(r'^(set|unchanged|same|differs|missing|removed|absent|present) fstab '
                           r'([A-Za-z][A-Za-z0-9_.-]{0,62}[A-Za-z0-9])( original-(kept|dropped|differs))?$')
# what an fstab line may say of FSTAB_ORIG: a fresh copy with the first entry, and once no
# entry is left, whether the copy went or stays because the file differs from it now
_FSTAB_ORIG = {'set': ('kept',), 'removed': ('dropped', 'differs'), 'absent': ('dropped', 'differs')}
# the fstab-orig record: no word when there is no copy or a PegaProx entry still uses it
_ANSWER_ORIG = re.compile(r'^checked fstab-orig( original-(dropped|differs))?$')
_PROBLEM = re.compile(r'^(refused|failed) ([\x20-\x7e]{1,600})$')
CHANGES = ('written', 'restored', 'removed', 'set')


def _install_unreadable(error):
    return {'ok': False, 'status': None, 'changed': None, 'error': error, 'entries': []}


def parse_install(rc, out, err='', keys=None):
    """The answer of the installer: {'ok', 'status' ('ok' | 'refused' | 'failed' | None),
    'changed' (files written, restored, removed, fstab entries set; or differences found in
    check mode), 'error' (str|None), 'entries' [{'key', 'result', 'original_kept',
    'fstab_orig'}]}. fstab_orig is None but on an fstab line that names FSTAB_ORIG: 'kept'
    (a fresh copy with the first entry, original_kept too), 'dropped' (no entry left and
    the copy matched the file, so it went) or 'differs' (no entry left, the copy stays).
    The fstab-orig record answers with the key 'fstab-orig' and the result 'checked'.

    ok only for an exit 0 with the whole frame, status ok, nothing refused or failed, and,
    with `keys` from manifest(), exactly one answer line for each record in their order.
    Anything short of that (a cut answer, a line that is none of the installer's) is a
    failure: never "nothing to do"."""
    if type(rc) is not int:
        return _install_unreadable('the installer gave no exit status')
    if rc == 124:
        return _install_unreadable(f'the installer did not finish within {INSTALL_TIMEOUT} s')
    lines = str(out or '').split('\n')
    starts = [i for i, ln in enumerate(lines) if ln.rstrip('\r') == INSTALL_HEADER]
    if not starts:
        said = nodejobs.short(err, 200)
        return _install_unreadable(f'the installer did not start (exit code {rc})' + (f': {said}' if said else ''))
    body = lines[starts[-1] + 1:]
    while body and not body[-1].strip():
        body.pop()
    m = INSTALL_SENTINEL.match(body[-1]) if body else None
    if not m:
        return _install_unreadable('the installer did not come to its end')
    status, changed = m.group(1), int(m.group(2))
    entries, problem = [], None
    for line in body[:-1]:
        a = _ANSWER.match(line)
        f = _ANSWER_FSTAB.match(line) if not a else None
        o = _ANSWER_ORIG.match(line) if not (a or f) else None
        p = _PROBLEM.match(line) if not (a or f or o) else None
        if a:
            entries.append({'key': a.group(2), 'result': a.group(1), 'original_kept': bool(a.group(3)),
                            'fstab_orig': None})
        elif f:
            orig = f.group(4)
            if orig and orig not in _FSTAB_ORIG.get(f.group(1), ()):
                return _install_unreadable('a line of the installer\'s answer is none it prints')
            entries.append({'key': f'fstab {f.group(2)}', 'result': f.group(1), 'original_kept': orig == 'kept',
                            'fstab_orig': orig})
        elif o:
            entries.append({'key': 'fstab-orig', 'result': 'checked', 'original_kept': False,
                            'fstab_orig': o.group(2)})
        elif p and problem is None:
            problem = f'{p.group(1)}: {p.group(2)}'
        else:
            return _install_unreadable('a line of the installer\'s answer is none it prints')
    out_ = {'ok': False, 'status': status, 'changed': changed, 'error': problem, 'entries': entries}
    if status != 'ok' or rc != 0:
        out_['error'] = problem or f'the installer ended {status} (exit code {rc})'
        return out_
    if problem:
        return out_
    if keys is not None and [e['key'] for e in entries] != list(keys):
        out_['error'] = 'the installer did not answer for every record of the manifest'
        return out_
    if sum(1 for e in entries if e['result'] in CHANGES or (e['result'] in ('differs', 'missing', 'present')))\
            != changed:
        out_['error'] = 'the installer\'s count does not match its lines'
        return out_
    out_['ok'] = True
    return out_


def run_install(shell, text, keys=None, timeout=INSTALL_TIMEOUT):
    """The installer with the manifest `text` on the node behind `shell`, parsed."""
    try:
        rc, out, err = shell.run(installer_script(), data=text, timeout=timeout, limit=INSTALL_OUT_MAX)
    except Ocfs2FilesError:
        raise
    except Exception as e:
        return _install_unreadable(f'the installer could not run ({type(e).__name__})')
    return parse_install(rc, out, err, keys)
