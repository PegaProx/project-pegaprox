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
                    generation - stays what PegaProx computed. The order of the regions is
                    the one o2cb learnt them in: it appends a region it adds, drops one
                    where it stands, and a region added again goes last. ocfs2_state keeps
                    that order as the place of each region (regions_of)
  o2cb defaults     /etc/default/o2cb as o2cb.init writes it on enable and disable, all
                    seven keys, so a stop and start of o2cb leaves the same bytes behind.
                    Neither file carries a PegaProx header: the tools that rewrite them
                    would drop it, and the hash with it
  configfs text     the running cluster as the mount script and the verify step read it
                    from configfs, in one canonical text; its sha256 goes into domain.conf
  domain.conf       /etc/pegaprox/ocfs2/domain.conf for the SAN unit, the gate, the mount
                    script and the apt hook. FORMAT 2 names the volume of each region LUN
                    and takes two hashes of each kind while the nodes move from one
                    cluster.conf to the next; FORMAT 1 is what older node scripts read
  <storeid>.conf    one datastore for its mount unit; FORMAT 2 only while it is held
                    offline (fsck, a slot change), which older scripts would not read
  reclaim           the datastores whose daily trim is off
  jfence            whether a node whose journal of a cluster mount aborted fences itself
                    (ocfs2_state.SWITCH_JOURNAL_FENCE); the node script reads it at each abort
  vmlock            whether the VM start guard of the nodes holds the images of the VMs that
                    run there (ocfs2_state.SWITCH_VM_START_GUARD); its hook, holders and
                    reconcile read it each time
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
CONF_FORMATS = (1, 2)
# while the nodes go from one cluster.conf to the next, either one is the domain's
HASHES_MAX = 2
MANIFEST_FORMAT = 1

CLUSTER_CONF = '/etc/ocfs2/cluster.conf'
O2CB_DEFAULTS = '/etc/default/o2cb'
CONF_DIR = '/etc/pegaprox/ocfs2'
# the installer's copy of /etc/fstab from before the first PegaProx entry
FSTAB_ORIG = '/etc/fstab.pegaprox-orig'
DOMAIN_CONF = CONF_DIR + '/domain.conf'
BUNDLE_CONF = CONF_DIR + '/bundle.conf'
# no .conf: the mount and gate scripts take every .conf in CONF_DIR for a datastore
RECLAIM_CONF = CONF_DIR + '/reclaim'
RECLAIM_FORMAT = 1
# no .conf either; without it, or with one it cannot read, a node fences
JFENCE_CONF = CONF_DIR + '/jfence'
JFENCE_FORMAT = 1
# the VM start guard reads it the same way: without it, or with one it cannot read, it is on
VMLOCK_CONF = CONF_DIR + '/vmlock'
VMLOCK_FORMAT = 1
# the hookscript of a guarded VM: this file in the storage SNIPPET_STORAGE, a directory storage
# on each domain node, where the guard of each node keeps a copy of its own. Never on a datastore:
# root runs it at every start, and a host with the LUN outside the cluster could change it there
SNIPPET = 'pegaprox-ocfs2-vmlock.sh'
SNIPPET_STORAGE = 'pegaprox-snippets'
SNIPPET_DIR = '/var/lib/pegaprox-ocfs2/hookscripts'
SNIPPET_PATH = f'{SNIPPET_DIR}/snippets/{SNIPPET}'
HOOKSCRIPT = f'{SNIPPET_STORAGE}:snippets/{SNIPPET}'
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
    ('ocfs2-hbwatch', '/usr/lib/pegaprox/ocfs2-hbwatch', 0o755),
    ('pegaprox-ocfs2-hbwatch.service', '/etc/systemd/system/pegaprox-ocfs2-hbwatch.service', 0o644),
    ('ocfs2-fsck', '/usr/lib/pegaprox/ocfs2-fsck', 0o755),
    ('pegaprox-ocfs2-fsck@.service', '/etc/systemd/system/pegaprox-ocfs2-fsck@.service', 0o644),
    ('ocfs2-trim', '/usr/lib/pegaprox/ocfs2-trim', 0o755),
    ('pegaprox-ocfs2-trim.service', '/etc/systemd/system/pegaprox-ocfs2-trim.service', 0o644),
    ('pegaprox-ocfs2-trim.timer', '/etc/systemd/system/pegaprox-ocfs2-trim.timer', 0o644),
    ('ocfs2-jfence', '/usr/lib/pegaprox/ocfs2-jfence', 0o755),
    ('pegaprox-ocfs2-jfence.service', '/etc/systemd/system/pegaprox-ocfs2-jfence.service', 0o644),
    ('ocfs2-vmlock', '/usr/lib/pegaprox/ocfs2-vmlock', 0o755),
    (SNIPPET, '/usr/lib/pegaprox/' + SNIPPET, 0o755),
    ('pegaprox-ocfs2-vmlock.service', '/etc/systemd/system/pegaprox-ocfs2-vmlock.service', 0o644),
    ('pegaprox-ocfs2-vmlock.timer', '/etc/systemd/system/pegaprox-ocfs2-vmlock.timer', 0o644),
)
# The units of the bundle a domain node runs, each with how it comes up there: 'enable'
# (the boot starts it, or the job that needs it first), 'enable-now' (started at once as
# well) and 'restart-on-update' (enable-now, and restarted once the node scripts are
# replaced: a process that runs keeps the old script). Templates are not listed: the
# datastore and fsck units run per datastore, the trim service from its timer
NODE_UNIT_MODES = ('enable', 'enable-now', 'restart-on-update')
NODE_UNITS = (
    ('pegaprox-ocfs2-san.service', 'enable'),
    ('pegaprox-ocfs2-gate.service', 'enable'),
    ('pegaprox-ocfs2-retry.timer', 'enable-now'),
    ('pegaprox-ocfs2-hbwatch.service', 'restart-on-update'),
    ('pegaprox-ocfs2-jfence.service', 'restart-on-update'),
    ('pegaprox-ocfs2-trim.timer', 'enable-now'),
    ('pegaprox-ocfs2-vmlock.timer', 'enable-now'),
)
INSTALLER = 'ocfs2-install'
RENDERED = {CLUSTER_CONF: 0o644, O2CB_DEFAULTS: 0o644, DOMAIN_CONF: 0o644, BUNDLE_CONF: 0o644, RECLAIM_CONF: 0o644,
            JFENCE_CONF: 0o644, VMLOCK_CONF: 0o644}
ALLOWED = dict(RENDERED, **{path: mode for _src, path, mode in BUNDLE_FILES})
# every file a domain node holds that is no datastore's own, for the jobs that set a node
# up or take it back
NODE_FILES = tuple(sorted(ALLOWED))

# the offline hold of a datastore in its <storeid>.conf
OFFLINE_REASONS = ('fsck', 'slots')
FSCK_MODES = ('check', 'repair')
OFFLINE_KEYS = ('reason', 'id', 'since', 'mode', 'node', 'remount', 'reenable')
REENABLE_MAX = 16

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
    if len(out) > S.REGIONS_MAX:
        _err(f'o2cb takes at most {S.REGIONS_MAX} heartbeat regions', 'regions')
    return out


def regions_of(domain):
    """[(wwid, uuid)] of the domain's regions in the order o2cb learnt them, from
    domain['regions'] as ocfs2_state keeps them (each with its wwid, uuid and position).
    Ocfs2FilesError when there is none or one is not right: no node file describes a
    domain without a heartbeat region."""
    regions = domain.get('regions') if isinstance(domain, dict) else None
    if not isinstance(regions, list) or not regions:
        _err('a domain has one heartbeat region at least', 'regions')
    if len(regions) > S.REGIONS_MAX:
        _err(f'o2cb takes at most {S.REGIONS_MAX} heartbeat regions', 'regions')
    placed = []
    for r in regions:
        if not isinstance(r, dict) or type(r.get('position')) is not int or r['position'] < 1 \
                or not isinstance(r.get('wwid'), str) or not S.WWID_RE.fullmatch(r['wwid']):
            _err('a region is its wwid, uuid and place', 'regions')
        placed.append((r['position'], r['wwid'], check_region(r.get('uuid'))))
    placed.sort()
    for i, what in ((0, 'place'), (1, 'LUN'), (2, 'region')):
        if len({p[i] for p in placed}) != len(placed):
            _err(f'two regions of the domain have the same {what}', 'regions')
    return [(w, u) for _p, w, u in placed]


def cluster_conf(name, nodes, regions):
    """/etc/ocfs2/cluster.conf of a global-heartbeat domain. `nodes` as ocfs2_state keeps them
    ([{'node', 'number', 'ip'}], any order), `regions` the region UUIDs in the order o2cb
    learnt them (regions_of)."""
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


def _hashes(value, field, fmt):
    """One sha256, or in FORMAT 2 up to two of them, as the comma list domain.conf holds."""
    if isinstance(value, str):
        value = [value]
    elif fmt == 1 or not isinstance(value, (list, tuple)):
        _err(f'{field} is one sha256 in FORMAT 1, one or two in FORMAT 2', field)
    return ','.join(_list(value, lambda v: check_sha256(v, field), field, 1, HASHES_MAX))


def domain_conf(name, region_wwids, targets=(), *, ha_maintenance=True, conf_sha256, configfs_sha256, held=(),
                region_uuids=None, fmt=CONF_FORMAT):
    """/etc/pegaprox/ocfs2/domain.conf. region_wwids: the region LUNs in the order o2cb
    learnt them; targets: the iSCSI targets the SAN unit logs in, as check_target takes them
    (none for FC); held: the packages the apt hook guards besides ocfs2-tools.

    FORMAT 2 adds REGION_UUIDS, the volume each region LUN must carry in the same order,
    and takes one or two hashes of each kind (the cluster.conf the nodes have and the one
    they go to). FORMAT 1 has one hash each and no UUIDs; node scripts of bundle 1 read
    nothing else."""
    if type(fmt) is not int or fmt not in CONF_FORMATS:
        _err('domain.conf is FORMAT 1 or 2', 'fmt')
    if not isinstance(ha_maintenance, bool):
        _err('ha_maintenance is true or false', 'ha_maintenance')
    wwids = _list(region_wwids, check_wwid, 'region_wwids', 1, S.REGIONS_MAX)
    tgts = _list(targets, lambda t: '@'.join(check_target(t)), 'targets', 0, 16)
    pkgs = _list(held, check_package, 'held', 0, 64)
    lines = [HEADER, f'FORMAT={fmt}', f'CLUSTER={check_name(name)}', f"HB_WWIDS={','.join(wwids)}"]
    if fmt == 1 and region_uuids is not None:
        _err('FORMAT 1 names no region UUIDs', 'region_uuids')
    if fmt == 2:
        uuids = _list(region_uuids, check_region, 'region_uuids', 1, S.REGIONS_MAX)
        if len(uuids) != len(wwids):
            _err('domain.conf names one region UUID for each region LUN', 'region_uuids')
        lines.append(f"REGION_UUIDS={','.join(uuids)}")
    lines += [f"TARGETS={','.join(tgts)}", f'HA_MAINTENANCE={1 if ha_maintenance else 0}',
              f"CONF_SHA256={_hashes(conf_sha256, 'conf_sha256', fmt)}",
              f"CONFIGFS_SHA256={_hashes(configfs_sha256, 'configfs_sha256', fmt)}", f"HELD={','.join(pkgs)}"]
    return '\n'.join(lines) + '\n'


_OFFLINE_ID = re.compile(r'[0-9a-f]{16}')


def _storage_id(sid):
    # a PVE storage on the mount, which need not be a datastore: no check of the names
    # PegaProx keeps in CONF_DIR
    if not isinstance(sid, str) or not S.STOREID_RE.fullmatch(sid):
        _err('that is no storage id', 'offline')
    return sid


def _offline_lines(offline):
    """The keys of an offline hold, in the order the node scripts expect them after
    MIN_SIZE: why, which hold, since when, how fsck runs and where, whether PegaProx mounts
    it again, and the PVE storages it switched off."""
    if not isinstance(offline, dict) or set(offline) != set(OFFLINE_KEYS):
        _err('an offline hold is {' + ', '.join(OFFLINE_KEYS) + '}', 'offline')
    o = offline
    if o['reason'] not in OFFLINE_REASONS:
        _err('a datastore is held offline for fsck or a slot change', 'offline')
    if not isinstance(o['id'], str) or not _OFFLINE_ID.fullmatch(o['id']):
        _err('the id of an offline hold is 16 hex digits', 'offline')
    if type(o['since']) is not int or not 0 <= o['since'] < 10 ** 12:
        _err('since is a time in whole seconds', 'offline')
    if o['mode'] not in FSCK_MODES:
        _err('fsck checks or repairs', 'offline')
    if not isinstance(o['remount'], bool):
        _err('remount is true or false', 'offline')
    if not isinstance(o['reenable'], (list, tuple)):
        _err('reenable is a list of storage ids', 'offline')
    reenable = _list(o['reenable'], _storage_id, 'reenable', 0, REENABLE_MAX)
    return [f"OFFLINE={o['reason']}", f"OFFLINE_ID={o['id']}", f"OFFLINE_SINCE={o['since']}",
            f"FSCK_MODE={o['mode']}", f"FSCK_NODE={check_node(o['node'])}", f"REMOUNT={1 if o['remount'] else 0}",
            f"REENABLE={','.join(reenable)}"]


def datastore_conf(storeid, *, wwid, fs_uuid, cluster, min_size, offline=None):
    """/etc/pegaprox/ocfs2/<storeid>.conf. min_size: the bytes the device must have at least,
    the size of the filesystem. offline {'reason', 'id', 'since', 'mode', 'node', 'remount',
    'reenable'} holds it offline: its mount unit leaves it alone and the gate does not miss
    it. Only then is it FORMAT 2, so a node with older scripts still reads every other."""
    uuid = S.canonical_uuid(fs_uuid)
    if uuid is None:
        _err('fs_uuid is not a UUID', 'fs_uuid')
    lines = [HEADER, f'FORMAT={CONF_FORMAT if offline is None else 2}', f'STOREID={check_storeid(storeid)}',
             f'WWID={check_wwid(wwid)}', f'UUID={uuid}', f'CLUSTER={check_name(cluster)}',
             f'MOUNTPOINT={mountpoint(storeid)}', f'MIN_SIZE={check_size(min_size, "min_size")}']
    if offline is not None:
        lines += _offline_lines(offline)
    return '\n'.join(lines) + '\n'


def reclaim_conf(datastores):
    """/etc/pegaprox/ocfs2/reclaim: the datastores of the domain whose daily trim is off, as
    ocfs2_state keeps them (one without space_reclaim trims)."""
    off, seen = [], set()
    for ds in datastores or ():
        if not isinstance(ds, dict):
            _err('a datastore is a dict', 'datastores')
        sid = check_storeid(ds.get('storeid'))
        if sid in seen:
            _err(f'{sid} is there twice', 'datastores')
        seen.add(sid)
        mode = ds.get('space_reclaim', 'daily')
        if mode not in S.RECLAIM_MODES:
            _err("space_reclaim is 'daily' or 'off'", 'space_reclaim')
        if mode == 'off':
            off.append(sid)
    return '\n'.join([HEADER, f'FORMAT={RECLAIM_FORMAT}', f"OFF={','.join(sorted(off))}"]) + '\n'


def jfence_conf(on):
    """/etc/pegaprox/ocfs2/jfence: whether a node fences itself once JBD2 aborted its journal of
    an OCFS2 cluster mount, as ocfs2_state.journal_fence_on() says."""
    if not isinstance(on, bool):
        _err('the journal fence is on or off', 'journal_fence')
    return '\n'.join([HEADER, f'FORMAT={JFENCE_FORMAT}', f'FENCE={1 if on else 0}']) + '\n'


def vmlock_conf(on):
    """/etc/pegaprox/ocfs2/vmlock: whether the VM start guard of a node holds the images of the
    VMs it runs, as ocfs2_state.vm_start_guard_on() says."""
    if not isinstance(on, bool):
        _err('the VM start guard is on or off', 'vm_start_guard')
    return '\n'.join([HEADER, f'FORMAT={VMLOCK_FORMAT}', f'GUARD={1 if on else 0}']) + '\n'


# X-fstrim.notrim last: the node's own fstrim.timer leaves the volume to ocfs2-trim, which
# trims it from one node a night instead of from every node
FSTAB_OPTIONS = ('_netdev', 'noauto', 'noatime', 'nointr', 'errors=remount-ro', 'localalloc={la}',
                 'x-systemd.requires=o2cb.service', 'x-systemd.after=o2cb.service',
                 'x-systemd.before=pve-guests.service', 'x-systemd.before=pve-ha-lrm.service',
                 'X-fstrim.notrim')
# MK Dec 2026 - OCFS2 mounts with barrier=0 unless told: no journal commit and no fsync of a guest
# then ends in a cache flush of the LUN. A datastore with write barriers gets the option right
# after its window; one without keeps the line older versions wrote, byte for byte. A remount
# reads the options of this line again, so the line is what a live switch rests on
BARRIER_OPTION = 'barrier=1'


def fstab_options(localalloc_mb, barrier=False):
    opts = list(FSTAB_OPTIONS)
    if barrier:
        opts.insert(opts.index('localalloc={la}') + 1, BARRIER_OPTION)
    return ','.join(opts).format(la=localalloc_mb)


def fstab_line(storeid, wwid, localalloc_mb, barrier=False):
    """The /etc/fstab entry of a datastore, without line end. noauto keeps it out of
    remote-fs.target (its unit mounts it), the before= options order its mount unit ahead
    of the guests, so systemd stops them first at shutdown. barrier: the datastore's
    write barriers (ocfs2_state write_barrier)."""
    if type(localalloc_mb) is not int or not LOCALALLOC_MIN_MB <= localalloc_mb <= S.LOCALALLOC_MAX_MB:
        _err(f'localalloc is {LOCALALLOC_MIN_MB} to {S.LOCALALLOC_MAX_MB} MB', 'localalloc_mb')
    if not isinstance(barrier, bool):
        _err('write barriers are on or off', 'write_barrier')
    return f'{device_path(wwid)} {mountpoint(storeid)} ocfs2 {fstab_options(localalloc_mb, barrier)} 0 0'


_FSTAB_RE = re.compile(r'(/dev/disk/by-id/dm-uuid-mpath-(\S+)) (/mnt/pve/(\S+)) ocfs2 (\S+) 0 0')


def _fstab_fields(storeid, line):
    """`line` when it is exactly what fstab_line() renders for `storeid`. An entry of an
    older PegaProx (without X-fstrim.notrim) is no such line; the node installer refuses it
    as well, and "Update node scripts" replaces those on the nodes."""
    m = _FSTAB_RE.fullmatch(line) if isinstance(line, str) else None
    if not m or m.group(4) != storeid:
        _err(f'that is no fstab entry of {storeid}', 'fstab')
    la = re.fullmatch(','.join(re.escape(o) for o in FSTAB_OPTIONS).replace(
        re.escape('{la}'), f'([0-9]+)(,{re.escape(BARRIER_OPTION)})?'), m.group(5))
    if not la or fstab_line(storeid, m.group(2), int(la.group(1)), barrier=la.group(2) is not None) != line:
        _err(f'the fstab entry of {storeid} has options other than PegaProx sets', 'fstab')
    return line


# ---------------------------------------------------------------------------
# whole domains and datastores, from the rows of ocfs2_state
# ---------------------------------------------------------------------------

def _confs(domain):
    """(cluster.conf, configfs text, [(wwid, uuid)]) of a domain dict."""
    if not isinstance(domain, dict):
        _err('a domain is a dict', 'domain')
    regions = regions_of(domain)
    uuids = [u for _w, u in regions]
    name, threshold, nodes = domain.get('name'), domain.get('threshold'), domain.get('nodes')
    return cluster_conf(name, nodes, uuids), configfs_text(name, threshold, nodes, uuids), regions


def domain_files(domain, targets=(), *, ha_maintenance=True, held=(), fmt=CONF_FORMAT, transition_to=None):
    """{path: text} of cluster.conf, /etc/default/o2cb and domain.conf for `domain` as
    ocfs2_state.get_domain() returns it, its regions from regions_of.

    transition_to, a domain dict of the state a job moves the nodes to, gives the files of
    the way there: cluster.conf of that state, and a FORMAT 2 domain.conf with the region
    LUNs of both (those the next state adds go last) and the hashes of both, so a node is
    right with either while the change runs. The SAN unit waits only for the LUNs whose
    region the node's cluster.conf names, so a region dropped because its LUN died does not
    hold a node back that already has the cluster.conf without it."""
    conf, cfs, regions = _confs(domain)
    name, threshold = domain.get('name'), domain.get('threshold')
    confs, cfss = [sha256(conf)], [sha256(cfs)]
    if transition_to is not None:
        if fmt != 2:
            _err('only FORMAT 2 holds two states at once', 'fmt')
        if not isinstance(transition_to, dict) or transition_to.get('name') != name \
                or transition_to.get('threshold') != threshold:
            _err('a change keeps the cluster name and the threshold', 'transition_to')
        conf, cfs, after = _confs(transition_to)
        uuid_of, lun_of = dict(regions), {u: w for w, u in regions}
        for w, u in after:
            if uuid_of.get(w, u) != u or lun_of.get(u, w) != w:
                _err(f'LUN {w} and region {u} do not go together in both states', 'transition_to')
            if w not in uuid_of:
                regions.append((w, u))
                uuid_of[w], lun_of[u] = u, w
        if len(regions) > S.REGIONS_MAX:
            _err(f'the SAN unit waits for at most {S.REGIONS_MAX} region LUNs', 'transition_to')
        confs += [h for h in (sha256(conf),) if h not in confs]
        cfss += [h for h in (sha256(cfs),) if h not in cfss]
    return {
        CLUSTER_CONF: conf,
        O2CB_DEFAULTS: o2cb_defaults(name, threshold),
        DOMAIN_CONF: domain_conf(name, [w for w, _u in regions], targets, ha_maintenance=ha_maintenance,
                                 conf_sha256=confs if fmt == 2 else confs[0],
                                 configfs_sha256=cfss if fmt == 2 else cfss[0], held=held,
                                 region_uuids=[u for _w, u in regions] if fmt == 2 else None, fmt=fmt),
    }


def with_nodes(domain, rows):
    """A copy of `domain` with the node set `rows` [{'node', 'number', 'ip'}], for the files
    a member gets before the database knows the new set."""
    if not isinstance(domain, dict):
        _err('a domain is a dict', 'domain')
    _members(rows)
    return dict(domain, nodes=[dict(n) for n in rows])


def member_files(domain, targets, *, ha_maintenance, held, fmt=CONF_FORMAT, transition_to=None):
    """{CLUSTER_CONF, DOMAIN_CONF} of domain_files: what a running member gets when the node
    set changes. /etc/default/o2cb stays as it is there."""
    files = domain_files(domain, targets, ha_maintenance=ha_maintenance, held=held, fmt=fmt,
                         transition_to=transition_to)
    return {CLUSTER_CONF: files[CLUSTER_CONF], DOMAIN_CONF: files[DOMAIN_CONF]}


def generation(domain):
    """The sha256 of the domain's cluster.conf: what ocfs2_domains.generation holds."""
    if not isinstance(domain, dict):
        _err('a domain is a dict', 'domain')
    return sha256(cluster_conf(domain.get('name'), domain.get('nodes'), [u for _w, u in regions_of(domain)]))


def datastore_files(cluster, datastore, offline=None):
    """({path: text}, fstab line) of one datastore row of ocfs2_state in the domain named
    `cluster`. MIN_SIZE is the size the datastore row records; offline as datastore_conf
    takes it. A row without write_barrier has none, as the rows from before it."""
    if not isinstance(datastore, dict):
        _err('a datastore is a dict', 'datastore')
    sid = datastore.get('storeid')
    conf = datastore_conf(sid, wwid=datastore.get('wwid'), fs_uuid=datastore.get('fs_uuid'), cluster=cluster,
                          min_size=datastore.get('size_bytes'), offline=offline)
    return {datastore_conf_path(sid): conf}, fstab_line(sid, datastore.get('wwid'), datastore.get('localalloc_mb'),
                                                        barrier=bool(datastore.get('write_barrier', False)))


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
# MK Dec 2026 - what the installer says on stderr beside its answer: what node bundles before 13
# left in /var/lib/pegaprox, moved over or left there. For the job log, a few and short
_NOTE = re.compile(r'^pegaprox-ocfs2-install: ([\x20-\x7e]{1,1000})$')
NOTES_MAX = 16


def _install_notes(err):
    notes = []
    for line in str(err or '').split('\n'):
        m = _NOTE.match(line.rstrip('\r'))
        if m and m.group(1) not in notes and len(notes) < NOTES_MAX:
            notes.append(m.group(1))
    return notes


def _install_unreadable(error):
    return {'ok': False, 'status': None, 'changed': None, 'error': error, 'entries': [], 'notes': []}


def parse_install(rc, out, err='', keys=None):
    """The answer of the installer: {'ok', 'status' ('ok' | 'refused' | 'failed' | None),
    'changed' (files written, restored, removed, fstab entries set; or differences found in
    check mode), 'error' (str|None), 'entries' [{'key', 'result', 'original_kept',
    'fstab_orig'}]}. fstab_orig is None but on an fstab line that names FSTAB_ORIG: 'kept'
    (a fresh copy with the first entry, original_kept too), 'dropped' (no entry left and
    the copy matched the file, so it went) or 'differs' (no entry left, the copy stays).
    The fstab-orig record answers with the key 'fstab-orig' and the result 'checked'.
    'notes' [str]: what it said on stderr beside the answer, each once.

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
    out_ = {'ok': False, 'status': status, 'changed': changed, 'error': problem, 'entries': entries,
            'notes': _install_notes(err)}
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
