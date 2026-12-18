# -*- coding: utf-8 -*-
"""OCFS2 shared datastores: the switches, what PegaProx keeps of a domain, and the names
and numbers it hands out - MK Nov 2026

A domain is one o2cb cluster on some nodes of one PVE cluster, with the LUNs it owns: the
datastores formatted for it, and LUNs that only heartbeat.

  switches  ocfs2_enabled lets PegaProx write to nodes and format LUNs at all. On top of it
            ocfs2_online_grow grows a mounted datastore, ocfs2_online_regions changes the
            heartbeat regions while o2cb runs, ocfs2_fast_clone clones a guest by reflink.
            Server settings, off until an admin turns them on (api/settings.py), but online
            regions and online grow, which are on until an admin saves them and act only
            under the main switch. A setting that is anything but true, or cannot be read,
            is off. ocfs2_journal_fence is the nodes' own: on until saved, it has a node
            whose journal of a datastore aborted fence itself (packaging/ocfs2/ocfs2-jfence),
            and reaches the nodes in /etc/pegaprox/ocfs2/jfence with their node scripts. So
            is ocfs2_vm_start_guard, on until saved: a VM with disks on a datastore runs on
            one node at a time (packaging/ocfs2/ocfs2-vmlock, /etc/pegaprox/ocfs2/vmlock).
  state     ocfs2_domains, ocfs2_luns, ocfs2_domain_nodes, ocfs2_datastores, ocfs2_jobs and
            ocfs2_kernels (core/db.py). What the nodes hold (cluster.conf, configfs, the
            superblocks) and storage.cfg stay what counts; a row is what PegaProx expects
            to find there. A read raises when the database does, it never answers "no
            domains" instead.
  regions   the LUNs o2cb heartbeats on, a chosen part of the domain's LUNs: datastore LUNs
            and heartbeat LUNs, 1 to 32, in one stored order (region_position). o2cb
            appends a region it learns and drops one in place, so a removal leaves a gap
            and a region added again goes last. A domain always has one region at least.
            The generation is the sha256 of the cluster.conf the rows make; every helper
            that changes the nodes or the regions computes it in the same transaction, and
            nothing sets it on its own.
  names     pp and 10 random lowercase letters or digits, no two domains of this
            database alike.
  numbers   the o2cb number of a node: its corosync nodeid when that is 1-254 and free in
            the domain, the smallest free number otherwise, one that left the domain
            only when nothing else is free.

Nothing here talks to a node. The write helpers are for the jobs that do and for the
config restore; no read route reaches them.
"""

import ipaddress
import json
import logging
import re
import secrets
import string
import threading
import time
import uuid
from datetime import datetime, timezone

from pegaprox.core.db import get_db
from pegaprox.core.dbcrypto import IntegrityError
from pegaprox.core.nodejobs import JOB_ID_RE, DIGEST_RE, LOG_MAX, MESSAGE_MAX, _log_text

log = logging.getLogger(__name__)

SWITCH_ENABLED = 'ocfs2_enabled'
SWITCH_ONLINE_GROW = 'ocfs2_online_grow'
SWITCH_ONLINE_REGIONS = 'ocfs2_online_regions'
SWITCH_FAST_CLONE = 'ocfs2_fast_clone'
SWITCH_JOURNAL_FENCE = 'ocfs2_journal_fence'
SWITCH_VM_START_GUARD = 'ocfs2_vm_start_guard'
SWITCHES = (SWITCH_ENABLED, SWITCH_ONLINE_GROW, SWITCH_ONLINE_REGIONS, SWITCH_FAST_CLONE, SWITCH_JOURNAL_FENCE,
            SWITCH_VM_START_GUARD)
# a switch nobody saved yet: region changes while o2cb runs passed every region stage of the
# lab (2, 3 and 3b to 3f), so they are on, under the main switch; the others are off.
# MK Dec 2026 - online grow too: the lab grew a datastore under fio on every node (rescan and
# tunefs.ocfs2 no slower than the load alone, the check after it clean), and a tunefs.ocfs2
# killed half way left the same consistent size on every node, finished by the next Grow,
# whose report and lock domain are now taken care of (ocfs2_grow, ocfs2_steps)
# MK Dec 2026 - and the journal fence: a node whose commit thread aborted its journal of a
# datastore keeps its locks there and the others stand still until it reboots (lab: 1001 s);
# the kernel panics such a mount only when a new transaction meets the aborted journal
# and the VM start guard: QEMU's own image locks are fcntl locks, which o2cb keeps on the node,
# so nothing else stops a second node from starting a VM that runs
SWITCH_DEFAULTS = {SWITCH_ONLINE_REGIONS: True, SWITCH_ONLINE_GROW: True, SWITCH_JOURNAL_FENCE: True,
                   SWITCH_VM_START_GUARD: True}

NAME_PREFIX = 'pp'
NAME_ALPHABET = string.ascii_lowercase + string.digits
NAME_RANDOM = 10
# 36^10 names: a draw that collides this often is a broken random source, not a full table
NAME_TRIES = 20
NAME_RE = re.compile(r'pp[a-z0-9]{10}')

NUMBER_MAX = 254                     # o2cb node numbers are 0-254
# the kernel ignores a dead threshold of 2 or less; 61 is (61 - 1) x 2 s = 120 s of dead time,
# the most any source describes
THRESHOLD_MIN, THRESHOLD_MAX = 3, 61
REGIONS_MAX = 32                     # heartbeat regions per cluster in the kernel
REGION_TARGETS = (3, 4, 5)
REGION_TARGET_DEFAULT = 4
# standard: o2cb's own 31 at least; fast: down to what the paths need (ocfs2_eval)
DEAD_TIME_MODES = ('standard', 'fast')
# what allowed a fast dead time: the regions spread so no array can fence a node, or the path
# budget every node measured, with the admin's typed word. '' for standard (and a fast row of
# an older backup, which then counts as resting on the spread)
DEAD_TIME_BASES = ('', 'spread', 'measured')
# the most nodes a domain is planned to grow to, which sets the journal slots of its datastores;
# 0 in a row means it was never said, which reads as the node count
PLAN_NODES_MAX = 32
POSITION_MAX = 1000000
LUN_ROLES = ('datastore', 'heartbeat')
# a heartbeat LUN PegaProx formatted as one, or a datastore LUN kept as a region after its
# datastore went
LUN_ORIGINS = ('datastore', 'formatted', 'kept')
REGION_PREFS = ('auto', 'prefer', 'exclude')
ARRAY_SOURCES = ('probe', 'admin', 'unknown')
# an array label: no control character, no comma (lists of them are comma separated)
ARRAY_RE = re.compile(r'[^\x00-\x1f\x7f,]{1,64}')
PLACEMENT_ACK_MAX = 80
TARGETS_MAX = 16                     # what domain.conf takes
HELD_MAX = 64
SLOTS_MAX = 255
CLUSTER_SIZES = tuple(4096 << i for i in range(9))      # 4 KiB - 1 MiB
LOCALALLOC_MAX_MB = 32768
FILL_LIMIT_MIN, FILL_LIMIT_MAX, FILL_LIMIT_DEFAULT = 80, 95, 90
# the share of its size the virtual disks of a datastore may add up to before the status warns
# (core/ocfs2_provision.py); None, the default, never warns
OVERCOMMIT_WARN_MIN, OVERCOMMIT_WARN_MAX = 100, 1000
SNAPSHOT_MODES = ('internal', 'volume-chain')
PREALLOC_MODES = ('off', 'metadata', 'falloc', 'full')
# each image with its full length from the start, as Proxmox VE makes qcow2 on a directory
PREALLOC_DEFAULT = 'metadata'
RECLAIM_MODES = ('daily', 'off')
# new qcow2 disks made by PegaProx with 128 KiB clusters and subclusters; off until proven
SUBCLUSTERS_DEFAULT = False
# barrier=1 on the fstab line of a datastore: what a row without the word has, as every datastore
# from before; the jobs that make a new one give it barriers (ocfs2_flows.DEFAULT_WRITE_BARRIER)
WRITE_BARRIER_DEFAULT = False
FEATURES_RE = re.compile(r'[a-z0-9 -]{0,512}')

# a node or region change between its first touch of a node and its database step
PENDING_KINDS = ('add', 'remove', 'dead', 'regions')
RETIRED_HOW = ('removed', 'dead')
RETIRED_MAX = 255
# the heartbeat regions a domain has and had: a removed region's LUN keeps its label and may
# come back mapped, so a new heartbeat LUN must not get that label again
KNOWN_REGIONS_MAX = 64

# a kernel an admin marked as tested: an exact `uname -r` or a series like 7.0
KERNEL_RE = re.compile(r'[0-9][A-Za-z0-9.+_~-]{0,63}')
KERNEL_NOTE_MAX = 200
# what a kernel check on a cluster runs, in its order (core/ocfs2_kq.py); an entry it leaves
# names those that passed. Never crash, path loss or fencing: those stay with the lab runs
KQ_CHECKS = ('modules', 'o2cb', 'regions', 'mount', 'mixed_kernels', 'odirect', 'cross_io', 'lock_pingpong',
             'reflink', 'punch_hole', 'kmsg', 'remount', 'soak')
KQ_RESULTS = ('ok', 'bad')
KQ_SOAK_MAX = 1440
KQ_WHY_MAX = 300
KQ_CHOICES = ('after', 'later')
KQ_VARIANTS = ('candidate', 'running')
# a check notes its pin while it runs, and the one a failed check keeps stays noted as failed
PIN_REASONS = ('guard', 'failed', 'check')

JOB_STATES = ('running', 'done', 'failed', 'partial', 'interrupted')
JOB_KEEP_DAYS = 90
LEASE_MIN, LEASE_MAX = 10, 3600
STEP_NAME_MAX = 64
STEP_STATE_MAX = 20

LABEL_MAX = 64
USER_MAX = 128
CLUSTER_ID_MAX = 64
# 2 carries ocfs2_luns and the region, membership and datastore options; a backup of 1 is
# read as the domains it held then: its heartbeat LUNs the regions, in list order
BACKUP_FORMAT = 2
BACKUP_FORMATS_READ = (1, 2)

# a PVE node name, which the domain needs to be `hostname -s` as well: no dots
NODE_RE = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?')
# PVE's storage id rule, and no longer than a mount path wants it
STOREID_RE = re.compile(r'[A-Za-z][A-Za-z0-9_.-]{0,62}[A-Za-z0-9]')
# what multipath names a LUN by (3 + NAA hex on the usual arrays, eui. or naa. elsewhere);
# it ends up in /dev/disk/by-id paths, so nothing that could leave one
WWID_RE = re.compile(r'[0-9A-Za-z][0-9A-Za-z._:-]{1,127}')
_UUID_IN = re.compile(r'[0-9A-Fa-f]{8}-?[0-9A-Fa-f]{4}-?[0-9A-Fa-f]{4}-?[0-9A-Fa-f]{4}-?[0-9A-Fa-f]{12}')
GENERATION_RE = re.compile(r'[0-9a-f]{64}')
KIND_RE = re.compile(r'[a-z0-9_-]{1,40}')
CLAIM_RE = re.compile(r'[a-z]{1,20}:[A-Za-z0-9._:-]{1,160}')
# an iSCSI target the SAN unit logs in, iqn@portal as domain.conf carries it; the same
# pattern the unit reads it with (packaging/ocfs2/ocfs2-san)
TARGET_RE = re.compile(r'(?:iqn\.[0-9]{4}-[0-9]{2}\.[A-Za-z0-9.-]+(?::[A-Za-z0-9.:_-]{1,200})?'
                       r'|eui\.[0-9A-Fa-f]{16}|naa\.[0-9A-Fa-f]{16,32})'
                       r'@(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:]{2,39}\]):[0-9]{1,5}')
PACKAGE_RE = re.compile(r'[a-z0-9][a-z0-9+.-]{0,63}')
_DECIMAL = re.compile(r'[0-9]{1,10}')
_CONTROL = re.compile(r'[\x00-\x1f\x7f]')

_write_lock = threading.Lock()
_KEEP = object()


class Ocfs2StateError(ValueError):
    """A value PegaProx will not store, or a number or name it cannot hand out."""

    def __init__(self, message, field=None):
        super().__init__(message)
        self.field = field


class ClaimHeld(Exception):
    """Another running job holds the claim."""

    def __init__(self, job_id):
        super().__init__(f'job {job_id} holds it')
        self.job_id = job_id


# ---------------------------------------------------------------------------
# the switches
# ---------------------------------------------------------------------------

def switch_on(key):
    """Whether the switch `key` is on. Never raises: one never saved is its SWITCH_DEFAULTS
    entry (off without one); unreadable, or anything stored but true, is off."""
    if key not in SWITCHES:
        return False
    try:
        got = get_db().get_server_setting(key, None)
    except Exception as e:
        log.warning(f"[ocfs2] the setting {key} could not be read, it counts as off: {e}")
        return False
    if got is None:
        return SWITCH_DEFAULTS.get(key, False)
    return got is True


def datastores_enabled():
    return switch_on(SWITCH_ENABLED)


def online_grow_enabled():
    """Online grow sits on top of the main switch: on only while both are."""
    return datastores_enabled() and switch_on(SWITCH_ONLINE_GROW)


def online_regions_enabled():
    """Region changes while o2cb runs, on top of the main switch as well."""
    return datastores_enabled() and switch_on(SWITCH_ONLINE_REGIONS)


def fast_clone_enabled():
    return datastores_enabled() and switch_on(SWITCH_FAST_CLONE)


def _nodes_switch(key):
    try:
        got = get_db().get_server_setting(key, None)
    except Exception as e:
        # MK Dec 2026 - the text goes into plans and answers: what the database said stays in the log
        log.warning(f"[OCFS2] setting {key} unreadable: {type(e).__name__}: {e}")
        raise Ocfs2StateError(f'the setting {key} could not be read', key)
    if got is None:
        return SWITCH_DEFAULTS[key]
    return got is True


def journal_fence_on():
    """Whether the nodes fence themselves on an aborted journal. Unlike switch_on() this
    raises Ocfs2StateError when the setting cannot be read: its off is not the safe side, and
    a job that writes it to the nodes stops rather than guess."""
    return _nodes_switch(SWITCH_JOURNAL_FENCE)


def vm_start_guard_on():
    """Whether the nodes keep each VM on the datastores to one node. Raises Ocfs2StateError
    when the setting cannot be read, as journal_fence_on() does, for the same reason."""
    return _nodes_switch(SWITCH_VM_START_GUARD)


def switches():
    # the main switch read once: a second read could show one of the others on next to it off
    enabled = datastores_enabled()
    return {'enabled': enabled, 'online_grow': enabled and switch_on(SWITCH_ONLINE_GROW),
            'online_regions': enabled and switch_on(SWITCH_ONLINE_REGIONS),
            'fast_clone': enabled and switch_on(SWITCH_FAST_CLONE)}


def save_switch(key, value):
    """Store one switch. Raises on a key or value that is not one, and when the write fails.
    The bulk save of the server settings leaves them out (api/helpers.py), so a form that
    saves back what it read a while ago cannot turn one over again."""
    if key not in SWITCHES:
        raise Ocfs2StateError(f'{key!r} is not an OCFS2 switch', 'key')
    if not isinstance(value, bool):
        raise Ocfs2StateError(f'{key} is true or false', key)
    get_db().save_server_setting(key, value)


# ---------------------------------------------------------------------------
# names and numbers
# ---------------------------------------------------------------------------

def _random_name():
    return NAME_PREFIX + ''.join(secrets.choice(NAME_ALPHABET) for _ in range(NAME_RANDOM))


def new_domain_name(taken=()):
    """A fresh o2cb cluster name that no domain in this database has, nor any of `taken`
    (the names found on nodes, say). Raises Ocfs2StateError after NAME_TRIES draws that
    all collided or came out malformed."""
    taken = {t.lower() for t in taken if isinstance(t, str)}
    conn = get_db().conn
    for _ in range(NAME_TRIES):
        name = _random_name()
        if not isinstance(name, str) or not NAME_RE.fullmatch(name) or name in taken:
            continue
        if conn.execute('SELECT 1 FROM ocfs2_domains WHERE name = ?', (name,)).fetchone():
            continue
        return name
    raise Ocfs2StateError(f'No free domain name in {NAME_TRIES} tries - the random source '
                          'of this host does not look random', 'name')


def _nodeid(value):
    """A corosync nodeid as an int, None when `value` is none (PVE hands them out as text
    as well)."""
    if type(value) is int:
        return value
    if isinstance(value, str) and _DECIMAL.fullmatch(value):
        return int(value)
    return None


def _used_numbers(used):
    out = set()
    for n in used:
        if type(n) is not int or not 0 <= n <= NUMBER_MAX:
            raise Ocfs2StateError(f'{n!r} is no o2cb node number', 'number')
        out.add(n)
    return out


def o2cb_number(nodeid, used, retired=()):
    """The o2cb number of a node joining a domain whose nodes hold `used`: its corosync
    `nodeid` when that is 1-254, free and not retired, else the smallest number neither in
    use nor retired. A retired number is never handed out again, not even as the node's own
    id: Proxmox VE gives the id of a deleted node to the next host that joins, and a node
    that left may still write its heartbeat slot somewhere. `retired` takes numbers or the
    domain's retired entries. Raises Ocfs2StateError when no number is left (field
    'retired' when only retired ones are)."""
    taken = _used_numbers(used)
    gone = _used_numbers(r.get('number') if isinstance(r, dict) else r for r in retired or ())
    own = _nodeid(nodeid)
    if own is not None and 0 < own <= NUMBER_MAX and own not in taken and own not in gone:
        return own
    for n in range(NUMBER_MAX + 1):
        if n not in taken and n not in gone:
            return n
    if gone - taken:
        raise Ocfs2StateError(f'Every o2cb node number of this domain is in use or left with a removed or dead '
                              f'node ({len(gone - taken)} of them), and a number that left is never handed out '
                              f'again', 'retired')
    raise Ocfs2StateError(f'All {NUMBER_MAX + 1} o2cb node numbers (0-{NUMBER_MAX}) of this '
                          'domain are in use', 'number')


def number_history(row, number):
    """The last retired entry of `number` in a domain dict, None when it never left."""
    for r in reversed((row or {}).get('retired') or []):
        if isinstance(r, dict) and r.get('number') == number:
            return dict(r)
    return None


def assign_numbers(nodeids, used=()):
    """{node: o2cb number} for nodes joining at once, from {node: corosync nodeid}. The
    nodes that can keep their nodeid go first, so another node's fallback never takes it."""
    taken = _used_numbers(used)
    out = {}
    for node in sorted(nodeids):
        own = _nodeid(nodeids[node])
        if own is not None and 0 < own <= NUMBER_MAX and own not in taken:
            out[node] = own
            taken.add(own)
    for node in sorted(n for n in nodeids if n not in out):
        out[node] = o2cb_number(None, taken)
        taken.add(out[node])
    return out


def canonical_uuid(value):
    """An OCFS2 volume UUID the way debugfs and mounted.ocfs2 print it (32 uppercase hex),
    from that or blkid's dashed form. None for anything else."""
    if not isinstance(value, str) or not _UUID_IN.fullmatch(value):
        return None
    return value.replace('-', '').upper()


# ---------------------------------------------------------------------------
# what a row may hold
# ---------------------------------------------------------------------------

def _now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def _iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec='seconds')


def _stamp(value, field):
    """A time as every row stores it, UTC to the second: retention compares them as text."""
    if isinstance(value, str) and len(value) <= 40:
        try:
            at = datetime.fromisoformat(value)
        except ValueError:
            at = None
        if at is not None and at.tzinfo is not None:
            return at.astimezone(timezone.utc).isoformat(timespec='seconds')
    raise Ocfs2StateError(f'{field} is not a time with its zone', field)


def _text(value, field, limit=LABEL_MAX, empty_ok=True):
    if not isinstance(value, str) or len(value) > limit or _CONTROL.search(value) \
            or (not empty_ok and not value.strip()):
        raise Ocfs2StateError(f'{field} is text of at most {limit} characters'
                              + ('' if empty_ok else ', not empty'), field)
    return value


def _int(value, field, low, high):
    if type(value) is not int or not low <= value <= high:
        raise Ocfs2StateError(f'{field} is a whole number from {low} to {high}', field)
    return value


def _match(value, rx, field, what):
    if not isinstance(value, str) or not rx.fullmatch(value):
        raise Ocfs2StateError(f'{field} is not {what}', field)
    return value


def _ipv4(value, field='ip'):
    try:
        addr = ipaddress.IPv4Address(value) if isinstance(value, str) else None
    except ValueError:
        addr = None
    # the written form only: no leading zeros, nothing a node would read differently
    if addr is None or str(addr) != value or addr.is_unspecified or addr.is_loopback \
            or addr.is_multicast or addr.is_reserved:
        raise Ocfs2StateError(f'{field} is not a unicast IPv4 address', field)
    return value


def _hb_luns(value):
    """The heartbeat list of a format 1 backup: 1..32 {wwid, array, region?}."""
    if not isinstance(value, list) or not 1 <= len(value) <= REGIONS_MAX:
        raise Ocfs2StateError(f'hb_luns is a list of 1 to {REGIONS_MAX} heartbeat LUNs', 'hb_luns')
    out, wwids, regions = [], set(), set()
    for lun in value:
        if not isinstance(lun, dict) or not {'wwid', 'array'} <= set(lun) <= {'wwid', 'array', 'region'}:
            raise Ocfs2StateError('a heartbeat LUN is {wwid, array} and maybe its region', 'hb_luns')
        wwid = _match(lun['wwid'], WWID_RE, 'hb_luns', 'a WWID')
        entry = {'wwid': wwid, 'array': _text(lun['array'], 'hb_luns')}
        if 'region' in lun:
            region = canonical_uuid(lun['region'])
            if region is None:
                raise Ocfs2StateError('the region of a heartbeat LUN is not a UUID', 'hb_luns')
            if region in regions:
                raise Ocfs2StateError(f'heartbeat region {region} is there twice', 'hb_luns')
            regions.add(region)
            entry['region'] = region
        if wwid in wwids:
            raise Ocfs2StateError(f'heartbeat LUN {wwid} is there twice', 'hb_luns')
        wwids.add(wwid)
        out.append(entry)
    return out


def valid_target(value):
    """Whether `value` is an iqn@portal the SAN unit logs in and domain.conf takes: the
    pattern, then a port of 1-65535 and an address ocfs2_files renders (IPv4 as written,
    or a bracketed IPv6)."""
    if not isinstance(value, str) or not TARGET_RE.fullmatch(value):
        return False
    host, _sep, port = value.rsplit('@', 1)[1].rpartition(':')
    if str(int(port)) != port or not 1 <= int(port) <= 65535:
        return False
    try:
        if host.startswith('['):
            ipaddress.IPv6Address(host[1:-1])
        elif str(ipaddress.IPv4Address(host)) != host:
            return False
    except ValueError:
        return False
    return True


def _names_list(value, rx, field, limit, what, check=None):
    if not isinstance(value, (list, tuple)) or len(value) > limit:
        raise Ocfs2StateError(f'{field} is a list of at most {limit} {what}', field)
    out = [_match(v, rx, field, what) for v in value]
    if check and not all(check(v) for v in out):
        raise Ocfs2StateError(f'{field} holds an entry that is not one of {what}', field)
    if len(set(out)) != len(out):
        raise Ocfs2StateError(f'an entry of {field} is there twice', field)
    return out


def _array_key(value, field='array_key'):
    if value == '':
        return value
    return _match(value, ARRAY_RE, field, 'an array label of up to 64 characters without a comma')


def _flag(f, key, default):
    value = f.get(key, default)
    if not isinstance(value, bool):
        raise Ocfs2StateError(f'{key} is true or false', key)
    return value


def _retired(value):
    """The o2cb numbers that left the domain, newest last; a number may come back more
    than once (it was handed out again)."""
    if not isinstance(value, list) or len(value) > RETIRED_MAX:
        raise Ocfs2StateError(f'retired is a list of at most {RETIRED_MAX}', 'retired')
    out = []
    for r in value:
        if not isinstance(r, dict) or set(r) != {'number', 'node', 'how', 'at'}:
            raise Ocfs2StateError('a retired number is {number, node, how, at}', 'retired')
        if r['how'] not in RETIRED_HOW:
            raise Ocfs2StateError('a number left as removed or dead', 'retired')
        out.append({'number': _int(r['number'], 'retired', 0, NUMBER_MAX),
                    'node': _match(r['node'], NODE_RE, 'retired', 'a node name'),
                    'how': r['how'], 'at': _stamp(r['at'], 'retired')})
    return out


def _known_regions(value):
    """The heartbeat regions the domain has and had, oldest first: {uuid, wwid, n}, n the N of
    the <name>-hbN label the LUN got with it, None where it is not known. A LUN carries one
    region, and one label number belongs to one region."""
    if not isinstance(value, list) or len(value) > KNOWN_REGIONS_MAX:
        raise Ocfs2StateError(f'known_regions is a list of at most {KNOWN_REGIONS_MAX}', 'known_regions')
    out = []
    for r in value:
        if not isinstance(r, dict) or set(r) != {'uuid', 'wwid', 'n'} or canonical_uuid(r['uuid']) is None:
            raise Ocfs2StateError('a known region is {uuid, wwid, n}', 'known_regions')
        n = r['n'] if r['n'] is None else _int(r['n'], 'known_regions', 1, REGIONS_MAX)
        out.append({'uuid': canonical_uuid(r['uuid']), 'wwid': _match(r['wwid'], WWID_RE, 'known_regions', 'a WWID'),
                    'n': n})
    for key in ('uuid', 'wwid', 'n'):
        got = [r[key] for r in out if r[key] is not None]
        if len(set(got)) != len(got):
            raise Ocfs2StateError(f'two known regions share a {key}', 'known_regions')
    return out


def label_number(name, label):
    """N of a heartbeat label <name>-hbN PegaProx gives, None for any other label."""
    if not isinstance(label, str) or not label.startswith(f'{name}-hb'):
        return None
    tail = label[len(name) + 3:]
    if not tail.isdigit() or tail[0] == '0' or not 1 <= int(tail) <= REGIONS_MAX:
        return None
    return int(tail)


_PENDING_COMMON = ('kind', 'job_id', 'old_generation', 'new_generation', 'at')
_PENDING_KEYS = {'add': _PENDING_COMMON + ('node', 'number', 'ip'),
                 'remove': _PENDING_COMMON + ('node', 'number', 'ip'),
                 'dead': _PENDING_COMMON + ('node', 'number', 'ip'),
                 'regions': _PENDING_COMMON + ('adds', 'removes')}


def _region_pairs(value, field):
    if not isinstance(value, list) or len(value) > REGIONS_MAX:
        raise Ocfs2StateError(f'{field} is a list of at most {REGIONS_MAX} regions', 'pending')
    out = []
    for r in value:
        if not isinstance(r, dict) or set(r) != {'wwid', 'uuid'} or canonical_uuid(r['uuid']) is None:
            raise Ocfs2StateError(f'a region of {field} is {{wwid, uuid}}', 'pending')
        out.append({'wwid': _match(r['wwid'], WWID_RE, 'pending', 'a WWID'), 'uuid': canonical_uuid(r['uuid'])})
    return out


def _pending(value):
    """A node or region change that touched a node and has not reached its database step,
    or None. The nodes decide what it left; the same job run again finishes it."""
    if value is None or value == '':
        return None
    kind = value.get('kind') if isinstance(value, dict) else None
    if kind not in PENDING_KINDS:
        raise Ocfs2StateError('pending is a change of kind ' + ', '.join(PENDING_KINDS), 'pending')
    if set(value) != set(_PENDING_KEYS[kind]):
        raise Ocfs2StateError(f"a pending {kind} is {{{', '.join(_PENDING_KEYS[kind])}}}", 'pending')
    old = value['old_generation']
    if old != '':
        _match(old, GENERATION_RE, 'pending', 'a sha256 in hex')
    out = {'kind': kind, 'job_id': _match(value['job_id'], JOB_ID_RE, 'pending', 'a job id'),
           'old_generation': old,
           'new_generation': _match(value['new_generation'], GENERATION_RE, 'pending', 'a sha256 in hex'),
           'at': _stamp(value['at'], 'pending')}
    if kind == 'regions':
        out['adds'] = _region_pairs(value['adds'], 'adds')
        out['removes'] = _region_pairs(value['removes'], 'removes')
    else:
        out.update(node=_match(value['node'], NODE_RE, 'pending', 'a node name'),
                   number=_int(value['number'], 'pending', 0, NUMBER_MAX), ip=_ipv4(value['ip'], 'pending'))
    return out


def _check_domain(f):
    """The column values of a domain row from `f`, or Ocfs2StateError naming the field.
    Keys an older backup does not know take their defaults."""
    mode = f.get('heartbeat_mode', 'global')
    if mode != 'global':
        raise Ocfs2StateError('heartbeat_mode is global, the only mode PegaProx sets up', 'heartbeat_mode')
    generation = f.get('generation', '')
    if generation != '':
        _match(generation, GENERATION_RE, 'generation', 'a sha256 in hex')
    target = f.get('region_target', REGION_TARGET_DEFAULT)
    if type(target) is not int or target not in REGION_TARGETS:
        raise Ocfs2StateError('region_target is one of ' + ', '.join(map(str, REGION_TARGETS)), 'region_target')
    dead = f.get('dead_time', 'standard')
    if dead not in DEAD_TIME_MODES:
        raise Ocfs2StateError('dead_time is one of ' + ', '.join(DEAD_TIME_MODES), 'dead_time')
    basis = f.get('dead_time_basis', '')
    if basis not in DEAD_TIME_BASES or (dead == 'standard' and basis):
        raise Ocfs2StateError("dead_time_basis is spread or measured for the fast dead time, '' for the standard "
                              "one", 'dead_time_basis')
    check_node, check_kernel = f.get('kernel_check_node', ''), f.get('kernel_check_kernel', '')
    if check_node != '':
        _match(check_node, NODE_RE, 'kernel_check_node', 'a node name')
    if check_kernel != '':
        _match(check_kernel, KERNEL_RE, 'kernel_check_kernel', 'a kernel release')
    return {
        'name': _match(f.get('name'), NAME_RE, 'name', 'pp and 10 lowercase letters or digits'),
        'cluster_id': _text(f.get('cluster_id'), 'cluster_id', CLUSTER_ID_MAX, empty_ok=False),
        'display_name': _text(f.get('display_name', ''), 'display_name').strip(),
        'heartbeat_mode': mode,
        'threshold': _int(f.get('threshold'), 'threshold', THRESHOLD_MIN, THRESHOLD_MAX),
        'generation': generation,
        'aio_autofix': _flag(f, 'aio_autofix', True),
        'ha_maintenance': _flag(f, 'ha_maintenance', True),
        # older backups know neither: no targets (FC, or set again by the next job) and
        # nothing held besides ocfs2-tools
        'targets': _names_list(f.get('targets', []), TARGET_RE, 'targets', TARGETS_MAX, 'iSCSI targets',
                               check=valid_target),
        'held': _names_list(f.get('held', []), PACKAGE_RE, 'held', HELD_MAX, 'package names'),
        'region_target': target,
        'primary_array': _array_key(f.get('primary_array', ''), 'primary_array'),
        'placement_ack': _text(f.get('placement_ack', ''), 'placement_ack', PLACEMENT_ACK_MAX),
        'retired': _retired(f.get('retired', [])),
        'pending': _pending(f.get('pending')),
        'ha_expected': _flag(f, 'ha_expected', True),
        'pause_on_error': _flag(f, 'pause_on_error', False),
        'dead_time': dead,
        'dead_time_basis': basis,
        'plan_nodes': _int(f.get('plan_nodes', 0), 'plan_nodes', 0, PLAN_NODES_MAX),
        # older backups know none of these: no check asked for, and the guard off, since it
        # rewrites the boot configuration of every member and only an administrator turns it on
        'kernel_pin_guard': _flag(f, 'kernel_pin_guard', False),
        'kernel_check': _choice(f.get('kernel_check', 'later'), KQ_CHOICES, 'kernel_check'),
        # the node and the kernel the plan of the creation named for the check after setup
        'kernel_check_node': check_node,
        'kernel_check_kernel': check_kernel,
        'kernel_check_why': _text(f.get('kernel_check_why', ''), 'kernel_check_why', KQ_WHY_MAX),
        # an older backup knows none: the labels the nodes read still count
        'known_regions': _known_regions(f.get('known_regions', [])),
        'created_by': _text(f.get('created_by', ''), 'created_by', USER_MAX),
        'created_at': _stamp(f.get('created_at'), 'created_at'),
        'updated_at': _stamp(f.get('updated_at'), 'updated_at'),
    }


def _choice(value, choices, field):
    if value not in choices:
        raise Ocfs2StateError(f"{field} is one of {', '.join(choices)}", field)
    return value


def _check_node(f):
    return {
        'node': _match(f.get('node'), NODE_RE, 'node', 'a node name'),
        'number': _int(f.get('number'), 'number', 0, NUMBER_MAX),
        'ip': _ipv4(f.get('ip')),
        'added_at': _stamp(f.get('added_at'), 'added_at'),
    }


def _check_datastore(f):
    fs_uuid = canonical_uuid(f.get('fs_uuid'))
    if fs_uuid is None:
        raise Ocfs2StateError('fs_uuid is not a UUID', 'fs_uuid')
    if f.get('cluster_size') not in CLUSTER_SIZES or type(f.get('cluster_size')) is not int:
        raise Ocfs2StateError('cluster_size is a power of two from 4096 to 1048576 bytes', 'cluster_size')
    if f.get('snapshot_mode') not in SNAPSHOT_MODES:
        raise Ocfs2StateError("snapshot_mode is 'internal' or 'volume-chain'", 'snapshot_mode')
    prealloc = f.get('preallocation', PREALLOC_DEFAULT)
    if prealloc not in PREALLOC_MODES:
        raise Ocfs2StateError('preallocation is one of ' + ', '.join(PREALLOC_MODES), 'preallocation')
    # PVE makes each overlay of a volume chain with the storage's preallocation, so every
    # snapshot would reserve the whole virtual size once more
    if prealloc in ('falloc', 'full') and f['snapshot_mode'] == 'volume-chain':
        raise Ocfs2StateError(f'preallocation {prealloc} does not go with snapshots as volume chains',
                              'preallocation')
    if f.get('space_reclaim', 'daily') not in RECLAIM_MODES:
        raise Ocfs2StateError("space_reclaim is 'daily' or 'off'", 'space_reclaim')
    barrier = _flag(f, 'write_barrier', WRITE_BARRIER_DEFAULT)
    # the acknowledgement is of running without barriers: a datastore that has them keeps none
    if _flag(f, 'barrier_ack', False) and barrier:
        raise Ocfs2StateError('barrier_ack goes with write barriers off', 'barrier_ack')
    return {
        'storeid': _match(f.get('storeid'), STOREID_RE, 'storeid', 'a storage id'),
        'wwid': _match(f.get('wwid'), WWID_RE, 'wwid', 'a WWID'),
        'fs_uuid': fs_uuid,
        'slots': _int(f.get('slots'), 'slots', 1, SLOTS_MAX),
        'cluster_size': f['cluster_size'],
        'size_bytes': _int(f.get('size_bytes'), 'size_bytes', 1, 2 ** 63 - 1),
        'localalloc_mb': _int(f.get('localalloc_mb'), 'localalloc_mb', 0, LOCALALLOC_MAX_MB),
        'fill_limit': _int(f.get('fill_limit', FILL_LIMIT_DEFAULT), 'fill_limit',
                           FILL_LIMIT_MIN, FILL_LIMIT_MAX),
        'snapshot_mode': f['snapshot_mode'],
        'preallocation': prealloc,
        'guest_trim': _flag(f, 'guest_trim', False),
        'space_reclaim': f.get('space_reclaim', 'daily'),
        'fs_features': _match(f.get('fs_features', ''), FEATURES_RE, 'fs_features',
                              'feature names in lowercase, separated by spaces'),
        'subclusters': _flag(f, 'subclusters', SUBCLUSTERS_DEFAULT),
        'overcommit_warn': (None if f.get('overcommit_warn') is None else
                            _int(f['overcommit_warn'], 'overcommit_warn', OVERCOMMIT_WARN_MIN, OVERCOMMIT_WARN_MAX)),
        'write_barrier': barrier,
        'barrier_ack': _flag(f, 'barrier_ack', False),
        'created_by': _text(f.get('created_by', ''), 'created_by', USER_MAX),
        'created_at': _stamp(f.get('created_at'), 'created_at'),
        'updated_at': _stamp(f.get('updated_at'), 'updated_at'),
    }


def _check_lun(f):
    """The column values of an ocfs2_luns row from `f` (position None: no region)."""
    if not isinstance(f, dict):
        raise Ocfs2StateError('a LUN is an object', 'luns')
    uuid_ = canonical_uuid(f.get('uuid'))
    if uuid_ is None:
        raise Ocfs2StateError('the uuid of a LUN is not a UUID', 'uuid')
    role, origin = f.get('role'), f.get('origin')
    if role not in LUN_ROLES:
        raise Ocfs2StateError('a LUN is a datastore or heartbeat LUN', 'role')
    if origin not in LUN_ORIGINS or (role == 'datastore') != (origin == 'datastore'):
        raise Ocfs2StateError(f'a {role} LUN cannot be of origin {origin!r}', 'origin')
    former = f.get('former_storeid', '')
    if former != '':
        _match(former, STOREID_RE, 'former_storeid', 'a storage id')
        if origin != 'kept':
            raise Ocfs2StateError('only a LUN kept as a region was a datastore before', 'former_storeid')
    position = f.get('position')
    if position is not None:
        _int(position, 'position', 1, POSITION_MAX)
    elif role == 'heartbeat':
        raise Ocfs2StateError('a heartbeat LUN is always a region', 'position')
    if f.get('array_source', 'unknown') not in ARRAY_SOURCES:
        raise Ocfs2StateError('array_source is one of ' + ', '.join(ARRAY_SOURCES), 'array_source')
    if f.get('region_pref', 'auto') not in REGION_PREFS:
        raise Ocfs2StateError('region_pref is one of ' + ', '.join(REGION_PREFS), 'region_pref')
    return {
        'wwid': _match(f.get('wwid'), WWID_RE, 'wwid', 'a WWID'),
        'uuid': uuid_, 'role': role, 'origin': origin, 'former_storeid': former,
        'array_key': _array_key(f.get('array_key', '')),
        'array_source': f.get('array_source', 'unknown'),
        'region_pref': f.get('region_pref', 'auto'),
        'position': position,
        'added_at': _stamp(f.get('added_at'), 'added_at'),
        'updated_at': _stamp(f.get('updated_at'), 'updated_at'),
    }


def _check_members(domain, nodes, datastores, luns):
    """What the schema cannot see across the rows of one domain: every datastore with its
    one LUN row (same wwid, uuid = fs_uuid) and no LUN row of role datastore without one,
    1 to 32 regions at distinct places, no wwid or uuid twice."""
    for key, what in (('node', 'node'), ('number', 'o2cb number'), ('ip', 'address')):
        seen = [n[key] for n in nodes]
        if len(seen) != len(set(seen)):
            raise Ocfs2StateError(f'two nodes of the domain have the same {what}', key)
    for key in ('storeid', 'wwid', 'fs_uuid'):
        seen = [d[key] for d in datastores]
        if len(seen) != len(set(seen)):
            raise Ocfs2StateError(f'two datastores of the domain have the same {key}', key)
    for key in ('wwid', 'uuid'):
        seen = [lun[key] for lun in luns]
        if len(seen) != len(set(seen)):
            raise Ocfs2StateError(f'two LUNs of the domain have the same {key}', key)
    by_wwid = {lun['wwid']: lun for lun in luns}
    for ds in datastores:
        lun = by_wwid.get(ds['wwid'])
        if lun is None or lun['role'] != 'datastore':
            raise Ocfs2StateError(f"datastore {ds['storeid']} has no LUN row of its own", 'wwid')
        if lun['uuid'] != ds['fs_uuid']:
            raise Ocfs2StateError(f"the LUN row of {ds['storeid']} names another volume UUID", 'uuid')
    stores = {ds['wwid'] for ds in datastores}
    for lun in luns:
        if lun['role'] == 'datastore' and lun['wwid'] not in stores:
            raise Ocfs2StateError(f"LUN {lun['wwid']} is a datastore LUN without its datastore", 'wwid')
    places = [lun['position'] for lun in luns if lun['position'] is not None]
    if not 1 <= len(places) <= REGIONS_MAX:
        raise Ocfs2StateError(f'a domain has 1 to {REGIONS_MAX} heartbeat regions, not {len(places)}', 'regions')
    if len(places) != len(set(places)):
        raise Ocfs2StateError('two regions of the domain have the same place', 'position')


def _check_kernel(f):
    if not isinstance(f, dict):
        raise Ocfs2StateError('a kernel entry is an object', 'kernel')
    return {'kernel': _match(f.get('kernel'), KERNEL_RE, 'kernel', 'a kernel release or series'),
            'note': _text(f.get('note', ''), 'note', KERNEL_NOTE_MAX),
            'added_by': _text(f.get('added_by', ''), 'added_by', USER_MAX),
            'added_at': _stamp(f.get('added_at'), 'added_at')}


def _check_kernel_check(f):
    """A kernel check entry of one cluster, or Ocfs2StateError."""
    if not isinstance(f, dict):
        raise Ocfs2StateError('a kernel check entry is an object', 'kernel_checks')
    checks = f.get('checks', [])
    # each entry a text first: a backup row with {} in the list is a bad row, not a TypeError
    if not isinstance(checks, list) or not all(isinstance(c, str) for c in checks) \
            or not set(checks) <= set(KQ_CHECKS) or len(set(checks)) != len(checks):
        raise Ocfs2StateError('checks names kernel checks, each once', 'checks')
    job = f.get('job_id', '')
    if job != '':
        _match(job, JOB_ID_RE, 'job_id', 'a job id')
    return {'cluster_id': _text(f.get('cluster_id'), 'cluster_id', CLUSTER_ID_MAX, empty_ok=False),
            'kernel': _match(f.get('kernel'), KERNEL_RE, 'kernel', 'a kernel release'),
            'node': _match(f.get('node'), NODE_RE, 'node', 'a node name'),
            'result': _choice(f.get('result'), KQ_RESULTS, 'result'),
            'checks': [c for c in KQ_CHECKS if c in checks],
            'soak_minutes': _int(f.get('soak_minutes', 0), 'soak_minutes', 0, KQ_SOAK_MAX),
            'why': _text(f.get('why', ''), 'why', KQ_WHY_MAX),
            'job_id': job,
            'checked_by': _text(f.get('checked_by', ''), 'checked_by', USER_MAX),
            'checked_at': _stamp(f.get('checked_at'), 'checked_at')}


def _check_pin(f):
    if not isinstance(f, dict):
        raise Ocfs2StateError('a kernel pin is an object', 'kernel_pins')
    held = f.get('held', '')
    if held != '':
        _match(held, KERNEL_RE, 'held', 'a kernel release')
    job = f.get('job_id', '')
    if job != '':
        _match(job, JOB_ID_RE, 'job_id', 'a job id')
    return {'cluster_id': _text(f.get('cluster_id'), 'cluster_id', CLUSTER_ID_MAX, empty_ok=False),
            'node': _match(f.get('node'), NODE_RE, 'node', 'a node name'),
            'kernel': _match(f.get('kernel'), KERNEL_RE, 'kernel', 'a kernel release'),
            'reason': _choice(f.get('reason'), PIN_REASONS, 'reason'),
            'held': held,
            'why': _text(f.get('why', ''), 'why', KQ_WHY_MAX),
            'hold': _flag(f, 'hold', False),
            'job_id': job,
            'pinned_at': _stamp(f.get('pinned_at'), 'pinned_at')}


def _step(f):
    if not isinstance(f, dict):
        raise Ocfs2StateError('a step is an object', 'steps')
    return {'at': _stamp(f.get('at'), 'steps'),
            'step': _text(f.get('step'), 'steps', STEP_NAME_MAX),
            'state': _text(f.get('state'), 'steps', STEP_STATE_MAX),
            'message': _text(f.get('message', ''), 'steps', MESSAGE_MAX)}


def _check_job(f):
    domain = f.get('domain', '')
    if domain != '':
        _match(domain, NAME_RE, 'domain', 'a domain name')
    digest = f.get('digest', '')
    if digest != '':
        _match(digest, DIGEST_RE, 'digest', 'a sha256 in hex')
    steps = f.get('steps', [])
    if not isinstance(steps, list) or len(steps) > LOG_MAX:
        raise Ocfs2StateError(f'steps is a list of at most {LOG_MAX}', 'steps')
    if f.get('state') not in JOB_STATES:
        raise Ocfs2StateError('state is one of ' + ', '.join(JOB_STATES), 'state')
    finished = f.get('finished_at')
    return {
        'id': _match(f.get('id'), JOB_ID_RE, 'id', 'a job id'),
        'cluster_id': _text(f.get('cluster_id'), 'cluster_id', CLUSTER_ID_MAX, empty_ok=False),
        'domain': domain,
        'kind': _match(f.get('kind'), KIND_RE, 'kind', 'a job kind'),
        'claim': _match(f.get('claim'), CLAIM_RE, 'claim', 'a claim'),
        'state': f['state'],
        'holder': _text(f.get('holder', ''), 'holder'),
        'lease_until': _int(f.get('lease_until', 0), 'lease_until', 0, 2 ** 40),
        'cover_until': _int(f.get('cover_until', 0), 'cover_until', 0, 2 ** 40),
        'digest': digest,
        'started_by': _text(f.get('started_by', ''), 'started_by', USER_MAX),
        'steps': [_step(s) for s in steps],
        'error': _text(f.get('error', ''), 'error', MESSAGE_MAX),
        'created_at': _stamp(f.get('created_at'), 'created_at'),
        'updated_at': _stamp(f.get('updated_at'), 'updated_at'),
        'finished_at': None if finished is None else _stamp(finished, 'finished_at'),
    }


# ---------------------------------------------------------------------------
# reading
# ---------------------------------------------------------------------------

_DOMAIN_COLS = ('name', 'cluster_id', 'display_name', 'heartbeat_mode', 'threshold', 'generation', 'aio_autofix',
                'ha_maintenance', 'targets', 'held', 'region_target', 'primary_array', 'placement_ack', 'retired',
                'pending', 'ha_expected', 'pause_on_error', 'dead_time', 'dead_time_basis', 'plan_nodes',
                'kernel_pin_guard', 'kernel_check', 'kernel_check_node', 'kernel_check_kernel', 'kernel_check_why',
                'known_regions', 'created_by', 'created_at', 'updated_at')
_DOMAIN_JSON = ('targets', 'held', 'retired', 'known_regions')
_DOMAIN_FLAGS = ('aio_autofix', 'ha_maintenance', 'ha_expected', 'pause_on_error', 'kernel_pin_guard')
_NODE_COLS = ('node', 'number', 'ip', 'added_at')
_DATASTORE_COLS = ('storeid', 'wwid', 'fs_uuid', 'slots', 'cluster_size', 'size_bytes', 'localalloc_mb',
                   'fill_limit', 'snapshot_mode', 'preallocation', 'guest_trim', 'space_reclaim', 'fs_features',
                   'subclusters', 'overcommit_warn', 'write_barrier', 'barrier_ack', 'created_by', 'created_at',
                   'updated_at')
_DATASTORE_FLAGS = ('guest_trim', 'subclusters', 'write_barrier', 'barrier_ack')
_LUN_COLS = ('wwid', 'uuid', 'role', 'origin', 'former_storeid', 'array_key', 'array_source', 'region_pref',
             'added_at', 'updated_at')
# what d['regions'] holds of each region, in o2cb's order
REGION_KEYS = ('uuid', 'wwid', 'role', 'origin', 'storeid', 'former_storeid', 'array_key', 'array_source',
               'region_pref', 'position')
_JOB_COLS = ('id', 'cluster_id', 'domain', 'kind', 'claim', 'state', 'holder', 'lease_until', 'cover_until',
             'digest', 'started_by', 'steps', 'error', 'created_at', 'updated_at', 'finished_at')


def _domain_out(r, nodes, datastores, luns):
    d = {k: r[k] for k in _DOMAIN_COLS}
    for k in _DOMAIN_JSON:
        d[k] = json.loads(r[k])
    d['pending'] = json.loads(r['pending']) if r['pending'] else None
    for k in _DOMAIN_FLAGS:
        d[k] = bool(r[k])
    d['nodes'] = nodes
    d['datastores'] = datastores
    d['luns'] = luns
    d['regions'] = [{k: lun[k] for k in REGION_KEYS} for lun in luns if lun['position'] is not None]
    return d


def _datastore_out(r):
    s = {k: r[k] for k in _DATASTORE_COLS}
    for k in _DATASTORE_FLAGS:
        s[k] = bool(r[k])
    return s


def _lun_out(r, storeids):
    lun = {k: r[k] for k in _LUN_COLS}
    lun['storeid'] = storeids.get(r['wwid'], '') if r['role'] == 'datastore' else ''
    lun['position'] = r['region_position']
    return lun


def _job_out(r):
    j = {k: r[k] for k in _JOB_COLS}
    j['steps'] = json.loads(r['steps'])
    return j


def _domains(where, params, conn=None):
    # a write helper hands in its connection: what its transaction changed so far counts
    conn = conn or get_db().conn
    rows = conn.execute(f'SELECT * FROM ocfs2_domains {where} ORDER BY cluster_id, created_at, name',
                        params).fetchall()
    if not rows:
        return []
    names = [r['name'] for r in rows]
    marks = ','.join('?' * len(names))
    nodes, stores, luns, storeids = {}, {}, {}, {}
    for r in conn.execute(f'SELECT * FROM ocfs2_domain_nodes WHERE domain IN ({marks}) '
                          'ORDER BY number', names):
        nodes.setdefault(r['domain'], []).append({k: r[k] for k in _NODE_COLS})
    for r in conn.execute(f'SELECT * FROM ocfs2_datastores WHERE domain IN ({marks}) '
                          'ORDER BY storeid', names):
        stores.setdefault(r['domain'], []).append(_datastore_out(r))
        storeids[r['wwid']] = r['storeid']
    # regions in o2cb's order first, then the LUNs that are none
    for r in conn.execute(f'SELECT * FROM ocfs2_luns WHERE domain IN ({marks}) '
                          'ORDER BY region_position IS NULL, region_position, wwid', names):
        luns.setdefault(r['domain'], []).append(_lun_out(r, storeids))
    return [_domain_out(r, nodes.get(r['name'], []), stores.get(r['name'], []), luns.get(r['name'], []))
            for r in rows]


def list_domains(cluster_id=None):
    """The domains of a cluster, of every cluster without one, each with its nodes (by o2cb
    number), datastores, LUNs and regions. Raises when the tables cannot be read."""
    if cluster_id is None:
        return _domains('', ())
    return _domains('WHERE cluster_id = ?', (cluster_id,))


def get_domain(name, cluster_id=None):
    """One domain with its nodes, datastores, LUNs and regions; None when there is none of
    that name, or none of that name in `cluster_id` when one is given."""
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        return None
    if cluster_id is None:
        found = _domains('WHERE name = ?', (name,))
    else:
        found = _domains('WHERE name = ? AND cluster_id = ?', (name, cluster_id))
    return found[0] if found else None


def managed_names():
    """The name of every domain in this database, whichever cluster it belongs to."""
    return {r[0] for r in get_db().conn.execute('SELECT name FROM ocfs2_domains')}


def _lun_rows(conn):
    storeids = {r['wwid']: r['storeid'] for r in conn.execute('SELECT wwid, storeid FROM ocfs2_datastores')}
    return conn.execute('SELECT * FROM ocfs2_luns').fetchall(), storeids


def wwids_in_use():
    """{wwid: {'cluster_id', 'domain', 'role', 'origin', 'storeid', 'former_storeid',
    'region'}} for every LUN a domain of this database owns; storeid is '' but for a
    datastore LUN, region whether o2cb heartbeats on it."""
    rows, storeids = _lun_rows(get_db().conn)
    out = {}
    for r in rows:
        out[r['wwid']] = {'cluster_id': r['cluster_id'], 'domain': r['domain'], 'role': r['role'],
                          'origin': r['origin'], 'storeid': storeids.get(r['wwid'], '') if r['role'] == 'datastore'
                          else '', 'former_storeid': r['former_storeid'], 'region': r['region_position'] is not None}
    return out


def uuids_in_use():
    """{volume uuid: {'cluster_id', 'domain', 'role', 'wwid', 'storeid', 'region'}} of every
    LUN a domain of this database owns, heartbeat regions included."""
    rows, storeids = _lun_rows(get_db().conn)
    return {r['uuid']: {'cluster_id': r['cluster_id'], 'domain': r['domain'], 'role': r['role'], 'wwid': r['wwid'],
                        'storeid': storeids.get(r['wwid'], '') if r['role'] == 'datastore' else '',
                        'region': r['region_position'] is not None} for r in rows}


def list_kernels():
    """The kernels an admin marked as tested, by name: [{'kernel', 'note', 'added_by',
    'added_at'}]."""
    return [{k: r[k] for k in ('kernel', 'note', 'added_by', 'added_at')}
            for r in get_db().conn.execute('SELECT * FROM ocfs2_kernels ORDER BY kernel')]


_CHECK_COLS = ('cluster_id', 'kernel', 'node', 'result', 'checks', 'soak_minutes', 'why', 'job_id', 'checked_by',
               'checked_at')
_PIN_COLS = ('cluster_id', 'node', 'kernel', 'reason', 'held', 'why', 'hold', 'job_id', 'pinned_at')
_RUN_COLS = ('job_id', 'cluster_id', 'domain', 'node', 'kernel', 'variant', 'step', 'soak_until', 'checks', 'result',
             'pinned', 'before_pin', 'out', 'updated_at')


def _kernel_check_out(r):
    out = {k: r[k] for k in _CHECK_COLS}
    out['checks'] = json.loads(r['checks'])
    out['source'] = 'cluster'
    return out


def list_kernel_checks(cluster_id=None):
    """What kernel checks rated on the clusters, of one cluster or of all: [{'cluster_id',
    'kernel', 'node', 'result' ok|bad, 'checks', 'soak_minutes', 'why', 'job_id', 'checked_by',
    'checked_at', 'source': 'cluster'}]."""
    conn = get_db().conn
    if cluster_id is None:
        rows = conn.execute('SELECT * FROM ocfs2_kernel_checks ORDER BY cluster_id, kernel')
    else:
        rows = conn.execute('SELECT * FROM ocfs2_kernel_checks WHERE cluster_id = ? ORDER BY kernel', (cluster_id,))
    return [_kernel_check_out(r) for r in rows]


def kernel_entries(cluster_id):
    """The admin's entries and those the checks left on `cluster_id`, the list
    ocfs2_kernels.status() reads."""
    return list_kernels() + list_kernel_checks(cluster_id)


def list_kernel_pins(cluster_id):
    """{node: pin row} of the pins PegaProx set on the nodes of a cluster."""
    out = {}
    for r in get_db().conn.execute('SELECT * FROM ocfs2_kernel_pins WHERE cluster_id = ?', (cluster_id,)):
        out[r['node']] = dict({k: r[k] for k in _PIN_COLS}, hold=bool(r['hold']))
    return out


def _run_out(r):
    out = {k: r[k] for k in _RUN_COLS}
    out['checks'] = json.loads(r['checks'])
    out['pinned'] = json.loads(r['pinned']) if r['pinned'] else None
    return out


def get_kernel_run(job_id):
    if not isinstance(job_id, str) or not JOB_ID_RE.match(job_id):
        return None
    r = get_db().conn.execute('SELECT * FROM ocfs2_kernel_runs WHERE job_id = ?', (job_id,)).fetchone()
    return _run_out(r) if r else None


def kernel_runs(cluster_id, domain=None):
    """{node: the newest kernel check row of each node} of a cluster (or of one domain)."""
    conn = get_db().conn
    if domain is None:
        rows = conn.execute('SELECT * FROM ocfs2_kernel_runs WHERE cluster_id = ? ORDER BY updated_at, rowid',
                            (cluster_id,))
    else:
        rows = conn.execute('SELECT * FROM ocfs2_kernel_runs WHERE cluster_id = ? AND domain = ? '
                            'ORDER BY updated_at, rowid', (cluster_id, domain))
    out = {}
    for r in rows:
        out[r['node']] = _run_out(r)
    return out


def list_jobs(cluster_id, limit=50):
    """The jobs of a cluster, newest first."""
    rows = get_db().conn.execute('SELECT * FROM ocfs2_jobs WHERE cluster_id = ? '
                                 'ORDER BY created_at DESC, rowid DESC LIMIT ?',
                                 (cluster_id, max(1, min(int(limit), 500)))).fetchall()
    return [_job_out(r) for r in rows]


def get_job(job_id, cluster_id=None):
    if not isinstance(job_id, str) or not JOB_ID_RE.match(job_id):
        return None
    r = get_db().conn.execute('SELECT * FROM ocfs2_jobs WHERE id = ?', (job_id,)).fetchone()
    if r is None or (cluster_id is not None and r['cluster_id'] != cluster_id):
        return None
    return _job_out(r)


# ---------------------------------------------------------------------------
# writing
# ---------------------------------------------------------------------------

def _insert(conn, table, row):
    cols = ','.join(row)
    conn.execute(f'INSERT INTO {table} ({cols}) VALUES ({",".join("?" * len(row))})', tuple(row.values()))


def _domain_row(d):
    row = {k: d[k] for k in _DOMAIN_COLS}
    row.update({k: json.dumps(d[k], separators=(',', ':')) for k in _DOMAIN_JSON})
    row['pending'] = json.dumps(d['pending'], separators=(',', ':')) if d['pending'] else ''
    row.update({k: int(d[k]) for k in _DOMAIN_FLAGS})
    return row


def _lun_row(lun, domain, cluster_id):
    row = {k: lun[k] for k in _LUN_COLS}
    row.update(domain=domain, cluster_id=cluster_id, region_position=lun['position'])
    return row


def _lun_users(conn):
    """{wwid: domain} of every LUN a domain owns, in either role."""
    out = {r['wwid']: r['domain'] for r in conn.execute('SELECT wwid, domain FROM ocfs2_luns')}
    for r in conn.execute('SELECT wwid, domain FROM ocfs2_datastores'):
        out.setdefault(r['wwid'], r['domain'])
    return out


def _uuid_users(conn):
    """{volume uuid: domain} of every LUN a domain owns, heartbeat regions included."""
    out = {r['uuid']: r['domain'] for r in conn.execute('SELECT uuid, domain FROM ocfs2_luns')}
    for r in conn.execute('SELECT fs_uuid, domain FROM ocfs2_datastores'):
        out.setdefault(r['fs_uuid'], r['domain'])
    return out


def _free(conn, luns):
    """Refuse a LUN or a volume another row of any domain holds already."""
    users, volumes = _lun_users(conn), _uuid_users(conn)
    for lun in luns:
        if lun['wwid'] in users:
            raise Ocfs2StateError(f"LUN {lun['wwid']} belongs to domain {users[lun['wwid']]}", 'wwid')
        if lun['uuid'] in volumes:
            raise Ocfs2StateError(f"Volume {lun['uuid']} is a LUN of domain {volumes[lun['uuid']]}", 'uuid')


def _write(work):
    """work(conn) in one transaction, under this process's write lock. A constraint the rows
    break comes back as Ocfs2StateError, and nothing of it stays."""
    conn = get_db().conn
    with _write_lock:
        try:
            out = work(conn)
            conn.commit()
            return out
        except IntegrityError as e:
            conn.rollback()
            # which constraint and table is the log's, not the API answer's
            log.warning(f"[OCFS2] a write was refused by the database: {e}")
            raise Ocfs2StateError('The database refused it: the rows would break one of its constraints') from e
        except Exception:
            conn.rollback()
            raise


def _settle(conn, name, cluster_id, expect_generation=None):
    """Check what one domain's rows hold inside the running transaction as a whole, and
    write the generation they make: the sha256 of their cluster.conf ('' while the domain
    has no node). expect_generation, when given, is the cluster.conf the job put on the
    nodes; rows that make another one are refused. Returns the generation."""
    from pegaprox.core import ocfs2_files       # it imports this module
    found = _domains('WHERE name = ? AND cluster_id = ?', (name, cluster_id), conn)
    if not found:
        raise Ocfs2StateError(f'There is no domain {name} in cluster {cluster_id}', 'domain')
    d = found[0]
    _check_members(d, d['nodes'], d['datastores'], d['luns'])
    try:
        gen = ocfs2_files.generation(d) if d['nodes'] else ''
    except ocfs2_files.Ocfs2FilesError as e:
        raise Ocfs2StateError(f'The rows of domain {name} make no cluster.conf: {e}', 'generation') from e
    if expect_generation is not None and gen != expect_generation:
        raise Ocfs2StateError(f'The rows of domain {name} would make another cluster.conf ({gen[:12] or "none"}) '
                              f'than the nodes got ({str(expect_generation)[:12]})', 'generation')
    conn.execute('UPDATE ocfs2_domains SET generation = ? WHERE name = ? AND cluster_id = ?', (gen, name, cluster_id))
    return gen


_STORE_ARGS = ('storeid', 'wwid', 'fs_uuid', 'slots', 'cluster_size', 'size_bytes', 'localalloc_mb', 'snapshot_mode',
               'preallocation', 'guest_trim', 'space_reclaim', 'fs_features', 'subclusters', 'fill_limit',
               'write_barrier', 'created_by')
_STORE_LUN_ARGS = ('array_key', 'array_source', 'region_pref')
# what a region entry of insert_domain, add_regions and adopt_domain may say
_ENTRY_KEYS = frozenset(('wwid', 'uuid', 'role', 'origin', 'former_storeid', 'array_key', 'array_source',
                         'region_pref'))


def _new_datastore(f, now):
    """(datastore row, its LUN row without a place) from the keywords of insert_datastore."""
    odd = sorted(set(f) - set(_STORE_ARGS) - set(_STORE_LUN_ARGS))
    if odd:
        raise Ocfs2StateError(f"{', '.join(odd)} is no field of a datastore", odd[0])
    s = _check_datastore(dict({k: f[k] for k in _STORE_ARGS if k in f}, created_at=now, updated_at=now))
    lun = _check_lun({'wwid': s['wwid'], 'uuid': s['fs_uuid'], 'role': 'datastore', 'origin': 'datastore',
                      'array_key': f.get('array_key', ''), 'array_source': f.get('array_source', 'unknown'),
                      'region_pref': f.get('region_pref', 'auto'), 'position': None,
                      'added_at': now, 'updated_at': now})
    return s, lun


def _heartbeat_row(e, position, now):
    """The row of a LUN that becomes a region without a datastore of its own."""
    odd = sorted(set(e) - _ENTRY_KEYS)
    if odd:
        raise Ocfs2StateError(f"{', '.join(odd)} is no field of a region", odd[0])
    if e.get('role', 'heartbeat') != 'heartbeat':
        raise Ocfs2StateError('a region without a datastore row is a heartbeat LUN', 'role')
    return _check_lun(dict(e, role='heartbeat', origin=e.get('origin', 'formatted'), position=position,
                           added_at=now, updated_at=now))


def _place(entries, rows, now):
    """`rows` plus the regions `entries` names, at places 1, 2, ... in their order. An entry
    of role datastore gives its place to the datastore's row among `rows`."""
    if not isinstance(entries, (list, tuple)) or not 1 <= len(entries) <= REGIONS_MAX:
        raise Ocfs2StateError(f'luns is a list of 1 to {REGIONS_MAX} regions', 'luns')
    out = [dict(r) for r in rows]
    by_wwid = {r['wwid']: r for r in out}
    for position, e in enumerate(entries, 1):
        if not isinstance(e, dict):
            raise Ocfs2StateError('a region is an object', 'luns')
        if e.get('role') != 'datastore':
            out.append(_heartbeat_row(e, position, now))
            continue
        row = by_wwid.get(e.get('wwid'))
        if row is None or row['uuid'] != canonical_uuid(e.get('uuid')) or row['position'] is not None:
            raise Ocfs2StateError(f"region {str(e.get('wwid'))[:60]} of role datastore is not the datastore that "
                                  f"comes with the domain", 'luns')
        row['position'] = position
    return out


def insert_domain(cluster_id, name, *, threshold, nodes, luns, datastore=None, display_name='', aio_autofix=True,
                  ha_maintenance=True, pause_on_error=False, ha_expected=True, targets=(), held=(), created_by='',
                  region_target=REGION_TARGET_DEFAULT, primary_array='', placement_ack='', dead_time='standard',
                  dead_time_basis='', plan_nodes=0, kernel_pin_guard=True, kernel_check='later', kernel_check_node='',
                  kernel_check_kernel='', labels=None):
    """A new domain with its nodes, its regions and the datastore formatted with it, all in
    one transaction; returns the generation the rows make.

    nodes [{'node', 'number', 'ip'}]. luns: the regions in the order o2cb learnt them, each
    {'wwid', 'uuid', 'role'}; a heartbeat LUN may say 'origin' (formatted), 'array_key',
    'array_source' and 'region_pref'. The datastore is a region when an entry of role
    datastore names its wwid and fs_uuid, and none when no entry does. datastore: the
    keywords of insert_datastore but created_by, targets and adopt, or None - a domain of
    an older backup comes without one, a job always brings it. Refused when a LUN, a
    volume or a node is taken. dead_time: the mode the threshold was worked out with,
    dead_time_basis what allowed a fast one (DEAD_TIME_BASES); plan_nodes: the most nodes the
    domain is planned for (0: not said); kernel_pin_guard and kernel_check as the admin chose
    them (KQ_CHOICES), with the node and kernel the plan named for a check after setup.
    labels {wwid: label} of the heartbeat LUNs it formatted, for known_regions."""
    now = _now()
    d = _check_domain({'name': name, 'cluster_id': cluster_id, 'display_name': display_name,
                       'threshold': threshold, 'aio_autofix': aio_autofix, 'ha_maintenance': ha_maintenance,
                       'pause_on_error': pause_on_error, 'ha_expected': ha_expected, 'targets': targets,
                       'held': held, 'region_target': region_target, 'primary_array': primary_array,
                       'placement_ack': placement_ack, 'created_by': created_by, 'dead_time': dead_time,
                       'dead_time_basis': dead_time_basis, 'plan_nodes': plan_nodes,
                       'kernel_pin_guard': kernel_pin_guard, 'kernel_check': kernel_check,
                       'kernel_check_node': kernel_check_node, 'kernel_check_kernel': kernel_check_kernel,
                       'created_at': now,
                       'updated_at': now})
    if not isinstance(nodes, (list, tuple)):
        raise Ocfs2StateError('nodes is a list', 'nodes')
    members = [_check_node(dict(n, added_at=now) if isinstance(n, dict) else {}) for n in nodes]
    stores, rows = [], []
    if datastore is not None:
        if not isinstance(datastore, dict):
            raise Ocfs2StateError('datastore is an object', 'datastore')
        store, lun = _new_datastore(dict(datastore, created_by=created_by), now)
        stores, rows = [store], [lun]
    rows = _place(luns, rows, now)
    _check_members(d, members, stores, rows)
    name, cluster_id = d['name'], d['cluster_id']

    def work(conn):
        _free(conn, rows)
        _insert(conn, 'ocfs2_domains', _domain_row(d))
        for n in members:
            _insert(conn, 'ocfs2_domain_nodes', dict(n, domain=name, cluster_id=cluster_id))
        for st in stores:
            _insert(conn, 'ocfs2_datastores', dict(st, domain=name, cluster_id=cluster_id))
        for lun in rows:
            _insert(conn, 'ocfs2_luns', _lun_row(lun, name, cluster_id))
        _remember(conn, name, cluster_id, [lun for lun in rows if lun['role'] == 'heartbeat'], labels,
                  formatted=set(labels or ()))
        return _settle(conn, name, cluster_id)
    return _write(work)


_UPDATABLE = ('display_name', 'aio_autofix', 'ha_maintenance', 'targets', 'held', 'ha_expected', 'pause_on_error',
              'plan_nodes', 'kernel_pin_guard', 'kernel_check_why')


def _update_in(conn, name, cluster_id, fields):
    cur = _domains('WHERE name = ? AND cluster_id = ?', (name, cluster_id), conn)
    if not cur:
        return False
    row = {k: cur[0][k] for k in _DOMAIN_COLS}
    row.update(fields, updated_at=_now())
    packed = _domain_row(_check_domain(row))
    sets = {k: packed[k] for k in list(fields) + ['updated_at']}
    cols = ', '.join(f'{k} = ?' for k in sets)
    return conn.execute(f'UPDATE ocfs2_domains SET {cols} WHERE name = ? AND cluster_id = ?',
                        tuple(sets.values()) + (name, cluster_id)).rowcount == 1


def _update_domain(name, cluster_id, fields):
    return _write(lambda conn: _update_in(conn, name, cluster_id, fields))


def update_domain(name, cluster_id, **fields):
    """Change what a job or an option may change of a domain: display_name, aio_autofix,
    ha_maintenance, targets, held, ha_expected, pause_on_error, plan_nodes, kernel_pin_guard,
    kernel_check_why. Everything is checked as a
    whole row before the write. False when there is no such domain in that cluster. The
    generation is none of these: the helpers that change nodes or regions compute it."""
    odd = sorted(set(fields) - set(_UPDATABLE))
    if odd:
        raise Ocfs2StateError(f"{', '.join(odd)} cannot be changed this way", odd[0])
    return _update_domain(name, cluster_id, fields)


def plan_nodes_of(d):
    """The most nodes a domain row is planned for: what it says, never fewer than it has."""
    return max(int(d.get('plan_nodes') or 0), len(d.get('nodes') or ()))


def set_dead_time(name, cluster_id, *, threshold, mode, expect_threshold, basis=''):
    """The threshold and the dead time mode of a domain, together, and what allowed a fast one
    (basis, DEAD_TIME_BASES): o2net compares the heartbeat timeout in its handshake, so the job
    that changes them rewrites the nodes' files while the domain runs on none. expect_threshold
    is what the job read; a row that moved on since is not overwritten (Ocfs2StateError).
    False when there is no such domain."""
    def work(conn):
        cur = _domains('WHERE name = ? AND cluster_id = ?', (name, cluster_id), conn)
        if not cur:
            return False
        if cur[0]['threshold'] != expect_threshold:
            raise Ocfs2StateError(f"the threshold of {name} is {cur[0]['threshold']} now, not {expect_threshold}",
                                  'threshold')
        row = {k: cur[0][k] for k in _DOMAIN_COLS}
        row.update(threshold=threshold, dead_time=mode, dead_time_basis=basis, updated_at=_now())
        packed = _domain_row(_check_domain(row))
        return conn.execute('UPDATE ocfs2_domains SET threshold = ?, dead_time = ?, dead_time_basis = ?, '
                            'updated_at = ? WHERE name = ? AND cluster_id = ?',
                            (packed['threshold'], packed['dead_time'], packed['dead_time_basis'],
                             packed['updated_at'], name, cluster_id)).rowcount == 1
    return _write(work)


def _policy_fields(region_target, primary_array, placement_ack):
    return {k: v for k, v in (('region_target', region_target), ('primary_array', primary_array),
                              ('placement_ack', placement_ack)) if v is not None}


def set_region_policy(domain, cluster_id, *, region_target=None, primary_array=None, placement_ack=None):
    """How many regions the domain aims for, the array whose loss it accepts to fence on,
    and the placement verdict an admin acknowledged; None keeps one as it is. False when
    there is no such domain."""
    return _update_domain(domain, cluster_id, _policy_fields(region_target, primary_array, placement_ack))


def delete_domain(name, cluster_id):
    """A domain, its nodes and its heartbeat LUNs go. Refused while it has a datastore:
    those are removed one by one, each with its storage and its mount. False when there is
    no such domain."""
    def work(conn):
        r = conn.execute('SELECT 1 FROM ocfs2_domains WHERE name = ? AND cluster_id = ?',
                         (name, cluster_id)).fetchone()
        if r is None:
            return False
        # any datastore row naming the domain refuses, whichever cluster it says it is in
        if conn.execute('SELECT 1 FROM ocfs2_datastores WHERE domain = ?', (name,)).fetchone():
            raise Ocfs2StateError(f'Domain {name} still has datastores', 'domain')
        # the deletes take only rows of this cluster
        for table in ('ocfs2_luns', 'ocfs2_domain_nodes'):
            conn.execute(f'DELETE FROM {table} WHERE domain = ? AND cluster_id = ?', (name, cluster_id))
        conn.execute('DELETE FROM ocfs2_domains WHERE name = ? AND cluster_id = ?', (name, cluster_id))
        return True
    return _write(work)


def insert_domain_node(domain, node, number, ip):
    """A node joins `domain` with its o2cb number and o2net address, and the generation
    follows. The jobs use join_domain_node, which goes by the pending change."""
    n = _check_node({'node': node, 'number': number, 'ip': ip, 'added_at': _now()})

    def work(conn):
        r = conn.execute('SELECT cluster_id FROM ocfs2_domains WHERE name = ?', (domain,)).fetchone()
        if r is None:
            raise Ocfs2StateError(f'There is no domain {domain}', 'domain')
        _insert(conn, 'ocfs2_domain_nodes', dict(n, domain=domain, cluster_id=r['cluster_id']))
        _settle(conn, domain, r['cluster_id'])
    _write(work)


def insert_datastore(domain, *, storeid, wwid, fs_uuid, slots, cluster_size, size_bytes, localalloc_mb,
                     snapshot_mode, preallocation=PREALLOC_DEFAULT, guest_trim=False, space_reclaim='daily',
                     fs_features='', subclusters=SUBCLUSTERS_DEFAULT, array_key='', array_source='unknown',
                     region_pref='auto', fill_limit=FILL_LIMIT_DEFAULT, write_barrier=WRITE_BARRIER_DEFAULT,
                     created_by='', targets=None, adopt=False):
    """A datastore of `domain` and its LUN row, no region. snapshot_mode is what its PVE
    storage was created with and has no default. Refused when the LUN or its volume belongs
    to a domain already; with adopt=True the LUN is a heartbeat LUN of this domain whose
    volume becomes the datastore, and it keeps its place among the regions. targets, when
    given, become the domain's iSCSI targets in the same transaction: the row and the
    targets its LUN needs are kept together or not at all."""
    now = _now()
    s, lun = _new_datastore({'storeid': storeid, 'wwid': wwid, 'fs_uuid': fs_uuid, 'slots': slots,
                             'cluster_size': cluster_size, 'size_bytes': size_bytes,
                             'localalloc_mb': localalloc_mb, 'snapshot_mode': snapshot_mode,
                             'preallocation': preallocation, 'guest_trim': guest_trim,
                             'space_reclaim': space_reclaim, 'fs_features': fs_features, 'subclusters': subclusters,
                             'fill_limit': fill_limit, 'write_barrier': write_barrier, 'created_by': created_by,
                             'array_key': array_key,
                             'array_source': array_source, 'region_pref': region_pref}, now)
    if targets is not None:
        targets = json.dumps(_names_list(targets, TARGET_RE, 'targets', TARGETS_MAX, 'iSCSI targets',
                                         check=valid_target), separators=(',', ':'))

    def work(conn):
        r = conn.execute('SELECT cluster_id FROM ocfs2_domains WHERE name = ?', (domain,)).fetchone()
        if r is None:
            raise Ocfs2StateError(f'There is no domain {domain}', 'domain')
        cid = r['cluster_id']
        if adopt:
            had = conn.execute('SELECT * FROM ocfs2_luns WHERE wwid = ?', (s['wwid'],)).fetchone()
            if had is None or had['domain'] != domain or had['role'] != 'heartbeat':
                raise Ocfs2StateError(f"LUN {s['wwid']} is no heartbeat LUN of domain {domain}", 'wwid')
            if had['uuid'] != s['fs_uuid']:
                raise Ocfs2StateError(f"LUN {s['wwid']} carries the volume {had['uuid']}, not {s['fs_uuid']}",
                                      'fs_uuid')
            conn.execute("UPDATE ocfs2_luns SET role = 'datastore', origin = 'datastore', former_storeid = '', "
                         "updated_at = ? WHERE wwid = ?", (now, s['wwid']))
        else:
            _free(conn, [lun])
            _insert(conn, 'ocfs2_luns', _lun_row(lun, domain, cid))
        _insert(conn, 'ocfs2_datastores', dict(s, domain=domain, cluster_id=cid))
        if targets is not None:
            conn.execute('UPDATE ocfs2_domains SET targets = ?, updated_at = ? WHERE name = ? AND cluster_id = ?',
                         (targets, now, domain, cid))
        _settle(conn, domain, cid)
    _write(work)


_DS_UPDATABLE = ('fill_limit', 'size_bytes', 'slots', 'localalloc_mb', 'preallocation', 'guest_trim',
                 'space_reclaim', 'fs_features', 'subclusters', 'overcommit_warn', 'write_barrier', 'barrier_ack')


def update_datastore(cluster_id, storeid, **fields):
    """Change what a job or an option may change of a datastore: its fill limit and overcommit
    warning, the size, slots and local alloc window a grow or slot change leaves, and the
    allocation, discard, trim, feature and subcluster facts, the write barriers and the
    acknowledgement of running without them. Checked as a whole row before the write. False
    when there is no such datastore."""
    odd = sorted(set(fields) - set(_DS_UPDATABLE))
    if odd:
        raise Ocfs2StateError(f"{', '.join(odd)} cannot be changed this way", odd[0])

    def work(conn):
        r = conn.execute('SELECT * FROM ocfs2_datastores WHERE cluster_id = ? AND storeid = ?',
                         (cluster_id, storeid)).fetchone()
        if r is None:
            return False
        row = _datastore_out(r)
        row.update(fields, updated_at=_now())
        checked = _check_datastore(row)
        sets = {k: checked[k] for k in list(fields) + ['updated_at']}
        for flag in _DATASTORE_FLAGS:
            if flag in sets:
                sets[flag] = int(sets[flag])
        cols = ', '.join(f'{k} = ?' for k in sets)
        return conn.execute(f'UPDATE ocfs2_datastores SET {cols} WHERE cluster_id = ? AND storeid = ?',
                            tuple(sets.values()) + (cluster_id, storeid)).rowcount == 1
    return _write(work)


def delete_datastore(cluster_id, storeid, *, keep_region=False):
    """One datastore goes with its LUN row; False when there is none. A datastore whose
    LUN is a region needs keep_region: the LUN then stays a heartbeat LUN of the domain
    (origin kept) at its place, since o2cb heartbeats on it until a region change takes it
    away. Without keep_region that is refused."""
    def work(conn):
        ds = conn.execute('SELECT domain, wwid FROM ocfs2_datastores WHERE cluster_id = ? AND storeid = ?',
                          (cluster_id, storeid)).fetchone()
        if ds is None:
            return False
        lun = conn.execute('SELECT region_position FROM ocfs2_luns WHERE wwid = ? AND domain = ?',
                           (ds['wwid'], ds['domain'])).fetchone()
        conn.execute('DELETE FROM ocfs2_datastores WHERE cluster_id = ? AND storeid = ?', (cluster_id, storeid))
        if lun is not None and lun['region_position'] is not None:
            if not keep_region:
                raise Ocfs2StateError(f'The LUN of {storeid} is a heartbeat region of domain {ds["domain"]}: it '
                                      f'stays one, or leaves the regions first', 'storeid')
            conn.execute("UPDATE ocfs2_luns SET role = 'heartbeat', origin = 'kept', former_storeid = ?, "
                         "updated_at = ? WHERE wwid = ?", (storeid, _now(), ds['wwid']))
        elif lun is not None:
            conn.execute('DELETE FROM ocfs2_luns WHERE wwid = ?', (ds['wwid'],))
        _settle(conn, ds['domain'], cluster_id)
        return True
    return _write(work)


def set_lun(cluster_id, wwid, *, array_key=_KEEP, region_pref=_KEEP):
    """An admin's word on one LUN of a domain: the array it sits on (None hands it back to
    what the probe finds) and whether it should carry a region. The LUN as d['luns'] has
    it, None when no domain of the cluster owns it."""
    sets = {}
    if array_key is None:
        sets.update(array_key='', array_source='probe')
    elif array_key is not _KEEP:
        sets.update(array_key=_match(array_key, ARRAY_RE, 'array_key', 'an array label of up to 64 characters '
                                                                         'without a comma'), array_source='admin')
    if region_pref is not _KEEP:
        if region_pref not in REGION_PREFS:
            raise Ocfs2StateError('region_pref is one of ' + ', '.join(REGION_PREFS), 'region_pref')
        sets['region_pref'] = region_pref

    def work(conn):
        known = conn.execute('SELECT 1 FROM ocfs2_luns WHERE wwid = ? AND cluster_id = ?', (wwid, cluster_id))
        if known.fetchone() is None:
            return None
        if sets:
            cols = ', '.join(f'{k} = ?' for k in sets)
            conn.execute(f'UPDATE ocfs2_luns SET {cols}, updated_at = ? WHERE wwid = ?',
                         tuple(sets.values()) + (_now(), wwid))
        r = conn.execute('SELECT * FROM ocfs2_luns WHERE wwid = ?', (wwid,)).fetchone()
        sid = conn.execute('SELECT storeid FROM ocfs2_datastores WHERE wwid = ?', (wwid,)).fetchone()
        return _lun_out(r, {wwid: sid['storeid']} if sid else {})
    return _write(work)


def set_probe_arrays(cluster_id, keys):
    """Write back the arrays the probe found, {wwid: key or ''}, for the LUNs of the cluster
    an admin did not name; '' makes one unknown. Returns how many changed."""
    if not isinstance(keys, dict):
        raise Ocfs2StateError('keys is {wwid: array}', 'keys')
    checked = {w: _array_key(k) for w, k in keys.items()}

    def work(conn):
        now, n = _now(), 0
        for w, k in sorted(checked.items()):
            n += conn.execute("UPDATE ocfs2_luns SET array_key = ?, array_source = ?, updated_at = ? "
                              "WHERE wwid = ? AND cluster_id = ? AND array_source != 'admin' "
                              "AND (array_key != ? OR array_source != ?)",
                              (k, 'probe' if k else 'unknown', now, w, cluster_id, k,
                               'probe' if k else 'unknown')).rowcount
        return n
    return _write(work)


def _domain_there(conn, name, cluster_id):
    r = conn.execute('SELECT * FROM ocfs2_domains WHERE name = ? AND cluster_id = ?', (name, cluster_id)).fetchone()
    if r is None:
        raise Ocfs2StateError(f'There is no domain {name} in cluster {cluster_id}', 'domain')
    return r


def add_regions(domain, cluster_id, entries, *, expect_generation=None, labels=None, formatted=()):
    """The LUNs `entries` names become regions, appended after the last place as o2cb
    appends them; returns their places. An entry {'wwid', 'uuid', 'role'}: role datastore
    gives the domain's datastore LUN a place (with 'array_key' and 'array_source' the
    probe's array goes along unless an admin named one), role heartbeat brings a new LUN
    as {'wwid', 'uuid', 'origin', 'array_key', 'array_source', 'region_pref'}.
    expect_generation: the cluster.conf the nodes carry after the change. labels {wwid:
    label}: what the job formatted or read on heartbeat LUNs of the domain, for known_regions;
    formatted the WWIDs among them it formatted (_remember)."""
    _entries(entries)
    now = _now()

    def work(conn):
        placed = _add_in(conn, domain, cluster_id, entries, now)
        _note_labels(conn, domain, cluster_id, labels, formatted)
        _settle(conn, domain, cluster_id, expect_generation)
        return placed
    return _write(work)


def _entries(entries):
    if not isinstance(entries, (list, tuple)) or not entries:
        raise Ocfs2StateError('entries is a list of regions', 'entries')


def _add_in(conn, domain, cluster_id, entries, now):
    _domain_there(conn, domain, cluster_id)
    top = conn.execute('SELECT MAX(region_position) FROM ocfs2_luns WHERE domain = ? AND cluster_id = ?',
                       (domain, cluster_id)).fetchone()[0] or 0
    placed = []
    for e in entries:
        if not isinstance(e, dict):
            raise Ocfs2StateError('a region is an object', 'entries')
        position = top + len(placed) + 1
        if position > POSITION_MAX:
            raise Ocfs2StateError('the places of this domain ran out; take the nodes\' state again', 'position')
        if e.get('role') != 'datastore':
            row = _heartbeat_row(e, position, now)
            _free(conn, [row])
            _insert(conn, 'ocfs2_luns', _lun_row(row, domain, cluster_id))
            _remember(conn, domain, cluster_id, [row])
            placed.append(position)
            continue
        r = conn.execute('SELECT * FROM ocfs2_luns WHERE wwid = ?', (e.get('wwid'),)).fetchone()
        if r is None or r['domain'] != domain or r['cluster_id'] != cluster_id or r['role'] != 'datastore':
            raise Ocfs2StateError(f"LUN {str(e.get('wwid'))[:60]} is no datastore LUN of domain {domain}", 'wwid')
        if r['uuid'] != canonical_uuid(e.get('uuid')):
            raise Ocfs2StateError(f"LUN {r['wwid']} carries the volume {r['uuid']}", 'uuid')
        if r['region_position'] is not None:
            raise Ocfs2StateError(f"LUN {r['wwid']} is a region already", 'wwid')
        sets = {'region_position': position, 'updated_at': now}
        if 'array_source' in e and r['array_source'] != 'admin':
            if e['array_source'] not in ARRAY_SOURCES:
                raise Ocfs2StateError('array_source is one of ' + ', '.join(ARRAY_SOURCES), 'array_source')
            sets.update(array_key=_array_key(e.get('array_key', '')), array_source=e['array_source'])
        cols = ', '.join(f'{k} = ?' for k in sets)
        conn.execute(f'UPDATE ocfs2_luns SET {cols} WHERE wwid = ?', tuple(sets.values()) + (r['wwid'],))
        placed.append(position)
    conn.execute('UPDATE ocfs2_domains SET updated_at = ? WHERE name = ? AND cluster_id = ?',
                 (now, domain, cluster_id))
    return placed


def _remember(conn, domain, cluster_id, rows, labels=None, formatted=()):
    """Note heartbeat regions in the domain's known_regions: rows {'uuid', 'wwid'} (LUN rows),
    labels {wwid: label} that a job gave them or a job or a look read on them, formatted the
    WWIDs among those a job formatted just now. A number once known stays with its region:
    nothing read later changes it or takes it away, and a region gets the number of its label
    only where no other region holds it. A label formatted now is the one exception: its
    number was free because the LUN of the region holding it reads as something else, so the
    number moves to the new region. A LUN carries one region, the newest. Past
    KNOWN_REGIONS_MAX the oldest that are no region now go first. True where it changed."""
    got = conn.execute('SELECT known_regions FROM ocfs2_domains WHERE name = ? AND cluster_id = ?',
                       (domain, cluster_id)).fetchone()
    if got is None:
        return False
    if labels is not None and not isinstance(labels, dict):
        raise Ocfs2StateError('labels is {wwid: label}', 'labels')
    before = json.loads(got['known_regions'])
    known = list(before)
    for r in rows:
        u, w = canonical_uuid(r['uuid']), r['wwid']
        at = next((i for i, k in enumerate(known) if k['uuid'] == u and k['wwid'] == w), None)
        if at is not None and known[at]['n'] is not None:
            continue
        n = label_number(domain, (labels or {}).get(w))
        held = [k['uuid'] for k in known if n is not None and k['n'] == n and k['uuid'] != u and k['wwid'] != w]
        if held and w in formatted:
            known = [dict(k, n=None) if k['uuid'] in held else k for k in known]
        elif held:
            n = None
        if at is not None:
            known[at] = {'uuid': u, 'wwid': w, 'n': n}
        else:
            known = [k for k in known if k['uuid'] != u and k['wwid'] != w] + [{'uuid': u, 'wwid': w, 'n': n}]
    if len(known) > KNOWN_REGIONS_MAX:
        live = {x[0] for x in conn.execute('SELECT uuid FROM ocfs2_luns WHERE domain = ? AND cluster_id = ? AND '
                                           'region_position IS NOT NULL', (domain, cluster_id))}
        old = [k['uuid'] for k in known if k['uuid'] not in live][:len(known) - KNOWN_REGIONS_MAX]
        known = [k for k in known if k['uuid'] not in old][-KNOWN_REGIONS_MAX:]
    if known == before:
        return False
    conn.execute('UPDATE ocfs2_domains SET known_regions = ? WHERE name = ? AND cluster_id = ?',
                 (json.dumps(_known_regions(known), separators=(',', ':')), domain, cluster_id))
    return True


def _note_labels(conn, domain, cluster_id, labels, formatted=()):
    """The labels a job gave or read on heartbeat LUNs of the domain into known_regions."""
    if not labels:
        return False
    rows = [dict(r) for r in conn.execute("SELECT uuid, wwid FROM ocfs2_luns WHERE domain = ? AND cluster_id = ? "
                                          "AND role = 'heartbeat'", (domain, cluster_id))
            if isinstance(labels, dict) and r['wwid'] in labels]
    return _remember(conn, domain, cluster_id, rows, labels, formatted)


def note_labels(domain, cluster_id, labels):
    """What a look read: labels {region UUID: label} of the heartbeat regions the nodes run.
    Every heartbeat region of the domain gets its entry in known_regions, one without a number
    the number of its label where no other region holds it (_remember); a known number stays as
    it is. Nothing is written where nothing changes. True where known_regions changed."""
    if not isinstance(labels, dict):
        raise Ocfs2StateError('labels is {uuid: label}', 'labels')
    want = {canonical_uuid(u): lab for u, lab in labels.items() if canonical_uuid(u)}

    def work(conn):
        rows = [dict(r) for r in conn.execute("SELECT uuid, wwid FROM ocfs2_luns WHERE domain = ? AND cluster_id = ? "
                                              "AND role = 'heartbeat' AND region_position IS NOT NULL "
                                              "ORDER BY region_position", (domain, cluster_id))]
        got = {r['wwid']: want[canonical_uuid(r['uuid'])] for r in rows if canonical_uuid(r['uuid']) in want}
        return _remember(conn, domain, cluster_id, rows, got)
    return _write(work)


def _region_uuids(uuids):
    want = [canonical_uuid(u) for u in uuids] if isinstance(uuids, (list, tuple)) else []
    if not want or None in want or len(set(want)) != len(want):
        raise Ocfs2StateError('uuids is a list of region UUIDs, each once', 'uuids')
    return want


def _drop_in(conn, domain, cluster_id, want, now):
    _domain_there(conn, domain, cluster_id)
    for u in want:
        r = conn.execute('SELECT * FROM ocfs2_luns WHERE uuid = ?', (u,)).fetchone()
        if r is None or r['domain'] != domain or r['cluster_id'] != cluster_id or r['region_position'] is None:
            raise Ocfs2StateError(f'{u} is no region of domain {domain}', 'uuids')
        if r['role'] == 'datastore':
            conn.execute('UPDATE ocfs2_luns SET region_position = NULL, updated_at = ? WHERE wwid = ?',
                         (now, r['wwid']))
        else:
            # the row goes, the LUN keeps its filesystem: known_regions keeps both
            _remember(conn, domain, cluster_id, [r])
            conn.execute('DELETE FROM ocfs2_luns WHERE wwid = ?', (r['wwid'],))
    conn.execute('UPDATE ocfs2_domains SET updated_at = ? WHERE name = ? AND cluster_id = ?',
                 (now, domain, cluster_id))


def drop_regions(domain, cluster_id, uuids, *, expect_generation=None):
    """The regions `uuids` leave, each where it is: a datastore LUN loses its place, a
    heartbeat LUN goes. Refused when no region would be left. Returns the generation."""
    want = _region_uuids(uuids)
    now = _now()

    def work(conn):
        _drop_in(conn, domain, cluster_id, want, now)
        return _settle(conn, domain, cluster_id, expect_generation)
    return _write(work)


def order_regions(domain, cluster_id, uuids, *, expect_generation=None):
    """The regions of the domain take the order of `uuids`, which names each of them once:
    new places after the last one, so no two share a place on the way. Returns the
    generation."""
    want = _region_uuids(uuids)
    now = _now()

    def work(conn):
        _domain_there(conn, domain, cluster_id)
        rows = conn.execute('SELECT uuid FROM ocfs2_luns WHERE domain = ? AND cluster_id = ? '
                            'AND region_position IS NOT NULL', (domain, cluster_id)).fetchall()
        if {r['uuid'] for r in rows} != set(want):
            raise Ocfs2StateError(f'uuids names other regions than domain {domain} has', 'uuids')
        top = conn.execute('SELECT MAX(region_position) FROM ocfs2_luns WHERE domain = ? AND cluster_id = ?',
                           (domain, cluster_id)).fetchone()[0] or 0
        if top + len(want) > POSITION_MAX:
            raise Ocfs2StateError('the places of this domain ran out; take the nodes\' state again', 'position')
        for k, u in enumerate(want, 1):
            conn.execute('UPDATE ocfs2_luns SET region_position = ?, updated_at = ? WHERE uuid = ?', (top + k, now, u))
        conn.execute('UPDATE ocfs2_domains SET updated_at = ? WHERE name = ? AND cluster_id = ?',
                     (now, domain, cluster_id))
        return _settle(conn, domain, cluster_id, expect_generation)
    return _write(work)


def rewrite_regions(domain, cluster_id, *, drop=(), add=(), expect_generation, region_target=None,
                    primary_array=None, placement_ack=None, targets=None, labels=None, formatted=()):
    """The database step of a region set written to every node while o2cb runs on none, in
    one transaction: the regions `drop` leave as drop_regions has them, the entries `add`
    come after the last place as add_regions has them, a pending change goes, and the policy
    fields set_region_policy takes are set (None keeps one), the iSCSI targets too where a LUN
    it takes brings new ones. All of it or nothing, so a job that puts the old files back on
    the nodes finds the old rows. labels and formatted as add_regions takes them. Returns the
    generation."""
    want = _region_uuids(drop) if drop else []
    if add:
        _entries(add)
    fields = _policy_fields(region_target, primary_array, placement_ack)
    if targets is not None:
        fields['targets'] = list(targets)
    now = _now()

    def work(conn):
        _domain_there(conn, domain, cluster_id)
        if want:
            _drop_in(conn, domain, cluster_id, want, now)
        if add:
            _add_in(conn, domain, cluster_id, add, now)
        _note_labels(conn, domain, cluster_id, labels, formatted)
        conn.execute("UPDATE ocfs2_domains SET pending = '', updated_at = ? WHERE name = ? AND cluster_id = ?",
                     (now, domain, cluster_id))
        if fields:
            _update_in(conn, domain, cluster_id, fields)
        return _settle(conn, domain, cluster_id, expect_generation)
    return _write(work)


def adopt_domain(domain, cluster_id, *, nodes, regions):
    """Take the nodes' state: the node set with numbers and addresses, and the regions in
    the order of the cluster.conf every reachable member agrees on. regions [{'wwid',
    'uuid'}] in that order; one the rows do not know becomes a heartbeat LUN and may say
    'array_key', 'array_source' and 'region_pref'. A LUN of the domain that is no region on
    the nodes: a datastore LUN keeps no place, a heartbeat LUN goes. A node that is gone
    retires its number, a pending change is dropped. Returns the generation."""
    if not isinstance(nodes, (list, tuple)) or not nodes:
        raise Ocfs2StateError('nodes is the list of the domain\'s nodes', 'nodes')
    if not isinstance(regions, (list, tuple)) or not 1 <= len(regions) <= REGIONS_MAX:
        raise Ocfs2StateError(f'regions is a list of 1 to {REGIONS_MAX} regions', 'regions')
    now = _now()
    members = [_check_node(dict(n, added_at=now) if isinstance(n, dict) else {}) for n in nodes]
    order = []
    for e in regions:
        if not isinstance(e, dict) or canonical_uuid(e.get('uuid')) is None:
            raise Ocfs2StateError('a region is {wwid, uuid}', 'regions')
        order.append((_match(e.get('wwid'), WWID_RE, 'regions', 'a WWID'), canonical_uuid(e.get('uuid')), e))

    def work(conn):
        found = _domains('WHERE name = ? AND cluster_id = ?', (domain, cluster_id), conn)
        if not found:
            raise Ocfs2StateError(f'There is no domain {domain} in cluster {cluster_id}', 'domain')
        d = found[0]
        mine = {lun['uuid']: lun for lun in d['luns']}
        volume = {lun['wwid']: lun['uuid'] for lun in d['luns']}
        before = {n['node']: n for n in d['nodes']}
        staying = {n['node'] for n in members}
        retired = d['retired'] + [{'number': n['number'], 'node': n['node'], 'how': 'removed', 'at': now}
                                  for n in d['nodes'] if n['node'] not in staying]
        conn.execute('DELETE FROM ocfs2_domain_nodes WHERE domain = ? AND cluster_id = ?', (domain, cluster_id))
        for n in members:
            had = before.get(n['node'])
            _insert(conn, 'ocfs2_domain_nodes', dict(n, added_at=had['added_at'] if had else now,
                                                     domain=domain, cluster_id=cluster_id))
        # the heartbeat rows come back at their new places below, the others lose theirs; a
        # heartbeat LUN that goes stays in known_regions
        _remember(conn, domain, cluster_id, [lun for lun in d['luns'] if lun['role'] == 'heartbeat'])
        conn.execute("DELETE FROM ocfs2_luns WHERE domain = ? AND cluster_id = ? AND role = 'heartbeat'",
                     (domain, cluster_id))
        conn.execute('UPDATE ocfs2_luns SET region_position = NULL WHERE domain = ? AND cluster_id = ?',
                     (domain, cluster_id))
        for position, (wwid, uuid_, e) in enumerate(order, 1):
            lun = mine.get(uuid_)
            if lun is not None and lun['wwid'] != wwid:
                raise Ocfs2StateError(f"Region {uuid_} sits on LUN {lun['wwid']} in the rows and on {wwid} on the "
                                      f"nodes", 'regions')
            # a LUN of the domain formatted again outside PegaProx is no state to take over
            if volume.get(wwid, uuid_) != uuid_:
                raise Ocfs2StateError(f'LUN {wwid} carries {volume[wwid]} in the rows and {uuid_} on the nodes',
                                      'regions')
            if lun is not None and lun['role'] == 'datastore':
                conn.execute('UPDATE ocfs2_luns SET region_position = ?, updated_at = ? WHERE wwid = ?',
                             (position, now, wwid))
                continue
            if lun is not None:
                row = dict(lun, position=position, updated_at=now)
            else:
                said = {k: e[k] for k in e if k in ('array_key', 'array_source', 'region_pref')}
                row = _heartbeat_row(dict(said, wwid=wwid, uuid=uuid_), position, now)
                _free(conn, [row])
                _remember(conn, domain, cluster_id, [row])
            _insert(conn, 'ocfs2_luns', _lun_row(row, domain, cluster_id))
        conn.execute("UPDATE ocfs2_domains SET retired = ?, pending = '', updated_at = ? "
                     "WHERE name = ? AND cluster_id = ?",
                     (json.dumps(_retired(retired[-RETIRED_MAX:]), separators=(',', ':')), now, domain, cluster_id))
        return _settle(conn, domain, cluster_id)
    return _write(work)


# ---------------------------------------------------------------------------
# a node or region change in flight
# ---------------------------------------------------------------------------

def _pending_key(p):
    return None if not p else (p.get('kind'), p.get('node') or '', p.get('new_generation'))


def set_pending(name, cluster_id, pending, expect=None):
    """Note a change before its first touch of a node, compare and set: written only while
    the stored one is `expect` (None for none, or the same kind, node and new generation).
    False when another one is there, or no such domain."""
    p = _pending(pending)
    if p is None:
        raise Ocfs2StateError('a pending change is an object; clear_pending takes one back', 'pending')
    want = _pending_key(expect)

    def work(conn):
        r = conn.execute('SELECT pending FROM ocfs2_domains WHERE name = ? AND cluster_id = ?',
                         (name, cluster_id)).fetchone()
        if r is None or _pending_key(json.loads(r['pending']) if r['pending'] else None) != want:
            return False
        conn.execute('UPDATE ocfs2_domains SET pending = ?, updated_at = ? WHERE name = ? AND cluster_id = ?',
                     (json.dumps(p, separators=(',', ':')), _now(), name, cluster_id))
        return True
    return _write(work)


def clear_pending(name, cluster_id, job_id=None):
    """Take the pending change back; with job_id only that job's. True when one went."""
    def work(conn):
        r = conn.execute('SELECT pending FROM ocfs2_domains WHERE name = ? AND cluster_id = ?',
                         (name, cluster_id)).fetchone()
        if r is None or not r['pending']:
            return False
        if job_id is not None and json.loads(r['pending']).get('job_id') != job_id:
            return False
        conn.execute("UPDATE ocfs2_domains SET pending = '', updated_at = ? WHERE name = ? AND cluster_id = ?",
                     (_now(), name, cluster_id))
        return True
    return _write(work)


def _pending_in(conn, name, cluster_id):
    r = _domain_there(conn, name, cluster_id)
    return (json.loads(r['pending']) if r['pending'] else None), json.loads(r['retired'])


def join_domain_node(name, cluster_id, *, node, number, ip, job_id, expect_generation):
    """The database step of a node add: the node row, the generation and the end of the
    pending add, in one transaction. Only for the add `job_id` noted for that node, number
    and address, and only when the rows then make the cluster.conf the members got
    (expect_generation). Returns the generation."""
    _match(expect_generation, GENERATION_RE, 'expect_generation', 'a sha256 in hex')
    n = _check_node({'node': node, 'number': number, 'ip': ip, 'added_at': _now()})

    def work(conn):
        p, _gone = _pending_in(conn, name, cluster_id)
        if not p or p.get('kind') != 'add' or p.get('node') != n['node'] or p.get('job_id') != job_id:
            raise Ocfs2StateError(f'No add of {node} by job {job_id} is pending in domain {name}', 'pending')
        if p.get('number') != n['number'] or p.get('ip') != n['ip']:
            raise Ocfs2StateError(f"The pending add of {node} is number {p.get('number')} at {p.get('ip')}", 'pending')
        _insert(conn, 'ocfs2_domain_nodes', dict(n, domain=name, cluster_id=cluster_id))
        conn.execute("UPDATE ocfs2_domains SET pending = '', updated_at = ? WHERE name = ? AND cluster_id = ?",
                     (n['added_at'], name, cluster_id))
        return _settle(conn, name, cluster_id, expect_generation)
    return _write(work)


# which pending change a leave may end: a remove, a dead node, or an add taken back (with
# how None when its number never reached a member)
_LEAVES = {'removed': ('remove', 'add'), 'dead': ('dead',), None: ('add',)}


def leave_domain_node(name, cluster_id, *, node, how, job_id, expect_generation):
    """The database step of a node remove, a dead node or an add taken back: the node row
    goes, its number is retired as `how` ('removed', 'dead'; None for an add whose number
    never reached a member), the generation follows and the pending change ends, in one
    transaction. Only for the change `job_id` noted for that node, and only when the rows
    then make the cluster.conf the members got. Returns the number."""
    _match(expect_generation, GENERATION_RE, 'expect_generation', 'a sha256 in hex')
    _match(node, NODE_RE, 'node', 'a node name')
    if how not in _LEAVES:
        raise Ocfs2StateError('how is removed, dead, or None for an add taken back', 'how')

    def work(conn):
        p, retired = _pending_in(conn, name, cluster_id)
        if not p or p.get('kind') not in _LEAVES[how] or p.get('node') != node or p.get('job_id') != job_id:
            raise Ocfs2StateError(f'No change of {node} by job {job_id} that ends this way is pending in domain '
                                  f'{name}', 'pending')
        r = conn.execute('SELECT number FROM ocfs2_domain_nodes WHERE domain = ? AND cluster_id = ? AND node = ?',
                         (name, cluster_id, node)).fetchone()
        if r is None and p['kind'] != 'add':
            raise Ocfs2StateError(f'{node} is no node of domain {name}', 'node')
        number = r['number'] if r is not None else p['number']
        conn.execute('DELETE FROM ocfs2_domain_nodes WHERE domain = ? AND cluster_id = ? AND node = ?',
                     (name, cluster_id, node))
        now = _now()
        if how is not None:
            retired = (retired + [{'number': number, 'node': node, 'how': how, 'at': now}])[-RETIRED_MAX:]
        conn.execute("UPDATE ocfs2_domains SET retired = ?, pending = '', updated_at = ? "
                     "WHERE name = ? AND cluster_id = ?",
                     (json.dumps(retired, separators=(',', ':')), now, name, cluster_id))
        _settle(conn, name, cluster_id, expect_generation)
        return number
    return _write(work)


# ---------------------------------------------------------------------------
# the tested kernels
# ---------------------------------------------------------------------------

def add_kernel(kernel, note, added_by):
    """Mark a kernel release or series as tested; False when it is listed already."""
    k = _check_kernel({'kernel': kernel, 'note': note, 'added_by': added_by, 'added_at': _now()})

    def work(conn):
        if conn.execute('SELECT 1 FROM ocfs2_kernels WHERE kernel = ?', (k['kernel'],)).fetchone():
            return False
        _insert(conn, 'ocfs2_kernels', k)
        return True
    return _write(work)


def delete_kernel(kernel):
    """Take a kernel off the tested list; False when it was not on it."""
    if not isinstance(kernel, str):
        return False
    return _write(lambda conn: conn.execute('DELETE FROM ocfs2_kernels WHERE kernel = ?', (kernel,)).rowcount == 1)


def put_kernel_check(cluster_id, kernel, *, node, result, checks, soak_minutes, why='', job_id='', checked_by=''):
    """What a kernel check found on a cluster; an earlier entry of the same release there
    goes."""
    k = _check_kernel_check({'cluster_id': cluster_id, 'kernel': kernel, 'node': node, 'result': result,
                             'checks': list(checks or ()), 'soak_minutes': soak_minutes, 'why': why or '',
                             'job_id': job_id or '', 'checked_by': checked_by or '', 'checked_at': _now()})
    row = dict(k, checks=json.dumps(k['checks'], separators=(',', ':')))

    def work(conn):
        conn.execute('DELETE FROM ocfs2_kernel_checks WHERE cluster_id = ? AND kernel = ?', (cluster_id, kernel))
        _insert(conn, 'ocfs2_kernel_checks', row)
        return True
    return _write(work)


def delete_kernel_check(cluster_id, kernel):
    """Drop what a check rated of a release on a cluster; False when there was nothing."""
    if not isinstance(kernel, str) or not isinstance(cluster_id, str):
        return False
    return _write(lambda conn: conn.execute('DELETE FROM ocfs2_kernel_checks WHERE cluster_id = ? AND kernel = ?',
                                            (cluster_id, kernel)).rowcount == 1)


def put_kernel_pin(cluster_id, node, *, kernel, reason, held='', why='', hold=False, job_id=''):
    """Note a pin PegaProx set on a node; one noted before on that node is replaced."""
    k = _check_pin({'cluster_id': cluster_id, 'node': node, 'kernel': kernel, 'reason': reason, 'held': held or '',
                    'why': why or '', 'hold': hold, 'job_id': job_id or '', 'pinned_at': _now()})
    row = dict(k, hold=int(k['hold']))

    def work(conn):
        conn.execute('DELETE FROM ocfs2_kernel_pins WHERE cluster_id = ? AND node = ?', (cluster_id, node))
        _insert(conn, 'ocfs2_kernel_pins', row)
        return True
    return _write(work)


def delete_kernel_pin(cluster_id, node, kernel=None, pinned_at=None):
    """Forget the pin PegaProx noted on a node (only when it names `kernel`, and only the note
    made at `pinned_at`, if given)."""
    where, args = 'cluster_id = ? AND node = ?', [cluster_id, node]
    for col, value in (('kernel', kernel), ('pinned_at', pinned_at)):
        if value is not None:
            where += f' AND {col} = ?'
            args.append(value)
    return _write(lambda conn: conn.execute(f'DELETE FROM ocfs2_kernel_pins WHERE {where}', args).rowcount == 1)


def put_kernel_run(job_id, **fields):
    """Write where a kernel check stands: the first call (with cluster_id, node, kernel and
    variant) makes the row, each later one changes the fields it names."""
    _match(job_id, JOB_ID_RE, 'job_id', 'a job id')
    odd = sorted(set(fields) - set(_RUN_COLS))
    if odd:
        raise Ocfs2StateError(f"{', '.join(odd)} is no field of a kernel check", odd[0])
    if 'variant' in fields:
        _choice(fields['variant'], KQ_VARIANTS, 'variant')
    if 'result' in fields:
        _choice(fields['result'], ('',) + ('tested', 'bad'), 'result')
    if 'out' in fields:
        _choice(fields['out'], ('', 'yes', 'no'), 'out')
    row = dict(fields, updated_at=_now())
    if 'checks' in row:
        row['checks'] = json.dumps(row['checks'], separators=(',', ':'))
    if 'pinned' in row:
        row['pinned'] = json.dumps(row['pinned'], separators=(',', ':')) if row['pinned'] else ''

    def work(conn):
        if conn.execute('SELECT 1 FROM ocfs2_kernel_runs WHERE job_id = ?', (job_id,)).fetchone():
            sets = ', '.join(f'{k} = ?' for k in row)
            conn.execute(f'UPDATE ocfs2_kernel_runs SET {sets} WHERE job_id = ?', tuple(row.values()) + (job_id,))
        else:
            _insert(conn, 'ocfs2_kernel_runs', dict(row, job_id=job_id))
        return True
    return _write(work)


# ---------------------------------------------------------------------------
# jobs
# ---------------------------------------------------------------------------

def start_job(cluster_id, kind, claim, holder, lease_seconds, *, domain='', digest='', started_by=''):
    """A running job that holds `claim`: its id. ClaimHeld when a running job holds the
    claim already, whatever its lease says - only a change of state lets go of one - or an
    ended one whose last command may still run on a node (cover_until not past)."""
    now = time.time()
    lease = _int(lease_seconds, 'lease_seconds', LEASE_MIN, LEASE_MAX)
    stamp = _iso(now)
    j = _check_job({'id': uuid.uuid4().hex[:16], 'cluster_id': cluster_id, 'domain': domain,
                    'kind': kind, 'claim': claim, 'state': 'running',
                    'holder': _text(holder, 'holder', LABEL_MAX, empty_ok=False),
                    'lease_until': int(now) + lease, 'digest': digest, 'started_by': started_by,
                    'steps': [], 'created_at': stamp, 'updated_at': stamp})

    def work(conn):
        # an ended job whose command may still run on a node (cover_until) holds it as well
        held = conn.execute("SELECT id FROM ocfs2_jobs WHERE claim = ? AND (state = 'running' OR cover_until > ?) "
                            "ORDER BY state = 'running' DESC LIMIT 1", (j['claim'], int(now))).fetchone()
        if held:
            raise ClaimHeld(held['id'])
        _insert(conn, 'ocfs2_jobs', dict(j, steps='[]'))
    _write(work)
    return j['id']


def log_job_step(job_id, step, state, message='', hidden=()):
    """One line into the step log of a job, with every one of `hidden` (a password, a key)
    and anything that looks like a key taken out, as nodejobs does. False when the job is
    not there or its log is full."""
    hidden = {h for h in hidden if isinstance(h, str) and h}
    line = {'at': _now(), 'step': _log_text(step, hidden, STEP_NAME_MAX),
            'state': _log_text(state, hidden, STEP_STATE_MAX),
            'message': _log_text(message, hidden, MESSAGE_MAX)}

    def work(conn):
        r = conn.execute('SELECT steps FROM ocfs2_jobs WHERE id = ?', (job_id,)).fetchone()
        if r is None:
            return False
        steps = json.loads(r['steps'])
        if len(steps) >= LOG_MAX:
            return False
        steps.append(line)
        conn.execute('UPDATE ocfs2_jobs SET steps = ?, updated_at = ? WHERE id = ?',
                     (json.dumps(steps, separators=(',', ':')), line['at'], job_id))
        return True
    return _write(work)


def finish_job(job_id, state, error='', hidden=(), cover_until=0):
    """A running job ends in `state`, which lets go of its lease, and of its claim once
    `cover_until` (epoch: the deadline of a command of it that may still run on a node, 0 for
    none) is past: start_job refuses the claim until then. False when it was not running (an
    end is never written twice)."""
    if state not in JOB_STATES or state == 'running':
        raise Ocfs2StateError('a job ends done, failed, partial or interrupted', 'state')
    hidden = {h for h in hidden if isinstance(h, str) and h}
    text = _log_text(error, hidden, MESSAGE_MAX) if error else ''
    cover = _int(cover_until or 0, 'cover_until', 0, 2 ** 40)
    now = _now()

    def work(conn):
        cur = conn.execute("UPDATE ocfs2_jobs SET state = ?, error = ?, holder = '', lease_until = 0, "
                           "cover_until = ?, finished_at = ?, updated_at = ? WHERE id = ? AND state = 'running'",
                           (state, text, cover, now, now, job_id))
        return cur.rowcount == 1
    return _write(work)


def renew_lease(job_id, holder, lease_seconds, now=None, cover=False):
    """Push the lease of a running job out to at least `lease_seconds` from now; a lease
    that runs longer already (it covers a command still out on a node) stays as it is.
    cover=True: a command goes out that may run that long, and cover_until keeps its end as
    well (interrupt_orphans). False when the job is not running any more, another holder has
    it, or its lease ran out already (the sweep may have let go of the claim by then):
    whoever runs it must stop then."""
    lease = _int(lease_seconds, 'lease_seconds', LEASE_MIN, LEASE_MAX)
    now = time.time() if now is None else now
    until = int(now) + lease

    def work(conn):
        # the sweep's boundary: a lease below int(now) is gone, never revived
        cur = conn.execute("UPDATE ocfs2_jobs SET lease_until = MAX(lease_until, ?), "
                           "cover_until = CASE WHEN ? THEN MAX(cover_until, ?) ELSE cover_until END, updated_at = ? "
                           "WHERE id = ? AND state = 'running' AND holder = ? AND lease_until >= ?",
                           (until, 1 if cover else 0, until, _iso(now), job_id, holder, int(now)))
        return cur.rowcount == 1
    return _write(work)


def set_cover(job_id, holder, until, now=None):
    """cover_until of a running job that `holder` has, set to `until` (0: no command of it is
    out on a node). False when the job is not running any more or another holder has it."""
    until = _int(until, 'until', 0, 2 ** 40)
    now = time.time() if now is None else now

    def work(conn):
        cur = conn.execute("UPDATE ocfs2_jobs SET cover_until = ?, updated_at = ? "
                           "WHERE id = ? AND state = 'running' AND holder = ?",
                           (until, _iso(now), job_id, holder))
        return cur.rowcount == 1
    return _write(work)


INTERRUPTED = ('The job stopped without an end: PegaProx restarted, failed over or lost the job '
               'while it ran. Nothing resumes it; read what the nodes hold now and make a new plan.')


def _interrupt(conn, job_id, steps_json, stamp):
    steps = json.loads(steps_json)
    if len(steps) < LOG_MAX:
        steps.append({'at': stamp, 'step': 'interrupted', 'state': 'failed', 'message': INTERRUPTED[:MESSAGE_MAX]})
    cur = conn.execute("UPDATE ocfs2_jobs SET state = 'interrupted', error = ?, holder = '', lease_until = 0, "
                       "cover_until = 0, steps = ?, finished_at = ?, updated_at = ? WHERE id = ? AND state = 'running'",
                       (INTERRUPTED[:MESSAGE_MAX], json.dumps(steps, separators=(',', ':')), stamp, stamp, job_id))
    return cur.rowcount == 1


def interrupt_expired(now=None, cluster_id=None):
    """Every running job whose lease ran out ends 'interrupted', which lets go of its claim.
    Never resumed: what it did on the nodes is read again by the next plan. Returns the ids.
    cluster_id: the jobs of that cluster only."""
    now = time.time() if now is None else now
    stamp = _iso(now)

    def work(conn):
        gone = []
        if cluster_id is None:
            rows = conn.execute("SELECT id, steps FROM ocfs2_jobs WHERE state = 'running' AND lease_until < ?",
                                (int(now),)).fetchall()
        else:
            rows = conn.execute("SELECT id, steps FROM ocfs2_jobs WHERE state = 'running' AND lease_until < ? "
                                "AND cluster_id = ?", (int(now), cluster_id)).fetchall()
        for r in rows:
            _interrupt(conn, r['id'], r['steps'], stamp)
            gone.append(r['id'])
        return gone
    return _write(work)


def interrupt_orphans(host, gone, now=None, cluster_id=None):
    """The running jobs of `host` whose process is gone (gone(pid) is True for it): each one
    whose last command on a node is past its deadline (cover_until) ends 'interrupted' now
    instead of when its lease runs out, so a restart hands its claim on at once. One with a
    command that may still run keeps its claim until that deadline, no longer. Returns (the
    ids it ended, the earliest deadline it waits for or None). cluster_id: the jobs of that
    cluster only."""
    now = time.time() if now is None else now
    stamp = _iso(now)
    prefix = f'{host}:'

    def work(conn):
        ended, waits = [], []
        if cluster_id is None:
            rows = conn.execute("SELECT id, holder, lease_until, cover_until, steps FROM ocfs2_jobs "
                                "WHERE state = 'running'").fetchall()
        else:
            rows = conn.execute("SELECT id, holder, lease_until, cover_until, steps FROM ocfs2_jobs "
                                "WHERE state = 'running' AND cluster_id = ?", (cluster_id,)).fetchall()
        for r in rows:
            holder = r['holder'] or ''
            pid = holder[len(prefix):]
            if not holder.startswith(prefix) or not pid.isdigit() or not gone(int(pid)):
                continue
            if (r['cover_until'] or 0) < int(now):
                if _interrupt(conn, r['id'], r['steps'], stamp):
                    ended.append(r['id'])
                continue
            waits.append(r['cover_until'])
            if r['cover_until'] < (r['lease_until'] or 0):
                # the claim lasts as long as the command may: the sweep after it ends the job
                conn.execute("UPDATE ocfs2_jobs SET lease_until = ?, updated_at = ? WHERE id = ? AND state = 'running'",
                             (r['cover_until'], stamp, r['id']))
        return ended, (min(waits) if waits else None)
    return _write(work)


def running_jobs(cluster_id):
    """The running jobs of a cluster, oldest first."""
    rows = get_db().conn.execute("SELECT * FROM ocfs2_jobs WHERE cluster_id = ? AND state = 'running' "
                                 "ORDER BY created_at, rowid", (cluster_id,)).fetchall()
    return [_job_out(r) for r in rows]


def prune_jobs(now=None, keep_days=JOB_KEEP_DAYS):
    """Drop the jobs that ended more than `keep_days` ago, logs and all; a running one stays
    however old it is. Returns how many went."""
    cutoff = _iso((time.time() if now is None else now) - keep_days * 86400)

    def work(conn):
        return conn.execute("DELETE FROM ocfs2_jobs WHERE state != 'running' "
                            "AND COALESCE(finished_at, updated_at) < ?", (cutoff,)).rowcount
    return _write(work)


# ---------------------------------------------------------------------------
# config backup and restore (api/settings.py)
# ---------------------------------------------------------------------------

def backup_rows():
    """Every domain with its nodes, datastores and LUNs, every job, the kernels marked as
    tested, what the kernel checks rated on each cluster and the pins PegaProx set, for a
    config backup. No secret is in any of it. Raises when the tables cannot be read."""
    conn = get_db().conn
    jobs = [_job_out(r) for r in conn.execute('SELECT * FROM ocfs2_jobs ORDER BY created_at, id')]
    # the regions are the LUNs with a place: the backup carries the LUNs once
    domains = [{k: v for k, v in d.items() if k != 'regions'} for d in list_domains()]
    pins = [p for r in conn.execute('SELECT DISTINCT cluster_id FROM ocfs2_kernel_pins')
            for p in list_kernel_pins(r[0]).values()]
    return {'format': BACKUP_FORMAT, 'domains': domains, 'jobs': jobs, 'kernels': list_kernels(),
            'kernel_checks': [{k: v for k, v in c.items() if k != 'source'} for c in list_kernel_checks()],
            'kernel_pins': pins}


RESTORED = ("rows may be older than the nodes: the status names a node that differs; Repair regions > Take "
            "the nodes' state")


def _restored_luns(entry, fmt, stores, now):
    """The LUN rows of a backed-up domain. Format 1 knew only the heartbeat LUNs, the
    regions in list order, each with the region it got at mkfs."""
    if fmt == 1:
        rows = []
        for position, lun in enumerate(_hb_luns(entry.get('hb_luns')), 1):
            if 'region' not in lun:
                raise Ocfs2StateError('a heartbeat LUN of format 1 without its region', 'hb_luns')
            named = bool(ARRAY_RE.fullmatch(lun['array']))
            rows.append(_check_lun({'wwid': lun['wwid'], 'uuid': lun['region'], 'role': 'heartbeat',
                                    'origin': 'formatted', 'array_key': lun['array'] if named else '',
                                    'array_source': 'admin' if named else 'unknown', 'position': position,
                                    'added_at': now, 'updated_at': now}))
        return rows + [_check_lun({'wwid': s['wwid'], 'uuid': s['fs_uuid'], 'role': 'datastore',
                                   'origin': 'datastore', 'position': None, 'added_at': s['created_at'],
                                   'updated_at': now}) for s in stores]
    luns = entry.get('luns')
    if not isinstance(luns, list):
        raise Ocfs2StateError('luns is a list', 'luns')
    return [_check_lun(lun) for lun in luns]


def restore_rows(data, cluster_known, mode='merge', dry_run=False):
    """Put the domains, jobs and tested kernels of a config backup back. Returns
    ({'domains', 'jobs', 'kernels'} restored, [domains kept as they are here], [why one
    was left out], [warnings]).

    Format 2 and format 1 are read; a format 1 domain comes back as it was then, its
    heartbeat LUNs the regions in their order and its datastores none. Only for clusters
    `cluster_known(cluster_id)` says this instance has. A domain is taken whole, its nodes,
    datastores and LUNs with it, or not at all. One that is here already is kept as it is
    in merge mode and replaced in overwrite mode; the nodes are what counts, so every
    domain that comes back says so in a warning, and a change it had in flight is dropped.
    A domain whose name, nodes, LUNs or volumes another domain here holds is left out. A
    job comes back only when its id is not here; one that was running is interrupted, its
    lease held by nobody here. The kernels are added to the list here in merge mode and
    replace it in overwrite mode; so are the kernel checks and the pins, by cluster and
    release or node, for the clusters this instance has (a backup without them changes
    neither). Everything is checked before the first row is written,
    and a write that fails takes the others back with it."""
    fmt = data.get('format') if isinstance(data, dict) else None
    if type(fmt) is not int or fmt not in BACKUP_FORMATS_READ:
        return {'domains': 0, 'jobs': 0, 'kernels': 0, 'kernel_checks': 0, 'kernel_pins': 0}, [], \
            ['OCFS2: not a format this version reads'], []
    errors, kept, todo, jobs_todo, warnings, kernels_todo = [], [], [], [], [], []
    checks_todo, pins_todo = [], []
    now = _now()

    def work(conn):
        here = {r['name']: r['cluster_id'] for r in conn.execute('SELECT name, cluster_id FROM ocfs2_domains')}
        nodes_here = {(r['cluster_id'], r['node']): r['domain']
                      for r in conn.execute('SELECT cluster_id, node, domain FROM ocfs2_domain_nodes')}
        stores_here = {('store', r['cluster_id'], r['storeid']): r['domain']
                       for r in conn.execute('SELECT cluster_id, storeid, domain FROM ocfs2_datastores')}
        luns_here, uuids_here = _lun_users(conn), _uuid_users(conn)
        jobs_here = {r[0] for r in conn.execute('SELECT id FROM ocfs2_jobs')}
        planned, planned_names = {}, set()

        def owner_of(c):
            if c in planned:
                return planned[c]
            if c[0] == 'node':
                return nodes_here.get(c[1:])
            if c[0] == 'store':
                return stores_here.get(c)
            return (luns_here if c[0] == 'lun' else uuids_here).get(c[1])

        for entry in data.get('domains') if isinstance(data.get('domains'), list) else []:
            label = entry.get('name') if isinstance(entry, dict) and isinstance(entry.get('name'), str) else '?'
            label = label[:20]
            try:
                if not isinstance(entry, dict):
                    raise Ocfs2StateError('not an object')
                d = _check_domain(entry)
                if not isinstance(entry.get('nodes', []), list) or not isinstance(entry.get('datastores', []), list):
                    raise Ocfs2StateError('nodes and datastores are lists')
                nodes = [_check_node(n if isinstance(n, dict) else {}) for n in entry.get('nodes', [])]
                stores = [_check_datastore(s if isinstance(s, dict) else {}) for s in entry.get('datastores', [])]
                luns = _restored_luns(entry, fmt, stores, now)
                _check_members(d, nodes, stores, luns)
            except Ocfs2StateError as e:
                errors.append(f'OCFS2 domain {label}: {e}')
                continue
            name, cid = d['name'], d['cluster_id']
            if not cluster_known(cid):
                errors.append(f'OCFS2 domain {name}: cluster {cid[:20]} is not on this instance')
                continue
            if name in planned_names:
                errors.append(f'OCFS2 domain {name}: the backup has it twice')
                continue
            if name in here and here[name] != cid:
                errors.append(f'OCFS2 domain {name}: a domain of another cluster here has that name')
                continue
            if name in here and mode != 'overwrite':
                kept.append(name)
                continue
            claims = [('node', cid, n['node']) for n in nodes] + [('lun', lun['wwid']) for lun in luns] + \
                     [('uuid', lun['uuid']) for lun in luns] + [('store', cid, s['storeid']) for s in stores]
            clash = None
            for c in claims:
                owner = owner_of(c)
                if owner and owner != name:
                    clash = (c, owner)
                    break
            if clash:
                errors.append(f'OCFS2 domain {name}: {clash[0][0]} {clash[0][-1]} belongs to domain {clash[1]}')
                continue
            planned.update((c, name) for c in claims)
            planned_names.add(name)
            # whatever the job did next on the nodes, the backup cannot know it
            dropped, d['pending'] = d['pending'], None
            todo.append((d, nodes, stores, luns))
            warnings.append(f'OCFS2 domain {name}: {RESTORED}'
                            + (f" (the {dropped['kind']} change it had not finished is dropped)" if dropped else ''))

        for entry in data.get('jobs') if isinstance(data.get('jobs'), list) else []:
            try:
                j = _check_job(entry if isinstance(entry, dict) else {})
            except Ocfs2StateError as e:
                errors.append(f'OCFS2 job: {e}')
                continue
            if j['id'] in jobs_here or not cluster_known(j['cluster_id']):
                continue
            if j['state'] == 'running':
                j.update(state='interrupted', holder='', lease_until=0, cover_until=0,
                         finished_at=j['updated_at'],
                         error=j['error'] or 'It was running when the backup was made')
            jobs_here.add(j['id'])
            jobs_todo.append(j)

        kernels = data.get('kernels')
        if isinstance(kernels, list):
            listed = {r[0] for r in conn.execute('SELECT kernel FROM ocfs2_kernels')} if mode != 'overwrite' else set()
            for entry in kernels:
                try:
                    k = _check_kernel(entry)
                except Ocfs2StateError as e:
                    errors.append(f'OCFS2 kernel: {e}')
                    continue
                if k['kernel'] not in listed:
                    listed.add(k['kernel'])
                    kernels_todo.append(k)

        # a backup older than the kernel checks has neither list: nothing changes here then
        for key, check, table, keys, out in (
                ('kernel_checks', _check_kernel_check, 'ocfs2_kernel_checks', ('cluster_id', 'kernel'), checks_todo),
                ('kernel_pins', _check_pin, 'ocfs2_kernel_pins', ('cluster_id', 'node'), pins_todo)):
            rows = data.get(key)
            if not isinstance(rows, list):
                continue
            have = set() if mode == 'overwrite' else \
                {tuple(r) for r in conn.execute(f'SELECT {keys[0]}, {keys[1]} FROM {table}')}
            for entry in rows:
                try:
                    k = check(entry)
                except Ocfs2StateError as e:
                    errors.append(f'OCFS2 {key}: {e}')
                    continue
                at = (k[keys[0]], k[keys[1]])
                if at in have or not cluster_known(k['cluster_id']):
                    continue
                have.add(at)
                out.append(k)

        if dry_run:
            return
        for d, nodes, stores, luns in todo:
            for table in ('ocfs2_luns', 'ocfs2_datastores', 'ocfs2_domain_nodes'):
                conn.execute(f'DELETE FROM {table} WHERE domain = ?', (d['name'],))
            conn.execute('DELETE FROM ocfs2_domains WHERE name = ?', (d['name'],))
            _insert(conn, 'ocfs2_domains', _domain_row(d))
            for n in nodes:
                _insert(conn, 'ocfs2_domain_nodes', dict(n, domain=d['name'], cluster_id=d['cluster_id']))
            for st in stores:
                _insert(conn, 'ocfs2_datastores', dict(st, domain=d['name'], cluster_id=d['cluster_id']))
            for lun in luns:
                _insert(conn, 'ocfs2_luns', _lun_row(lun, d['name'], d['cluster_id']))
            _settle(conn, d['name'], d['cluster_id'])
        for j in jobs_todo:
            _insert(conn, 'ocfs2_jobs', dict(j, steps=json.dumps(j['steps'], separators=(',', ':'))))
        if isinstance(kernels, list) and mode == 'overwrite':
            conn.execute('DELETE FROM ocfs2_kernels')
        for k in kernels_todo:
            _insert(conn, 'ocfs2_kernels', k)
        for key, table in (('kernel_checks', 'ocfs2_kernel_checks'), ('kernel_pins', 'ocfs2_kernel_pins')):
            if isinstance(data.get(key), list) and mode == 'overwrite':
                conn.execute(f'DELETE FROM {table}')
        for k in checks_todo:
            _insert(conn, 'ocfs2_kernel_checks', dict(k, checks=json.dumps(k['checks'], separators=(',', ':'))))
        for k in pins_todo:
            _insert(conn, 'ocfs2_kernel_pins', dict(k, hold=int(k['hold'])))

    _write(work)
    return {'domains': len(todo), 'jobs': len(jobs_todo), 'kernels': len(kernels_todo),
            'kernel_checks': len(checks_todo), 'kernel_pins': len(pins_todo)}, kept, errors, warnings
