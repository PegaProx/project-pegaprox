# -*- coding: utf-8 -*-
"""OCFS2 shared datastores: the switches, what PegaProx keeps of a domain, and the names
and numbers it hands out - MK Nov 2026

A domain is one o2cb cluster on some nodes of one PVE cluster, with its heartbeat LUNs
and the datastores formatted for it.

  switches  ocfs2_enabled lets PegaProx write to nodes and format LUNs at all,
            ocfs2_online_grow lets it grow a mounted datastore on top of that. Server
            settings, off until an admin turns them on (api/settings.py). A setting that
            is missing, is anything but true, or cannot be read is off.
  state     ocfs2_domains, ocfs2_domain_nodes, ocfs2_datastores and ocfs2_jobs (core/db.py).
            What the nodes hold (cluster.conf, configfs, the superblocks) and storage.cfg
            stay what counts; a row is what PegaProx expects to find there. A read raises
            when the database does, it never answers "no domains" instead.
  names     pp and 10 random lowercase letters or digits, no two domains of this
            database alike.
  numbers   the o2cb number of a node: its corosync nodeid when that is 1-254 and free in
            the domain, the smallest free number otherwise.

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
SWITCHES = (SWITCH_ENABLED, SWITCH_ONLINE_GROW)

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
HB_LUNS_MAX = 32                     # heartbeat regions per cluster in the kernel
TARGETS_MAX = 16                     # what domain.conf takes
HELD_MAX = 64
SLOTS_MAX = 255
CLUSTER_SIZES = tuple(4096 << i for i in range(9))      # 4 KiB - 1 MiB
LOCALALLOC_MAX_MB = 32768
FILL_LIMIT_MIN, FILL_LIMIT_MAX, FILL_LIMIT_DEFAULT = 80, 95, 90
SNAPSHOT_MODES = ('internal', 'volume-chain')

JOB_STATES = ('running', 'done', 'failed', 'partial', 'interrupted')
JOB_KEEP_DAYS = 90
LEASE_MIN, LEASE_MAX = 10, 3600
STEP_NAME_MAX = 64
STEP_STATE_MAX = 20

LABEL_MAX = 64
USER_MAX = 128
CLUSTER_ID_MAX = 64
BACKUP_FORMAT = 1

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
    """Whether the switch `key` is on. Never raises: missing, unreadable, or anything but a
    stored true is off."""
    if key not in SWITCHES:
        return False
    try:
        return get_db().get_server_setting(key, False) is True
    except Exception as e:
        log.warning(f"[ocfs2] the setting {key} could not be read, it counts as off: {e}")
        return False


def datastores_enabled():
    return switch_on(SWITCH_ENABLED)


def online_grow_enabled():
    """Online grow sits on top of the main switch: on only while both are."""
    return datastores_enabled() and switch_on(SWITCH_ONLINE_GROW)


def switches():
    # the main switch read once: a second read could show online grow on next to it off
    enabled = datastores_enabled()
    return {'enabled': enabled, 'online_grow': enabled and switch_on(SWITCH_ONLINE_GROW)}


def save_switch(key, value):
    """Store one switch. Raises on a key or value that is not one, and when the write fails.
    The bulk save of the server settings leaves both out (api/helpers.py), so a form that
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


def o2cb_number(nodeid, used):
    """The o2cb number of a node joining a domain whose nodes hold `used`: its corosync
    `nodeid` when that is 1-254 and free, else the smallest free number. Raises
    Ocfs2StateError when all 255 are taken."""
    taken = _used_numbers(used)
    own = _nodeid(nodeid)
    if own is not None and 0 < own <= NUMBER_MAX and own not in taken:
        return own
    for n in range(NUMBER_MAX + 1):
        if n not in taken:
            return n
    raise Ocfs2StateError(f'All {NUMBER_MAX + 1} o2cb node numbers (0-{NUMBER_MAX}) of this '
                          'domain are in use', 'number')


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
    if not isinstance(value, list) or not 1 <= len(value) <= HB_LUNS_MAX:
        raise Ocfs2StateError(f'hb_luns is a list of 1 to {HB_LUNS_MAX} heartbeat LUNs', 'hb_luns')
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


def _check_domain(f):
    """The column values of a domain row from `f`, or Ocfs2StateError naming the field."""
    mode = f.get('heartbeat_mode', 'global')
    if mode != 'global':
        raise Ocfs2StateError('heartbeat_mode is global, the only mode PegaProx sets up', 'heartbeat_mode')
    generation = f.get('generation', '')
    if generation != '':
        _match(generation, GENERATION_RE, 'generation', 'a sha256 in hex')
    for flag in ('aio_autofix', 'ha_maintenance'):
        if not isinstance(f.get(flag, True), bool):
            raise Ocfs2StateError(f'{flag} is true or false', flag)
    return {
        'name': _match(f.get('name'), NAME_RE, 'name', 'pp and 10 lowercase letters or digits'),
        'cluster_id': _text(f.get('cluster_id'), 'cluster_id', CLUSTER_ID_MAX, empty_ok=False),
        'display_name': _text(f.get('display_name', ''), 'display_name').strip(),
        'heartbeat_mode': mode,
        'threshold': _int(f.get('threshold'), 'threshold', THRESHOLD_MIN, THRESHOLD_MAX),
        'hb_luns': _hb_luns(f.get('hb_luns')),
        'generation': generation,
        'aio_autofix': f.get('aio_autofix', True),
        'ha_maintenance': f.get('ha_maintenance', True),
        # older backups know neither: no targets (FC, or set again by the next job) and
        # nothing held besides ocfs2-tools
        'targets': _names_list(f.get('targets', []), TARGET_RE, 'targets', TARGETS_MAX, 'iSCSI targets',
                               check=valid_target),
        'held': _names_list(f.get('held', []), PACKAGE_RE, 'held', HELD_MAX, 'package names'),
        'created_by': _text(f.get('created_by', ''), 'created_by', USER_MAX),
        'created_at': _stamp(f.get('created_at'), 'created_at'),
        'updated_at': _stamp(f.get('updated_at'), 'updated_at'),
    }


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
        'created_by': _text(f.get('created_by', ''), 'created_by', USER_MAX),
        'created_at': _stamp(f.get('created_at'), 'created_at'),
        'updated_at': _stamp(f.get('updated_at'), 'updated_at'),
    }


def _check_members(domain, nodes, datastores):
    """What the schema cannot see across rows of one domain: a LUN in two roles."""
    hb = {lun['wwid'] for lun in domain['hb_luns']}
    for ds in datastores:
        if ds['wwid'] in hb:
            raise Ocfs2StateError(f"LUN {ds['wwid']} is a heartbeat LUN of the domain", 'wwid')
    for key, what in (('node', 'node'), ('number', 'o2cb number'), ('ip', 'address')):
        seen = [n[key] for n in nodes]
        if len(seen) != len(set(seen)):
            raise Ocfs2StateError(f'two nodes of the domain have the same {what}', key)
    for key in ('storeid', 'wwid', 'fs_uuid'):
        seen = [d[key] for d in datastores]
        if len(seen) != len(set(seen)):
            raise Ocfs2StateError(f'two datastores of the domain have the same {key}', key)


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

_DOMAIN_COLS = ('name', 'cluster_id', 'display_name', 'heartbeat_mode', 'threshold', 'hb_luns',
                'generation', 'aio_autofix', 'ha_maintenance', 'targets', 'held', 'created_by', 'created_at',
                'updated_at')
_NODE_COLS = ('node', 'number', 'ip', 'added_at')
_DATASTORE_COLS = ('storeid', 'wwid', 'fs_uuid', 'slots', 'cluster_size', 'size_bytes', 'localalloc_mb',
                   'fill_limit', 'snapshot_mode', 'created_by', 'created_at', 'updated_at')
_JOB_COLS = ('id', 'cluster_id', 'domain', 'kind', 'claim', 'state', 'holder', 'lease_until', 'digest',
             'started_by', 'steps', 'error', 'created_at', 'updated_at', 'finished_at')


def _domain_out(r, nodes, datastores):
    d = {k: r[k] for k in _DOMAIN_COLS}
    for k in ('hb_luns', 'targets', 'held'):
        d[k] = json.loads(r[k])
    d['aio_autofix'] = bool(r['aio_autofix'])
    d['ha_maintenance'] = bool(r['ha_maintenance'])
    d['nodes'] = nodes
    d['datastores'] = datastores
    return d


def _job_out(r):
    j = {k: r[k] for k in _JOB_COLS}
    j['steps'] = json.loads(r['steps'])
    return j


def _domains(where, params):
    conn = get_db().conn
    rows = conn.execute(f'SELECT * FROM ocfs2_domains {where} ORDER BY cluster_id, created_at, name',
                        params).fetchall()
    if not rows:
        return []
    names = [r['name'] for r in rows]
    marks = ','.join('?' * len(names))
    nodes, stores = {}, {}
    for r in conn.execute(f'SELECT * FROM ocfs2_domain_nodes WHERE domain IN ({marks}) '
                          'ORDER BY number', names):
        nodes.setdefault(r['domain'], []).append({k: r[k] for k in _NODE_COLS})
    for r in conn.execute(f'SELECT * FROM ocfs2_datastores WHERE domain IN ({marks}) '
                          'ORDER BY storeid', names):
        stores.setdefault(r['domain'], []).append({k: r[k] for k in _DATASTORE_COLS})
    return [_domain_out(r, nodes.get(r['name'], []), stores.get(r['name'], [])) for r in rows]


def list_domains(cluster_id=None):
    """The domains of a cluster, of every cluster without one, each with its nodes (by o2cb
    number) and datastores. Raises when the tables cannot be read."""
    if cluster_id is None:
        return _domains('', ())
    return _domains('WHERE cluster_id = ?', (cluster_id,))


def get_domain(name, cluster_id=None):
    """One domain with its nodes and datastores; None when there is none of that name, or
    none of that name in `cluster_id` when one is given."""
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


def wwids_in_use():
    """{wwid: {'cluster_id', 'domain', 'role', 'storeid'}} for every LUN a domain of this
    database uses, as a heartbeat LUN (storeid '') or as a datastore."""
    conn = get_db().conn
    out = {}
    for r in conn.execute('SELECT name, cluster_id, hb_luns FROM ocfs2_domains'):
        for lun in json.loads(r['hb_luns']):
            out[lun['wwid']] = {'cluster_id': r['cluster_id'], 'domain': r['name'],
                                'role': 'heartbeat', 'storeid': ''}
    for r in conn.execute('SELECT wwid, cluster_id, domain, storeid FROM ocfs2_datastores'):
        out[r['wwid']] = {'cluster_id': r['cluster_id'], 'domain': r['domain'],
                          'role': 'datastore', 'storeid': r['storeid']}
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
    for name in (table, *row):
        if not isinstance(name, str) or not re.match(r'^[a-zA-Z0-9_]+$', name):
            raise ValueError("Invalid input")
    cols = ','.join(row)
    conn.execute(f'INSERT INTO {table} ({cols}) VALUES ({",".join("?" * len(row))})', tuple(row.values()))


def _domain_row(d):
    packed = {k: json.dumps(d[k], separators=(',', ':')) for k in ('hb_luns', 'targets', 'held')}
    return dict(d, aio_autofix=int(d['aio_autofix']), ha_maintenance=int(d['ha_maintenance']), **packed)


def _lun_users(conn):
    """{wwid: domain} of every LUN a domain uses, in either role."""
    out = {}
    for r in conn.execute('SELECT name, hb_luns FROM ocfs2_domains'):
        out.update((lun['wwid'], r['name']) for lun in json.loads(r['hb_luns']))
    for r in conn.execute('SELECT wwid, domain FROM ocfs2_datastores'):
        out[r['wwid']] = r['domain']
    return out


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
            raise Ocfs2StateError(f'The database refused it: {e}') from e
        except Exception:
            conn.rollback()
            raise


def insert_domain(cluster_id, name, *, threshold, hb_luns, display_name='', aio_autofix=True,
                  ha_maintenance=True, targets=(), held=(), generation='', created_by='', nodes=None):
    """A new domain, without datastores. Refused when a heartbeat LUN is in use by another
    domain, in either role. nodes [{'node', 'number', 'ip'}] go in with it, in the same
    transaction: a domain that came out of a job without its nodes would describe nothing."""
    now = _now()
    d = _check_domain({'name': name, 'cluster_id': cluster_id, 'display_name': display_name,
                       'threshold': threshold, 'hb_luns': hb_luns, 'generation': generation,
                       'aio_autofix': aio_autofix, 'ha_maintenance': ha_maintenance,
                       'targets': targets, 'held': held, 'created_by': created_by,
                       'created_at': now, 'updated_at': now})
    members = [_check_node(dict(n, added_at=now) if isinstance(n, dict) else {}) for n in (nodes or ())]
    _check_members(d, members, [])

    def work(conn):
        users = _lun_users(conn)
        for lun in d['hb_luns']:
            if lun['wwid'] in users:
                raise Ocfs2StateError(f"LUN {lun['wwid']} belongs to domain {users[lun['wwid']]}", 'hb_luns')
        _insert(conn, 'ocfs2_domains', _domain_row(d))
        for n in members:
            _insert(conn, 'ocfs2_domain_nodes', dict(n, domain=d['name'], cluster_id=d['cluster_id']))
    _write(work)
    return d['name']


_UPDATABLE = ('display_name', 'aio_autofix', 'ha_maintenance', 'targets', 'held', 'generation')


def update_domain(name, cluster_id, **fields):
    """Change what a job or an option may change of a domain: display_name, aio_autofix,
    ha_maintenance, targets, held, generation. Everything is checked as a whole row before
    the write. False when there is no such domain in that cluster."""
    odd = sorted(set(fields) - set(_UPDATABLE))
    if odd:
        raise Ocfs2StateError(f"{', '.join(odd)} cannot be changed this way", odd[0])
    cur = get_domain(name, cluster_id)
    if cur is None:
        return False
    row = {k: cur[k] for k in _DOMAIN_COLS}
    row.update(fields, updated_at=_now())
    d = _check_domain(row)
    sets = {k: _domain_row(d)[k] for k in list(fields) + ['updated_at']}

    def work(conn):
        cols = ', '.join(f'{k} = ?' for k in sets)
        cur_ = conn.execute(f'UPDATE ocfs2_domains SET {cols} WHERE name = ? AND cluster_id = ?',
                            tuple(sets.values()) + (name, cluster_id))
        return cur_.rowcount == 1
    return _write(work)


def delete_domain(name, cluster_id):
    """A domain and its nodes go. Refused while it has a datastore: those are removed one by
    one, each with its storage and its mount. False when there is no such domain."""
    def work(conn):
        r = conn.execute('SELECT 1 FROM ocfs2_domains WHERE name = ? AND cluster_id = ?',
                         (name, cluster_id)).fetchone()
        if r is None:
            return False
        # any datastore row naming the domain refuses, whichever cluster it says it is in
        if conn.execute('SELECT 1 FROM ocfs2_datastores WHERE domain = ?', (name,)).fetchone():
            raise Ocfs2StateError(f'Domain {name} still has datastores', 'domain')
        # the deletes take only rows of this cluster
        conn.execute('DELETE FROM ocfs2_domain_nodes WHERE domain = ? AND cluster_id = ?', (name, cluster_id))
        conn.execute('DELETE FROM ocfs2_domains WHERE name = ? AND cluster_id = ?', (name, cluster_id))
        return True
    return _write(work)


def delete_datastore(cluster_id, storeid):
    """One datastore row goes; False when there is none."""
    def work(conn):
        return conn.execute('DELETE FROM ocfs2_datastores WHERE cluster_id = ? AND storeid = ?',
                            (cluster_id, storeid)).rowcount == 1
    return _write(work)


def insert_domain_node(domain, node, number, ip):
    """A node joins `domain` with its o2cb number and o2net address."""
    n = _check_node({'node': node, 'number': number, 'ip': ip, 'added_at': _now()})

    def work(conn):
        r = conn.execute('SELECT cluster_id FROM ocfs2_domains WHERE name = ?', (domain,)).fetchone()
        if r is None:
            raise Ocfs2StateError(f'There is no domain {domain}', 'domain')
        _insert(conn, 'ocfs2_domain_nodes', dict(n, domain=domain, cluster_id=r['cluster_id']))
    _write(work)


def insert_datastore(domain, *, storeid, wwid, fs_uuid, slots, cluster_size, size_bytes,
                     localalloc_mb, snapshot_mode, fill_limit=FILL_LIMIT_DEFAULT, created_by='', targets=None):
    """A datastore of `domain`. snapshot_mode is what its PVE storage was created with and
    has no default. Refused when the LUN is in use by a domain, in either role. targets, when
    given, become the domain's iSCSI targets in the same transaction: the row and the
    targets its LUN needs are kept together or not at all."""
    now = _now()
    s = _check_datastore({'storeid': storeid, 'wwid': wwid, 'fs_uuid': fs_uuid, 'slots': slots,
                          'cluster_size': cluster_size, 'size_bytes': size_bytes,
                          'localalloc_mb': localalloc_mb, 'fill_limit': fill_limit,
                          'snapshot_mode': snapshot_mode, 'created_by': created_by,
                          'created_at': now, 'updated_at': now})
    if targets is not None:
        targets = json.dumps(_names_list(targets, TARGET_RE, 'targets', TARGETS_MAX, 'iSCSI targets',
                                         check=valid_target), separators=(',', ':'))

    def work(conn):
        r = conn.execute('SELECT cluster_id FROM ocfs2_domains WHERE name = ?', (domain,)).fetchone()
        if r is None:
            raise Ocfs2StateError(f'There is no domain {domain}', 'domain')
        users = _lun_users(conn)
        if s['wwid'] in users:
            raise Ocfs2StateError(f"LUN {s['wwid']} belongs to domain {users[s['wwid']]}", 'wwid')
        _insert(conn, 'ocfs2_datastores', dict(s, domain=domain, cluster_id=r['cluster_id']))
        if targets is not None:
            conn.execute('UPDATE ocfs2_domains SET targets = ?, updated_at = ? WHERE name = ? AND cluster_id = ?',
                         (targets, now, domain, r['cluster_id']))
    _write(work)


def start_job(cluster_id, kind, claim, holder, lease_seconds, *, domain='', digest='', started_by=''):
    """A running job that holds `claim`: its id. ClaimHeld when a running job holds the
    claim already, whatever its lease says - only a change of state lets go of one."""
    now = time.time()
    lease = _int(lease_seconds, 'lease_seconds', LEASE_MIN, LEASE_MAX)
    stamp = _iso(now)
    j = _check_job({'id': uuid.uuid4().hex[:16], 'cluster_id': cluster_id, 'domain': domain,
                    'kind': kind, 'claim': claim, 'state': 'running',
                    'holder': _text(holder, 'holder', LABEL_MAX, empty_ok=False),
                    'lease_until': int(now) + lease, 'digest': digest, 'started_by': started_by,
                    'steps': [], 'created_at': stamp, 'updated_at': stamp})

    def work(conn):
        held = conn.execute("SELECT id FROM ocfs2_jobs WHERE claim = ? AND state = 'running'",
                            (j['claim'],)).fetchone()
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


def finish_job(job_id, state, error='', hidden=()):
    """A running job ends in `state`, which lets go of its claim and lease. False when it
    was not running (an end is never written twice)."""
    if state not in JOB_STATES or state == 'running':
        raise Ocfs2StateError('a job ends done, failed, partial or interrupted', 'state')
    hidden = {h for h in hidden if isinstance(h, str) and h}
    text = _log_text(error, hidden, MESSAGE_MAX) if error else ''
    now = _now()

    def work(conn):
        cur = conn.execute("UPDATE ocfs2_jobs SET state = ?, error = ?, holder = '', lease_until = 0, "
                           "finished_at = ?, updated_at = ? WHERE id = ? AND state = 'running'",
                           (state, text, now, now, job_id))
        return cur.rowcount == 1
    return _write(work)


def renew_lease(job_id, holder, lease_seconds, now=None):
    """Push the lease of a running job out to at least `lease_seconds` from now; a lease
    that runs longer already (it covers a command still out on a node) stays as it is.
    False when the job is not running any more, another holder has it, or its lease ran
    out already (the sweep may have let go of the claim by then): whoever runs it must
    stop then."""
    lease = _int(lease_seconds, 'lease_seconds', LEASE_MIN, LEASE_MAX)
    now = time.time() if now is None else now

    def work(conn):
        # the sweep's boundary: a lease below int(now) is gone, never revived
        cur = conn.execute("UPDATE ocfs2_jobs SET lease_until = MAX(lease_until, ?), updated_at = ? "
                           "WHERE id = ? AND state = 'running' AND holder = ? AND lease_until >= ?",
                           (int(now) + lease, _iso(now), job_id, holder, int(now)))
        return cur.rowcount == 1
    return _write(work)


INTERRUPTED = ('The job stopped without an end: PegaProx restarted, failed over or lost the job '
               'while it ran. Nothing resumes it; read what the nodes hold now and make a new plan.')


def interrupt_expired(now=None):
    """Every running job whose lease ran out ends 'interrupted', which lets go of its claim.
    Never resumed: what it did on the nodes is read again by the next plan. Returns the ids."""
    now = time.time() if now is None else now
    stamp = _iso(now)

    def work(conn):
        gone = []
        for r in conn.execute("SELECT id, steps FROM ocfs2_jobs WHERE state = 'running' AND lease_until < ?",
                              (int(now),)).fetchall():
            steps = json.loads(r['steps'])
            if len(steps) < LOG_MAX:
                steps.append({'at': stamp, 'step': 'interrupted', 'state': 'failed', 'message': INTERRUPTED[:MESSAGE_MAX]})
            conn.execute("UPDATE ocfs2_jobs SET state = 'interrupted', error = ?, holder = '', lease_until = 0, "
                         "steps = ?, finished_at = ?, updated_at = ? WHERE id = ? AND state = 'running'",
                         (INTERRUPTED[:MESSAGE_MAX], json.dumps(steps, separators=(',', ':')), stamp, stamp,
                          r['id']))
            gone.append(r['id'])
        return gone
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
    """Every domain with its nodes and datastores, and every job, for a config backup. No
    secret is in any of it. Raises when the tables cannot be read."""
    conn = get_db().conn
    jobs = [_job_out(r) for r in conn.execute('SELECT * FROM ocfs2_jobs ORDER BY created_at, id')]
    return {'format': BACKUP_FORMAT, 'domains': list_domains(), 'jobs': jobs}


def restore_rows(data, cluster_known, mode='merge', dry_run=False):
    """Put the domains and jobs of a config backup back. Returns ({'domains', 'jobs'}
    restored, [domains kept as they are here], [why one was left out]).

    Only for clusters `cluster_known(cluster_id)` says this instance has. A domain is
    taken whole, its nodes and datastores with it, or not at all. One that is here already
    is kept as it is in merge mode and replaced in overwrite mode; the nodes are what
    counts, and the health check names a row that no longer fits them. A domain whose
    name, nodes or LUNs another domain here holds is left out. A job comes back only when
    its id is not here; one that was running is interrupted, its lease held by nobody
    here. Everything is checked before the first row is written, and a write that fails
    takes the others back with it."""
    if not isinstance(data, dict) or data.get('format') != BACKUP_FORMAT:
        return {'domains': 0, 'jobs': 0}, [], ['OCFS2: not a format this version reads']
    errors, kept, todo, jobs_todo = [], [], [], []

    def work(conn):
        here = {r['name']: r['cluster_id'] for r in conn.execute('SELECT name, cluster_id FROM ocfs2_domains')}
        nodes_here = {(r['cluster_id'], r['node']): r['domain']
                      for r in conn.execute('SELECT cluster_id, node, domain FROM ocfs2_domain_nodes')}
        stores_here = {}
        for r in conn.execute('SELECT cluster_id, storeid, fs_uuid, domain FROM ocfs2_datastores'):
            stores_here[('store', r['cluster_id'], r['storeid'])] = r['domain']
            stores_here[('uuid', r['fs_uuid'])] = r['domain']
        luns_here = _lun_users(conn)
        jobs_here = {r[0] for r in conn.execute('SELECT id FROM ocfs2_jobs')}
        planned, planned_names = {}, set()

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
                _check_members(d, nodes, stores)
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
            claims = [('node', cid, n['node']) for n in nodes] + \
                     [('lun', lun['wwid']) for lun in d['hb_luns']] + \
                     [('lun', s['wwid']) for s in stores] + \
                     [('store', cid, s['storeid']) for s in stores] + [('uuid', s['fs_uuid']) for s in stores]
            clash = None
            for c in claims:
                owner = (planned.get(c) or (nodes_here.get(c[1:]) if c[0] == 'node' else
                                            luns_here.get(c[1]) if c[0] == 'lun' else stores_here.get(c)))
                if owner and owner != name:
                    clash = (c, owner)
                    break
            if clash:
                errors.append(f'OCFS2 domain {name}: {clash[0][0]} {clash[0][-1]} belongs to domain {clash[1]}')
                continue
            planned.update((c, name) for c in claims)
            planned_names.add(name)
            todo.append((d, nodes, stores))

        for entry in data.get('jobs') if isinstance(data.get('jobs'), list) else []:
            try:
                j = _check_job(entry if isinstance(entry, dict) else {})
            except Ocfs2StateError as e:
                errors.append(f'OCFS2 job: {e}')
                continue
            if j['id'] in jobs_here or not cluster_known(j['cluster_id']):
                continue
            if j['state'] == 'running':
                j.update(state='interrupted', holder='', lease_until=0,
                         finished_at=j['updated_at'],
                         error=j['error'] or 'It was running when the backup was made')
            jobs_here.add(j['id'])
            jobs_todo.append(j)

        if dry_run:
            return
        for d, nodes, stores in todo:
            for table in ('ocfs2_datastores', 'ocfs2_domain_nodes'):
                conn.execute(f'DELETE FROM {table} WHERE domain = ?', (d['name'],))
            conn.execute('DELETE FROM ocfs2_domains WHERE name = ?', (d['name'],))
            _insert(conn, 'ocfs2_domains', _domain_row(d))
            for n in nodes:
                _insert(conn, 'ocfs2_domain_nodes', dict(n, domain=d['name'], cluster_id=d['cluster_id']))
            for s in stores:
                _insert(conn, 'ocfs2_datastores', dict(s, domain=d['name'], cluster_id=d['cluster_id']))
        for j in jobs_todo:
            _insert(conn, 'ocfs2_jobs', dict(j, steps=json.dumps(j['steps'], separators=(',', ':'))))

    _write(work)
    return {'domains': len(todo), 'jobs': len(jobs_todo)}, kept, errors
