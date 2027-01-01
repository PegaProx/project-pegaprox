# -*- coding: utf-8 -*-
"""aio of the guest disks on OCFS2 datastores - MK Nov 2026

io_uring on OCFS2 over dm-multipath fails the writes that grow a qcow2 with EIO, and Proxmox
VE gives a disk on a dir storage io_uring whenever the drive names no aio of its own. So a
disk there runs with aio=native, or aio=threads where its cache mode is not a direct one
(none and directsync are; no cache key is none). Three ways get it there:

  PegaProx's own disks  a disk PegaProx creates, imports, clones or moves onto a storage on
                        an OCFS2 datastore gets aio set unless it names native or threads
                        already: native_on_ocfs2() for the drive strings PegaProx writes,
                        follow() for what Proxmox VE copies itself (a clone, a moved disk),
                        set once its task ended well. Not tied to ocfs2_enabled: the disk
                        is made either way, and without it fails on its first growth.
  the auto-fix          every TICK on the active: the guests a finished create, restore,
                        clone, move, migration, rollback or config task touched, then the
                        drives the status loop listed with io_uring, at most GUESTS_PER_RUN
                        guests per run. Only for domains of the database with aio_autofix
                        on, and only while ocfs2_enabled is.
  the one-click fix     start_fix(): the guests and drives the status lists, as a job; the
                        same rules, with aio_autofix on or off.

A stopped guest gets the change at once, before its next start. A running guest's device is
never touched: the config API writes the change as pending (aio cannot be hotplugged), and the
guest stays listed as needing a stop and start - a reboot inside it applies nothing, and
neither does a live migration.

A drive is parsed by its keys; aio changes, every other option keeps its place and its bytes.
A drive string that does not parse whole, one with another change pending, a guest that is
locked, a stopped guest with other changes pending (a write would apply them): left alone, and
the status says why. Every change writes an audit entry per drive and a lifecycle notice to the
channels of the cluster's ocfs2_health rules, and shows in the domain status (status()).
Nothing here logs in to a node.
"""

import logging
import os
import re
import socket
import threading
import time
from urllib.parse import quote

from pegaprox.globals import cluster_managers
from pegaprox.core import ha, nodejobs, ocfs2_eval, ocfs2_jobs, ocfs2_state
from pegaprox.background import ocfs2_health

log = logging.getLogger(__name__)

TICK = 10
GUESTS_PER_RUN = 20        # guests read and written per run of the loop, the rest wait for the next
FOLLOW_PER_RUN = 20        # task states read per run
FOLLOW_MAX = 512
FOLLOW_KEEP = 24 * 3600    # a clone of many TiB can take hours, longer than this it is given up
DIRTY_MAX = 4096
TASKS_LISTED = 50          # what the live task bar lists; read from its short cache
FIXED_KEEP = 24 * 3600
FIXED_MAX = 200            # records per cluster
SHOWN_MAX = 50
RESOURCES_FRESH = 120      # the guest list of the live view, for names and running in the status
FIX_MAX = 100              # guests per one-click fix
FIX_DEADLINE = 900
FIX_LEASE = 300            # renewed before each guest and each write of a fix job
RUN_SECONDS = 60           # a run of the loop starts no further guest after this
FOLLOW_TRIES = 8           # attempts at a copy that ended well, then it is left to the status
FOLLOW_RETRY = 30          # seconds before the first retry, doubled each time
API_TIMEOUT = 15

# the tasks after which a guest may carry a disk that came without aio
TASK_TYPES = frozenset(('qmcreate', 'qmrestore', 'qmclone', 'qmmove', 'qmconfig', 'qmrollback',
                        'qmigrate', 'qmtunnel'))

CACHE_MODES = ('none', 'writethrough', 'writeback', 'unsafe', 'directsync')
CACHE_DIRECT = ('none', 'directsync')
AIO_MODES = ('native', 'threads', 'io_uring')
DRIVE_MAX = 4096
_KEY = re.compile(r'[a-z][a-z0-9_-]{0,31}')
_CONTROL = re.compile(r'[\x00-\x1f\x7f]')
# 'store:32' or 'store:0.5': Proxmox VE allocates a new volume of that many GiB
_ALLOCATE = re.compile(r'[A-Za-z][A-Za-z0-9_.-]*:[0-9]+(?:\.[0-9]+)?')
# a dir storage names a guest image <vmid>/<file>, a linked one <vmid>/<base>/<vmid>/<file>
_DIR_IMAGE = re.compile(r'[0-9]+/')

SWITCHED_OFF = ('Creating and changing OCFS2 datastores is switched off on this server '
                '(Settings, OCFS2 datastores)')
STANDBY = 'This is a standby instance: the active one changes the guests'
LEASE_LOST = 'this job no longer holds its claim (marked interrupted or taken over)'

_now = time.time
_mono = time.monotonic

_lock = threading.Lock()
_run_lock = threading.Lock()
_guest_locks = {}         # cid -> lock: the loop and a fix job never write one cluster at once
_dirty = {}               # cid -> {vmid: why}
_follow = []              # [{'cid', 'upid', 'node', 'vmid', 'drives', 'at', 'why'}]
_tasks_seen = {}          # cid -> {upid: first seen}
_looked = {}              # (cid, vmid) -> when the auto-fix last read the guest
_fixed = {}               # cid -> [record], oldest first
_waiting = {}             # cid -> {vmid: {'at', 'node', 'name', 'running', 'drives', 'domain'}}
_blocked = {}             # cid -> {(vmid, drive): {'at', 'why', 'domain'}}
_board = nodejobs.Board('ocfs2-aio')
_stop = threading.Event()
_thread = None


class DriveUnreadable(ValueError):
    """A drive string PegaProx does not change: it does not read whole as key=value parts."""


class FixRefused(Exception):
    """The one-click fix does not start: `status` and `code` for the route's answer."""

    def __init__(self, message, status=400, code=None):
        super().__init__(message)
        self.message, self.status, self.code = message, status, code


# ---------------------------------------------------------------------------
# drive strings
# ---------------------------------------------------------------------------

def drive_parts(value):
    """[(key, part)] of a drive string, the volume first with key None when it is not given
    as file=. Raises DriveUnreadable for anything else: quoting, an empty part, a part
    without '=', a key twice, control characters."""
    if not isinstance(value, str) or not value or len(value) > DRIVE_MAX:
        raise DriveUnreadable('the drive is no text PegaProx reads')
    if '"' in value or _CONTROL.search(value):
        raise DriveUnreadable('the drive carries quotes or control characters')
    out, seen = [], set()
    for i, part in enumerate(value.split(',')):
        key, sep, _v = part.partition('=')
        if i == 0 and not sep:
            if not part:
                raise DriveUnreadable('the drive names no volume')
            out.append((None, part))
            continue
        if not sep or not _KEY.fullmatch(key):
            raise DriveUnreadable(f'the drive has a part PegaProx does not read: {part[:40]!r}')
        if key in seen:
            raise DriveUnreadable(f'the drive names {key} twice')
        seen.add(key)
        out.append((key, part))
    return out


def drive_volume(value):
    """The volume of a drive string ('store:vol', 'store:32'), '' when it names none or
    more than one. file= and volume= may stand anywhere in the string, as PVE reads it."""
    try:
        parts = drive_parts(value)
    except DriveUnreadable:
        return ''
    vols = [part if key is None else part.partition('=')[2]
            for key, part in parts if key in (None, 'file', 'volume')]
    return vols[0] if len(vols) == 1 else ''


def drive_storage(value):
    vol = drive_volume(value)
    return vol.split(':', 1)[0] if ':' in vol else None


def _dir_image(value):
    """Whether a drive's volume is named as a dir storage names an image, <vmid>/<file>.
    Every OCFS2 storage is a dir storage: a volume of LVM, ZFS or RBD is never on one."""
    return bool(_DIR_IMAGE.match(drive_volume(value).partition(':')[2]))


def aio_for(cache):
    """native where the cache mode is a direct one, threads where it is not: native needs
    O_DIRECT, and QEMU refuses it next to a cache that is not."""
    if cache is None or cache in CACHE_DIRECT:
        return 'native'
    if cache not in CACHE_MODES:
        raise DriveUnreadable(f'cache={cache[:20]} is no cache mode PegaProx knows')
    return 'threads'


def with_aio(value):
    """(new value, aio before, aio after) of a drive string. The new value is None when the
    drive names native or threads already. Only the aio part changes, or one is added at the
    end; everything else stays as it was, byte for byte. Raises DriveUnreadable."""
    parts = drive_parts(value)
    opts = {k: p.partition('=')[2] for k, p in parts if k}
    old = opts.get('aio')
    if old is not None and old not in AIO_MODES:
        raise DriveUnreadable(f'aio={old[:20]} is no aio mode PegaProx knows')
    if old in ('native', 'threads'):
        return None, old, old
    new = aio_for(opts.get('cache'))
    if old is None:
        return f'{value},aio={new}', None, new
    return ','.join(f'aio={new}' if k == 'aio' else p for k, p in parts), old, new


def drive_aio(value):
    """`value` as PegaProx writes it onto an OCFS2 datastore: with aio unless it names native
    or threads already. A string that does not parse whole is handed back as it came."""
    try:
        new, _old, _aio = with_aio(value)
    except DriveUnreadable as e:
        log.warning(f"[OCFS2] a drive onto an OCFS2 datastore is left as it is ({e}); the status names it "
                    f"if it runs with io_uring")
        return value
    return value if new is None else new


def _is_disk(key, value):
    if not isinstance(key, str) or not ocfs2_eval.DISK_KEY.match(key) or not isinstance(value, str):
        return False
    _vol, opts = ocfs2_eval.drive_options(value)
    return opts.get('media') != 'cdrom'


# ---------------------------------------------------------------------------
# which storages live on OCFS2
# ---------------------------------------------------------------------------

def _managed_storeids(cluster_id):
    """{storeid: domain} of the managed datastores of a cluster. Raises when the table
    cannot be read."""
    from pegaprox.core.db import get_db
    rows = get_db().conn.execute('SELECT storeid, domain FROM ocfs2_datastores WHERE cluster_id = ?',
                                 (cluster_id,)).fetchall()
    return {r['storeid']: r['domain'] for r in rows}


def _managed_rows(cluster_id):
    """{storeid: {'domain', 'guest_trim', 'pause_on_error'}} of the managed datastores of a
    cluster: what a disk PegaProx makes there gets besides aio. Raises when the tables cannot
    be read."""
    out = {}
    for d in ocfs2_state.list_domains(cluster_id):
        for s in d['datastores']:
            out[s['storeid']] = {'domain': d['name'], 'guest_trim': bool(s.get('guest_trim')),
                                 'pause_on_error': bool(d.get('pause_on_error'))}
    return out


def _extras_of(cluster_id):
    # a table that cannot be read adds nothing: aio still goes on, and the status lists
    # what a disk lacks
    try:
        return _managed_rows(cluster_id)
    except Exception as e:
        log.debug(f"[OCFS2] datastore options of {cluster_id} unreadable: {e}")
        return {}


def _extra_parts(row, have):
    """The parts a new disk on a managed datastore gets besides aio, for the keys `have` it
    does not name: discard=on where the datastore takes guest TRIM, werror and rerror stop
    where the domain pauses its guests on an I/O error."""
    out = []
    if row and row['guest_trim'] and 'discard' not in have:
        out.append('discard=on')
    if row and row['pause_on_error']:
        out += [f'{k}=stop' for k in ('werror', 'rerror') if k not in have]
    return out


def with_extras(value, row):
    """`value` with what _extra_parts() adds; a string that does not parse whole stays."""
    try:
        have = {k for k, _p in drive_parts(value)}
    except DriveUnreadable:
        return value
    return ','.join([value] + _extra_parts(row, have))


def ocfs2_storages(cluster_id, storages=None):
    """The PVE storages of a cluster on an OCFS2 datastore, as far as the database and the
    status cache know: the storage of each managed datastore, every dir storage the last
    looks found on a domain's mount, and what a discovery named. With `storages` (what
    /storage lists) also each dir storage whose path lies on one of those mounts. Never
    raises and never asks a node; what cannot be read counts as no OCFS2."""
    return _storages_known(cluster_id, storages)[0]


def _storages_known(cluster_id, storages=None):
    """(ocfs2_storages(), whether the database and the cache were both read): an empty set
    from a table that could not be read is no answer."""
    out, mounts, whole = set(), set(), True
    try:
        for sid in _managed_storeids(cluster_id):
            out.add(sid)
            mounts.add(f'/mnt/pve/{sid}')
    except Exception as e:
        whole = False
        log.debug(f"[OCFS2] datastores of {cluster_id} unreadable: {e}")
    try:
        for sid, seen in ocfs2_health.storages_seen(cluster_id).items():
            out.add(sid)
            if seen.get('mountpoint'):
                mounts.add(seen['mountpoint'])
    except Exception as e:
        whole = False
        log.debug(f"[OCFS2] status cache of {cluster_id} unreadable: {e}")
    if storages and mounts:
        out |= set(ocfs2_eval.storages_on_mounts(storages, sorted(mounts)))
    return out, whole


def _unsure(cluster_id, whole):
    """Whether a storage the database would name may be missing from what was read: the
    table could not be read, and the status loop cannot tell that the cluster has no OCFS2
    domain at all."""
    return not whole and not ocfs2_health.without_ocfs2(cluster_id)


def may_have_ocfs2(cluster_id):
    """Whether a copy on this cluster may land on OCFS2: a storage is known to be there, or
    the datastores could not be read and the cluster may have one. For a caller that follows
    a copy, where one followed too many settles at once and one missed is never fixed."""
    known, whole = _storages_known(cluster_id)
    return bool(known) or _unsure(cluster_id, whole)


# MK Dec 2026 - the /storage list on_ocfs2 looked a storage up in, per cluster, for a few seconds:
# a create or a clone with many disks on storages the database does not know asked Proxmox VE once
# per disk, and a list that did not come waited API_TIMEOUT each time. Kept with the manager it
# was read through: another manager of the cluster (a reconnect) reads again
STORAGE_LOOK_TTL = 5.0
_storage_looks = {}
_storage_looks_lock = threading.Lock()


def _storage_list(cluster_id, mgr):
    """The /storage list of the cluster as on_ocfs2 reads it, None when it could not be read;
    a read of the last STORAGE_LOOK_TTL seconds through the same manager stands for a new one."""
    now = time.monotonic()
    with _storage_looks_lock:
        for cid in [c for c, (at, _m, _l) in _storage_looks.items() if not 0 <= now - at < STORAGE_LOOK_TTL]:
            del _storage_looks[cid]
        hit = _storage_looks.get(cluster_id)
        if hit is not None and hit[1] is mgr:
            return hit[2]
    listed = ocfs2_health.pve_list(mgr, '/storage', timeout=API_TIMEOUT)
    with _storage_looks_lock:
        _storage_looks[cluster_id] = (time.monotonic(), mgr, listed)
    return listed


def on_ocfs2(cluster_id, storage, entry=None, mgr=None):
    """Whether the PVE storage `storage` lies on an OCFS2 datastore. `entry`, its /storage
    entry, lets a dir storage below a known mount count before a look found it. Without one,
    a storage the database and the cache do not know is looked up in /storage while the
    cluster has OCFS2 mounts at all (`mgr`, else the cluster's own manager): a dir storage
    made below a mount since the last look is an OCFS2 target too. A storage list that cannot
    be read counts as OCFS2 there: the caller then checks the copy as for any other, never
    copies blind."""
    if not isinstance(storage, str) or not storage:
        return False
    if isinstance(entry, dict):
        return storage in ocfs2_storages(cluster_id, [entry])
    known, _whole = _storages_known(cluster_id)
    if storage in known:
        return True
    if not known:
        return False
    # MK Dec 2026 - the local migration, the disk move and a full clone onto a named target
    # pass no entry: a dir storage below a mount was taken for none until the next look
    mgr = mgr if mgr is not None else cluster_managers.get(cluster_id)
    if not _usable(mgr):
        return False
    listed = _storage_list(cluster_id, mgr)
    if listed is None:
        log.warning(f"[OCFS2] whether the storage {storage} of {cluster_id} is on OCFS2 could not be read; it is "
                    f"taken for an OCFS2 target")
        return True
    entry = next((e for e in listed if e.get('storage') == storage), None)
    return entry is not None and storage in ocfs2_storages(cluster_id, [entry])


def native_on_ocfs2(cluster_id, config, keys=None, storages=None, mgr=None, controller=False, scsihw=None):
    """Set aio in the drives of a config PegaProx is about to write, where they land on an
    OCFS2 datastore. Without `keys` only the drives that make a new volume (store:<GiB>,
    import-from); with them the drives of those keys, the volumes PegaProx imported and now
    attaches. With `mgr` and no `storages`, a storage the database and the cache do not know
    is looked up once in /storage while the cluster has OCFS2 mounts at all: a dir storage
    made below a mount since the last look. Changes `config` in place and returns the keys
    it changed. A drive on a managed datastore also gets discard=on where the datastore takes
    guest TRIM and werror=stop,rerror=stop where its domain pauses guests on an I/O error,
    each only when the drive names none of its own.

    controller: the caller (a create) chose no SCSI controller. Then a new VM whose SCSI disks
    land on an OCFS2 datastore gets VirtIO SCSI single instead of the shared VirtIO SCSI (or
    none, which Proxmox VE takes for LSI), and those disks iothread=1 where they name no
    iothread: without one a guest stood still as a whole for 73.7 s after a node crash, with
    one only its disk waited. The status flags the shared controller (disk_controller_shared).

    scsihw: the controller of the VM the drives go to, where the caller knows it (an added
    disk). On VirtIO SCSI single, new SCSI disks on an OCFS2 datastore get iothread=1 as a
    create gives them, where they name no iothread; on another controller Proxmox VE would
    ignore it."""
    if not isinstance(config, dict):
        return []
    on = None
    extras = None
    changed, scsi = [], []
    for key in sorted(config):
        value = config[key]
        if (keys is not None and key not in keys) or not _is_disk(key, value):
            continue
        if keys is None:
            parts = value.split(',')
            if not (_ALLOCATE.fullmatch(drive_volume(value)) or any(p.startswith('import-from=') for p in parts[1:])):
                continue
        if on is None:
            on = ocfs2_storages(cluster_id, storages)
        if drive_storage(value) not in on and on and storages is None and mgr is not None:
            storages = ocfs2_health.pve_list(mgr, '/storage', timeout=API_TIMEOUT) or ()
            on = ocfs2_storages(cluster_id, storages)
        if drive_storage(value) not in on:
            continue
        new = drive_aio(value)
        if extras is None:
            extras = _extras_of(cluster_id)
        new = with_extras(new, extras.get(drive_storage(value)))
        if new != value:
            config[key] = new
            changed.append(key)
        if key.startswith('scsi'):
            scsi.append(key)
    single = False
    if controller and keys is None and scsi and config.get('scsihw') in (None, '', 'virtio-scsi-pci'):
        config['scsihw'] = 'virtio-scsi-single'
        changed.append('scsihw')
        single = True
    elif keys is None and scsi and (config.get('scsihw') or scsihw) == 'virtio-scsi-single':
        single = True
    if single:
        for key in scsi:
            try:
                have = {k for k, _p in drive_parts(config[key])}
            except DriveUnreadable:
                continue
            if 'iothread' not in have:
                config[key] += ',iothread=1'
                if key not in changed:
                    changed.append(key)
    return changed


def attach_suffix(cluster_id, volume, cache=None, options=None, aio=None):
    """What an attach command appends for a volume PegaProx imported: ',aio=native' or
    ',aio=threads' (by `cache`) when the volume is on an OCFS2 datastore, '' otherwise. The
    suffix is a fixed text, never anything read elsewhere; a caller with an aio of its own
    other than io_uring keeps that one (aio='native' or 'threads'). options: the other
    options the caller writes for the drive ('discard=on,ssd=1', '' for none); only with it
    does the suffix also carry discard and the error policy of a managed datastore
    (with_extras), since a key named twice makes Proxmox VE refuse the whole attach."""
    storage = volume.split(':', 1)[0] if isinstance(volume, str) and ':' in volume else None
    if not storage or not on_ocfs2(cluster_id, storage):
        return ''
    try:
        suffix = f",aio={aio if aio in ('native', 'threads') else aio_for(cache or None)}"
    except DriveUnreadable:
        return ''
    if isinstance(options, str):
        have = {p.partition('=')[0].strip() for p in options.split(',') if p.strip()} | {'aio'}
        suffix += ''.join(f',{p}' for p in _extra_parts(_extras_of(cluster_id).get(storage), have))
    return suffix


def live_copy_refusal(mgr, cluster_id, node, vmid, target_storage, drives=None, targetstorage=None,
                      every=False):
    """Before PegaProx has Proxmox VE copy drives of a VM onto `target_storage` (a disk move,
    a full clone, a migration onto another storage): why not, when the target is on an OCFS2
    datastore, the VM runs and one of the drives runs with io_uring - a running VM's drive is
    copied by a mirror that opens the target with the drive's own aio, and a moved disk keeps
    it afterwards, so the copy fails once the qcow2 grows. None when nothing speaks against
    it. `drives` the keys that are copied; None for those on storages that are not shared,
    and with `targetstorage` (a migration's map) only those it sends to `target_storage`;
    `every` for every disk, shared or not (a full clone); `every` with no `target_storage` is
    a full clone that copies each disk onto its own storage, and checks the disks already on
    OCFS2, a dir storage made below a known mount since the last look among them (/storage
    tells). While the datastores cannot be read, every disk of it on a dir storage counts;
    a volume of a block storage is never on OCFS2. Reads nothing without an OCFS2 target, or
    with no target on a cluster without OCFS2; the VM, and /storage for None, otherwise."""
    in_place = every and target_storage is None
    if in_place:
        known, whole = _storages_known(cluster_id)
        if _unsure(cluster_id, whole):
            # None: which storages are on OCFS2 is not known
            known = None
        elif not known:
            return None
    elif not on_ocfs2(cluster_id, target_storage):
        return None
    try:
        vmid = int(vmid)
    except (TypeError, ValueError):
        return 'PegaProx moves nothing onto OCFS2 for a VM id it cannot read'
    base = f"/nodes/{quote(str(node), safe='')}/qemu/{vmid}"
    cfg, unsure = None, False
    if in_place:
        # the config first: a VM with no disk on OCFS2 needs nothing more
        cfg = _get(mgr, f'{base}/config?current=1')
        if not isinstance(cfg, dict):
            return (f'The config of VM {vmid} could not be read, so PegaProx cannot tell whether a disk of it '
                    f'is on OCFS2; it does not clone the VM blind')
        stores = {drive_storage(cfg[k]) for k in cfg if _is_disk(k, cfg[k]) and _dir_image(cfg[k])} - {None}
        if known is not None and stores - known:
            listed = ocfs2_health.pve_list(mgr, '/storage', timeout=API_TIMEOUT)
            known = None if listed is None else known | ocfs2_storages(cluster_id, listed)
        # while that is not known, each dir storage of the VM may be one
        unsure = known is None
        known = stores if unsure else stores & known
        if not known:
            return None
    st = _get(mgr, f'{base}/status/current')
    if not isinstance(st, dict) or st.get('status') not in ('running', 'stopped'):
        return f'The state of VM {vmid} could not be read; PegaProx copies no disk of it onto OCFS2 blind'
    if st['status'] == 'stopped':
        return None
    if cfg is None:
        cfg = _get(mgr, f'{base}/config?current=1')
    if not isinstance(cfg, dict):
        return f'The config of VM {vmid} could not be read; PegaProx copies no disk of it onto OCFS2 blind'
    if every:
        drives = [k for k in cfg if _is_disk(k, cfg[k]) and (not in_place or drive_storage(cfg[k]) in known)]
    elif drives is None:
        listed = ocfs2_health.pve_list(mgr, '/storage', timeout=API_TIMEOUT)
        if listed is None:
            return f'The storages could not be read; PegaProx copies no disk of VM {vmid} onto OCFS2 blind'
        shared = {e.get('storage') for e in listed if str(e.get('shared', '0')).strip() in ocfs2_eval.TRUE}
        drives = [k for k in cfg if _is_disk(k, cfg[k]) and drive_storage(cfg[k]) not in shared]
        if targetstorage is not None:
            # a drive whose storage does not read may go anywhere, so it counts
            drives = [k for k in drives if drive_storage(cfg[k]) is None
                      or storage_route(targetstorage, drive_storage(cfg[k])) == target_storage]
    bad = sorted(d for d in drives if _is_disk(d, cfg.get(d))
                 and ocfs2_eval.drive_options(cfg[d])[1].get('aio') not in ('native', 'threads'))
    if not bad:
        return None
    if unsure:
        return (f"VM {vmid} runs {', '.join(bad)} with io_uring, and PegaProx cannot tell right now whether "
                f"they lie on OCFS2, where io_uring fails as soon as the copy grows its qcow2: the OCFS2 "
                f"datastores or the storages could not be read. Try again in a moment, or clone the VM "
                f"while it is stopped.")
    return (f"VM {vmid} runs {', '.join(bad)} with io_uring, and io_uring fails on OCFS2 as soon as the copy "
            f"grows its qcow2. Copy it while the VM is stopped, or set aio=native on it and stop and start "
            f"the VM first.")


# Proxmox VE splits a list option at commas, semicolons and blanks
_LIST_SEP = re.compile(r'[\s,;\x00]+')


def _map_entries(value):
    """(source, target) of each entry of a migration's targetstorage, in order: a src:dst
    pair, or a bare storage id (source None) for every storage no pair names. '1', each
    storage onto itself, names no target. A list of such texts counts each of them."""
    if isinstance(value, str):
        texts = [value]
    elif isinstance(value, (list, tuple)):
        texts = [v for v in value if isinstance(v, str)]
    else:
        texts = []
    out = []
    for text in texts:
        for entry in _LIST_SEP.split(text):
            if not entry or entry == '1':
                continue
            src, sep, dst = entry.rpartition(':')
            if dst:
                out.append((src if sep else None, dst))
    return out


def storage_targets(value):
    """The storages a migration's targetstorage sends disks to: a bare storage id, or a
    list of src:dst pairs (the target of each)."""
    out = []
    for _src, dst in _map_entries(value):
        if dst not in out:
            out.append(dst)
    return out


def storage_route(value, source):
    """Where a migration's targetstorage sends the disks of storage `source`, as Proxmox VE
    maps them: the pair that names it, else the bare storage id, else the same storage."""
    default = None
    for src, dst in _map_entries(value):
        if src is not None and src == source:
            return dst
        if src is None and default is None:
            default = dst
    return default or source


def drives_copied(mgr, node, vmid, targetstorage, onto):
    """The disk keys of a VM that a migration with this targetstorage copies onto one of
    `onto`, so that only those get aio once it is done: a disk on a storage that is not
    shared, which the map sends there (Proxmox VE leaves a disk on a shared storage where it
    is, whatever the map says). A storage list that cannot be read counts none as shared,
    and a drive whose storage does not read may go anywhere: one followed too many keeps
    its aio unless it is on OCFS2 with io_uring. None when the config cannot be read."""
    targets = {onto} if isinstance(onto, str) else set(onto or ())
    try:
        cfg = _get(mgr, f"/nodes/{quote(str(node), safe='')}/qemu/{int(vmid)}/config?current=1")
    except (TypeError, ValueError):
        return None
    if not isinstance(cfg, dict):
        return None
    listed = ocfs2_health.pve_list(mgr, '/storage', timeout=API_TIMEOUT)
    shared = {e.get('storage') for e in listed or () if str(e.get('shared', '0')).strip() in ocfs2_eval.TRUE}
    out = []
    for k in sorted(cfg):
        if not _is_disk(k, cfg[k]):
            continue
        sid = drive_storage(cfg[k])
        if sid is None or (sid not in shared and storage_route(targetstorage, sid) in targets):
            out.append(k)
    return out


# ---------------------------------------------------------------------------
# what one guest needs
# ---------------------------------------------------------------------------

def plan_drives(rows, storages, only=None):
    """What to do with the drives of one guest, from its /pending rows. Returns
    {'change': [(key, value now, new value, aio before, aio after)], 'waiting': [key whose
    aio change is pending already], 'refused': [(key, why)], 'stores': {key: storage}}.
    Only drives on `storages`, of `only` if given; a drive deleted with the next start is
    none."""
    by = {}
    for r in rows or ():
        if isinstance(r, dict) and isinstance(r.get('key'), str):
            by[r['key']] = r
    out = {'change': [], 'waiting': [], 'refused': [], 'stores': {}}
    for key in sorted(by):
        r = by[key]
        if only is not None and key not in only:
            continue
        cur, pend = r.get('value'), r.get('pending')
        eff = pend if isinstance(pend, str) else cur
        if r.get('delete') or not _is_disk(key, eff):
            continue
        vol, _opts = ocfs2_eval.drive_options(eff)
        storage = vol.split(':', 1)[0] if ':' in vol else None
        if storage not in storages:
            continue
        out['stores'][key] = storage
        try:
            done = with_aio(eff)[0] is None
        except DriveUnreadable as e:
            out['refused'].append((key, str(e)))
            continue
        if done:
            if isinstance(pend, str) and ocfs2_eval.drive_options(cur)[1].get('aio') not in ('native', 'threads'):
                out['waiting'].append(key)
            continue
        if isinstance(pend, str):
            out['refused'].append((key, 'another change of this drive is pending; PegaProx adds none on top '
                                        'of it - stop and start the VM first'))
            continue
        try:
            new, old, after = with_aio(cur)
        except DriveUnreadable as e:
            out['refused'].append((key, str(e)))
            continue
        if new is not None:
            out['change'].append((key, cur, new, old, after))
    return out


def _aio_only(cur, pend):
    """Whether a pending drive differs from the current one in its aio alone."""
    try:
        a = [p for p in drive_parts(cur) if p[0] != 'aio']
        b = [p for p in drive_parts(pend) if p[0] != 'aio']
    except DriveUnreadable:
        return False
    return a[:1] == b[:1] and sorted(a[1:]) == sorted(b[1:])


def other_pending(rows):
    """The keys of /pending rows that carry a change other than an aio of a drive: a config
    write to a stopped VM applies every pending change, not only the one it sends."""
    out = []
    for r in rows or ():
        if not isinstance(r, dict) or not isinstance(r.get('key'), str):
            continue
        cur, pend = r.get('value'), r.get('pending')
        if r.get('delete'):
            out.append(r['key'])
        elif pend is not None and not (isinstance(cur, str) and isinstance(pend, str) and _aio_only(cur, pend)):
            out.append(r['key'])
    return sorted(out)


def same_drive(a, b):
    """Whether two drive strings say the same: the volume first, then the same options in any
    order. Proxmox VE writes the options back in its own order, size last."""
    if a is None or b is None:
        return a is b
    try:
        pa, pb = drive_parts(a), drive_parts(b)
    except DriveUnreadable:
        return a == b
    return pa[:1] == pb[:1] and sorted(pa[1:]) == sorted(pb[1:])


def verify(rows, changes, running):
    """{key: 'applied' | 'pending' | 'unverified'} after the write, from /pending as it reads
    now: applied when the config holds the new value, pending when the new value waits and the
    old one still runs. A running guest's applied change counts as pending: the device that
    runs is the one it was started with."""
    by = {r['key']: r for r in rows or () if isinstance(r, dict) and isinstance(r.get('key'), str)}
    out = {}
    for key, old, new, _a, _b in changes:
        r = by.get(key) or {}
        if same_drive(r.get('value'), old) and same_drive(r.get('pending'), new):
            out[key] = 'pending'
        elif same_drive(r.get('value'), new) and r.get('pending') is None and not r.get('delete'):
            out[key] = 'pending' if running else 'applied'
        else:
            out[key] = 'unverified'
    return out


# ---------------------------------------------------------------------------
# reading and writing one guest
# ---------------------------------------------------------------------------

def _get(mgr, path):
    status, data = ocfs2_health.pve_read(mgr, path, timeout=API_TIMEOUT)
    return data if status == 200 else None


def _guest_lock(cid):
    with _lock:
        return _guest_locks.setdefault(cid, threading.Lock())


def _write(mgr, node, vmid, body, ready=None):
    """The config write of one guest: a step that changes a cluster, so it asks for the lease
    first. `ready()`, asked after that and right before the write, may still hold it back.
    (status code, PVE's message) - 0 when it did not go out, None when `ready` said no."""
    if not ha.confirm_step(f'aio of VM {vmid}'):
        return 0, 'the lease of this instance could not be confirmed'
    if ready is not None and not ready():
        return None, ''
    url = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{quote(node, safe='')}/qemu/{vmid}/config"
    try:
        resp = mgr._api_put(url, data=body, timeout=API_TIMEOUT)
    except Exception as e:
        return 0, f'{type(e).__name__}'
    if resp.status_code == 200:
        return 200, ''
    try:
        said = (resp.json() or {}).get('message') or resp.text
    except Exception:
        said = getattr(resp, 'text', '')
    return resp.status_code, nodejobs.short(said, 200)


def fix_guest(mgr, cid, vmid, node, storages, *, only=None, gate=None):
    """Read one VM and write aio into its drives on `storages` (only those of `only` if
    given). `gate()` is asked right before the write; a False keeps it from going out.
    Returns {'vmid', 'node', 'name', 'running', 'changed': [{'drive', 'old', 'new', 'state'}],
    'waiting': [drive], 'refused': [(drive, why)], 'stores': {drive: storage}, 'error': str
    or None}."""
    out = {'vmid': vmid, 'node': node, 'name': '', 'running': None, 'changed': [], 'waiting': [],
           'refused': [], 'stores': {}, 'error': None}
    base = f"/nodes/{quote(node, safe='')}/qemu/{vmid}"
    st = _get(mgr, f'{base}/status/current')
    if not isinstance(st, dict) or st.get('status') not in ('running', 'stopped'):
        out['error'] = 'its state could not be read'
        return out
    # paused and suspended guests say running too: their device is the one they started with
    out['running'] = st.get('status') == 'running'
    out['name'] = str(st.get('name') or '')[:64]
    if st.get('lock'):
        out['error'] = f"it is locked ({nodejobs.short(st.get('lock'), 20)}); tried again later"
        return out
    cfg = _get(mgr, f'{base}/config')
    rows = ocfs2_health.pve_list(mgr, f'{base}/pending', timeout=API_TIMEOUT)
    if not isinstance(cfg, dict) or rows is None:
        out['error'] = 'its config could not be read'
        return out
    digest = cfg.get('digest')
    if not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{40,64}', digest):
        out['error'] = 'its config came without a digest; PegaProx writes nothing it cannot pin'
        return out
    out['name'] = str(cfg.get('name') or out['name'])[:64]
    plan = plan_drives(rows, storages, only)
    out['waiting'], out['refused'], out['stores'] = plan['waiting'], plan['refused'], plan['stores']
    if not plan['change']:
        return out
    others = other_pending(rows)
    why = (f"other changes of this VM are pending ({', '.join(others[:6])}); a write now would apply "
           f"them too - apply or revert them first")
    if others and not out['running']:
        # PVE applies every pending change of a stopped VM with the write, deletions included
        out['refused'].extend((key, why) for key, _o, _n, _a, _b in plan['change'])
        return out
    if gate is not None and not gate():
        out['error'] = f"not written: {getattr(gate, 'why', '') or 'refused'}"
        return out
    body = {key: new for key, _o, new, _a, _b in plan['change']}
    body['digest'] = digest

    seen = {}

    def still_running():
        # a VM that stopped since it was read would get the other changes applied as well;
        # the digest does not change with the state, so the state is read once more here
        now = _get(mgr, f'{base}/status/current')
        seen['status'] = now.get('status') if isinstance(now, dict) else None
        return seen['status'] == 'running'

    code, said = _write(mgr, node, vmid, body, still_running if others else None)
    if code is None:
        if seen.get('status') != 'stopped':
            # no answer is not a stop: nothing went out, the next try reads the guest again
            out['error'] = 'its state could not be read again right before the write; nothing written'
            return out
        out['refused'].extend((key, f'{why} (it no longer reads as running)')
                              for key, _o, _n, _a, _b in plan['change'])
        return out
    if code != 200:
        out['error'] = f'Proxmox VE did not take the change ({code or "no answer"}{": " + said if said else ""})'
        return out
    after = ocfs2_health.pve_list(mgr, f'{base}/pending', timeout=API_TIMEOUT)
    states = verify(after, plan['change'], out['running'])
    for key, _o, _n, old_aio, new_aio in plan['change']:
        out['changed'].append({'drive': key, 'old': old_aio, 'new': new_aio, 'state': states[key]})
    return out


# ---------------------------------------------------------------------------
# records, audit, notices
# ---------------------------------------------------------------------------

def _channels(cid):
    """The webhook channels of the cluster's enabled ocfs2_health rules: where the alarm of a
    disk on io_uring goes, so does the notice that it was fixed."""
    try:
        from pegaprox.background import alerts as A
        # MK Jan 2027 - of the rules whose author may still set them up (alerts.rules_in_force)
        rules = A.rules_in_force([r for r in A.load_alerts_config().get('alerts') or [] if isinstance(r, dict)])
    except Exception:
        return []
    ids, every = set(), False
    for r in rules:
        if not isinstance(r, dict) or r.get('metric') != 'ocfs2_health' or not r.get('enabled', True) \
                or (r.get('cluster_id') or '') != cid:
            continue
        # MK Jan 2027 - read as the alert loop reads them: every channel only for a rule from
        # before `channels` whose action is 'all', never for the word stored in a list
        for c in A._selected_channels(r):
            if c == A.ALL_WEBHOOKS:
                every = True
            elif isinstance(c, str) and c not in ('email', 'log'):
                ids.add(c)
    if every:
        try:
            from pegaprox.api.helpers import load_server_settings
            ids |= {str(c.get('id')) for c in (load_server_settings() or {}).get('alert_webhooks') or []
                    if isinstance(c, dict) and c.get('id')}
        except Exception:
            pass
    return sorted(ids)


def _cluster_name(cid):
    mgr = cluster_managers.get(cid)
    try:
        return str(mgr.config.name) if mgr is not None else cid
    except Exception:
        return cid


def _note(cid, res, by, ip, storage_domains, why=''):
    """Write down what fix_guest did: records, audit, the lifecycle notice. storage_domains
    {storage: domain} names the domain of each drive in the records."""
    from pegaprox.utils.audit import log_audit
    now = _now()
    vmid, cname = res['vmid'], _cluster_name(cid)
    domains = {d: storage_domains.get(sid) for d, sid in (res.get('stores') or {}).items()}
    with _lock:
        recs = _fixed.setdefault(cid, [])
        blocked = _blocked.setdefault(cid, {})
        for key, text in res['refused']:
            blocked[(vmid, key)] = {'at': now, 'why': text, 'domain': domains.get(key)}
        for c in res['changed']:
            blocked.pop((vmid, c['drive']), None)
            recs.append({'at': now, 'vmid': vmid, 'name': res['name'], 'node': res['node'], 'drive': c['drive'],
                         'old': c['old'], 'new': c['new'], 'state': c['state'], 'by': by,
                         'domain': domains.get(c['drive'])})
        cut = now - FIXED_KEEP
        _fixed[cid] = [r for r in recs if r['at'] >= cut][-FIXED_MAX:]
        held = [c['drive'] for c in res['changed'] if c['state'] == 'pending'] + list(res['waiting'])
        wait = _waiting.setdefault(cid, {})
        if held:
            entry = wait.setdefault(vmid, {'drives': {}})
            entry.update(at=now, node=res['node'], name=res['name'], running=res['running'],
                         domain=next((domains.get(d) for d in held if domains.get(d)), None))
            entry['drives'].update({d: next((c['new'] for c in res['changed'] if c['drive'] == d), 'native')
                                    for d in held})
    for c in res['changed']:
        was = c['old'] or 'not set (io_uring, the Proxmox VE default)'
        when = {'applied': 'applied', 'pending': 'pending until the VM is stopped and started',
                'unverified': 'written, but the config does not read back as written'}[c['state']]
        log_audit(by, 'ocfs2.aio.fix', f"VM {vmid} {c['drive']}: aio {was} -> {c['new']}, {when}"
                                       f"{' (' + why + ')' if why else ''}",
                  ip_address=ip, cluster=cname, cluster_id=cid)
    if not res['changed']:
        return
    states = {c['state'] for c in res['changed']}
    drives = ', '.join(f"{c['drive']} {c['old'] or 'io_uring'} -> {c['new']}" for c in res['changed'])
    label = f"VM {vmid}{' (' + res['name'] + ')' if res['name'] else ''}"
    if 'unverified' in states:
        title, sev = f"OCFS2: aio of {label} not confirmed", 'warning'
        text = (f"aio written on {drives} on {cname}, but the config does not read back as written; check the "
                f"VM's hardware before its next start.")
    elif 'pending' in states:
        title, sev = f"OCFS2: {label} needs a stop and start", 'critical'
        text = (f"aio set on {drives} on {cname}. The VM keeps running with io_uring until it is stopped "
                f"and started; a reboot inside it or a live migration does not apply it.")
    else:
        title, sev = f"OCFS2: aio of {label} set", 'info'
        text = f"aio set on {drives} on {cname}, before the VM's next start."
    from pegaprox.utils.webhooks import notify_lifecycle
    notify_lifecycle('ocfs2.aio.fix', title, text, cluster_id=cid, severity=sev, channel_ids=_channels(cid))


# ---------------------------------------------------------------------------
# the guests to look at
# ---------------------------------------------------------------------------

def touch(cluster_id, vmid, why='config'):
    """A guest PegaProx changed: the auto-fix reads it with its next run. Memory only."""
    try:
        vmid = int(vmid)
    except (TypeError, ValueError):
        return
    if not 1 <= vmid <= 999999999:
        return
    with _lock:
        d = _dirty.setdefault(cluster_id, {})
        if vmid in d or len(d) < DIRTY_MAX:
            d.setdefault(vmid, why)


_UPID_NODE = re.compile(r'UPID:([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?):')


def follow(cluster_id, upid, vmid, drives=None, why='copy'):
    """After a Proxmox VE task of PegaProx's that copies drives of a VM onto a storage (a
    clone, a moved disk): once it ended well, its drives on an OCFS2 datastore get aio.
    `drives` the keys it copied, None for every drive. False when it is not taken."""
    m = _UPID_NODE.match(upid) if isinstance(upid, str) and len(upid) <= 400 else None
    try:
        vmid = int(vmid)
    except (TypeError, ValueError):
        return False
    if m is None or not 1 <= vmid <= 999999999:
        return False
    only = None if drives is None else sorted({d for d in drives if isinstance(d, str) and ocfs2_eval.DISK_KEY.match(d)})
    with _lock:
        if len(_follow) >= FOLLOW_MAX:
            gone = _follow.pop(0)
            log.warning(f"[OCFS2] too many copies to follow, VM {gone['vmid']} of {gone['cid']} is left to "
                        f"the auto-fix and the status")
        _follow.append({'cid': cluster_id, 'upid': upid, 'node': m.group(1), 'vmid': vmid, 'drives': only,
                        'at': _now(), 'why': why})
    # MK Dec 2026 - and the hookscript of the VM start guard, where the copy left the VM on a datastore
    try:
        from pegaprox.core import ocfs2_vmguard
        ocfs2_vmguard.guard_after(cluster_id, upid, vmid, why)
    except Exception as e:
        log.warning(f"[OCFS2] VM start guard of VM {vmid} after the {why} not followed: {e}")
    return True


def _note_tasks(cid, mgr):
    """The guests behind the tasks of TASK_TYPES that ended since the last run, from the task
    list the live view keeps (a short cache, so no extra read most of the time)."""
    try:
        tasks = mgr.get_tasks(limit=TASKS_LISTED)
    except Exception:
        return
    if not isinstance(tasks, list):
        return
    now = _now()
    with _lock:
        seen = _tasks_seen.setdefault(cid, {})
        for t in tasks:
            if not isinstance(t, dict) or t.get('type') not in TASK_TYPES:
                continue
            upid, vid = str(t.get('upid') or ''), str(t.get('id') or '')
            if not upid or upid in seen or not t.get('endtime') or not vid.isdigit():
                continue
            seen[upid] = now
            status = str(t.get('status') or '')
            if status == 'OK' or status.upper().startswith('WARNINGS'):
                d = _dirty.setdefault(cid, {})
                if len(d) < DIRTY_MAX:
                    d.setdefault(int(vid), t['type'])
        for u in [u for u, at in seen.items() if now - at > 3600]:
            seen.pop(u, None)


def _domain_storages(cid, domains):
    """({storage: domain} of `domains`, the storages to fix): each datastore's own storage
    and what the last look found on its mount."""
    names = {d['name'] for d in domains}
    out = {s['storeid']: d['name'] for d in domains for s in d['datastores']}
    for name in sorted(names):
        for sid in (ocfs2_health.cached(cid, name) or {}).get('storages_on') or {}:
            out.setdefault(sid, name)
    return out


def _listed(cid, domains):
    """{vmid: {'drives': {drive: storage}, 'domain', 'node', 'checked_at'}} of what the status
    loop listed with io_uring in `domains` and no fix pending yet."""
    out = {}
    for d in domains:
        e = ocfs2_health.cached(cid, d['name']) or {}
        for it in e.get('items') or ():
            if it.get('code') != 'disk_io_uring' or it.get('pending_fix') or type(it.get('vmid')) is not int:
                continue
            g = out.setdefault(it['vmid'], {'drives': {}, 'domain': d['name'], 'node': it.get('node'),
                                            'checked_at': e.get('checked_at') or 0})
            g['drives'][it.get('disk')] = it.get('storage')
    return out


def _places(resources):
    """{vmid: (node, type) or None} of a guest list, the first row of each VM id counting;
    None where its node is no name PegaProx takes."""
    out = {}
    for r in resources or ():
        try:
            vmid = int(r.get('vmid'))
        except (TypeError, ValueError):
            continue
        if vmid in out:
            continue
        node = r.get('node')
        out[vmid] = (node, r.get('type')) if isinstance(node, str) and ocfs2_state.NODE_RE.fullmatch(node) else None
    return out


def _where(resources, vmid):
    return _places(resources).get(vmid)


def _usable(mgr):
    return mgr is not None and getattr(mgr, 'cluster_type', 'proxmox') == 'proxmox' and getattr(mgr, 'is_connected', False)


def _hold(job_id, holder):
    """Push out the lease of a fix job; False when its row is no longer running under this
    holder (marked interrupted, taken over) or the database cannot say."""
    try:
        return bool(ocfs2_state.renew_lease(job_id, holder, FIX_LEASE))
    except Exception as e:
        log.warning(f"[OCFS2] lease of aio fix {job_id} not renewed: {e}")
        return False


class _Gate:
    """Asked right before each write of the auto-fix and of a job: the switch and the role
    as they are then, and for a job (job_id, holder) that its row still holds the claim."""

    def __init__(self, switch=True, job=None):
        self.switch, self.job, self.why = switch, job, ''

    def __call__(self):
        if not ha.is_active():
            self.why = 'this instance is no longer the active one'
            return False
        if self.switch and not ocfs2_state.datastores_enabled():
            self.why = 'OCFS2 datastores were switched off'
            return False
        if self.job is not None and not _hold(*self.job):
            self.why = LEASE_LOST
            return False
        return True


# ---------------------------------------------------------------------------
# one run of the loop
# ---------------------------------------------------------------------------

def _run_follow_ups(budget, until=None):
    with _lock:
        todo = list(_follow)
    now = _now()
    asked = 0
    for f in todo:
        if budget[0] <= 0 or asked >= FOLLOW_PER_RUN or (until is not None and _mono() > until):
            break
        if f.get('retry_at', 0) > now:
            continue
        done = now - f['at'] > FOLLOW_KEEP
        mgr = cluster_managers.get(f['cid'])
        if not done and _usable(mgr) and not _board.holder(('aio', f['cid'])):
            asked += 1
            if not f.get('ended'):
                try:
                    st = mgr.get_task_status(f['node'], f['upid'])
                except Exception:
                    st = None
                if isinstance(st, dict) and st.get('status') == 'stopped':
                    exit_status = str(st.get('exitstatus') or '')
                    f['ended'] = exit_status == 'OK' or exit_status.startswith('WARNINGS')
                    done = not f['ended']
            if f.get('ended'):
                budget[0] -= 1
                done = _follow_up(mgr, f)
                if not done:
                    # a read that failed, a lock, a write PVE did not take: the copy stays queued
                    f['tries'] = f.get('tries', 0) + 1
                    f['retry_at'] = now + FOLLOW_RETRY * 2 ** (f['tries'] - 1)
                    if f['tries'] >= FOLLOW_TRIES:
                        done = True
                        log.warning(f"[OCFS2] aio of VM {f['vmid']} after the {f['why']} on {f['cid']} given up "
                                    f"after {f['tries']} tries; the status lists its drives")
        with _lock:
            for i, x in enumerate(_follow):
                if x is f:
                    del _follow[i]
                    if not done:
                        # behind the others: the next run asks the ones it did not reach first
                        _follow.append(f)
                    break


def _follow_up(mgr, f):
    """aio for the drives a copy that ended well left on OCFS2. True when that is settled
    (written, nothing to write, or refused for a reason the status shows), False when it is
    worth another try."""
    cid, vmid = f['cid'], f['vmid']
    try:
        storages, whole = _storages_known(cid)
        if not whole:
            log.warning(f"[OCFS2] aio of VM {vmid} after the {f['why']} on {cid}: the OCFS2 datastores could "
                        f"not be read, tried again")
        if not storages:
            # no storage on OCFS2 settles the copy only when the database said so
            return whole
        resources = ocfs2_health.pve_list(mgr, '/cluster/resources?type=vm', timeout=API_TIMEOUT)
        if resources is None:
            log.warning(f"[OCFS2] aio of VM {vmid} after the {f['why']} on {cid}: the guest list could not be read")
            return False
        where = _where(resources, vmid)
        if where is None or where[1] != 'qemu':
            return True
        with _guest_lock(cid):
            # no switch here: the disk was made by PegaProx either way
            res = fix_guest(mgr, cid, vmid, where[0], storages, only=f['drives'], gate=_Gate(switch=False))
        _note(cid, res, 'system', None, _storage_domains(cid), why=f"after the {f['why']} by PegaProx")
        if res['error']:
            log.warning(f"[OCFS2] aio of VM {vmid} after the {f['why']} on {cid}: {res['error']}")
            return False
        # a drive on a datastore that could not be read is not settled yet
        return whole and not any(c['state'] == 'unverified' for c in res['changed'])
    except Exception as e:
        log.warning(f"[OCFS2] aio of VM {vmid} after the {f['why']} on {cid} failed: {e}")
        return False


def _storage_domains(cid):
    """{storage: domain} of every OCFS2 storage the database and the cache know of a cluster."""
    out = {}
    try:
        out.update(_managed_storeids(cid))
    except Exception:
        pass
    try:
        for sid, seen in ocfs2_health.storages_seen(cid).items():
            out.setdefault(sid, seen.get('domain'))
    except Exception:
        pass
    return out


def _run_autofix(budget, until=None):
    try:
        domains = [d for d in ocfs2_state.list_domains() if d['aio_autofix'] and d['datastores']]
    except Exception as e:
        log.warning(f"[OCFS2] domains unreadable, no aio run: {e}")
        return
    by = {}
    for d in domains:
        by.setdefault(d['cluster_id'], []).append(d)
    gate = _Gate()
    for cid in sorted(by):
        mgr = cluster_managers.get(cid)
        if not _usable(mgr) or _board.holder(('aio', cid)):
            continue
        # MK Dec 2026 - past the time of the pass no cluster's task list is read any more: that
        # read may go out to Proxmox VE. What is left waits for the next pass
        if until is not None and _mono() > until:
            break
        _note_tasks(cid, mgr)
        if budget[0] <= 0:
            continue
        sd = _domain_storages(cid, by[cid])
        listed = _listed(cid, by[cid])
        with _lock:
            dirty = sorted((_dirty.get(cid) or {}).items())
        dirty_ids = {v for v, _why in dirty}
        # the guests a task touched first: they may not have started yet
        order = [(v, why) for v, why in dirty]
        order += [(v, 'listed') for v in sorted(listed)
                  if v not in dirty_ids and _looked.get((cid, v), 0) < listed[v]['checked_at']]
        if not order:
            continue
        resources = ocfs2_health.pve_list(mgr, '/cluster/resources?type=vm', timeout=API_TIMEOUT)
        if resources is None:
            continue
        places = _places(resources)
        for vmid, why in order:
            if budget[0] <= 0 or (until is not None and _mono() > until):
                # what is left stays dirty or listed for the next run
                break
            budget[0] -= 1
            with _lock:
                (_dirty.get(cid) or {}).pop(vmid, None)
                _looked[(cid, vmid)] = _now()
            where = places.get(vmid)
            if where is None or where[1] != 'qemu':
                continue
            try:
                with _guest_lock(cid):
                    res = fix_guest(mgr, cid, vmid, where[0], set(sd), gate=gate)
            except Exception as e:
                log.warning(f"[OCFS2] aio of VM {vmid} on {cid} failed: {e}")
                continue
            if res['error'] and vmid in listed:
                # what kept a listed guest unfixed shows next to it until the next try
                for d, sid in sorted(listed[vmid]['drives'].items()):
                    if d not in dict(res['refused']):
                        res['refused'].append((d, res['error']))
                        res['stores'].setdefault(d, sid)
            _note(cid, res, 'system', None, sd, why=f'automatic, {why}')
            if gate.why:
                # switched off or no longer active: no further write in this run
                return


def run_once():
    """One run on the active: the copies PegaProx follows, then, with the switch on, the
    auto-fix. False when the last run still goes on."""
    if not _run_lock.acquire(blocking=False):
        return False
    try:
        budget, until = [GUESTS_PER_RUN], _mono() + RUN_SECONDS
        _forget_old()
        _prune_waiting()
        _run_follow_ups(budget, until)
        if ocfs2_state.datastores_enabled():
            _run_autofix(budget, until)
        else:
            with _lock:
                _dirty.clear()
        return True
    finally:
        _run_lock.release()


def _forget_old():
    cut = _now() - FIXED_KEEP
    with _lock:
        for k in [k for k, at in _looked.items() if at < cut]:
            _looked.pop(k, None)
        for b in _blocked.values():
            for k in [k for k, v in b.items() if v['at'] < cut]:
                b.pop(k, None)


def _look_began(e):
    """When a cached look began: it read the guests somewhere between that and checked_at."""
    try:
        took = max(0.0, float(e.get('duration_s') or 0))
    except (TypeError, ValueError):
        took = 0.0
    return (e.get('checked_at') or 0) - took


def _missed_by(e):
    """missed(vmid) for a cached look: True when the look says nothing of that guest's
    drives. A look speaks for a guest whose config it read, and for one with no volume on
    the datastores when it listed every storage there (its disks went elsewhere, or it is
    gone)."""
    if e.get('guests_whole'):
        return lambda vmid: False
    unread = e.get('guests_unread')
    if unread is None:
        read = set(e.get('guests_read') or ())
        return lambda vmid: vmid not in read
    unread = set(unread)
    return lambda vmid: vmid in unread


def _prune_waiting():
    """A drive waiting for its guest's stop and start leaves the list once a look that began
    after the change no longer finds its aio change pending: the guest was stopped and
    started, the disk went elsewhere, or the change was reverted (then the drive is listed
    as to fix again). A look that began before the change may have read the guest before it
    and settles nothing, nor does one that did not read the guest and cannot tell that it has
    no volume on the datastores. The guest leaves with its last drive."""
    with _lock:
        todo = [(cid, vmid, w.get('domain'), w['at']) for cid, ws in _waiting.items() for vmid, w in ws.items()]
    looks = {}
    for cid, vmid, domain, at in todo:
        if not domain:
            continue
        if (cid, domain) not in looks:
            # one copy of a domain's look for all its waiting guests
            e = ocfs2_health.cached(cid, domain)
            held = {}
            for it in (e or {}).get('items') or ():
                if it.get('code') == 'disk_io_uring' and it.get('pending_fix'):
                    held.setdefault(it.get('vmid'), set()).add(it.get('disk'))
            looks[(cid, domain)] = None if not e else (_look_began(e), held, _missed_by(e))
        look = looks[(cid, domain)]
        if look is None or look[0] <= at:
            continue
        _began, pend, missed = look
        if missed(vmid):
            continue
        keep = pend.get(vmid) or set()
        with _lock:
            cur = (_waiting.get(cid) or {}).get(vmid)
            # a change written since the copy above is newer than the look: it stays
            if cur is not None and cur['at'] == at:
                cur['drives'] = {d: m for d, m in cur['drives'].items() if d in keep}
                if not cur['drives']:
                    _waiting[cid].pop(vmid, None)


# ---------------------------------------------------------------------------
# the one-click fix
# ---------------------------------------------------------------------------

def _holder():
    return f"{(socket.gethostname() or 'pegaprox')[:40]}:{os.getpid()}"


def _parse_guests(guests):
    """{vmid: set of drives, empty for all listed ones} from the route's list."""
    if guests is None:
        return {}
    if not isinstance(guests, list) or len(guests) > FIX_MAX:
        raise FixRefused(f'guests is a list of at most {FIX_MAX} VMs')
    out = {}
    for g in guests:
        if not isinstance(g, dict) or not set(g) <= {'vmid', 'drives'}:
            raise FixRefused('a guest is {"vmid": number, "drives": [drive, ...]}')
        vmid, drives = g.get('vmid'), g.get('drives', [])
        if type(vmid) is not int or not 1 <= vmid <= 999999999:
            raise FixRefused('vmid is a whole number from 1 to 999999999')
        if vmid in out:
            raise FixRefused(f'VM {vmid} is listed twice')
        if not isinstance(drives, list) or len(drives) > 32 or \
                not all(isinstance(d, str) and ocfs2_eval.DISK_KEY.match(d) for d in drives):
            raise FixRefused(f'the drives of VM {vmid} are a list of disk keys such as scsi0')
        out[vmid] = set(drives)
    return out


def fixable(cluster_id):
    """{vmid: set of drives} the status lists without aio for the domains PegaProx manages in
    a cluster: what the one-click fix may change."""
    out = {}
    for d in ocfs2_state.list_domains(cluster_id):
        if not d['datastores']:
            continue
        for g in status(cluster_id, d['name'])['pending']:
            if g['drives']:
                out.setdefault(g['vmid'], set()).update(g['drives'])
    return out


def start_fix(cluster_id, guests=None, user='', ip=None, vet=None):
    """Start the one-click fix: aio on the guests and drives `guests` names
    ([{'vmid': int, 'drives': [str]}], no drives for all listed ones of that VM), or on all
    the status lists for the domains PegaProx manages in the cluster when it is empty or None
    (FIX_MAX VMs at a time, the rest stays listed). The same rules as the auto-fix, with the
    domain option on or off. Returns the job as ocfs2_state.get_job has it; GET .../jobs/<id>
    follows it. Raises FixRefused: 400 bad input, 403 code 'switched_off', 404 nothing
    managed here, 409 nothing to fix or a fix already running, 503 a standby or a cluster
    that is not connected. vet(vmids): the caller's check of the VMs the fix would change,
    those it picked from the status too; its text refuses with 403."""
    want = _parse_guests(guests)
    if not ocfs2_state.datastores_enabled():
        raise FixRefused(SWITCHED_OFF, 403, 'switched_off')
    if not ha.is_active():
        raise FixRefused(STANDBY, 503)
    if not _usable(cluster_managers.get(cluster_id)):
        raise FixRefused('The cluster is not connected', 503)
    if not any(d['datastores'] for d in ocfs2_state.list_domains(cluster_id)):
        raise FixRefused('PegaProx manages no OCFS2 datastore in this cluster', 404)
    listed, left = fixable(cluster_id), 0
    if want:
        targets = {}
        for vmid, drives in sorted(want.items()):
            have = listed.get(vmid)
            if not have:
                raise FixRefused(f'VM {vmid} is not listed with a drive on io_uring on an OCFS2 datastore '
                                 f'PegaProx manages')
            odd = sorted(drives - have)
            if odd:
                raise FixRefused(f"VM {vmid}: {', '.join(odd)} is not listed with io_uring on an OCFS2 "
                                 f"datastore PegaProx manages")
            targets[vmid] = drives or have
    else:
        keep = sorted(listed)[:FIX_MAX]
        targets, left = {v: listed[v] for v in keep}, max(0, len(listed) - FIX_MAX)
    if not targets:
        raise FixRefused('No VM is listed with a drive on io_uring', 409)
    why = vet(sorted(targets)) if vet is not None else None
    if why:
        raise FixRefused(why, 403)
    job = nodejobs.Job(_board, 'aio-fix', user, ip)
    try:
        _board.register(job, [('aio', cluster_id)], lambda *_c: 'A fix of the aio settings runs in this cluster already')
    except nodejobs.Busy as e:
        raise FixRefused(str(e), 409)
    holder = _holder()
    try:
        # a fix whose lease ran out (a restart, a failover) holds no claim any more
        ocfs2_jobs.sweep()
        job_id = ocfs2_state.start_job(cluster_id, 'aio-fix', f'aio:{cluster_id}', holder, FIX_LEASE,
                                       started_by=user or '')
    except ocfs2_state.ClaimHeld as e:
        _board.release(job)
        raise FixRefused(f'A fix of the aio settings runs in this cluster already (job {e.job_id})', 409)
    except ocfs2_state.Ocfs2StateError as e:
        _board.release(job)
        raise FixRefused(str(e), 400)
    except Exception:
        _board.release(job)
        raise
    try:
        _board.launch(job, _run_fix, cluster_id, job_id, targets, user or 'system', ip, left, holder)
    except Exception:
        ocfs2_state.finish_job(job_id, 'failed', 'The job could not be started')
        raise FixRefused('The job could not be started', 503)
    return ocfs2_state.get_job(job_id)


def _guest_line(res):
    parts = [f"{c['drive']} {c['old'] or 'io_uring'} -> {c['new']} "
             f"({'needs a stop and start' if c['state'] == 'pending' else c['state']})" for c in res['changed']]
    parts += [f'{d} waits for a stop and start' for d in res['waiting']]
    parts += [f'{d}: {why}' for d, why in res['refused']]
    if res['error']:
        parts.append(res['error'])
    return '; '.join(parts) or 'nothing to change'


def _run_fix(job, cid, job_id, targets, user, ip, left=0, holder=None):
    ended = ('failed', 'The job was cut off')

    def step(name, state, message=''):
        ocfs2_state.log_job_step(job_id, name, state, message)
        job.log(cid, name, state, message)

    try:
        end = _mono() + FIX_DEADLINE
        step('plan', 'ok', f'{len(targets)} VM(s)' + (f'; {left} more stay listed, run the fix again for them'
                                                    if left else ''))
        mgr = cluster_managers.get(cid)
        domains = [d for d in ocfs2_state.list_domains(cid) if d['datastores']]
        resources = ocfs2_health.pve_list(mgr, '/cluster/resources?type=vm', timeout=API_TIMEOUT) \
            if _usable(mgr) else None
        if resources is None:
            ended = ('failed', 'The guest list of the cluster could not be read')
            return
        sd = _domain_storages(cid, domains)
        places = _places(resources)
        lease = (job_id, holder) if holder else None
        gate, good, bad = _Gate(job=lease), 0, 0
        for vmid, drives in sorted(targets.items()):
            if _mono() > end:
                step('deadline', 'failed', f'{len(targets) - good - bad} VM(s) left for another run')
                break
            if lease is not None and not _hold(*lease):
                step('stop', 'failed', LEASE_LOST)
                break
            where = places.get(vmid)
            if where is None or where[1] != 'qemu':
                step(f'VM {vmid}', 'failed', 'not in the guest list of the cluster as a VM')
                bad += 1
                continue
            with _guest_lock(cid):
                res = fix_guest(mgr, cid, vmid, where[0], set(sd), only=drives, gate=gate)
            with _lock:
                _looked[(cid, vmid)] = _now()
            _note(cid, res, user, ip, sd, why='one-click fix')
            failed = bool(res['error'] or res['refused'] or any(c['state'] == 'unverified' for c in res['changed']))
            step(f'VM {vmid}', 'failed' if failed else 'ok', _guest_line(res))
            bad, good = bad + failed, good + (not failed)
            if gate.why:
                step('stop', 'failed', gate.why)
                break
        # what a deadline or a stop left out counts as not fixed too
        bad = len(targets) - good
        if bad:
            ended = ('partial' if good else 'failed', f'{bad} VM(s) not fixed, see the steps')
        else:
            ended = ('done', '')
    except Exception as e:
        log.error(f"[OCFS2] aio fix {job_id} broke off: {type(e).__name__}: {e}", exc_info=True)
        ended = ('failed', 'The job broke off - see the PegaProx log')
    finally:
        ocfs2_state.finish_job(job_id, ended[0], ended[1])
        with _board.lock:
            job.state, job.error = ended[0], ended[1]


# ---------------------------------------------------------------------------
# what the status shows
# ---------------------------------------------------------------------------

def _live_guests(cid, now):
    """{vmid: row} of the guest list the live view keeps, when it is fresh; {} otherwise."""
    mgr = cluster_managers.get(cid)
    cached = getattr(mgr, '_vm_resources_cache', None) if mgr is not None else None
    if not (isinstance(cached, tuple) and len(cached) == 2 and isinstance(cached[1], list)):
        return {}
    try:
        if now - float(cached[0]) > RESOURCES_FRESH:
            return {}
    except (TypeError, ValueError):
        return {}
    out = {}
    for r in cached[1]:
        try:
            out[int(r.get('vmid'))] = r
        except (TypeError, ValueError, AttributeError):
            continue
    return out


def status(cluster_id, domain, now=None, vmid_ok=None):
    """What the status of one domain shows of aio, from the status cache, the guest list the
    live view keeps and what this process changed; never a read of the cluster:

      {'autofix': the domain option (None for a domain PegaProx does not manage),
       'pending': [{'vmid', 'name', 'node', 'running' (None: not known),
                    'drives': [drive still on io_uring], 'waiting': [drive set, waiting for
                    a stop and start], 'needs_restart', 'blocked': [{'drive', 'why'}]}],
       'fixed_recently': [{'at', 'vmid', 'name', 'node', 'drive', 'old', 'new',
                           'state' ('applied' | 'pending' | 'unverified'), 'by'}]}

    newest first. `vmid_ok(vmid)` leaves out the guests a caller may not see."""
    now = _now() if now is None else now
    try:
        row = ocfs2_state.get_domain(domain, cluster_id)
    except Exception:
        row = None
    e = ocfs2_health.cached(cluster_id, domain) or {}
    checked = e.get('checked_at') or 0
    missed = _missed_by(e)
    guests = {}

    def guest(vmid, node=None):
        return guests.setdefault(vmid, {'vmid': vmid, 'name': '', 'node': node, 'running': None, 'drives': [],
                                        'waiting': [], 'needs_restart': False, 'blocked': []})

    for it in e.get('items') or ():
        if it.get('code') == 'disk_io_uring' and type(it.get('vmid')) is int:
            g = guest(it['vmid'], it.get('node'))
            (g['waiting'] if it.get('pending_fix') else g['drives']).append(it.get('disk'))
    with _lock:
        recs = [dict(r) for r in _fixed.get(cluster_id) or () if now - r['at'] <= FIXED_KEEP and r['domain'] == domain]
        waits = {v: dict(w, drives=dict(w['drives'])) for v, w in (_waiting.get(cluster_id) or {}).items()
                 if w.get('domain') == domain}
        blocked = {k: dict(b) for k, b in (_blocked.get(cluster_id) or {}).items() if b.get('domain') == domain}
    # what was changed after the look
    for r in recs:
        g = guests.get(r['vmid'])
        # an unverified write stays listed, and the one-click fix may try it again
        if r['at'] >= checked and g is not None and r['drive'] in g['drives'] and r['state'] != 'unverified':
            g['drives'].remove(r['drive'])
            if r['state'] == 'pending':
                g['waiting'].append(r['drive'])
    for vmid, w in waits.items():
        # a look that neither read the guest nor found it without a volume there says nothing
        # of its wait
        if w['at'] >= checked or vmid in guests or missed(vmid):
            g = guest(vmid, w.get('node'))
            g['name'] = g['name'] or w.get('name') or ''
            # what the write saw, until the live view says otherwise
            g['running'] = w.get('running')
            for d in sorted(w['drives']):
                if d in g['drives']:
                    g['drives'].remove(d)
                if d not in g['waiting']:
                    g['waiting'].append(d)
    for (vmid, d), b in sorted(blocked.items()):
        g = guests.get(vmid)
        if g is not None and d in g['drives']:
            g['blocked'].append({'drive': d, 'why': b['why']})
    live = _live_guests(cluster_id, now)
    pending = []
    for vmid in sorted(guests):
        g = guests[vmid]
        if not (g['drives'] or g['waiting']) or (vmid_ok is not None and not vmid_ok(vmid)):
            continue
        r = live.get(vmid)
        if r is not None:
            g['name'] = str(r.get('name') or g['name'])[:64]
            g['node'] = r.get('node') or g['node']
            g['running'] = r.get('status') == 'running' if r.get('status') in ('running', 'stopped') else None
        g['drives'], g['waiting'] = sorted(set(g['drives'])), sorted(set(g['waiting']))
        g['needs_restart'] = bool(g['waiting'])
        pending.append(g)
    fixed = [{k: r[k] for k in ('at', 'vmid', 'name', 'node', 'drive', 'old', 'new', 'state', 'by')}
             for r in reversed(recs) if vmid_ok is None or vmid_ok(r['vmid'])][:SHOWN_MAX]
    return {'autofix': None if row is None else bool(row['aio_autofix']), 'pending': pending,
            'fixed_recently': fixed}


def _loop():
    while not _stop.is_set():
        began = _mono()
        try:
            # the active's alone: a standby changes no guest
            if ha.is_active():
                run_once()
        except Exception as e:
            log.error(f"[OCFS2] aio run failed: {e}")
        _stop.wait(max(0.5, TICK - (_mono() - began)))


def start_ocfs2_aio_thread():
    global _thread
    if _thread is None or not _thread.is_alive():
        _stop.clear()
        _thread = threading.Thread(target=_loop, daemon=True, name='ocfs2-aio')
        _thread.start()
        logging.info("OCFS2 aio thread started")


def stop_ocfs2_aio_thread():
    _stop.set()
