# -*- coding: utf-8 -*-
"""How full an OCFS2 datastore is, counting what its nodes hold back, and the lock that keeps
PegaProx from putting more on it - MK Dec 2026

The figure (fill_state) is df's used space plus the local alloc windows the nodes may still
claim, over df's size. A node takes a window of localalloc_mb from the global bitmap on its
first allocation and df counts it as used from then on, so only the nodes that hold none yet
are added. At the datastore's fill limit (80-95 %, 95 for a domain PegaProx does not manage)
the datastore is locked: PegaProx puts no new disk, clone, copy, move, restore, import or
snapshot on it. Deletes, rollbacks, resizes, moves away and starts stay possible - those are
the ways out. A copy is held to the level it would leave behind; a new disk counts its size
only where the datastore preallocates (falloc, full).

df holds only what is left of a claimed window, and a node that used its window up takes a
whole new one at once: df jumps by a window per node, back and forth under creates and
deletes (4 GiB per node measured, 12 points on 100 GiB with three nodes). So a managed
datastore that locked stays locked until df plus the whole window of every node is below the
limit; window moves alone never open it again. Kept in memory: after a restart the lock
comes at the limit again.

levels() reads one /cluster/resources?type=storage per cluster every CACHE_S seconds; the
status cache stands in while it is younger than ocfs2_health.STALE_AFTER. When neither can be
read the datastore counts as unknown, and unknown refuses like locked: nothing goes onto a
datastore blind. A cluster without OCFS2 reads nothing at all here.

The lock only holds PegaProx's own calls. The Proxmox VE GUI and CLI do not know it, which
the texts say; the status item fill_locked covers the rest.
"""

import logging
import math
import re
import threading
import time
from urllib.parse import quote

log = logging.getLogger(__name__)

MIB = 1024 ** 2
GIB = 1024 ** 3
CACHE_S = 15
# a window a node claimed is used space in df already (measured with 4 GiB windows), so only
# the nodes without one are held back for
WINDOWS_IN_DF = True
LOCK_CODE = 'OCFS2_FILL_LOCKED'
WARN_PCT = 80
HARD_PCT = 95
NEAR_POINTS = 5
LIMIT_DEFAULT = 90
# where a new disk takes its whole size at once
PREALLOC_COUNTS = ('falloc', 'full')
LA_KERNEL_DEFAULT_MB = 256
API_TIMEOUT = 15
# what keeps a datastore from taking disks the balancer or an evacuation would send
BLOCKING = frozenset(('datastore_read_only', 'datastore_hanging', 'datastore_not_mounted', 'datastore_offline',
                      'fsck_running', 'fsck_errors_left', 'recovery_running', 'datastore_wrong_device'))
DOMAIN_BLOCKING = frozenset(('heartbeat_region_failed', 'heartbeat_quorum_lost', 'domain_change_pending'))
_DISK_KEY = re.compile(r'^(ide|sata|scsi|virtio)[0-9]{1,2}\Z|^(efidisk0|tpmstate0)\Z|^(rootfs|mp[0-9]{1,3})\Z')
_ALLOCATE = re.compile(r'^([A-Za-z][A-Za-z0-9_.-]*):([0-9]+(?:\.[0-9]+)?)\Z')
_SIZE = re.compile(r'(?:^|,)size=([0-9]+(?:\.[0-9]+)?)([KMGT]?)(?:,|$)')
_UNITS = {'': 1, 'K': 1024, 'M': MIB, 'G': GIB, 'T': 1024 ** 4}

_lock = threading.Lock()
_rows = {}                         # cluster id -> (when, rows of /cluster/resources?type=storage or None)
_levels = {}                       # cluster id -> (the _rows entry they came from, levels, datastores, managed)
_held = {}                         # (cluster id, storeid) -> (limit, volume) of a datastore its last figure locked


def _mono():
    # at each call: the hooks import this module lazily, maybe while a stand-in clock is in place
    return time.monotonic()


# ---------------------------------------------------------------------------
# the figure
# ---------------------------------------------------------------------------

def _floor1(pct):
    return math.floor(pct * 10) / 10


def fill_state(size_bytes, used_bytes, localalloc_mb, nodes, claimed=(), fill_limit=LIMIT_DEFAULT, adds=0,
               was_locked=False):
    """{'size', 'used', 'reserve', 'swing', 'effective_pct', 'projected_pct', 'limit',
    'locked', 'held', 'release_pct', 'would_lock'} of one datastore, None when size or used is
    no figure. reserve: the windows the nodes in `nodes` may still claim (all of them when
    WINDOWS_IN_DF is off, else those not in `claimed`); swing: the windows the others hold,
    which is how far window moves alone can move df; adds: bytes a copy would put there.

    It locks at the limit. was_locked: the last figure of this datastore locked it; it then
    stays locked (held) until the figure plus the swing is below the limit, i.e. below
    release_pct. The percentages are floored to a tenth for the eye; locked and would_lock
    compare the exact figure."""
    if type(size_bytes) is not int or size_bytes <= 0 or type(used_bytes) is not int or used_bytes < 0:
        return None
    nodes = sorted(set(nodes or ()))
    held = [n for n in nodes if n not in set(claimed or ())] if WINDOWS_IN_DF else nodes
    la = localalloc_mb if type(localalloc_mb) is int and localalloc_mb > 0 else 0
    reserve = la * MIB * len(held)
    swing = la * MIB * len(nodes) - reserve
    adds = adds if type(adds) is int and adds > 0 else 0
    limit = fill_limit if type(fill_limit) is int and 1 <= fill_limit <= 100 else LIMIT_DEFAULT
    eff = 100.0 * (used_bytes + reserve) / size_bytes
    proj = 100.0 * (used_bytes + reserve + adds) / size_bytes
    locked = eff >= limit or (was_locked is True and eff + 100.0 * swing / size_bytes >= limit)
    return {'size': size_bytes, 'used': used_bytes, 'reserve': reserve, 'swing': swing, 'effective_pct': _floor1(eff),
            'projected_pct': _floor1(proj), 'limit': limit, 'locked': locked, 'held': locked and eff < limit,
            'release_pct': _floor1(limit - 100.0 * swing / size_bytes), 'would_lock': proj >= limit}


def _volume(uuid):
    return str(uuid or '').replace('-', '').upper()


def was_locked(cluster_id, storeid, limit, uuid):
    """Whether the last figure of the datastore locked it, with this limit and on this volume:
    another limit or a new filesystem under the same id start over."""
    if not cluster_id or not storeid:
        return False
    with _lock:
        return _held.get((cluster_id, storeid)) == (limit, _volume(uuid))


def note(cluster_id, storeid, limit, uuid, state):
    """Keep whether `state` locks the datastore, for its next figure. Nothing without a
    cluster id or a state: a level that cannot be read changes nothing here."""
    if not cluster_id or not storeid or not state:
        return
    with _lock:
        if state['locked']:
            _held[(cluster_id, storeid)] = (limit, _volume(uuid))
        else:
            _held.pop((cluster_id, storeid), None)


def forget():
    with _lock:
        _held.clear()


def severity(state):
    """(code, severity) of the status item a fill_state calls for, or None."""
    if not state:
        return None
    if state['locked']:
        return 'fill_locked', 'critical'
    pct = state['effective_pct']
    if pct >= HARD_PCT:
        return 'fill_level', 'critical'
    if pct >= WARN_PCT or pct >= state['limit'] - NEAR_POINTS:
        return 'fill_level', 'warning'
    return None


def size_of(value):
    """Bytes of the size= of a drive string (K, M, G, T or plain bytes), None without one."""
    m = _SIZE.search(str(value or ''))
    if not m:
        return None
    return int(float(m.group(1)) * _UNITS[m.group(2)])


def _gib(n):
    return f'{n / GIB:.1f} GiB'


# ---------------------------------------------------------------------------
# where the figures come from
# ---------------------------------------------------------------------------

def _resources(mgr, cluster_id, force=False):
    """The storage rows of /cluster/resources, one read per CACHE_S per cluster; None when
    the read failed (kept as long as a good one, so a failing API is not asked every call).
    Without a manager only a fresh read of another caller is there, and nothing is kept."""
    from pegaprox.background import ocfs2_health
    now = _mono()
    with _lock:
        got = _rows.get(cluster_id)
        if got is not None and (mgr is None or not force) and now - got[0] < CACHE_S:
            return got[1]
    if mgr is None:
        return None
    rows = ocfs2_health.pve_list(mgr, '/cluster/resources?type=storage', timeout=API_TIMEOUT)
    with _lock:
        _rows[cluster_id] = (now, rows)
    return rows


def _managed(cluster_id):
    """(the managed datastores of the cluster as _datastores lists them, the names of its
    domains), read from their tables directly: light enough for every snapshot of a
    schedule, and always what the database says now. Raises when they cannot be read."""
    from pegaprox.core.db import get_db
    conn = get_db().conn
    names = {r['name'] for r in conn.execute('SELECT name FROM ocfs2_domains WHERE cluster_id = ?', (cluster_id,))}
    nodes = {}
    for r in conn.execute('SELECT domain, node FROM ocfs2_domain_nodes WHERE cluster_id = ? ORDER BY node',
                          (cluster_id,)):
        nodes.setdefault(r['domain'], []).append(r['node'])
    out = []
    for r in conn.execute('SELECT storeid, domain, localalloc_mb, fill_limit, preallocation, fs_uuid '
                          'FROM ocfs2_datastores WHERE cluster_id = ? ORDER BY storeid', (cluster_id,)):
        out.append({'storeid': r['storeid'], 'domain': r['domain'], 'managed': True,
                    'mountpoint': f"/mnt/pve/{r['storeid']}", 'nodes': nodes.get(r['domain'], []),
                    'localalloc_mb': r['localalloc_mb'], 'limit': r['fill_limit'] or LIMIT_DEFAULT,
                    'preallocation': r['preallocation'] or 'off', 'uuid': r['fs_uuid'],
                    'storages': [r['storeid']]})
    return out, names


def _found(cluster_id, names):
    """The datastores of the domains the status found and PegaProx does not manage."""
    from pegaprox.background import ocfs2_health
    try:
        found = [v for v in ocfs2_health.status(cluster_id)['domains'] if not v.get('managed')]
    except Exception as e:
        log.debug(f"[OCFS2] discovered domains of {cluster_id} unreadable: {e}")
        found = []
    out = []
    for v in found:
        if v.get('domain') in names:
            continue
        nodes = sorted(v.get('nodes') or {})
        for s in v.get('datastores') or ():
            if not s.get('mountpoint'):
                continue
            # nobody chose a limit here: locked where ENOSPC is close at hand
            out.append({'storeid': s.get('storeid'), 'domain': v.get('domain'), 'managed': False,
                        'mountpoint': s['mountpoint'], 'nodes': nodes, 'localalloc_mb': LA_KERNEL_DEFAULT_MB,
                        'limit': HARD_PCT, 'preallocation': 'off', 'uuid': s.get('uuid'),
                        'storages': list(s.get('storages') or [])})
    return out


def _managed_or_none(cluster_id):
    try:
        return _managed(cluster_id)
    except Exception as e:
        log.warning(f"[OCFS2] datastores of {cluster_id} unreadable for the fill level: {e}")
        return [], set()


def _datastores(cluster_id):
    """[datastore] of the cluster: the managed ones from the database, then those of the
    domains the status found and PegaProx does not manage. Each {'storeid', 'domain',
    'managed', 'mountpoint', 'nodes', 'localalloc_mb', 'limit', 'preallocation', 'uuid',
    'storages'}."""
    managed, names = _managed_or_none(cluster_id)
    return managed + _found(cluster_id, names)


def _storage_map(cluster_id, stores, storages=None):
    """{PVE storage: datastore} of every storage on one of `stores`' mounts."""
    from pegaprox.core import ocfs2_eval
    from pegaprox.background import ocfs2_health
    by_mp = {ocfs2_eval._norm(s['mountpoint']): s for s in stores}
    out = {}
    for s in stores:
        for sid in s.get('storages') or ():
            out.setdefault(sid, s)
    try:
        seen = ocfs2_health.storages_seen(cluster_id)
    except Exception:
        seen = {}
    for sid, at in seen.items():
        ds = by_mp.get(ocfs2_eval._norm(at.get('mountpoint')))
        if ds is not None:
            out.setdefault(sid, ds)
    if storages:
        for sid, at in ocfs2_eval.storages_on_mounts(storages, list(by_mp)).items():
            ds = by_mp.get(at['mountpoint'])
            if ds is not None:
                out.setdefault(sid, ds)
    return out


def _claimed(entry, uuid):
    """The nodes the last look read with a local alloc window claimed on the volume `uuid`."""
    want = str(uuid or '').replace('-', '').upper()
    out = set()
    for n, per in ((entry or {}).get('lawinmoves') or {}).items():
        moves = (per or {}).get(want) if isinstance(per, dict) else None
        if isinstance(moves, int) and moves >= 1:
            out.add(n)
    return out


def levels(mgr, cluster_id, force=False, fresh=False):
    """{storeid: state} of every OCFS2 datastore of the cluster. A state is fill_state()
    plus 'storeid', 'domain', 'managed', 'preallocation', 'storages', 'source' ('live' |
    'cache' | None) and 'unknown' (True when no figure could be read, with 'why'). Worked
    out once per storage list: a snapshot schedule asks for every guest. fresh works them
    out again from the same list (a datastore newer than the figures). Never raises."""
    try:
        return _worked_out(mgr, cluster_id, force, fresh)[0]
    except Exception as e:
        log.warning(f"[OCFS2] fill levels of {cluster_id} could not be read: {type(e).__name__}: {e}")
        return None


def _worked_out(mgr, cluster_id, force=False, fresh=False):
    """(levels, datastores). The last ones again while the storage list a read would take is
    the one they came from and the database still holds the same managed datastores; a
    domain a discovery found shows up with the next list."""
    managed, names = _managed_or_none(cluster_id)
    with _lock:
        entry, got = _rows.get(cluster_id), _levels.get(cluster_id)
    if not (force or fresh) and got is not None and entry is not None and got[0] is entry \
            and got[3] == managed and _mono() - entry[0] < CACHE_S:
        return got[1], got[2]
    stores = managed + _found(cluster_id, names)
    if not stores:
        return {}, stores
    rows = _resources(mgr, cluster_id, force)
    out = _levels_of(cluster_id, stores, rows)
    with _lock:
        entry = _rows.get(cluster_id)
        if entry is not None and entry[1] is rows and _mono() - entry[0] < CACHE_S:
            _levels[cluster_id] = (entry, out, stores, managed)
    return out, stores


def _levels_of(cluster_id, stores, rows):
    from pegaprox.background import ocfs2_health
    smap = _storage_map(cluster_id, stores)
    by_store = {}
    for sid, ds in smap.items():
        by_store.setdefault(ds['storeid'], set()).add(sid)
    out = {}
    now = ocfs2_health._now()
    for ds in stores:
        sid = ds['storeid']
        mine = by_store.get(sid, set()) | {sid}
        size, used, source, why = None, None, None, None
        if rows is not None:
            seen = [r for r in rows if r.get('storage') in mine and r.get('node') in ds['nodes']
                    and r.get('status') == 'available' and isinstance(r.get('maxdisk'), int) and r['maxdisk'] > 0
                    and isinstance(r.get('disk'), int)]
            if seen:
                size, used, source = seen[0]['maxdisk'], max(r['disk'] for r in seen), 'live'
        entry = ocfs2_health.cached(cluster_id, ds['domain'])
        if size is None:
            fresh = entry and isinstance(entry.get('checked_at'), (int, float)) and \
                now - entry['checked_at'] <= ocfs2_health.STALE_AFTER
            view = next((x for x in (entry or {}).get('datastores') or () if x.get('storeid') == sid), None)
            if fresh and view and isinstance(view.get('size_bytes'), int) and isinstance(view.get('used_bytes'), int):
                size, used, source = view['size_bytes'], view['used_bytes'], 'cache'
            else:
                why = ('Proxmox VE did not list its size on a node of the domain, and the status has no '
                       'recent figure' if rows is not None else
                       'Proxmox VE did not answer the storage list, and the status has no recent figure')
        # held where PegaProx wrote the window itself; a found domain's is a guess
        keep = cluster_id if ds['managed'] else None
        st = fill_state(size, used, ds['localalloc_mb'], ds['nodes'], _claimed(entry, ds.get('uuid')), ds['limit'],
                        was_locked=was_locked(keep, sid, ds['limit'], ds.get('uuid'))) if size is not None else None
        note(keep, sid, ds['limit'], ds.get('uuid'), st)
        base = {'storeid': sid, 'domain': ds['domain'], 'managed': ds['managed'], 'limit': ds['limit'],
                'preallocation': ds['preallocation'], 'storages': sorted(mine), 'source': source,
                'unknown': st is None, 'why': why if st is None else None}
        out[sid] = dict(st or {}, **base)
    return out


def datastore_of(cluster_id, storage, storages=None):
    """The datastore (as _datastores lists it) a PVE storage lies on, None for one that is
    on no OCFS2 datastore PegaProx knows of."""
    if not isinstance(storage, str) or not storage:
        return None
    stores = _datastores(cluster_id)
    return _storage_map(cluster_id, stores, storages).get(storage) if stores else None


# ---------------------------------------------------------------------------
# the refusals
# ---------------------------------------------------------------------------

def held_text(st):
    """Why a datastore below its limit is still locked; '' for one that is not."""
    if not (st or {}).get('held'):
        return ''
    return (f"; it reached the limit and opens again below {st['release_pct']:.1f} %, since the windows of its "
            f"nodes alone move df by up to {_gib(st['swing'])}")


def release_text(st):
    """Where a locked datastore PegaProx holds opens again, also while it is still at or
    above the limit; '' for one that is not locked."""
    if not (st or {}).get('locked'):
        return ''
    if st['held']:
        return held_text(st)
    if not st['swing']:
        return f"; it opens again below {st['release_pct']:.1f} %"
    return (f"; it opens again below {st['release_pct']:.1f} %, since the windows of its nodes alone move df by up "
            f"to {_gib(st['swing'])}")


def locked_text(sid, st):
    return (f"{sid} is {st['effective_pct']:.1f} % full counting the local alloc windows of its nodes (limit "
            f"{st['limit']} %{held_text(st)}): PegaProx puts no new disk, clone, copy, restore, import or snapshot "
            f"on it. Grow the LUN or free space first. (The Proxmox VE GUI does not know this limit.)")


def _projected_text(sid, st, adds):
    return (f"{sid} would be {st['projected_pct']:.1f} % full after copying {_gib(adds)} (limit {st['limit']} %): "
            f"PegaProx puts no copy on it that crosses the limit. Grow the LUN, free space or pick another "
            f"storage. (The Proxmox VE GUI does not know this limit.)")


def unknown_text(sid):
    return f'The fill level of {sid} cannot be read right now; PegaProx puts nothing new on it blind.'


def image_unknown_text(sid, image):
    return (f'The size of the image {image} cannot be read, and PegaProx imports no image of unknown size '
            f'onto {sid}: it is on an OCFS2 datastore with a fill limit. Check that the image is listed on '
            f'its storage, or import it onto another storage.')


FILL_UNREAD = 'The fill level of the OCFS2 datastores cannot be read right now; PegaProx puts nothing new there blind.'


class _Unresolved(Exception):
    """A target whose storage could not be told apart from one on an OCFS2 datastore."""


def _broke(e):
    """The refusal of a fill check that broke off: why, where it can be said."""
    return str(e) if isinstance(e, _Unresolved) else FILL_UNREAD


def _on_ocfs2(mgr, cluster_id, targets):
    """(the targets on an OCFS2 datastore, /storage list or None). The database and the
    status cache first; /storage once only while the cluster has OCFS2 mounts at all and a
    target is none PegaProx knows (a dir storage made below a mount since the last look).
    Raises _Unresolved when that list cannot be read: an unknown target may lie below a
    mount, and none is taken for a storage without OCFS2 unread."""
    from pegaprox.background import ocfs2_aio, ocfs2_health
    known = ocfs2_aio.ocfs2_storages(cluster_id)
    if not known:
        return [], None
    hit = [t for t in targets if t in known]
    storages = None
    if len(hit) < len(targets) and mgr is not None:
        storages = ocfs2_health.pve_list(mgr, '/storage', timeout=API_TIMEOUT)
        if storages is None:
            # MK Dec 2026 - a timeout here left the target unclassified, which read as "no OCFS2"
            # and let the disk through without a fill check
            left = sorted({t for t in targets if t not in known})
            raise _Unresolved(f"Whether {', '.join(left)} lies on an OCFS2 datastore cannot be read right now "
                              f"(Proxmox VE did not list its storages); PegaProx puts nothing there blind.")
        if storages:
            known = ocfs2_aio.ocfs2_storages(cluster_id, storages)
            hit = [t for t in targets if t in known]
    return hit, storages


def _judge(mgr, cluster_id, wanted, copies, copied=None):
    """The refusal for putting `wanted` {storage: bytes} on those storages, None when it
    fits. copies: the bytes count whatever the datastore does; else (a new disk) only where
    it preallocates. copied: {storage: bytes} written there in any case (an imported image)."""
    targets = [t for t in wanted if isinstance(t, str) and t]
    if not targets:
        return None
    hit, storages = _on_ocfs2(mgr, cluster_id, targets)
    if not hit:
        return None

    def adds(stores):
        smap = _storage_map(cluster_id, stores, storages)
        out = {}
        for t in hit:
            ds = smap.get(t)
            sid = ds['storeid'] if ds else t
            b = wanted.get(t) or 0
            if not copies and (ds or {}).get('preallocation') not in PREALLOC_COUNTS:
                b = 0
            b += (copied or {}).get(t) or 0
            out[sid] = out.get(sid, 0) + (b if type(b) is int and b > 0 else 0)
        return out
    lv, stores = _worked_out(mgr, cluster_id)
    adds_of = adds(stores)
    if any(sid not in lv for sid in adds_of):
        # a datastore newer than the figures: once more from the same list before unknown
        lv, stores = _worked_out(mgr, cluster_id, fresh=True)
        adds_of = adds(stores)
    for sid in sorted(adds_of):
        st = lv.get(sid)
        if not st or st.get('unknown'):
            return unknown_text(sid)
        if st['locked']:
            return locked_text(sid, st)
        if adds_of[sid]:
            proj = fill_state(st['size'], st['used'] + st['reserve'], 0, (), fill_limit=st['limit'], adds=adds_of[sid])
            if proj['would_lock']:
                return _projected_text(sid, proj, adds_of[sid])
    return None


def refusal(mgr, cluster_id, targets, action='copy', adds=None):
    """Why PegaProx puts nothing (a copy of adds {storage: bytes}) on `targets`, None when
    every OCFS2 datastore among them has room. Never raises; a level that cannot be read
    refuses."""
    try:
        wanted = {t: 0 for t in targets or ()}
        for t, b in (adds or {}).items():
            wanted[t] = (wanted.get(t) or 0) + (b if type(b) is int else 0)
        got = _judge(mgr, cluster_id, wanted, copies=True)
        if got:
            log.info(f"[OCFS2] {action} on {cluster_id} refused: {got}")
        return got
    except Exception as e:
        log.warning(f"[OCFS2] fill check of {cluster_id} broke off: {type(e).__name__}: {e}")
        return _broke(e)


def _drives(config):
    """(key, volume, {option: value}) of the drive and mount point values of a config, read
    as the tenant quota reads them (rbac.drive_property): Proxmox VE takes the volume bare or
    as file= in any part of the string, and import-from in any part as well. MK Dec 2026 - only
    the first part was looked at, so 'import-from=IMAGE,ocfsdata:0' or 'discard=on,ocfsdata:5'
    in a config change put a disk on a datastore at its limit"""
    from pegaprox.utils.rbac import drive_property
    for key, value in (config or {}).items():
        if not isinstance(key, str) or not _DISK_KEY.match(key) or not isinstance(value, str):
            continue
        vol, opts = drive_property(key, value)
        yield key, vol or '', opts


def new_volumes(config):
    """{storage: bytes} of the volumes a config PegaProx is about to write would create:
    store:<GiB> drives and import-from (0 here, config_refusal adds the image's size)."""
    out = {}
    for _key, vol, opts in _drives(config):
        m = _ALLOCATE.match(vol)
        if m:
            out[m.group(1)] = out.get(m.group(1), 0) + int(float(m.group(2)) * GIB)
        elif opts.get('import-from') and ':' in vol:
            out.setdefault(vol.split(':', 1)[0], 0)
    return out


def imports(config):
    """[(storage, image)] of the drives of a config that fill a new volume from an image
    (STORAGE:0,import-from=IMAGE in any order)"""
    out = []
    for _key, vol, opts in _drives(config):
        src = opts.get('import-from') or ''
        if src and ':' in vol:
            out.append((vol.split(':', 1)[0], src))
    return out


def _imported(mgr, cluster_id, node, config):
    """({storage: bytes} the images a config imports onto an OCFS2 datastore write there, None),
    or (None, the refusal) where the size of one cannot be read. The size is the one the image's
    storage on the node gives, as the tenant quota counts it; nothing is read for an import
    onto any other storage."""
    wanted = imports(config)
    if not wanted:
        return {}, None
    hit, _storages = _on_ocfs2(mgr, cluster_id, sorted({t for t, _i in wanted}))
    if not hit:
        return {}, None
    from pegaprox.core.manager import import_image_bytes
    out = {}
    for t, image in wanted:
        if t not in hit:
            continue
        size = import_image_bytes(mgr, node, image) if node else None
        if not size:
            return None, image_unknown_text(t, image)
        out[t] = out.get(t, 0) + size
    return out, None


def config_refusal(mgr, cluster_id, config, node=None):
    """The refusal for a create or config change whose drives make new volumes on a locked
    datastore, None otherwise. A new disk counts its size only where the datastore
    preallocates it; one imported from an image counts at the image's size (read on `node`)
    wherever it lands, and is refused on an OCFS2 datastore where that size cannot be read."""
    try:
        wanted = new_volumes(config)
        if not wanted:
            return None
        copied, why = _imported(mgr, cluster_id, node, config)
        if why:
            log.info(f"[OCFS2] import on {cluster_id} refused: {why}")
            return why
        return _judge(mgr, cluster_id, wanted, copies=False, copied=copied)
    except Exception as e:
        log.warning(f"[OCFS2] fill check of {cluster_id} broke off: {type(e).__name__}: {e}")
        return _broke(e)


def _config(mgr, node, vmid, vm_type, snapname=None):
    from pegaprox.background import ocfs2_health
    kind = 'lxc' if vm_type == 'lxc' else 'qemu'
    try:
        path = f"/nodes/{quote(str(node), safe='')}/{kind}/{int(vmid)}/config"
    except (TypeError, ValueError):
        return None
    if snapname:
        path += f"?snapshot={quote(str(snapname), safe='')}"
    st, cfg = ocfs2_health.pve_read(mgr, path)
    return cfg if st == 200 and isinstance(cfg, dict) else None


def _volumes(cfg):
    """[(key, storage, bytes|None)] of the volumes of a guest config (cd-roms left out)."""
    out = []
    for key, vol, opts in sorted(_drives(cfg), key=lambda d: d[0]):
        if opts.get('media') == 'cdrom':
            continue
        if ':' not in vol or vol.startswith('/'):
            continue
        out.append((key, vol.split(':', 1)[0], size_of(cfg[key])))
    return out


# MK Dec 2026 - qm.conf(5) has size= optional for the EFI vars and the TPM state: those count at
# what the largest of them takes, any other volume without one is of unknown size
SMALL_VOLUME_KEYS = ('efidisk0', 'tpmstate0')
SMALL_VOLUME_MAX = 8 * 1024 * 1024


def _bytes_of(key, size):
    if size is not None:
        return size
    return SMALL_VOLUME_MAX if key in SMALL_VOLUME_KEYS else None


def _unsized_refusal(mgr, cluster_id, vmid, unsized, what):
    """The refusal for copying volumes of unknown size, [(key, target storage)], where one of
    them lands on an OCFS2 datastore; None where none does."""
    if not unsized:
        return None
    hit, _st = _on_ocfs2(mgr, cluster_id, sorted({w for _k, w in unsized if isinstance(w, str) and w}))
    bad = sorted({k for k, w in unsized if w in hit})
    if not bad:
        return None
    return (f"The config of VM {vmid} gives no size for {', '.join(bad)}, so how much the {what} puts on "
            f"{', '.join(sorted(set(hit)))} is not known; PegaProx copies nothing of unknown size onto OCFS2.")


def clone_refusal(mgr, cluster_id, node, vmid, vm_type, full=True, target_storage=None, snapname=None):
    """A clone onto `target_storage`, or with each disk onto its own storage: the copied
    disks count with their size (a linked clone copies nothing). None when it fits."""
    from pegaprox.background import ocfs2_aio
    try:
        if target_storage:
            hit, _st = _on_ocfs2(mgr, cluster_id, [target_storage])
            if not hit:
                return None
        elif not ocfs2_aio.may_have_ocfs2(cluster_id):
            return None
        cfg = _config(mgr, node, vmid, vm_type, snapname)
        if cfg is None:
            if target_storage:
                return f'The config of {vmid} could not be read, so how much the clone puts on {target_storage} ' \
                       f'is not known; PegaProx copies nothing onto OCFS2 blind.'
            return None if not ocfs2_aio.ocfs2_storages(cluster_id) else \
                f'The config of {vmid} could not be read, so whether the clone lands on a full OCFS2 datastore is ' \
                f'not known; PegaProx does not copy it blind.'
        adds, unsized = {}, []
        for key, store, size in _volumes(cfg):
            where = target_storage or store
            b = _bytes_of(key, size)
            if full and b is None:
                unsized.append((key, where))
            adds[where] = adds.get(where, 0) + ((b or 0) if full else 0)
        why = _unsized_refusal(mgr, cluster_id, vmid, unsized, 'clone')
        if why:
            return why
        return refusal(mgr, cluster_id, sorted(adds), 'clone', adds)
    except Exception as e:
        log.warning(f"[OCFS2] fill check of a clone of {vmid} broke off: {type(e).__name__}: {e}")
        return _broke(e)


def drives_refusal(mgr, cluster_id, node, vmid, vm_type, routes):
    """A move of drives: routes {drive key: target storage}; each counts with its size. The
    config is read only when a target is on OCFS2."""
    try:
        hit, _st = _on_ocfs2(mgr, cluster_id, sorted({t for t in routes.values() if isinstance(t, str) and t}))
        if not hit:
            return None
        cfg = _config(mgr, node, vmid, vm_type)
        if cfg is None:
            return (f'The config of {vmid} could not be read, so how much the move puts on '
                    f"{', '.join(hit)} is not known; PegaProx moves nothing onto OCFS2 blind.")
        sizes = {k: _bytes_of(k, s) for k, _store, s in _volumes(cfg)}
        adds, unsized = {}, []
        for key, target in routes.items():
            if sizes.get(key) is None:
                unsized.append((key, target))
            adds[target] = adds.get(target, 0) + (sizes.get(key) or 0)
        why = _unsized_refusal(mgr, cluster_id, vmid, unsized, 'move')
        if why:
            return why
        return refusal(mgr, cluster_id, sorted(adds), 'move', adds)
    except Exception as e:
        log.warning(f"[OCFS2] fill check of a move of {vmid} broke off: {type(e).__name__}: {e}")
        return _broke(e)


def migrate_refusal(mgr, cluster_id, node, vmid, vm_type, targetstorage, copied):
    """A migration that copies the drives `copied` with this targetstorage map: each counts
    with its size on the storage the map sends it to."""
    from pegaprox.background import ocfs2_aio
    if not copied:
        return None
    try:
        cfg = _config(mgr, node, vmid, vm_type)
        if cfg is None:
            return f'The config of {vmid} could not be read; PegaProx migrates no disk of it onto OCFS2 blind.'
        stores = {k: s for k, s, _b in _volumes(cfg)}
        return drives_refusal(mgr, cluster_id, node, vmid, vm_type,
                              {k: ocfs2_aio.storage_route(targetstorage, stores.get(k)) for k in copied})
    except Exception as e:
        log.warning(f"[OCFS2] fill check of a migration of {vmid} broke off: {type(e).__name__}: {e}")
        return _broke(e)


def remote_refusal(src_mgr, node, vmid, vm_type, cluster_id, target_storage):
    """A guest that a remote migration copies onto another cluster of this PegaProx (the
    cross-cluster dialog and balancer, a site failover, a replica): each disk counts with its
    size on the storage target_storage sends it to there (one storage id, src:dst pairs, or
    '1' for the same name). cluster_id is the cluster it lands on. A guest of another
    hypervisor is not read here; the storages it goes to still have to have room. A cluster
    this PegaProx has no manager of is none whose datastores it knows."""
    from pegaprox.background import ocfs2_aio
    from pegaprox.globals import cluster_managers
    try:
        dst = cluster_managers.get(cluster_id) if isinstance(cluster_id, str) else None
        if dst is None or not ocfs2_aio.may_have_ocfs2(cluster_id):
            return None
        if getattr(src_mgr, 'cluster_type', 'proxmox') != 'proxmox':
            targets = sorted({t for _s, t in ocfs2_aio._map_entries(target_storage)})
            return refusal(dst, cluster_id, targets, 'migration') if targets else None
        cfg = _config(src_mgr, node, vmid, vm_type)
        if cfg is None:
            return (f'The config of {vmid} could not be read, so how much the migration puts on the OCFS2 datastores '
                    f'of the target is not known; PegaProx copies nothing onto OCFS2 blind.')
        adds, unsized = {}, []
        for key, store, size in _volumes(cfg):
            where = ocfs2_aio.storage_route(target_storage, store)
            b = _bytes_of(key, size)
            if b is None:
                unsized.append((key, where))
            adds[where] = adds.get(where, 0) + (b or 0)
        why = _unsized_refusal(dst, cluster_id, vmid, unsized, 'migration')
        if why:
            return why
        return refusal(dst, cluster_id, sorted(adds), 'migration', adds) if adds else None
    except Exception as e:
        log.warning(f"[OCFS2] fill check of a migration of {vmid} to {cluster_id} broke off: {type(e).__name__}: {e}")
        return _broke(e)


def attention(mgr, cluster_id):
    """Whether some OCFS2 datastore of the cluster is locked or its level unknown; False
    without a single one, and then nothing is read."""
    from pegaprox.background import ocfs2_aio
    try:
        if not ocfs2_aio.ocfs2_storages(cluster_id):
            return False
        lv = levels(mgr, cluster_id)
        if lv is None:
            return True
        return any(st.get('unknown') or st.get('locked') for st in lv.values())
    except Exception as e:
        log.warning(f"[OCFS2] fill levels of {cluster_id} unreadable: {e}")
        return True


def snapshot_refusal(mgr, cluster_id, node, vmid, vm_type, vmstate=False):
    """A snapshot of a guest with a volume on a locked or unknown datastore: refused. The
    guest config is read only while some datastore of the cluster needs attention."""
    try:
        if not attention(mgr, cluster_id):
            return None
        cfg = _config(mgr, node, vmid, vm_type)
        if cfg is None:
            return (f'The config of {vmid} could not be read, and an OCFS2 datastore of this cluster is at its fill '
                    f'limit or cannot be read: PegaProx takes no snapshot blind.')
        vols = _volumes(cfg)
        stores = [s for _k, s, _b in vols]
        if vmstate and vm_type != 'lxc':
            state = cfg.get('vmstatestorage')
            stores.append(state if isinstance(state, str) and state else (stores[0] if stores else None))
        stores = sorted({s for s in stores if s})
        return refusal(mgr, cluster_id, stores, 'snapshot')
    except Exception as e:
        log.warning(f"[OCFS2] fill check of a snapshot of {vmid} broke off: {type(e).__name__}: {e}")
        return 'The fill level of the OCFS2 datastores cannot be read right now; PegaProx takes no snapshot blind.'


def restore_refusal(mgr, cluster_id, storage, adds=0):
    """A restore onto `storage`; without one, refused while any OCFS2 datastore of the
    cluster needs attention, because Proxmox VE would pick the storage itself."""
    if storage:
        return refusal(mgr, cluster_id, [storage], 'restore', {storage: adds} if adds else None)
    if attention(mgr, cluster_id):
        return ('Name the target storage of the restore: an OCFS2 datastore of this cluster is at its fill limit or '
                'its fill level cannot be read, and Proxmox VE would pick a storage itself.')
    return None


# ---------------------------------------------------------------------------
# the balancer and the evacuation
# ---------------------------------------------------------------------------

def _blocked(cluster_id, st):
    """Why the datastore of a state takes no disk now from the last look, None when nothing
    speaks against it."""
    from pegaprox.background import ocfs2_health
    e = ocfs2_health.cached(cluster_id, st['domain'])
    if not e or not isinstance(e.get('checked_at'), (int, float)) or \
            ocfs2_health._now() - e['checked_at'] > ocfs2_health.STALE_AFTER:
        return 'the status of its domain is not known'
    for it in e.get('items') or ():
        if it.get('severity') not in ('critical', 'warning'):
            continue
        if it.get('code') in BLOCKING and it.get('storage') == st['storeid']:
            return it.get('code')
        if it.get('code') in DOMAIN_BLOCKING and it.get('severity') == 'critical':
            return it.get('code')
    return None


def member_view(cluster_id, entry, lv=None):
    """A storage group member (api/storage.py) with what OCFS2 adds to it: 'ocfs2' {limit,
    reserve, size, used, effective_pct, locked, unknown, blocked} and usage_percent as the
    effective figure. A member on no OCFS2 datastore comes back unchanged."""
    if not isinstance(entry, dict) or not entry.get('storage'):
        return entry
    ds = datastore_of(cluster_id, entry['storage'])
    if ds is None:
        return entry
    lv = levels(None, cluster_id) if lv is None else lv
    st = (lv or {}).get(ds['storeid'])
    out = dict(entry)
    if not st or st.get('unknown'):
        out['ocfs2'] = {'datastore': ds['storeid'], 'unknown': True, 'locked': None, 'blocked': None,
                        'limit': ds['limit']}
        return out
    out['ocfs2'] = {'datastore': ds['storeid'], 'unknown': False, 'locked': st['locked'],
                    'blocked': _blocked(cluster_id, st), 'limit': st['limit'], 'reserve': st['reserve'],
                    'size': st['size'], 'used': st['used'], 'effective_pct': st['effective_pct']}
    if out.get('usable'):
        out['usage_percent'] = st['effective_pct']
    return out


def target_ok(entry):
    """Whether a member may take disks at all: on OCFS2 only while its level is known, it is
    not locked and its domain does not keep it from taking any."""
    o = (entry or {}).get('ocfs2')
    return not o or (not o.get('unknown') and not o.get('locked') and not o.get('blocked'))


def balance_allows(entry, adds):
    """Whether a member takes `adds` bytes more and stays below its limit."""
    o = (entry or {}).get('ocfs2')
    if not o:
        return True
    if not target_ok(entry):
        return False
    st = fill_state(o['size'], o['used'] + o['reserve'], 0, (), fill_limit=o['limit'], adds=max(int(adds or 0), 0))
    return bool(st) and not st['would_lock']
