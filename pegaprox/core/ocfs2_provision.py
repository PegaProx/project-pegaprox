# -*- coding: utf-8 -*-
"""How much space the disks on an OCFS2 datastore are promised against what it has - MK Dec 2026

A thin disk takes space as its guest writes, so the virtual sizes of the disks on a datastore
can add up to more than its filesystem. df tells what is taken, not what was promised. This
tells that, per datastore, from the content list Proxmox VE gives of each storage on its mount:

  provisioned_bytes  the virtual sizes of every volume there added up: disks attached or not,
                     templates, container volumes and saved VM states (content images and
                     rootdir)
  allocated_bytes    what those volumes take, the used field of the list
  volume_count       how many there are
  provisioned_pct    provisioned over the size of the filesystem as df gives it; above 100
                     the datastore is overcommitted

items(look) adds them up in the status look (ocfs2_eval._ITEM_MODULES), at most every EVERY_S
per datastore: for that list Proxmox VE runs qemu-img info on every file of a directory
storage. The list comes through look.cluster_list, where the disk scan of the same look put it
(background/ocfs2_health.py _contents), so a read costs no request of its own while that scan
got it. A read that fails keeps the last figures, marked stale, until they are KEEP_S old;
then they are unknown, None and never 0. So is a sum Proxmox VE leaves a part of out (a volume
listed without its size or used), and every figure of a datastore with a disabled storage on
it, since Proxmox VE lists no volume of a disabled storage.

The datastore option overcommit_warn (ocfs2_state.OVERCOMMIT_WARN_MIN to _MAX %, off by
default) turns a provisioned_pct above it into the warning overcommit_high; while it is set,
figures that are not known make that part of the look unknown, unless PegaProx holds the
datastore offline. Without it the status says nothing beyond the figures: running past 100 %
is what thin disks are for.

volumes() hands GET .../datastores/<storeid>/volumes the ROWS_MAX volumes that take the most
space, from the same read.
"""

import logging
import math
import time
from urllib.parse import quote

from pegaprox.core import ocfs2_eval

log = logging.getLogger(__name__)

KEY = 'ocfs2_provision'
EVERY_S = 15 * 60
KEEP_S = 3 * EVERY_S
NODES_TRIED = 3          # as the disk scan asks them
ROWS_MAX = 500
VOLID_MAX = 255
FORMAT_MAX = 16
CONTENT = ('images', 'rootdir')
GIB = 1024 ** 3
TIB = 1024 ** 4
# what the status and the volume list say of each datastore
FIELDS = ('provisioned_bytes', 'allocated_bytes', 'volume_count', 'provisioned_pct', 'provisioned_at',
          'provisioned_stale', 'provisioned_why')

TITLES = {'overcommit_high': 'OCFS2 datastore provisioned past its warning'}
INFO_TITLES = {}


def _bytes(value):
    """A byte count of the list, None for anything else."""
    if type(value) is int:
        return value if value >= 0 else None
    if isinstance(value, str) and value.isdigit() and len(value) <= 20:
        return int(value)
    return None


def _vmid(value):
    try:
        n = int(str(value))
    except (TypeError, ValueError):
        return None
    return n if 1 <= n <= 999999999 else None


def _floor1(pct):
    return math.floor(pct * 10) / 10


def _size(n):
    return f'{n / TIB:.2f} TiB' if n >= TIB else f'{n / GIB:.1f} GiB'


def _order(look):
    """The domain nodes in the order the disk scan asks them: the readable ones first."""
    nodes = sorted(look.domain.get('nodes') or {})
    return [n for n in nodes if n in look.readable] + [n for n in nodes if n not in look.readable]


def _capacity(look, ds):
    """The size of the filesystem from the df of the first node that has it mounted and
    answering, else the size the database keeps of a managed datastore; None without either."""
    mp = ocfs2_eval._mountpoint(ds)
    for _n, p in sorted(look.readable.items()):
        mt = p.get('mounts') or {}
        if mt.get('state') != 'ok':
            continue
        m = next((x for x in mt.get('mounts') or () if x.get('target') == mp), None)
        if m and m.get('check') == 'ok' and type(m.get('size_bytes')) is int and m['size_bytes'] > 0:
            return m['size_bytes']
    size = ds.get('size_bytes')
    return size if look.managed and type(size) is int and size > 0 else None


def _read(look, ds, order):
    """({'provisioned_bytes', 'allocated_bytes', 'volume_count', 'rows'}, None) of one
    datastore, or (None, why). Each storage on its mount once, through the first node of
    `order` that answers, the nodes the storage is offered on first."""
    if look.storages is None:
        return None, 'the storage list of Proxmox VE could not be read'
    mp = ocfs2_eval._norm(ocfs2_eval._mountpoint(ds))
    on = {sid: at for sid, at in (look.on_mounts or {}).items() if at.get('mountpoint') == mp}
    if not on:
        return None, 'no Proxmox VE storage lies on it'
    rows, files = [], set()
    for sid in sorted(on):
        entry = on[sid].get('entry') or {}
        if ocfs2_eval.storage_disabled(entry):
            return None, f'the storage {sid} on it is disabled, and Proxmox VE lists no volume of it'
        offered = ocfs2_eval.storage_nodes(entry)
        got = None
        for n in ([n for n in order if n in offered] + [n for n in order if n not in offered])[:NODES_TRIED]:
            got = look.cluster_list(f"/nodes/{quote(n, safe='')}/storage/{quote(str(sid), safe='')}/content")
            if got is not None:
                break
        if got is None:
            return None, f'Proxmox VE did not list the content of the storage {sid}'
        for v in got:
            if v.get('content') not in CONTENT or not isinstance(v.get('volid'), str):
                continue
            # two storages on one path list the same files
            name = (on[sid].get('path'), v['volid'].split(':', 1)[-1])
            if name in files:
                continue
            files.add(name)
            fmt = v.get('format')
            rows.append({'vmid': _vmid(v.get('vmid')), 'volid': v['volid'][:VOLID_MAX],
                         'format': fmt[:FORMAT_MAX] if isinstance(fmt, str) else None,
                         'size_bytes': _bytes(v.get('size')), 'allocated_bytes': _bytes(v.get('used'))})
    sizes = [r['size_bytes'] for r in rows]
    used = [r['allocated_bytes'] for r in rows]
    # the most space first; a volume without a figure last
    rows.sort(key=lambda r: (r['allocated_bytes'] is None, -(r['allocated_bytes'] or 0), -(r['size_bytes'] or 0),
                             r['volid']))
    return {'provisioned_bytes': None if None in sizes else sum(sizes),
            'allocated_bytes': None if None in used else sum(used),
            'volume_count': len(rows), 'rows': rows[:ROWS_MAX]}, None


def _due(kept, now):
    tried = kept.get('tried_at')
    return not isinstance(tried, (int, float)) or not 0 <= now - tried < EVERY_S


def _fresh(kept, now):
    at = kept.get('at')
    return isinstance(at, (int, float)) and 0 <= now - at < KEEP_S


def _unknown_fields(why):
    out = dict.fromkeys(FIELDS)
    out.update(provisioned_stale=False, provisioned_why=why)
    return out


def figures(kept, now, size=None):
    """FIELDS of one datastore from what the looks kept of it, None while not known. size: the
    filesystem as df gives it now, else the one of the read."""
    kept = kept if isinstance(kept, dict) else {}
    if not _fresh(kept, now):
        return _unknown_fields(kept.get('why') or 'not read yet')
    size = size or kept.get('size_bytes')
    prov, why = kept.get('provisioned_bytes'), kept.get('why')
    if prov is None:
        why = why or 'Proxmox VE listed a volume without its size'
    elif not size:
        why = why or 'the size of the filesystem is not known'
    return {'provisioned_bytes': prov, 'allocated_bytes': kept.get('allocated_bytes'),
            'volume_count': kept.get('volume_count'),
            'provisioned_pct': _floor1(100.0 * prov / size) if prov is not None and size else None,
            'provisioned_at': kept['at'], 'provisioned_stale': kept.get('tried_at', kept['at']) != kept['at'],
            'provisioned_why': why}


def items(look):
    """(items, unknown, view, carry) of one look; see the module text. view {storeid:
    FIELDS}; carry {storeid: the last good read with its rows, when it was tried last and
    why that failed}."""
    before = look.carry.get(KEY) if isinstance(look.carry.get(KEY), dict) else {}
    now = look.now
    order = _order(look)
    out, unknown, view, carry = [], [], {}, {}
    for ds in look.domain.get('datastores') or []:
        sid = ds.get('storeid')
        if not isinstance(sid, str) or not sid:
            continue
        kept = dict(before.get(sid)) if isinstance(before.get(sid), dict) else {}
        fs = _fs_of(ds)
        if kept.get('fs') is not None and kept['fs'] != fs:
            # MK Dec 2026 - the same storage id on another filesystem (deleted and made again
            # between two looks): the rows and totals of the old one say nothing of it
            kept = {}
        size = _capacity(look, ds)
        if _due(kept, now):
            got, why = _read(look, ds, order)
            if got is not None:
                kept = dict(got, at=now, size_bytes=size)
            kept.update(tried_at=now, why=why, fs=fs)
        if not _fresh(kept, now):
            # figures that old tell nothing any more: neither they nor their rows are kept
            kept = {k: kept[k] for k in ('tried_at', 'why') if k in kept}
        carry[sid] = kept
        v = view[sid] = figures(kept, now, size)
        warn = ds.get('overcommit_warn') if look.managed else None
        if type(warn) is not int:
            continue
        pct, size = v['provisioned_pct'], size or kept.get('size_bytes')
        if pct is None:
            off = ocfs2_eval.offline_of(ds, look.readable)
            if not (off and (off.get('held') or off.get('running'))):
                unknown.append(ocfs2_eval._unknown(None, f'provisioned space of {sid}', v['provisioned_why']))
        # the bytes decide, not the percent rounded down for the view: 150.09 % is above 150
        elif v['provisioned_bytes'] * 100 > warn * size:
            prov = v['provisioned_bytes']
            out.append(ocfs2_eval.item(
                'overcommit_high', 'warning',
                f"The {v['volume_count']} volume(s) on {sid} are provisioned with {_size(prov)} on {_size(size)}: "
                f"{pct:.1f} % of its size ({pct / 100:.2f} to 1), above the warning at {warn} %. Thin disks take "
                f"that space as their guests write; grow the LUN, move disks to another datastore or raise the "
                f"warning.", storage=sid, percent=pct, limit=warn, provisioned_bytes=prov, size_bytes=size))
    return out, unknown, view, carry


def _fs_of(ds):
    """The filesystem of a datastore of the look, as one word, None when not known."""
    u = str((ds or {}).get('uuid') or (ds or {}).get('fs_uuid') or '').replace('-', '').upper()
    return u or None


def public(view):
    """The figures are numbers of storage.view; why names a storage at most."""
    return {sid: {k: v.get(k) for k in FIELDS} for sid, v in (view or {}).items() if isinstance(v, dict)}


def status_fields(views, now=None):
    """What the status route adds to each datastore of the domain views: FIELDS from the view
    of the last look, None while not known and again once the figures are KEEP_S old (looks
    that stopped coming leave none in front). Never raises."""
    now = time.time() if now is None else now
    try:
        for v in views:
            got = (v.get('views') or {}).get(KEY) or {}
            for ds in v.get('datastores') or []:
                f = got.get(ds.get('storeid'))
                at = f.get('provisioned_at') if isinstance(f, dict) else None
                if not isinstance(f, dict):
                    f = _unknown_fields('not read yet')
                elif isinstance(at, (int, float)) and not 0 <= now - at < KEEP_S:
                    f = _unknown_fields(f'the last read is more than {KEEP_S // 60} min old')
                ds.update({k: f.get(k) for k in FIELDS})
    except Exception as e:
        log.warning(f"[OCFS2] provisioned space of the datastores: {type(e).__name__}: {e}")


def volumes(cluster_id, storeid, now=None):
    """The volumes of one datastore as the last look read them, the ones that take the most
    space first: FIELDS, 'storeid', 'domain', 'limit' and 'volumes' [{vmid, volid, format,
    size_bytes, allocated_bytes}], at most ROWS_MAX of them (volume_count tells how many there
    are). None when no domain of the cluster has a datastore of that id. Raises when the
    domains cannot be read."""
    from pegaprox.background import ocfs2_health
    now = time.time() if now is None else now
    for v in ocfs2_health.status(cluster_id, now)['domains']:
        if not any(ds.get('storeid') == storeid for ds in v.get('datastores') or ()):
            continue
        e = ocfs2_health.cached(cluster_id, v['domain']) or {}
        # a domain the status shows as pending has no look of its own yet
        kept = ((e.get('carry') or {}).get(KEY) or {}).get(storeid) if e.get('managed') == v.get('managed') else None
        ds = next((x for x in v.get('datastores') or () if x.get('storeid') == storeid), {})
        if isinstance(kept, dict) and kept.get('fs') is not None and kept['fs'] != _fs_of(ds):
            # rows of a filesystem the datastore no longer is
            kept = None
        # MK Dec 2026 - the figures of the very look the status shows, with the capacity it
        # took: a grow since the content scan left the two views with different percentages
        f = ((e.get('views') or {}).get(KEY) or {}).get(storeid)
        if isinstance(kept, dict) and isinstance(f, dict) and f.get('provisioned_at') == kept.get('at') \
                and f.get('provisioned_at') is not None and 0 <= now - f['provisioned_at'] < KEEP_S:
            fig = {k: f.get(k) for k in FIELDS}
        else:
            fig = figures(kept, now)
        out = dict(fig, storeid=storeid, domain=v['domain'], limit=ROWS_MAX)
        rows = kept.get('rows') if out['provisioned_at'] is not None and isinstance(kept, dict) else None
        out['volumes'] = [dict(r) for r in rows or ()]
        return out
    return None
