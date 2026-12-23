# -*- coding: utf-8 -*-
"""The data path of the OCFS2 datastores: disks, freed space, paths and HA - MK Dec 2026

Four parts, each plugged in where the OCFS2 code takes such parts:

  the status   items(look) for ocfs2_eval.health (ocfs2_eval._ITEM_MODULES): whether a
               datastore runs without write barriers where the array caches writes, whether a
               storage still has the preallocation its datastore was given, the disk
               images that still grow at their end (shorter than their virtual size, which
               the current kernels can lose writes of) and the VMs whose internal snapshots
               make their images grow again, the disks that pass no discards
               where the datastore wants guest TRIM and those without an error policy
               where the domain pauses on errors, the daily trim,
               what keeps a node from fencing when it loses its SAN (queueing forever, a
               fence method other than reset), the HA coverage of the guests, and how
               dm-multipath runs each array's paths against what the array's device entry
               asks. Pure: it reads the look and nothing else
  the options  start_datastore_options() and set_preallocation() for
               PUT .../ocfs2/datastores/<storeid>/options (api/ocfs2.py): the reclaim file
               and the write barriers on every node through a job (the barriers: the fstab
               line, then a remount of each node that has it mounted, never an unmount),
               the storage's preallocation in Proxmox VE first and the database second
  snapshots    snapshot_warning() for the answer of a snapshot just taken
               (POST .../snapshots, api/vms.py): the same word as the status item
  recovery     the op guests-recover (ocfs2_flows._OP_MODULES): guests of a node that
               lost part of its SAN without fencing, stopped through Proxmox VE, moved
               offline to a healthy node of the domain and started there. A guest that is
               not confirmed stopped stays where it is and is never started elsewhere

Losing one LUN of four or more regions, or an array that carries fewer than half of them,
fences nobody: that node's guests on those datastores hang, or with werror=stop pause.
Nothing here acts on its own; the status says so and the admin decides.
"""

import logging
import re
import threading
import time
from datetime import datetime, timezone
from urllib.parse import quote

from pegaprox.globals import cluster_managers
from pegaprox.core import ha, nodejobs, ocfs2_eval, ocfs2_files, ocfs2_jobs, ocfs2_state, ocfs2_steps, start_tasks
from pegaprox.utils.sanitization import valid_upid

log = logging.getLogger(__name__)

KEY = 'ocfs2_datapath'
TRIM_OVERDUE_S = 72 * 3600
TRIM_FAILED_RECENT_S = 48 * 3600
# multipath that turns a path loss into I/O errors sooner than this remounts OCFS2
# read-only during an ordinary controller failover
APD_QUEUE_MIN_S = 20
MP_SWITCH_ALARM = 3
VMIDS_MAX = ocfs2_eval.HINT_VMIDS_MAX
GROWING_NAMED = 8             # guests a growing-image item names in its text
GROWING_MAX = 64              # volumes and guests it lists
# the cache modes that write with O_DIRECT; no cache key is none, Proxmox VE's default
DIRECT_CACHE = (None, '', 'none', 'directsync')
FIXABLE_MAX = 2000            # guests per list the drive fix may take from one look
AFFECTED_MAX = 500
TROUBLE = ('datastore_not_mounted', 'datastore_read_only', 'datastore_hanging', 'paths_failed', 'lun_missing')
_RUNS = ocfs2_eval.GUEST_RUNS
_DIGITS = re.compile(r'[0-9]{1,12}')

item = ocfs2_eval.item

TITLES = {
    'storage_preallocation_changed': 'a storage preallocates otherwise than its datastore was set to',
    'images_growing': 'disk images on a datastore still grow at their end',
    'snapshots_expose_writes': 'internal snapshots make disk images grow at their end again',
    'trim_timer_missing': 'no node runs the daily trim timer',
    'trim_overdue': 'freed space has not been returned to the array for days',
    'trim_failed': 'the daily trim failed on a node',
    'trim_slow': 'the daily trim stopped at a slow part of a datastore',
    'guests_paused_on_error': 'QEMU stopped guests after an I/O error on a datastore',
    'guests_paused_on_error_back': 'guests QEMU stopped after an I/O error wait for a resume',
    'apd_queue_forever': 'a node queues I/O forever when it loses its paths',
    'apd_queue_short': 'a path loss turns into I/O errors too soon',
    'mp_queue_without_daemon': 'multipath queues forever while multipathd is stopped',
    'fence_method_not_reset': 'o2cb fences by panic instead of reset',
    'guests_without_ha': 'running guests on the datastores are no HA resources',
    'ha_rule_outside_domain': 'HA may restart a guest on a node outside the domain',
    'mp_alua_mixed_group': 'a path group mixes optimized and non-optimized paths',
    'mp_one_path_per_group': 'one path carries all I/O of a LUN',
    'mp_prio_flat': 'path priorities do not follow the ALUA states',
    'mp_group_switching': 'path groups keep switching',
    'paths_differ_between_nodes': 'the nodes see a LUN on different numbers of paths',
    'datastore_no_unwritten': 'a datastore has no unwritten extents',
    'write_barrier_off': 'a datastore runs without write barriers on an array that caches writes',
}
INFO_TITLES = {
    'datastore_disks_without_discard': 'guest disks pass no discards to a datastore with guest TRIM',
    'disk_error_policy': 'guest disks have no error policy',
    'disk_error_policy_restart': 'guest disks run without the error policy of their config',
    'disk_cache_buffered': 'guest disks use the host page cache',
    'disk_controller_shared': 'guest disks share one SCSI controller',
    'disk_no_iothread': 'guest disks run without an iothread',
    'disk_emulated_bus': 'guest disks use an emulated bus',
    'trim_unsupported': 'the array takes no UNMAP',
    'trim_off': 'the daily trim is off for a datastore',
    'trim_last': 'when freed space was last returned to the array',
    'datastore_no_refcount': 'a datastore has no refcount feature for fast clones',
    'apd_reaction': 'what happens when a node loses every SAN path',
    'apd_partial_array': 'losing one array does not fence',
    'guests_stopped_without_ha': 'stopped guests on the datastores are no HA resources',
    'ha_max_restart_low': 'HA restarts a guest only once',
    'mp_failback_manual': 'path groups fail back by hand only',
    'mp_differs_from_array': "multipath runs otherwise than the array's device entry asks",
    'mp_no_device_entry': 'no device entry matches the array',
    'write_barrier_off_acknowledged': 'a datastore runs without write barriers, as acknowledged',
}

DISK_TEXT = {
    'datastore_disks_without_discard': '{n} guest disk(s) on {sid} pass no discards although the datastore takes '
                                       'guest TRIM: what their guests free stays allocated. The drive fix sets '
                                       'discard=on.',
    'disk_error_policy': '{n} guest disk(s) on {sid} have no werror or rerror: on an I/O error the guest sees the '
                         'error instead of pausing until the path is back. The drive fix sets werror=stop and '
                         'rerror=stop.',
    'disk_error_policy_restart': '{n} guest disk(s) on {sid} have werror and rerror in their config, but their QEMU '
                                 'runs without them: Proxmox VE writes them into the config of a running VM at '
                                 'once, and the device keeps what it was started with. Until the VM is stopped and '
                                 'started (a reboot inside the guest applies nothing) an I/O error reaches the guest '
                                 'instead of pausing it.',
}


def _unknown(node, what, why=None):
    return {'node': node, 'what': what, 'why': why}


def _ok(p, section):
    return bool(p) and (p.get(section) or {}).get('state') == 'ok'


def _epoch(iso):
    if isinstance(iso, (int, float)):
        return int(iso)
    try:
        return int(datetime.fromisoformat(str(iso).replace('Z', '+00:00')).timestamp())
    except (TypeError, ValueError):
        return None


def _ago(seconds):
    if seconds < 3600:
        return f'{max(1, seconds // 60)} min ago'
    if seconds < 2 * 86400:
        return f'{seconds // 3600} h ago'
    return f'{seconds // 86400} days ago'


def _size(n):
    return f'{n / 1024 ** 3:.1f} GiB'


def _domain_wwids(domain):
    return list(dict.fromkeys(list(domain.get('hb_wwids') or [])
                              + [d['wwid'] for d in domain.get('datastores') or [] if d.get('wwid')]))


def _store_of(look):
    """{PVE storage: datastore} for every storage on the mount of a datastore."""
    by_mp = {ocfs2_eval._mountpoint(ds): ds for ds in look.domain.get('datastores') or []}
    return {sid: by_mp[s['mountpoint']] for sid, s in (look.on_mounts or {}).items() if s.get('mountpoint') in by_mp}


# ---------------------------------------------------------------------------
# the status
# ---------------------------------------------------------------------------

def items(look):
    """(items, unknown, view, carry) of one look; see the module text."""
    out, unknown = [], []
    domain = look.domain
    view = {'datastores': {}, 'apd': None, 'ha_coverage': None, 'fixable': {'discard': {}, 'error_policy': {}},
            'affected': []}
    stores = _store_of(look)
    if look.managed:
        b_items, b_unknown, barriers = barrier_items(look)
        out.extend(b_items)
        unknown.extend(b_unknown)
        for sid, b in barriers.items():
            view['datastores'].setdefault(sid, {})['barrier'] = b
        out.extend(prealloc_items(domain.get('datastores') or [], look.on_mounts or {}))
        found, fixable = disk_option_items(look.guests, stores, bool(domain.get('pause_on_error')),
                                           {n: p.get('qemu') for n, p in (look.readable or {}).items()})
        out.extend(found)
        view['fixable'] = fixable
    out.extend(paused_items(look, stores))
    if look.managed:
        r_items, r_unknown, trims = reclaim_items(domain.get('datastores') or [], look.readable, look.now)
        out.extend(r_items)
        unknown.extend(r_unknown)
        for sid, t in trims.items():
            view['datastores'].setdefault(sid, {})['trim'] = t
    g_items, g_unknown = growing_items(look)
    out.extend(g_items)
    unknown.extend(g_unknown)
    out.extend(snapshot_items(look))
    a_items, view['apd'] = apd_items(domain, look.readable)
    out.extend(a_items)
    h_items, h_unknown, view['ha_coverage'] = ha_items(look)
    out.extend(h_items)
    unknown.extend(h_unknown)
    before = (look.carry.get(KEY) or {}).get('mp_switches') if isinstance(look.carry.get(KEY), dict) else None
    m_items, m_unknown, switches, summary = multipath_items(domain, look.readable, before)
    out.extend(m_items)
    unknown.extend(m_unknown)
    f_items, features = refcount_items(domain, look.readable)
    out.extend(f_items)
    for ds in domain.get('datastores') or []:
        sid = ds.get('storeid')
        v = view['datastores'].setdefault(sid, {})
        v['features'] = features.get(sid)
        v['multipath'] = summary.get(ds.get('wwid'), {})
    view['affected'] = affected_guests(look, stores)
    return out, unknown, view, {'mp_switches': switches}


def public(view):
    """What a caller without cluster.admin sees: no guest ids, no path layout, no byte counts."""
    view = view or {}
    stores = {}
    for sid, v in (view.get('datastores') or {}).items():
        t = v.get('trim') or {}
        stores[sid] = {'features': v.get('features'),
                       'trim': {'last_at': t.get('last_at'), 'last_by': t.get('last_by')} if t else None}
    cov = view.get('ha_coverage')
    return {'datastores': stores, 'apd': view.get('apd'),
            'ha_coverage': None if cov is None else {k: cov.get(k) for k in ('running_without_ha',
                                                                             'stopped_without_ha')}}


# the cache sysfs names for a device whose block layer passes cache flushes down to it
WRITE_BACK = 'write back'


def _other_volume(p, m, uuid):
    """Whether debugfs shows another OCFS2 than `uuid` at the mount `m`: no datastore of ours
    (datastore_wrong_device says so)."""
    fs = p.get('fs_state') or {}
    vols = (fs.get('volumes') or {}) if fs.get('state') == 'ok' else {}
    held = next((u for u, v in vols.items() if v.get('device') == m.get('maj_min')), None)
    return bool(uuid and held and held != uuid)


def barrier_items(look):
    """(items, unknown, {storeid: view}) of the write barriers of a managed domain's
    datastores. A node that has one mounted without barrier=1 while its map of the LUN reports
    write back (a volatile cache that only a flush makes stable) is named in the warning of
    that datastore, or in a note where an admin acknowledged running without them
    (barrier_ack). A map that reports write through drops the flushes anyway: nothing to say.
    One whose cache cannot be read is unknown, unless the acknowledgement covers it either way.
    The view: {'want', 'ack', 'nodes': {node: {'barrier', 'write_cache', 'fua'}}} of the nodes
    that have it mounted, for the options route."""
    out, unknown, views = [], [], {}
    for ds in look.domain.get('datastores') or []:
        sid, wwid = ds.get('storeid'), ds.get('wwid')
        mp = ocfs2_eval._mountpoint(ds)
        want = ds.get('write_barrier') is True
        ack = ds.get('barrier_ack') is True and not want
        uuid = str(ds.get('uuid') or '').replace('-', '').upper()
        nodes, exposed = {}, []
        for n, p in sorted((look.readable or {}).items()):
            mt = p.get('mounts') or {}
            # a mount list that was not read is unknown already (ocfs2_eval._datastore_health)
            if mt.get('state') != 'ok':
                continue
            m = next((x for x in mt['mounts'] if x['target'] == mp), None)
            if m is None or _other_volume(p, m, uuid):
                continue
            bd = p.get('blockdev') or {}
            lun = (bd.get('maps') or {}).get(wwid) if bd.get('state') == 'ok' else None
            cache = (lun or {}).get('write_cache')
            on = (m.get('options') or {}).get('barrier') is True
            nodes[n] = {'barrier': on, 'write_cache': cache, 'fua': (lun or {}).get('fua')}
            if on:
                continue
            if cache == WRITE_BACK:
                exposed.append(n)
            elif cache is None and not ack:
                why = (bd.get('error') or 'the block devices were not read') if bd.get('state') != 'ok' else \
                    'no multipath map of its LUN' if lun is None else 'sysfs gives no write cache for its map'
                unknown.append(_unknown(n, f'write cache of {sid}', why))
        views[sid] = {'want': want, 'ack': ack, 'nodes': nodes}
        if not exposed:
            continue
        where = ', '.join(exposed)
        if ack:
            out.append(item('write_barrier_off_acknowledged', 'info',
                            f'{sid} runs without write barriers on {where}, where the map of its LUN reports a '
                            f'volatile write cache (write back), as an administrator acknowledged: writes the guests '
                            f'flushed there can be lost with a power loss of the array. Write barriers on in the '
                            f'datastore options changes that.', storage=sid, nodes=exposed))
        elif want:
            out.append(item('write_barrier_off', 'warning',
                            f'{sid} runs without write barriers on {where} although its fstab line has barrier=1 '
                            f'(a mount from before the change, or one made by hand), and the map of its LUN there '
                            f'reports a volatile write cache (write back): a write a guest flushed there is not safe '
                            f'from a power loss of the array. Write barriers on in the datastore options remounts '
                            f'it there with barrier=1, and it stays mounted.', storage=sid, nodes=exposed))
        else:
            out.append(item('write_barrier_off', 'warning',
                            f'{sid} runs without write barriers on {where}, where the map of its LUN reports a '
                            f'volatile write cache (write back): neither the flush of a guest nor a journal commit '
                            f'reaches the array as a cache flush, so writes the guests were told are stable, and '
                            f'the order of the journal, can be lost with a power loss of the array. Write barriers '
                            f'on in the datastore options remounts it with barrier=1 on every node, and it stays '
                            f'mounted; keeping it as it is takes your acknowledgement there.',
                            storage=sid, nodes=exposed))
    return out, unknown, views


def prealloc_items(datastores, on_mounts):
    """A managed datastore whose storage reads another preallocation than the datastore was
    given: somebody changed storage.cfg outside PegaProx."""
    out = []
    for ds in datastores:
        sid, want = ds.get('storeid'), ds.get('preallocation')
        s = on_mounts.get(sid)
        if not want or s is None:
            continue
        have = ocfs2_eval.storage_prealloc(s['entry'])
        if have != want:
            out.append(item('storage_preallocation_changed', 'warning',
                            f'The storage {sid} was set to preallocation {have} outside PegaProx; the datastore '
                            f'expects {want}. Set it again in the datastore options.',
                            storage=sid, mode=have, expected=want))
    return out


def _lengths(look, mp):
    """({path below the mount: length}, None) of the first node whose probe listed the images
    of mountpoint mp, else (None, why). why is None where every node that answered has it
    unmounted: the mount items tell that already."""
    why = None if look.readable else 'no node could be read'
    for _n, p in sorted(look.readable.items()):
        sec = p.get('images') or {}
        if sec.get('state') != 'ok':
            why = why or sec.get('error') or 'the probe did not list them'
            continue
        m = (sec.get('mounts') or {}).get(mp)
        if m is None:
            if sec.get('more'):
                why = why or 'too many mounts to list'
            continue
        if m.get('files') is not None:
            return m['files'], None
        why = why or m.get('why') or 'the listing did not end'
    return None, why


def _image_rows(look, sids, mp):
    """[(storage, volid, file below the mount, virtual size)] of the volumes Proxmox VE lists on
    the storages `sids` of mountpoint mp that could still grow: qcow2 and raw with a size, no
    base image (nothing writes to it). None when a list could not be read: the disk scan of
    the same look tells that already."""
    from pegaprox.core import ocfs2_provision
    order = ocfs2_provision._order(look)
    out = []
    for sid in sorted(sids):
        at = look.on_mounts[sid]
        offered = ocfs2_eval.storage_nodes(at['entry'])
        got = None
        for n in ([n for n in order if n in offered] + [n for n in order if n not in offered])[:3]:
            got = look.cluster_list(f"/nodes/{quote(n, safe='')}/storage/{quote(str(sid), safe='')}/content")
            if got is not None:
                break
        if got is None:
            return None
        rel = at['path'][len(mp):].strip('/')
        for v in got:
            volid, size = v.get('volid'), v.get('size')
            if v.get('content') != 'images' or v.get('format') not in ('qcow2', 'raw') or not isinstance(volid, str) \
                    or type(size) is not int or size <= 0:
                continue
            # a linked clone is <base>/<vmid>/<name>: its file is the last two parts
            name = volid.split(':', 1)[-1].split('/')[-2:]
            if len(name) != 2 or name[1].startswith('base-'):
                continue
            out.append((sid, volid[:255], '/'.join(([rel] if rel else []) + ['images'] + name), size))
    return out


def _users(guests, sids):
    """{(storage, vmid/name): [(guest, writes directly)]} of the VM drives on the storages
    `sids`. efidisk0 runs with cache=writeback whatever its drive says."""
    out = {}
    for g in guests or ():
        if not isinstance(g, dict) or not isinstance(g.get('config'), dict) or (g.get('type') or 'qemu') != 'qemu':
            continue
        for key, val in g['config'].items():
            if not isinstance(val, str) or not (ocfs2_eval.DISK_KEY.match(key)
                                                or ocfs2_eval.SPECIAL_DISK_KEY.match(key)):
                continue
            vol, opts = ocfs2_eval.drive_options(val)
            sid = vol.split(':', 1)[0] if ':' in vol else None
            if sid not in sids or opts.get('media') == 'cdrom':
                continue
            name = '/'.join(vol.split(':', 1)[1].split('/')[-2:])
            direct = bool(ocfs2_eval.DISK_KEY.match(key)) and opts.get('cache') in DIRECT_CACHE
            out.setdefault((sid, name), []).append((g, direct))
    return out


def growing_items(look):
    """(items, unknown): images_growing per datastore, the qcow2 and raw images whose file is
    shorter than their virtual size. qcow2 puts new clusters at the end of its file, and on
    the current kernels a direct write that allocates past the end can be lost; an image with
    its full length (metadata, falloc, full, raw) takes them inside its file. Critical while a
    running guest writes to one with O_DIRECT, a warning otherwise. The lengths come from the
    probe, the virtual sizes from the content list of the same look; a datastore with images
    to judge whose lengths no node listed is unknown."""
    out, unknown = [], []
    if look.guests is None:
        return out, unknown
    for ds in look.domain.get('datastores') or []:
        mp = ocfs2_eval._norm(ocfs2_eval._mountpoint(ds))
        sids = {sid for sid, at in (look.on_mounts or {}).items() if at.get('mountpoint') == mp
                and not ocfs2_eval.storage_disabled(at.get('entry') or {})}
        if not mp or not sids:
            continue
        # the probe first: a datastore it lists no image of has nothing to judge, and needs no list
        files, why = _lengths(look, mp)
        if files == {} or (files is None and why is None):
            continue
        rows = _image_rows(look, sids, mp)
        if not rows:
            continue
        sid = ds.get('storeid')
        if files is None:
            unknown.append(_unknown(None, f'image lengths of {sid}', why))
            continue
        users = _users(look.guests, sids)
        growing, guests, alone = [], {}, 0
        for st, volid, rel, size in rows:
            length = files.get(rel)
            if length is None or length >= size:
                continue
            growing.append(volid)
            mine = users.get((st, '/'.join(rel.split('/')[-2:]))) or ()
            alone += not mine
            for g, direct in mine:
                running = g.get('status') in ocfs2_eval.GUEST_RUNS and not g.get('template')
                e = guests.setdefault(g.get('vmid'), {'vmid': g.get('vmid'), 'name': None, 'running': False,
                                                      'direct': False})
                name = g['config'].get('name')
                e['name'] = name[:64] if isinstance(name, str) else None
                e['running'] = e['running'] or running
                e['direct'] = e['direct'] or (running and direct)
        if not growing:
            continue
        named = sorted(guests.values(), key=lambda e: (not e['direct'], not e['running'], str(e['vmid'])))
        said = [f"VM {e['vmid']}" + (f" ({e['name'] or '?'}{', running' if e['running'] else ''})"
                                      if e['name'] or e['running'] else '') for e in named[:GROWING_NAMED]]
        if len(named) > GROWING_NAMED:
            said.append(f'{len(named) - GROWING_NAMED} more')
        if alone:
            said.append(f'{alone} without a guest')
        sev = 'critical' if any(e['direct'] for e in named) else 'warning'
        out.append(item('images_growing', sev,
                        f"{len(growing)} disk image(s) on {sid} are shorter than their virtual size, so they still "
                        f"grow at their end: {', '.join(said)}. On the current kernels a growing image with cache=none "
                        f"or directsync can lose writes and show old data of deleted files; the preallocation of the "
                        f"datastore does not change images made before. Move them to a datastore with metadata "
                        f"preallocation (Move disk, while the guest runs), or with the guest stopped convert them "
                        f"(qemu-img convert -O qcow2 -o preallocation=metadata) or extend the file to the fully "
                        f"allocated size qemu-img measure gives (truncate -s '>'<size>, which only extends); see the guide.",
                        storage=sid, count=len(growing), running=sum(1 for e in named if e['running']),
                        vmids=sorted((e['vmid'] for e in named), key=str)[:VMIDS_MAX],
                        guests=[{k: e[k] for k in ('vmid', 'name', 'running')} for e in named][:GROWING_MAX],
                        volumes=sorted(growing)[:GROWING_MAX]))
    return out, unknown


def _qcow2_drives(cfg, sids):
    """[(key, storage, volume, writes directly)] of the qcow2 drives of a VM config on the
    storages `sids`; cd-roms left out. efidisk0 runs with cache=writeback whatever its drive says."""
    out = []
    for key, val in sorted((cfg or {}).items()):
        if not isinstance(val, str) or not (ocfs2_eval.DISK_KEY.match(key) or ocfs2_eval.SPECIAL_DISK_KEY.match(key)):
            continue
        vol, opts = ocfs2_eval.drive_options(val)
        sid = vol.split(':', 1)[0] if ':' in vol else None
        if sid not in sids or opts.get('media') == 'cdrom':
            continue
        if not (vol.endswith('.qcow2') or opts.get('format') == 'qcow2'):
            continue
        direct = bool(ocfs2_eval.DISK_KEY.match(key)) and opts.get('cache') in DIRECT_CACHE
        out.append((key, sid, vol[:255], direct))
    return out


def snapshot_items(look):
    """snapshots_expose_writes per datastore: the VMs with a qcow2 disk on a storage of it that
    keeps snapshots inside the qcow2, and a snapshot (Proxmox VE names the newest as `parent`
    in the current config, which the look reads anyway). A snapshot shares every cluster of
    the image, so the first write into one takes a new cluster at the end of the file, also
    with metadata preallocation, and on the current kernels a growing image written with
    O_DIRECT can lose writes. Critical while such a guest runs with cache none or directsync
    on one of those disks, as images_growing. A volume-chain storage is left out: each
    snapshot there gets an overlay of its own, made with the preallocation of the storage."""
    out = []
    if not look.guests:
        return out
    for ds in look.domain.get('datastores') or []:
        mp = ocfs2_eval._norm(ocfs2_eval._mountpoint(ds))
        sids = {sid for sid, at in (look.on_mounts or {}).items() if at.get('mountpoint') == mp
                and ocfs2_eval.snapshot_mode(at.get('entry') or {}) == 'internal'}
        if not mp or not sids:
            continue
        named, vols = [], set()
        for g in look.guests:
            if not isinstance(g, dict) or (g.get('type') or 'qemu') != 'qemu' or not isinstance(g.get('config'), dict):
                continue
            parent = g['config'].get('parent')
            drives = _qcow2_drives(g['config'], sids) if isinstance(parent, str) and parent.strip() else []
            if not drives:
                continue
            running = g.get('status') in ocfs2_eval.GUEST_RUNS and not g.get('template')
            name = g['config'].get('name')
            named.append({'vmid': g.get('vmid'), 'name': name[:64] if isinstance(name, str) else None,
                          'running': running, 'direct': running and any(d for _k, _s, _v, d in drives),
                          'snapshot': parent.strip()[:40]})
            vols.update(v for _k, _s, v, _d in drives)
        if not named:
            continue
        sid = ds.get('storeid')
        named.sort(key=lambda e: (not e['direct'], not e['running'], str(e['vmid'])))
        said = [f"VM {e['vmid']} ({e['name'] or '?'}{', running' if e['running'] else ''}, snapshot {e['snapshot']})"
                for e in named[:GROWING_NAMED]]
        if len(named) > GROWING_NAMED:
            said.append(f'{len(named) - GROWING_NAMED} more')
        out.append(item('snapshots_expose_writes', 'critical' if any(e['direct'] for e in named) else 'warning',
                        f"{len(named)} VM(s) with internal snapshots have qcow2 disks on {sid}: {', '.join(said)}. "
                        f"While a snapshot exists, the first write into each cluster it shares takes a new cluster at "
                        f"the end of the image, also with metadata preallocation (measured on the lab on 06.12.2026: "
                        f"256 MiB written after a snapshot grew a metadata image 256 MiB past its length), and on the "
                        f"current kernels a growing image with cache=none or directsync can lose writes. Delete a "
                        f"snapshot when it is not needed; storages with snapshots as volume chains keep each snapshot "
                        f"in its own preallocated overlay.",
                        storage=sid, count=len(named), running=sum(1 for e in named if e['running']),
                        vmids=sorted((e['vmid'] for e in named), key=str)[:VMIDS_MAX],
                        guests=[{k: e[k] for k in ('vmid', 'name', 'running', 'snapshot')}
                                for e in named][:GROWING_MAX],
                        volumes=sorted(vols)[:GROWING_MAX]))
    return out


# what the answer of a snapshot says when it lands inside a qcow2 on OCFS2
SNAPSHOT_WARNING = ('VM {vmid} has qcow2 disks on the OCFS2 storage(s) {where}, which keep snapshots inside the qcow2. '
                    'While this snapshot exists, writes to those disks take new space at the end of each image again, '
                    'also with metadata preallocation, and on the current kernels a growing image written with '
                    'cache=none or directsync can lose writes. Delete the snapshot when it is not needed; storages '
                    'with snapshots as volume chains keep each snapshot in its own preallocated overlay.')


def _chain_storage(mgr, cluster_id, sid):
    """Whether the PVE storage sid keeps snapshots as volume chains: what Proxmox VE says of it,
    else the managed datastore of that name, else not (internal, the default)."""
    from pegaprox.background import ocfs2_health
    st, entry = ocfs2_health.pve_read(mgr, f"/storage/{quote(sid, safe='')}")
    if st == 200 and isinstance(entry, dict):
        return ocfs2_eval.snapshot_mode(entry) == 'volume-chain'
    try:
        for d in ocfs2_state.list_domains(cluster_id):
            for ds in d.get('datastores') or ():
                if ds.get('storeid') == sid:
                    return ds.get('snapshot_mode') == 'volume-chain'
    except Exception as e:
        log.debug(f"[OCFS2] datastores of {cluster_id} unreadable: {e}")
    return False


SNAPSHOT_WARNING_CODE = 'ocfs2_snapshot_in_qcow2'


def snapshot_warning(mgr, cluster_id, node, vmid, vm_type):
    """The warning for the answer of a snapshot just taken of a VM with a qcow2 disk on an OCFS2
    storage that keeps snapshots inside the qcow2, None for any other: {'warning' (the English
    text), 'warning_code', 'warning_params' {vmid, storages}}, the code and params for a UI to
    say it in its own language. Asks Proxmox VE nothing on a cluster without OCFS2 storages,
    and never raises: a snapshot that was taken stays a success whatever this could read."""
    if vm_type != 'qemu':
        return None
    try:
        from pegaprox.background import ocfs2_aio
        from pegaprox.core import ocfs2_fill
        known = ocfs2_aio.ocfs2_storages(cluster_id)
        if not known:
            return None
        cfg = ocfs2_fill._config(mgr, node, vmid, 'qemu')
        on = sorted({sid for _k, sid, _v, _d in _qcow2_drives(cfg, known)})
        inside = [sid for sid in on if not _chain_storage(mgr, cluster_id, sid)]
        if not inside:
            return None
        return {'warning': SNAPSHOT_WARNING.format(vmid=int(vmid), where=', '.join(inside)),
                'warning_code': SNAPSHOT_WARNING_CODE, 'warning_params': {'vmid': int(vmid), 'storages': inside}}
    except Exception as e:
        log.debug(f"[OCFS2] snapshot warning of {vmid} not worked out: {type(e).__name__}: {e}")
        return None


def paused_items(look, stores):
    """The guests QEMU stopped after an I/O error on a disk on the datastores (werror or
    rerror stop, which the domain's pause on error sets; Proxmox VE lists them as io-error).
    Such a guest never goes on by itself: a warning while its node cannot use the datastore,
    critical once it can and only a resume is missing (lab: VM paused at +31 s of a path loss
    on its node, still paused 20 s after the paths were back)."""
    rows = {}
    for g, _key, _vol, _opts, sid in ocfs2_eval.qemu_drives(look.guests, set(stores)):
        if g.get('status') != 'io-error' or g.get('template'):
            continue
        p = (look.readable or {}).get(g.get('node'))
        works = p is not None and _works(p, stores[sid])
        row = rows.setdefault(g.get('vmid'), {'node': g.get('node'), 'back': True})
        row['back'] = row['back'] and works
    out = []
    for back in (True, False):
        ids = sorted(v for v, r in rows.items() if r['back'] is back)
        if not ids:
            continue
        named = ', '.join(f"VM {v} on {rows[v]['node']}" for v in ids[:8]) + (' ...' if len(ids) > 8 else '')
        if back:
            out.append(item('guests_paused_on_error_back', 'critical',
                            f'QEMU stopped {len(ids)} guest(s) after an I/O error on a disk on the datastores, and '
                            f'their node can use the datastore again: {named}. A guest stopped this way does not go '
                            f'on by itself: resume it (Resume in its menu, or qm resume on its node).',
                            vmids=ids[:ocfs2_eval.HINT_VMIDS_MAX], count=len(ids)))
        else:
            out.append(item('guests_paused_on_error', 'warning',
                            f'QEMU stopped {len(ids)} guest(s) after an I/O error on a disk on the datastores: '
                            f'{named}. They keep their state while their node cannot use the datastore; once it '
                            f'can, resume each one (Resume in its menu). None goes on by itself.',
                            vmids=ids[:ocfs2_eval.HINT_VMIDS_MAX], count=len(ids)))
    return out


def disk_option_items(guests, stores, pause_on_error, running=None):
    """(items, fixable) for the disks on managed datastores: no discard where the datastore
    takes guest TRIM, no werror or rerror where the domain pauses guests on an I/O error.
    An explicit discard=ignore, or an error policy the admin set to something else, stays
    the admin's and is neither counted nor fixed. fixable {'discard'|'error_policy':
    {vmid: [drive]}} is what the drive fix may change. running {node: the probe's qemu
    section}: a disk whose config names both, but whose QEMU was started without them, waits
    for a stop and start (disk_error_policy_restart); nothing to fix in its config."""
    found, fix = {}, {'discard': {}, 'error_policy': {}}
    for g, key, _vol, opts, sid in ocfs2_eval.qemu_drives(guests, set(stores)):
        vmid = g.get('vmid')
        if stores[sid].get('guest_trim') and 'discard' not in opts:
            found.setdefault(('datastore_disks_without_discard', sid), []).append(vmid)
            if len(fix['discard']) < FIXABLE_MAX or vmid in fix['discard']:
                fix['discard'].setdefault(vmid, []).append(key)
        if pause_on_error and ('werror' not in opts or 'rerror' not in opts):
            found.setdefault(('disk_error_policy', sid), []).append(vmid)
            if len(fix['error_policy']) < FIXABLE_MAX or vmid in fix['error_policy']:
                fix['error_policy'].setdefault(vmid, []).append(key)
        elif pause_on_error and _runs_without(g, key, opts, running):
            found.setdefault(('disk_error_policy_restart', sid), []).append(vmid)
    return ocfs2_eval.counted_items(found, DISK_TEXT), fix


def _runs_without(g, key, opts, running):
    """Whether the QEMU of a guest runs drive `key` with another werror or rerror than its
    config names. MK Dec 2026 - after the drive fix of a running VM in the lab the config had
    werror=stop and rerror=stop at once (Proxmox VE keeps no pending change for them), the
    status stopped listing the disks, and QEMU ran on with neither until a stop and start.
    False where it cannot be told: the node not read, the VM not running there, a drive
    plugged in after the start (it is not on the command line)."""
    q = (running or {}).get(g.get('node'))
    if not isinstance(q, dict) or q.get('state') != 'ok':
        return False
    drive = ((q.get('vms') or {}).get(g.get('vmid')) or {}).get(key)
    if drive is None:
        return False
    return drive['werror'] != opts.get('werror') or drive['rerror'] != opts.get('rerror')


def _states(readable, sid, unknown):
    """{node: {KEY: value}} of the trim state each readable node keeps of a datastore."""
    out = {}
    for n, p in sorted(readable.items()):
        ts = p.get('trim_state') or {}
        if ts.get('state') != 'ok':
            unknown.append(_unknown(n, f'trim state of {sid}', ts.get('error')))
            continue
        st = (ts.get('states') or {}).get(sid)
        if st:
            out[n] = st
    return out


def _int_of(v):
    return int(v) if isinstance(v, str) and _DIGITS.fullmatch(v) else None


def _parts_of(states, last_at, by):
    """{'parts', 'first', 'done'} of the trim the stamp names, from the state of the node
    that ran it, or None. A node that found the stamp keeps its time but trimmed nothing; of
    a pass a slow part ended it notes how far that one got (node bundle 11), which keeps the
    pass in sight once the node that ran it has run again."""
    def parts(st):
        got = {k: _int_of(st.get(k.upper())) for k in ('parts', 'first', 'done')}
        if not got['parts'] or not got['first'] or got['first'] > got['parts'] or got['done'] is None \
                or got['done'] > got['parts']:
            return None
        return got
    st = states.get(by) if by else None
    if st and st.get('RESULT') in ('trimmed', 'slow') and _int_of(st.get('LAST_AT')) == last_at:
        return parts(st)
    for n, st in sorted(states.items()):
        if st.get('RESULT') == 'done-elsewhere' and _int_of(st.get('LAST_AT')) == last_at and \
                (st.get('LAST_BY') or None) == by:
            got = parts(st)
            if got and got['done'] < got['parts']:
                return got
    return None


def reclaim_items(datastores, readable, now):
    """(items, unknown, {storeid: trim view}) of the daily trim of managed datastores. A node
    that could not be read never makes trim_overdue go away: the newest trim the others
    know counts, and the node is unknown."""
    out, unknown, view = [], [], {}
    daily = [ds for ds in datastores if ds.get('space_reclaim', 'daily') == 'daily']
    timers, units_read = [], True
    for n, p in sorted(readable.items()):
        if not _ok(p, 'units'):
            units_read = False
            continue
        u = (p['units'].get('units') or {}).get('pegaprox-ocfs2-trim.timer') or {}
        timers.append(u.get('enabled') in ('enabled', 'enabled-runtime', 'static'))
    if daily and readable and units_read and timers and not any(timers):
        out.append(item('trim_timer_missing', 'warning',
                        'No domain node has pegaprox-ocfs2-trim.timer enabled: freed space is not returned to the '
                        'array. "Update node scripts" enables it.'))
    for ds in datastores:
        sid = ds.get('storeid')
        if ds.get('space_reclaim', 'daily') == 'off':
            out.append(item('trim_off', 'info', f'The daily trim of {sid} is off: what its guests free stays '
                                                f'allocated on the array.', storage=sid))
            continue
        known = [ocfs2_eval.unmap_supported(p, ds.get('wwid')) for p in readable.values()]
        if known and all(k is False for k in known):
            out.append(item('trim_unsupported', 'info', f'The LUN of {sid} takes no UNMAP: the array keeps what '
                                                        f'is freed.', storage=sid))
            continue
        states = _states(readable, sid, unknown)
        last = max(((_int_of(st.get('LAST_AT')), n) for n, st in states.items() if _int_of(st.get('LAST_AT'))),
                   default=None)
        newest = max(((_int_of(st.get('AT')) or 0, n) for n, st in states.items()), default=None)
        t = {'last_at': None, 'last_by': None, 'last_bytes': None, 'parts': None,
             'result': states[newest[1]].get('RESULT') if newest else None}
        if last:
            st = states[last[1]]
            by = st.get('LAST_BY') if ocfs2_state.NODE_RE.fullmatch(str(st.get('LAST_BY') or '')) else None
            t.update(last_at=last[0], last_by=by, last_bytes=_int_of(st.get('LAST_BYTES')),
                     parts=_parts_of(states, last[0], by))
            said = [_size(t['last_bytes'])] if t['last_bytes'] is not None else []
            if t['parts']:
                p = t['parts']
                said.append(f"{p['done']} of {p['parts']} part(s) from part {p['first']}" if p['done'] < p['parts']
                            else f"all {p['parts']} part(s)")
            said = f" ({', '.join(said)})" if said else ''
            out.append(item('trim_last', 'info', f"Free space of {sid} went back to the array "
                                                 f"{_ago(max(0, int(now) - last[0]))} by {by or 'a node'}{said}.",
                            storage=sid, last_at=last[0], node=by))
        view[sid] = t
        # the node that ran a pass a slow part ended has run again since (the others' runs keep
        # its parts): the pass is still open, and the warning stays until one ends whole
        p = t['parts']
        if last and p and p['done'] < p['parts'] and now - last[0] <= TRIM_FAILED_RECENT_S and \
                not any(st.get('RESULT') == 'slow' and _int_of(st.get('LAST_AT')) == last[0] for st in states.values()):
            out.append(item('trim_slow', 'warning',
                            f"The trim of {sid} by {t['last_by'] or 'a node'} stopped early after {p['done']} of "
                            f"{p['parts']} part(s) from part {p['first']}; the next night goes on after it. "
                            f"Allocating writes on every node wait while a part is trimmed, and the array takes "
                            f"discards slowly; if every night stops early, switch the daily trim of {sid} off and "
                            f"trim it at a quiet time.", node=t['last_by'], storage=sid))
        for n, st in sorted(states.items()):
            at = _int_of(st.get('AT'))
            if st.get('RESULT') == 'failed' and at and now - at <= TRIM_FAILED_RECENT_S:
                why = re.sub(r'[^\x20-\x7e]', '?', str(st.get('ERROR') or 'no reason given'))[:160]
                out.append(item('trim_failed', 'warning', f'The trim of {sid} failed on {n}: {why}', node=n,
                                storage=sid))
            elif st.get('RESULT') == 'slow' and at and now - at <= TRIM_FAILED_RECENT_S:
                why = re.sub(r'[^\x20-\x7e]', '?', str(st.get('ERROR') or 'a part took too long'))[:160]
                out.append(item('trim_slow', 'warning',
                                f'The trim of {sid} on {n} stopped early: {why}. Allocating writes on every node '
                                f'wait while a part is trimmed, and the array takes discards slowly. Each night goes '
                                f'on where the last one stopped, so a whole pass takes several nights; if every night '
                                f'stops early, switch the daily trim of {sid} off and trim it at a quiet time.',
                                node=n, storage=sid))
        made = _epoch(ds.get('created_at'))
        if any(known) and made is not None and now - made > TRIM_OVERDUE_S and \
                (last is None or now - last[0] > TRIM_OVERDUE_S):
            when = 'never' if last is None else f'last {_ago(int(now) - last[0])}'
            out.append(item('trim_overdue', 'warning', f'Freed space of {sid} was returned to the array {when}; the '
                                                       f'daily trim should have run.', storage=sid))
    return out, unknown, view


def _polling(mpx):
    txt = ((mpx.get('config') or {}).get('defaults') or {}).get('polling_interval')
    return int(txt) if isinstance(txt, str) and txt.isdigit() else ocfs2_eval.DEFAULT_POLLING


def _mp_setting(mpx, key):
    cfg = mpx.get('config') or {}
    return (cfg.get('overrides') or {}).get(key) or (cfg.get('defaults') or {}).get(key)


def apd_items(domain, readable):
    """(items, view) of what decides whether a node that loses its SAN removes itself."""
    out = []
    wwids = _domain_wwids(domain)
    for n, p in sorted(readable.items()):
        mpx = p.get('mp_extra') or {}
        if mpx.get('state') == 'ok' and mpx.get('running'):
            q = mpx.get('queueing') or {}
            forever = [w for w in wwids if (q.get(w) or {}).get('kind') == 'queue']
            if forever:
                out.append(item('apd_queue_forever', 'critical',
                                f"On {n}, {len(forever)} LUN(s) of the domain queue I/O forever (no_path_retry queue): "
                                f"a node that loses only such a LUN never fences, its guests on the datastore freeze "
                                f"and HA does not move them. Set no_path_retry to a number in the overrides section "
                                f"(a device entry beats defaults).", node=n, wwids=forever))
            poll = _polling(mpx)
            # a map without a working path has used up its retries: it says what happens now, not
            # what is set, and the LUN's own codes tell that it is gone
            mp = p.get('multipath') or {}
            here = {d['wwid'] for d in mp.get('devices') or () if d.get('active_paths')} \
                if mp.get('state') == 'ok' else set(wwids)
            short = [w for w in wwids if w in here and ((q.get(w) or {}).get('kind') == 'fail' or
                     ((q.get(w) or {}).get('kind') == 'retry' and (q[w].get('checks') or 0) * poll < APD_QUEUE_MIN_S))]
            if short:
                out.append(item('apd_queue_short', 'warning',
                                f'On {n}, {len(short)} LUN(s) turn a path loss of more than {APD_QUEUE_MIN_S} s into '
                                f'I/O errors: OCFS2 remounts read-only on that node during a controller failover.',
                                node=n, wwids=short))
            if str(_mp_setting(mpx, 'queue_without_daemon') or '').strip('"') == 'yes':
                out.append(item('mp_queue_without_daemon', 'warning',
                                f'{n} has queue_without_daemon yes: while multipathd is stopped a lost path queues '
                                f'forever and the node never fences.', node=n))
        cf = p.get('configfs') or {}
        c = (cf.get('clusters') or {}).get(domain.get('cluster_name')) if cf.get('state') == 'ok' else None
        fence = (c or {}).get('fence_method')
        if fence and fence != 'reset':
            out.append(item('fence_method_not_reset', 'warning',
                            f'o2cb on {n} fences with {fence}, not reset: the restart then waits for kernel.panic.',
                            node=n, fence_method=fence))
    view = None
    thr = domain.get('threshold')
    if type(thr) is int:
        dead = ocfs2_eval.dead_time(thr)
        view = {'dead_time_s': dead, 'ha_recovery_s': ocfs2_eval.HA_RECOVERY_S}
        out.append(item('apd_reaction', 'info',
                        f'A node that loses every SAN path fences itself after about {dead} s; HA restarts its '
                        f'guests about {ocfs2_eval.HA_RECOVERY_S} s later.', dead_time_s=dead))
    out.extend(_partial_arrays(domain))
    return out, view


def _partial_arrays(domain):
    """Arrays whose loss alone fences nobody: they carry fewer than half the regions."""
    regions = domain.get('regions') or []
    labels = [r.get('array_key') or '' for r in regions]
    if not regions or not all(labels):
        return []
    on_array = {}
    for lun in domain.get('luns') or []:
        if lun.get('array_key'):
            on_array.setdefault(lun['array_key'], 0)
    for a in labels:
        on_array[a] = on_array.get(a, 0) + 1
    if len(on_array) < 2:
        return []
    # o2hb fences once at least half of the regions fail
    weak = sorted(a for a, k in on_array.items() if 2 * k < len(regions))
    if not weak:
        return []
    # each of them on its own, not all of them together
    which = weak[0] if len(weak) == 1 else f'either {weak[0]} or {weak[1]}' if len(weak) == 2 else \
        f"any one of {', '.join(weak[:-1])} or {weak[-1]}"
    return [item('apd_partial_array', 'info',
                 f"Losing {which} alone does not fence a node ({len(regions)} regions in all): its datastores "
                 f"there then hang or turn read-only on that node, and HA moves nothing.", arrays=weak)]


def _ha_vmid(sid):
    kind, _sep, num = str(sid or '').partition(':')
    return int(num) if kind == 'vm' and num.isdigit() else None


def _nodes_of(text):
    return {n.split(':', 1)[0].strip() for n in str(text or '').split(',') if n.strip()}


def ha_items(look):
    """(items, unknown, coverage) of the HA coverage of the guests on the datastores. Read
    only when there is a guest whose state the guest list tells: one HA list per cluster and
    cycle (Look.cluster_list). A list that cannot be read is unknown and takes nothing away."""
    domain = look.domain
    judged = [g for g in look.guests or () if isinstance(g, dict) and (g.get('type') or 'qemu') == 'qemu'
              and not g.get('template') and (g.get('status') in _RUNS or g.get('status') == 'stopped')]
    if not judged:
        return [], [], None
    res = look.cluster_list('/cluster/ha/resources')
    if res is None:
        return [], [_unknown(None, 'HA resources', 'the HA resource list could not be read')], None
    by_vmid = {}
    for r in res:
        v = _ha_vmid(r.get('sid'))
        if v is not None:
            by_vmid[v] = r
    covered = {g['vmid'] for g in judged if g['vmid'] in by_vmid and by_vmid[g['vmid']].get('state') != 'ignored'}
    running = sorted(g['vmid'] for g in judged if g['status'] in _RUNS and g['vmid'] not in covered)
    stopped = sorted(g['vmid'] for g in judged if g['status'] == 'stopped' and g['vmid'] not in covered)
    expected = look.managed and domain.get('ha_expected', True) is not False
    out, unknown = [], []
    if running:
        out.append(item('guests_without_ha', 'warning' if expected else 'info',
                        f'{len(running)} running guest(s) on these datastores are no HA resources (or HA ignores '
                        f'them): when their node fences itself they stay down.', count=len(running),
                        vmids=running[:VMIDS_MAX]))
    if stopped:
        out.append(item('guests_stopped_without_ha', 'info',
                        f'{len(stopped)} stopped guest(s) on these datastores are no HA resources.',
                        count=len(stopped), vmids=stopped[:VMIDS_MAX]))
    low = sorted(v for v in covered if _max_restart(by_vmid[v]) < 2)
    if low:
        out.append(item('ha_max_restart_low', 'info',
                        f'{len(low)} HA guest(s) on these datastores have max_restart below 2: a start that fails '
                        f'once during the recovery of a dead node is not tried again.', count=len(low),
                        vmids=low[:VMIDS_MAX]))
    if covered:
        out.extend(ocfs2_eval.ha_timing_items(domain.get('threshold')))
        r_items, r_unknown = _rule_items(look, covered, by_vmid)
        out.extend(r_items)
        unknown.extend(r_unknown)
    return out, unknown, {'running_without_ha': len(running), 'stopped_without_ha': len(stopped),
                          'vmids': running[:VMIDS_MAX]}


def _max_restart(r):
    try:
        return int(r.get('max_restart', 1))
    except (TypeError, ValueError):
        return 1


def _rule_items(look, covered, by_vmid):
    """HA guests whose recovery Proxmox VE may place on a node outside the domain, where the
    datastores are not mounted. Only when the cluster has such nodes: PVE 9 node-affinity
    rules, the HA groups of PVE 8 where the rules list does not exist."""
    inside = set(look.domain.get('nodes') or {})
    names = {e.get('node') or e.get('name') for e in look.cluster_nodes or () if isinstance(e, dict)}
    if not names - inside - {None}:
        return [], []
    rules = look.cluster_list('/cluster/ha/rules')
    bad = []
    if rules is not None:
        for v in sorted(covered):
            mine = [r for r in rules if r.get('type') == 'node-affinity' and not str(r.get('disable') or '0') in
                    ('1', 'true') and f'vm:{v}' in {s.strip() for s in str(r.get('resources') or '').split(',')}]
            # held by a strict rule, and no rule that names it lets HA out of the domain
            strict = any(str(r.get('strict') or '0') in ('1', 'true') for r in mine)
            if not strict or any(_nodes_of(r.get('nodes')) - inside for r in mine):
                bad.append(v)
    else:
        groups = look.cluster_list('/cluster/ha/groups')
        if groups is None:
            return [], [_unknown(None, 'HA rules', 'neither the HA rules nor the HA groups could be read')]
        by_name = {g.get('group'): g for g in groups}
        for v in sorted(covered):
            g = by_name.get(by_vmid[v].get('group'))
            if g is None or str(g.get('restricted') or '0') not in ('1', 'true') or \
                    not _nodes_of(g.get('nodes')) <= inside:
                bad.append(v)
    if not bad:
        return [], []
    return [item('ha_rule_outside_domain', 'warning',
                 f'{len(bad)} HA guest(s) on these datastores are not held to the domain nodes by a strict '
                 f'node-affinity rule (a restricted group on Proxmox VE 8): HA may restart them on a node '
                 f'without the datastores.', count=len(bad), vmids=bad[:VMIDS_MAX])], []


# --- multipath per array ---------------------------------------------------------------------

def _grouping(groups):
    total = sum(len(g['paths']) for g in groups)
    if total <= 1:
        return 'single'
    if len(groups) == 1:
        return 'multibus'
    if all(len(g['paths']) == 1 for g in groups):
        return 'failover'
    return 'grouped'


def _entry_for(devices, vendor, model, unknown, array):
    """The device entries that match a slave, merged key by key in their order (a later
    entry wins, as multipath-tools reads them); None when none matches."""
    merged, hit = {}, False
    for e in devices or ():
        try:
            ok = re.search(e.get('vendor') or '', vendor or '') and re.search(e.get('product') or '', model or '')
        except re.error:
            if not any(u['what'] == f'device entry of {array}' for u in unknown):
                unknown.append(_unknown(None, f'device entry of {array}', 'a pattern of it does not compile'))
            continue
        if ok:
            hit = True
            merged.update(e)
    return merged if hit else None


def _queue_of(mpx, wwid):
    """(text, seconds or None for forever) of how a map queues without paths."""
    q = ((mpx or {}).get('queueing') or {}).get(wwid) or {}
    if q.get('kind') == 'queue':
        return 'queue', None
    if q.get('kind') == 'fail':
        return 'fail', 0
    if q.get('kind') == 'retry':
        return str(q.get('checks')), (q.get('checks') or 0) * _polling(mpx)
    return None, None


MP_TEXT = {
    'mp_alua_mixed_group': 'a path group of {wwids} on {nodes} holds an optimized and a non-optimized or standby '
                           'path: I/O also goes to the controller that does not own the LUN.',
    'mp_one_path_per_group': '{wwids} on {nodes} run one path per group: one path carries all I/O. Set '
                             'path_grouping_policy group_by_prio (or multibus) in the device or overrides section.',
    'mp_prio_flat': 'every path of {wwids} on {nodes} has the same priority although ALUA tells optimized from '
                    'non-optimized: the groups are not ordered by it.',
    'mp_group_switching': 'the path groups of {wwids} on {nodes} switched {moves} time(s) since the last look: the '
                          'paths ping-pong.',
    'mp_failback_manual': '{wwids} on {nodes} fail back by hand only (failback manual): after a controller returns '
                          'the I/O stays on the non-optimized paths.',
    'mp_differs_from_array': "{wwids} on {nodes} run otherwise than the array's device entry asks ({what}).",
    'mp_no_device_entry': 'no device entry matches the array of {wwids} on {nodes}: the multipath defaults apply.',
}
MP_WARN = ('mp_alua_mixed_group', 'mp_one_path_per_group', 'mp_prio_flat', 'mp_group_switching')


def multipath_items(domain, readable, previous=None):
    """(items, unknown, switches, summary) of how dm-multipath runs the domain's LUNs, per
    array (vendor and model of the paths) and code. switches {node: {wwid: count}} goes into
    the next look; summary {wwid: {node: {grouping, selector, paths, optimized, alua,
    queue_s, failback}}}."""
    wwids = _domain_wwids(domain)
    found, unknown, switches, summary = {}, [], {}, {}
    totals = {}

    def note(code, array, node, wwid, **more):
        f = found.setdefault((code, array), {'nodes': set(), 'wwids': set(), 'what': set(), 'moves': 0})
        f['nodes'].add(node)
        f['wwids'].add(wwid)
        f['what'] |= set(more.get('what') or ())
        f['moves'] = max(f['moves'], more.get('moves', 0))

    for n, p in sorted(readable.items()):
        mp = p.get('multipath') or {}
        if mp.get('state') == 'ok':
            for dev in mp.get('devices') or []:
                if dev.get('wwid') in wwids:
                    totals.setdefault(dev['wwid'], {})[n] = dev.get('total_paths')
        if not wwids:
            continue
        pol = p.get('mp_policy') or {}
        if pol.get('state') != 'ok':
            unknown.append(_unknown(n, 'multipath policy', pol.get('error')))
            continue
        if not pol.get('running') or not _ok(p, 'blockdev'):
            continue
        mpx = p.get('mp_extra') if _ok(p, 'mp_extra') else None
        for w in wwids:
            m, bd = (pol.get('maps') or {}).get(w), p['blockdev']['maps'].get(w)
            if not m or not bd or not m.get('groups'):
                continue
            slaves = {s.get('dev_t'): s for s in bd['slaves'] if s.get('dev_t')}
            first = bd['slaves'][0] if bd['slaves'] else {}
            array = f"{(first.get('vendor') or '?').strip()} {(first.get('model') or '?').strip()}".strip()
            groups = m['groups']
            grouping = _grouping(groups)
            every = [x for g in groups for x in g['paths']]
            state = {x: (slaves.get(x) or {}).get('access_state') for x in every}
            alua = any((slaves.get(x) or {}).get('dh_state') == 'alua' and state[x] for x in every)
            opt = [x for x in every if state[x] == 'active/optimized']
            other = [x for x in every if state[x] in ('active/non-optimized', 'standby')]
            if alua and any(set(g['paths']) & set(opt) and set(g['paths']) & set(other) for g in groups):
                note('mp_alua_mixed_group', array, n, w)
            if grouping == 'failover' and ((not alua and len(every) >= 2) or (alua and len(opt) >= 2)):
                note('mp_one_path_per_group', array, n, w)
            prios = [(pol.get('paths') or {}).get(x, {}).get('prio') for x in every]
            if alua and opt and other and None not in prios and len(set(prios)) == 1:
                note('mp_prio_flat', array, n, w)
            now = m.get('switch_grp')
            if isinstance(now, int):
                switches.setdefault(n, {})[w] = now
                was = ((previous or {}).get(n) or {}).get(w)
                # a smaller count is a restarted multipathd, not a switch back
                if isinstance(was, int) and now - was >= MP_SWITCH_ALARM:
                    note('mp_group_switching', array, n, w, moves=now - was)
            if alua and len(groups) >= 2 and m.get('failback') == 'manual':
                note('mp_failback_manual', array, n, w)
            entry = _entry_for(pol.get('devices'), first.get('vendor'), first.get('model'), unknown, array)
            qtext, qsec = _queue_of(mpx, w)
            if entry is None:
                note('mp_no_device_entry', array, n, w)
            else:
                what = _differs(entry, groups, grouping, m, qtext)
                if what:
                    note('mp_differs_from_array', array, n, w, what=what)
            summary.setdefault(w, {})[n] = {'grouping': grouping, 'selector': groups[0]['selector'],
                                            'paths': len(every), 'optimized': len(opt), 'alua': alua,
                                            'queue_s': qsec, 'failback': m.get('failback')}
    out = []
    for (code, array), f in sorted(found.items()):
        text = MP_TEXT[code].format(wwids=', '.join(sorted(f['wwids'])), nodes=', '.join(sorted(f['nodes'])),
                                    what=', '.join(sorted(f['what'])), moves=f['moves'])
        out.append(item(code, 'warning' if code in MP_WARN else 'info', f'{array}: {text}', array=array,
                        nodes=sorted(f['nodes']), wwids=sorted(f['wwids'])))
    for w, per in sorted(totals.items()):
        if len({c for c in per.values() if c is not None}) > 1:
            said = ', '.join(f'{n} {c}' for n, c in sorted(per.items()))
            out.append(item('paths_differ_between_nodes', 'warning',
                            f'The nodes see {w} on different numbers of paths ({said}): zoning or LUN masking differs.',
                            wwid=w, paths=per))
    return out, unknown, switches, summary


def _differs(entry, groups, grouping, m, qtext):
    """The keys where what the kernel runs is not what the matching device entry asks."""
    out = []
    sel = (entry.get('path_selector') or '').split()
    if sel and groups and groups[0]['selector'] != sel[0]:
        out.append('path_selector')
    hw = (entry.get('hardware_handler') or '').split()
    if hw and hw[-1] != '0' and m.get('hwhandler') != hw[-1]:
        out.append('hardware_handler')
    fb = (entry.get('failback') or '').strip()
    if fb and m.get('failback') and fb != m['failback']:
        out.append('failback')
    pgp = (entry.get('path_grouping_policy') or '').strip()
    if pgp in ('failover', 'group_by_prio', 'multibus') and grouping in ('failover', 'multibus', 'grouped') and \
            (pgp == 'failover') != (grouping == 'failover'):
        out.append('path_grouping_policy')
    npr = (entry.get('no_path_retry') or '').strip()
    # a finite value against the entry is what the APD check recommends: only queue counts
    if npr and qtext == 'queue' and npr != 'queue':
        out.append('no_path_retry')
    return out


def refcount_items(domain, readable):
    """(items, {storeid: {'refcount', 'unwritten'}}) from what the mounted filesystems say,
    the superblock names the database kept where no node told."""
    out, view = [], {}
    for ds in domain.get('datastores') or []:
        uuid = str(ds.get('uuid') or '').replace('-', '').upper()
        feats = None
        for p in readable.values():
            fs = p.get('fs_state') or {}
            vol = (fs.get('volumes') or {}).get(uuid) if fs.get('state') == 'ok' else None
            if vol and vol.get('features') and vol['features'].get('refcount') is not None:
                feats = {'refcount': vol['features']['refcount'], 'unwritten': vol['features'].get('unwritten')}
                break
        if feats is None and ds.get('fs_features'):
            names = set(str(ds['fs_features']).split())
            feats = {'refcount': 'refcount' in names, 'unwritten': 'unwritten' in names}
        view[ds.get('storeid')] = feats
        if feats and feats['refcount'] is False:
            out.append(item('datastore_no_refcount', 'info',
                            f"{ds.get('storeid')} was formatted without the refcount feature: no fast clone there.",
                            storage=ds.get('storeid')))
        if feats and feats.get('unwritten') is False:
            out.append(item('datastore_no_unwritten', 'warning',
                            f"{ds.get('storeid')} was formatted without unwritten extents, which the direct I/O of "
                            f"the guests needs: add them with tunefs.ocfs2 --fs-features=unwritten while it is "
                            f"unmounted on every node.", storage=ds.get('storeid')))
    return out, view


def _trouble(p, ds):
    """The code of what keeps a datastore from working on a node, from that node's probe."""
    mp = ocfs2_eval._mountpoint(ds)
    mt = p.get('mounts') or {}
    if mt.get('state') == 'ok':
        m = next((x for x in mt.get('mounts') or [] if x.get('target') == mp), None)
        if m is None and not mt.get('more'):
            return 'datastore_not_mounted'
        if m is not None and (m.get('options') or {}).get('read_only'):
            return 'datastore_read_only'
        if m is not None and m.get('check') == 'hanging':
            return 'datastore_hanging'
    mpp = p.get('multipath') or {}
    if mpp.get('state') == 'ok' and ds.get('wwid'):
        dev = next((x for x in mpp.get('devices') or [] if x.get('wwid') == ds['wwid']), None)
        if dev is None:
            return 'lun_missing'
        if (dev.get('active_paths') or 0) < 1:
            return 'paths_failed'
    return None


def _works(p, ds):
    """Whether a node's probe shows the datastore usable there: mounted read-write and
    answering, and where it has a LUN, that LUN with an active path. MK Dec 2026 - unlike
    _trouble(), a mount or multipath part that could not be read is no answer here: Resume is
    offered only for what was seen to work."""
    mt = p.get('mounts') or {}
    if mt.get('state') != 'ok':
        return False
    m = next((x for x in mt.get('mounts') or [] if x.get('target') == ocfs2_eval._mountpoint(ds)), None)
    if m is None or (m.get('options') or {}).get('read_only') or m.get('check') != 'ok':
        return False
    if not ds.get('wwid'):
        return True
    mpp = p.get('multipath') or {}
    if mpp.get('state') != 'ok':
        return False
    dev = next((x for x in mpp.get('devices') or [] if x.get('wwid') == ds['wwid']), None)
    return dev is not None and (dev.get('active_paths') or 0) >= 1


def affected_guests(look, stores):
    """[{vmid, node, storage, why}] of the guests whose disk is on a datastore their own node
    cannot use right now: the candidates for guests-recover. Never more than AFFECTED_MAX."""
    out, seen = [], set()
    for g, _key, _vol, _opts, sid in ocfs2_eval.qemu_drives(look.guests, set(stores)):
        p = look.readable.get(g.get('node'))
        if p is None or (g.get('vmid'), sid) in seen:
            continue
        why = _trouble(p, stores[sid])
        if why:
            seen.add((g.get('vmid'), sid))
            out.append({'vmid': g.get('vmid'), 'node': g.get('node'), 'storage': sid, 'why': why})
            if len(out) >= AFFECTED_MAX:
                break
    return out


# ---------------------------------------------------------------------------
# the datastore options
# ---------------------------------------------------------------------------

class OptionRefused(Exception):
    """An option change that does not happen: the status and code of the route's answer."""

    def __init__(self, message, status=409, code=None):
        super().__init__(message)
        self.message, self.status, self.code = message, status, code


def _pve_read(mgr, path):
    from pegaprox.background import ocfs2_health
    return ocfs2_health.pve_read(mgr, path)


_prealloc_locks = {}
_prealloc_guard = threading.Lock()


def _prealloc_lock(cid, sid):
    with _prealloc_guard:
        return _prealloc_locks.setdefault((cid, sid), threading.Lock())


def preallocation_drifted(mgr, ds):
    """Whether the storage of a datastore preallocates otherwise than the database has it.
    Raises OptionRefused when Proxmox VE cannot be read."""
    sid = ds['storeid']
    st, entry = _pve_read(mgr, f"/storage/{quote(sid, safe='')}")
    if st != 200 or not isinstance(entry, dict):
        raise OptionRefused(f'The storage {sid} could not be read in Proxmox VE', 502)
    return ocfs2_eval.storage_prealloc(entry) != ds.get('preallocation')


def set_preallocation(mgr, cid, ds, mode, user='', ip=None):
    """The preallocation of a datastore's storage: Proxmox VE first, the database second.
    When the database write fails the storage gets its old value back; when that fails too
    both are named, and the status shows storage_preallocation_changed until it is set
    again. One change of a datastore at a time: two that crossed could leave Proxmox VE with
    one value and the database with the other. Raises OptionRefused; returns nothing."""
    with _prealloc_lock(cid, ds['storeid']):
        return _set_preallocation(mgr, cid, ds, mode, user, ip)


def _set_preallocation(mgr, cid, ds, mode, user, ip):
    from pegaprox.core import ocfs2_flows
    from pegaprox.utils.audit import log_audit
    sid = ds['storeid']
    path = f"/storage/{quote(sid, safe='')}"
    st, entry = _pve_read(mgr, path)
    if st != 200 or not isinstance(entry, dict):
        raise OptionRefused(f'The storage {sid} could not be read in Proxmox VE', 502)
    old = str(entry.get('preallocation') or '').strip()
    ok, why = ocfs2_flows._pve_write(mgr, 'PUT', path, {'preallocation': mode})
    if not ok:
        raise OptionRefused(f'Proxmox VE did not take the preallocation of {sid}: {why}', 502)
    try:
        if not ocfs2_state.update_datastore(cid, sid, preallocation=mode):
            raise ocfs2_state.Ocfs2StateError(f'{sid} is gone from the database', 'storeid')
    except Exception as e:
        log.error(f"[OCFS2] preallocation of {sid} not kept in the database: {e}")
        back, said = ocfs2_flows._pve_write(mgr, 'PUT', path, {'preallocation': old} if old
                                            else {'delete': 'preallocation'})
        if back:
            raise OptionRefused(f'The database could not keep the preallocation of {sid}; the storage is back to '
                                f"{old or 'its default'}", 500)
        text = f"storage.cfg has preallocation {mode} for {sid}, the database {ds.get('preallocation')}"
        log.error(f"[OCFS2] {text}; putting it back failed: {said}")
        log_audit(user or 'system', 'ocfs2.datastore.options', f'{text} (putting it back failed)', ip_address=ip,
                  cluster_id=cid)
        raise OptionRefused(f'{text}: set it again', 500)


# what keeps a remount off a datastore in the last look: one that hangs would take the remount
# with it, one OCFS2 made read-only after an error would be asked to write again
BARRIER_BLOCKERS = ('datastore_hanging', 'datastore_read_only')


def _barrier_seen(cid, domain, storeid):
    from pegaprox.background import ocfs2_health
    e = ocfs2_health.cached(cid, domain) or {}
    v = (((e.get('views') or {}).get(KEY) or {}).get('datastores') or {}).get(storeid) or {}
    return e, v.get('barrier') if isinstance(v.get('barrier'), dict) else None


def barrier_differs(cid, domain, storeid, on):
    """The nodes the last look of the status saw with `storeid` mounted otherwise than `on`
    (True: with write barriers), sorted; None before a look that read it. A node whose mounts
    that look did not read is not among them: the status has it unknown until one does."""
    _e, b = _barrier_seen(cid, domain, storeid)
    if b is None:
        return None
    return sorted(n for n, v in (b.get('nodes') or {}).items() if bool((v or {}).get('barrier')) is not on)


def barrier_refusals(cid, domain, storeid):
    """[{'code', 'message', 'node'}] of what the last look shows that keeps a remount of
    `storeid` from running (BARRIER_BLOCKERS), the look's own sentence with it."""
    e, _b = _barrier_seen(cid, domain, storeid)
    return [{'code': i['code'], 'node': i.get('node'),
             'message': f"{i.get('message') or i['code']} Its write barriers change once that is put right."}
            for i in e.get('items') or () if i.get('code') in BARRIER_BLOCKERS and i.get('storage') == storeid]


# what tells one datastore from another one later made under the same id
_DS_IDENTITY = ('wwid', 'fs_uuid', 'created_at')


def start_datastore_options(cid, d, storeid, space_reclaim, user='', ip=None, barrier=None, expect=None):
    """The job that writes the reclaim file of the domain with the datastore's new daily trim
    on every node, and with barrier (True or False, None leaves them) the fstab line of the
    datastore with or without barrier=1 and a remount of every node that has it mounted; then
    it keeps them. space_reclaim None leaves the trim. The domain's claim: domain.conf, the
    reclaim file and the fstab lines are written by one job at a time. expect: the datastore
    row the request was decided on; under another one by the same id the job does not start.
    Returns the job view; raises ocfs2_jobs.Refused."""
    refused = ocfs2_jobs.write_refusal()
    if refused:
        raise refused
    run = ocfs2_jobs.Run(cid, 'datastore-options', domain=d['name'], user=user, ip=ip)
    run.start()
    # the file lists every datastore of the domain: read them again under the claim
    try:
        fresh = ocfs2_state.get_domain(d['name'], cid)
    except Exception as e:
        log.warning(f"[OCFS2] domain {d['name']} could not be read again: {e}")
        run.finish('failed', 'The domain could not be read again')
        raise ocfs2_jobs.Refused('The OCFS2 domain could not be read again', 500)
    now = next((s for s in fresh['datastores'] if s['storeid'] == storeid), None) if fresh else None
    if now is None:
        run.finish('failed', 'The datastore is gone')
        raise ocfs2_jobs.Refused(f'{storeid} is gone from the database', 409, 'datastore_gone')
    # MK Dec 2026 - removed and made again under the same id before the claim: the word for
    # barriers off was given for the other one
    if expect is not None and any(now.get(k) != expect.get(k) for k in _DS_IDENTITY):
        run.finish('failed', 'The datastore was replaced')
        raise ocfs2_jobs.Refused(f'{storeid} is another datastore now than the one this change was asked for: '
                                 f'read its options again', 409, 'datastore_changed')
    ocfs2_jobs.launch(run, run_datastore_options, fresh, storeid, space_reclaim, barrier)
    return ocfs2_jobs.view(run.row())


def run_datastore_options(run, d, storeid, space_reclaim, barrier=None):
    from pegaprox.core import ocfs2_flows as FL
    mgr = cluster_managers.get(run.cluster_id)
    nodes = [n['node'] for n in d['nodes']]
    before = next(s for s in d['datastores'] if s['storeid'] == storeid)
    row, keep, said = dict(before), {}, []
    if space_reclaim is not None:
        row['space_reclaim'] = keep['space_reclaim'] = space_reclaim
        said.append(f'daily trim {space_reclaim}')
    if barrier is not None:
        # the acknowledgement goes with barriers off: the route took it before the job
        row['write_barrier'] = keep['write_barrier'] = barrier
        row['barrier_ack'] = keep['barrier_ack'] = not barrier
        said.append(f"write barriers {'on' if barrier else 'off (acknowledged)'}")
    what = f"OCFS2 datastore {storeid}: {', '.join(said)}"
    shells = {}
    trail = FL._Trail(run)
    step = 'login'
    try:
        if mgr is None:
            raise nodejobs.StepFailed('login', 'The cluster is gone from PegaProx')
        shells = FL._open(run, mgr, nodes)
        step = 'reclaim'
        if space_reclaim is not None:
            FL._reclaim_step(run, trail, shells, nodes, d, row)
        # MK Dec 2026 - off keeps the row before the fstab lines, on after them: a stop of
        # PegaProx between the two, which no undo outlives, leaves barrier=1 on the fstab line,
        # so the next mount has them, and either change sent once more finds the node to put right
        if barrier is False:
            step = 'database'
            _keep_options(run, storeid, keep)
            trail.add(f'the options of {storeid} back in the database',
                      _undo_options(run, storeid, {k: before.get(k) for k in keep}))
        if barrier is not None:
            step = 'fstab'
            _barrier_fstab_step(run, trail, shells, nodes, d, before, row)
        if barrier is not False:
            step = 'database'
            _keep_options(run, storeid, keep)
        left, still = [], None
        if barrier is not None:
            # the fstab lines and the row agree from here: a node that does not remount runs
            # on as it was until its next mount, and the status names it
            trail.undo = []
            trail.settled = f'the fstab line of {storeid} and the database have the new write barriers'
            step = 'remount'
            left, still = _barrier_remount_step(run, shells, nodes, storeid, barrier)
        if left:
            text = (f"Write barriers {'on' if barrier else 'off'} in the fstab line of {storeid} on every node, "
                    f"not switched on the mount of {', '.join(left)}: "
                    f"{'it runs without them' if barrier else 'it keeps them'} there until it is remounted "
                    f"(the same change once more) or mounted anew")
            if still:
                text += (f"; the remount on {still} may still run, so no node after it was remounted: send the change "
                         f"once more when it has ended")
            FL._audit(run, 'ocfs2.datastore.options', f'{what}; {text}')
            run.finish('partial', text)
            return
        FL._audit(run, 'ocfs2.datastore.options', what)
        run.finish('done')
    except (nodejobs.StepFailed, ocfs2_state.Ocfs2StateError, ocfs2_files.Ocfs2FilesError,
            ocfs2_steps.StepError) as e:
        FL._end(run, trail, getattr(e, 'step', step), getattr(e, 'message', str(e)),
                'ocfs2.datastore.options', what)
    except Exception as e:
        log.error(f"[OCFS2] datastore options {run.id} broke off: {type(e).__name__}: {e}", exc_info=True)
        FL._end(run, trail, step, f'{type(e).__name__} - see the PegaProx log', 'ocfs2.datastore.options', what)
    finally:
        nodejobs.close_all(shells)


def _keep_options(run, storeid, keep):
    run.check('database')
    if not ocfs2_state.update_datastore(run.cluster_id, storeid, **keep):
        raise nodejobs.StepFailed('database', f'{storeid} is gone from the database')
    run.log('database', 'ok', 'Option kept')


def _undo_options(run, storeid, back):
    def fn():
        if not ocfs2_state.update_datastore(run.cluster_id, storeid, **back):
            raise nodejobs.StepFailed('rollback', f'{storeid} is gone from the database')
    return fn


def _barrier_fstab_step(run, trail, shells, nodes, d, before, after):
    """The fstab line of the datastore with its new write barriers on every node, or on none:
    a node that does not take it fails the step, and the line goes back where it was written."""
    from pegaprox.core import ocfs2_flows as FL
    sid = after['storeid']
    old = ocfs2_files.datastore_files(d['name'], before)[1]
    new = ocfs2_files.datastore_files(d['name'], after)[1]
    run.check('fstab')
    res = FL._install(run, 'fstab', shells, nodes, fstab_set={sid: new})
    trail.add(f'fstab line of {sid} back as it was',
              FL._undo_install(run, shells, nodes, 'fstab line', fstab_set={sid: old}))
    FL._require(run, 'fstab', res, f"fstab line of {sid} {'with' if after['write_barrier'] else 'without'} barrier=1")


def _barrier_remount_step(run, shells, nodes, sid, on):
    """The remount of each node that has the datastore mounted, one node after the other: each
    remount writes out what the node holds of it first. Returns (the nodes it did not switch,
    each named in the job log; the node whose remount may still run, None). A node where it is
    not mounted takes the line at its next mount."""
    from pegaprox.core import ocfs2_flows as FL
    want = 1 if on else 0
    order = sorted(nodes)
    left = []
    for i, n in enumerate(order):
        run.check('remount')
        r = FL._on(shells, [n], ocfs2_steps.barrier(sid, on)).get(n) or {}
        if not r.get('ok'):
            left.append(n)
            run.log('remount', 'failed', f"{n}: {r.get('error') or 'no answer'}")
            # MK Dec 2026 - one that still runs there, or no answer to tell it ended: the next
            # node waits, one remount at a time holds across the nodes
            if r.get('remounting') or r.get('status') is None:
                rest = order[i + 1:]
                if rest:
                    left += rest
                    run.log('remount', 'failed', f"{', '.join(rest)}: not remounted while the remount on {n} may "
                                                 f"still run")
                return left, n
        elif r.get('mounted') is False:
            run.log('remount', 'ok', f'{n}: {sid} is not mounted; its next mount takes barrier={want}')
        elif r.get('already'):
            run.log('remount', 'ok', f'{n}: mounted with barrier={want} already')
        else:
            run.log('remount', 'ok', f'{n}: remounted with barrier={want}, still mounted')
    return left, None


# ---------------------------------------------------------------------------
# guests-recover: guests of a node that lost part of its SAN, onto a healthy node
# ---------------------------------------------------------------------------

RECOVER_MAX = 20
STOP_TIMEOUT = 60            # what Proxmox VE's stop gives QEMU before it kills it
STOP_WAIT = 150
MOVE_WAIT = 300
START_WAIT = 150
TASK_EVERY = 2
API_TIMEOUT = 30
# MK Dec 2026 - a task id is checked the way every other task id of PegaProx is: the user part of
# one started through an API token reads root@pam!<token>, and a closer pattern took that "!"
# for no task at all
NO_TASK = 'Proxmox VE answered without a task'
_GUESTS = re.compile(r'[1-9][0-9]{0,8}(,[1-9][0-9]{0,8}){0,19}')

# the clock of the waits; the tests set it
_mono = time.monotonic
_sleep = time.sleep


def recover_params(guests, target):
    """(params, error) of guests-recover, the same from the query and from the body."""
    if not isinstance(guests, list) or not 1 <= len(guests) <= RECOVER_MAX or \
            not all(type(v) is int and 1 <= v <= 999999999 for v in guests) or len(set(guests)) != len(guests):
        return None, f'guests: 1 to {RECOVER_MAX} VM ids, each once'
    if not isinstance(target, str) or not ocfs2_state.NODE_RE.fullmatch(target):
        return None, 'target: the node the guests start on'
    return {'guests': sorted(guests), 'target': target}, None


def _params(args):
    from pegaprox.core.ocfs2_flows import ParamError
    raw = args.get('guests')
    if not isinstance(raw, str) or not _GUESTS.fullmatch(raw):
        raise ParamError(f'guests: 1 to {RECOVER_MAX} VM ids, comma separated')
    params, why = recover_params([int(v) for v in raw.split(',')], args.get('target'))
    if why:
        raise ParamError(why)
    return params


def _disk_storages(cfg):
    """The storages of a VM's disks (the drives Proxmox VE keeps a volume of), None for a
    drive it cannot tell."""
    out = set()
    for key, val in (cfg or {}).items():
        if not isinstance(val, str) or not (ocfs2_eval.DISK_KEY.match(key) or ocfs2_eval.SPECIAL_DISK_KEY.match(key)):
            continue
        vol, opts = ocfs2_eval.drive_options(val)
        if opts.get('media') == 'cdrom':
            continue
        if ':' not in vol:
            return None
        out.add(vol.split(':', 1)[0])
    return out


def _plan_guests_recover(p, reaches):
    from pegaprox.background import ocfs2_health
    from pegaprox.core import ocfs2_flows as FL
    # a node or region change left half way does not hold guests on a broken node
    got = FL._plan_on_domain(p, False, pending_ok=True)
    if got is None:
        return
    d, online, storages, _cnodes, nodes = got
    target = p.params['target']
    mgr, reads = p.ctx['mgr'], p.ctx['reads']
    if target not in nodes:
        p.add(FL._item('target_outside', 'refusal', f'{target} is no node of the domain.'))
    elif not online.get(target):
        p.add(FL._item('target_offline', 'refusal', f'{target} is not online in Proxmox VE.'))
    elif target in (getattr(mgr, 'nodes_in_maintenance', None) or {}):
        # out of the domain for it, and the status no longer lists its unmounted datastores
        p.add(FL._item('target_in_maintenance', 'refusal', f'{target} is in maintenance.'))
    res = reads.list('/cluster/resources?type=vm')
    ha_res = reads.list('/cluster/ha/resources')
    if res is None or ha_res is None:
        p.add(FL._item('pve_unreadable', 'refusal', 'Proxmox VE did not list the guests or the HA resources.'))
        return
    on = ocfs2_eval.storages_on_mounts(storages, [ocfs2_files.mountpoint(s['storeid']) for s in d['datastores']])
    by_mp = {ocfs2_files.mountpoint(s['storeid']): s for s in d['datastores']}
    entry = ocfs2_health.cached(p.cid, d['name'])
    if entry is None:
        p.add(FL._item('target_state_unknown', 'refusal',
                       'The status has not looked at the domain yet: whether the target can use the datastores is '
                       'not known.'))
    rows = {}
    for r in res:
        try:
            rows[int(r.get('vmid'))] = r
        except (TypeError, ValueError):
            continue
    covered = {_ha_vmid(r.get('sid')) for r in ha_res if r.get('state') != 'ignored'}
    guests = []
    for vmid in p.params['guests']:
        r = rows.get(vmid)
        if r is None or r.get('type') != 'qemu':
            p.add(FL._item('guest_unknown', 'refusal', f'VM {vmid} is not in the guest list of the cluster as a VM.'))
            continue
        node = r.get('node')
        if node not in nodes:
            p.add(FL._item('guest_outside', 'refusal', f'VM {vmid} runs on {node}, which is no node of the domain.'))
            continue
        if node == target:
            p.add(FL._item('guest_on_target', 'refusal', f'VM {vmid} is on {target} already.'))
            continue
        if vmid in covered:
            p.add(FL._item('guest_ha_managed', 'refusal',
                           f'HA manages VM {vmid}: move it through HA (migrate or relocate) instead.'))
            continue
        st, cfg = _pve_read(mgr, f"/nodes/{quote(node, safe='')}/qemu/{vmid}/config")
        if st != 200 or not isinstance(cfg, dict):
            p.add(FL._item('guest_unreadable', 'refusal', f'The config of VM {vmid} could not be read.'))
            continue
        if cfg.get('lock'):
            p.add(FL._item('guest_locked', 'refusal', f"VM {vmid} is locked ({str(cfg['lock'])[:20]})."))
            continue
        sids = _disk_storages(cfg)
        if sids is None or not sids or not sids <= set(on):
            p.add(FL._item('guest_disk_elsewhere', 'refusal',
                           f'VM {vmid} has a disk that is not on a datastore of the domain.'))
            continue
        mine = [by_mp[on[s]['mountpoint']] for s in sids if on[s]['mountpoint'] in by_mp]
        dss, wwids = sorted({m['storeid'] for m in mine}), sorted({m['wwid'] for m in mine if m.get('wwid')})
        why = target_unready(entry, target, dss, wwids) if entry is not None else None
        if why:
            p.add(FL._item('target_unhealthy', 'refusal', f"{target} cannot be taken to run VM {vmid}: {why}.",
                           target))
            continue
        guests.append({'vmid': vmid, 'node': node, 'name': str(r.get('name') or '')[:64],
                       'status': str(r.get('status') or '')[:16], 'storages': sorted(sids), 'datastores': dss,
                       'wwids': wwids})
    p.facts.update(target=target, guests=guests)
    p.basis.update(guests=[[g['vmid'], g['node'], g['status']] for g in guests])
    # what the route vets the caller on: the guests this plan stops, moves and starts
    p.ctx.update(guests=[{'vmid': g['vmid'], 'type': 'qemu'} for g in guests])
    p.add(FL._item('recover_confirmed_stop', 'info',
                   'A guest starts on the target only after Proxmox VE confirms it stopped; one that does not stop '
                   'stays where it is and is named.'))
    for g in guests:
        v = g['vmid']
        p.step(f'stop-{v}', f"Stop VM {v} on {g['node']} (up to {STOP_WAIT} s) and wait until it reads stopped")
        p.step(f'move-{v}', f'Move VM {v} offline to {target}; its disks stay on the datastore')
        p.step(f'start-{v}', f'Start VM {v} on {target}')


# a heartbeat LUN that is the datastore's own LUN as well keeps it from the node just as much
_TARGET_TROUBLE = TROUBLE + ('heartbeat_lun_missing', 'heartbeat_lun_paths_failed')


def target_unready(entry, target, datastores, wwids, now=None):
    """Why the status look `entry` does not show `target` able to run a guest of the
    `datastores` (on the LUNs `wwids`), None when it does. MK Dec 2026 - a look that is old by
    now, or that could not read the mounts of the target, said nothing wrong and passed: the
    guest was stopped and its start on the target failed. Only a fresh look that saw each
    datastore mounted there, and nothing wrong with it there, is evidence."""
    from pegaprox.background import ocfs2_health
    if not entry:
        return 'the status has not looked at the domain yet'
    now = ocfs2_health._now() if now is None else now
    at = entry.get('checked_at')
    if not isinstance(at, (int, float)) or not 0 <= now - at <= ocfs2_health.STALE_AFTER:
        return 'the last look at the domain is too old to tell whether it can use the datastores'
    views = {v.get('storeid'): v for v in entry.get('datastores') or () if isinstance(v, dict)}
    for sid in datastores:
        v = views.get(sid) or {}
        if target not in (v.get('mounted_on') or ()):
            return f'the last look did not see {sid} mounted there'
    mine = set(datastores) | set(wwids)
    bad = sorted({x for i in entry.get('items') or () if i.get('node') == target and i.get('code') in _TARGET_TROUBLE
                  for x in (i.get('storage'), i.get('wwid')) if x in mine})
    if bad:
        return f"it cannot use {', '.join(bad)} right now"
    return None


def _where(mgr, vmid, node, target):
    """(node, state) of a guest as Proxmox VE reads it on the target or the node it was on;
    (None, None) when neither tells."""
    for n in (target, node):
        now = _state(mgr, n, vmid)
        if now:
            return n, now
    return None, None


def _post(mgr, path, data):
    """(UPID, None) of a POST that starts a task, or (None, why)."""
    if not ha.confirm_step(f'a guest task ({path})'):
        return None, 'the lease of this instance could not be confirmed'
    try:
        resp = mgr._api_post(f"https://{mgr.host}:{mgr.api_port}/api2/json{path}", data=data, timeout=API_TIMEOUT)
    except Exception as e:
        return None, f'no answer ({type(e).__name__})'
    if resp.status_code != 200:
        try:
            said = (resp.json() or {}).get('message') or resp.text
        except Exception:
            said = getattr(resp, 'text', '')
        return None, nodejobs.short(said or f'HTTP {resp.status_code}', 200)
    try:
        upid = (resp.json() or {}).get('data')
    except Exception:
        upid = None
    if not valid_upid(upid):
        return None, NO_TASK
    return upid, None


def _ended(mgr, node, upid, deadline):
    """(None, None) when the task ended OK within `deadline` seconds, (None, its exit status)
    when it ended otherwise, (why, None) when it did not end by then."""
    end = _mono() + deadline
    while True:
        st, data = _pve_read(mgr, f"/nodes/{quote(node, safe='')}/tasks/{quote(upid, safe='')}/status")
        if st == 200 and isinstance(data, dict) and data.get('status') == 'stopped':
            ex = str(data.get('exitstatus') or '')
            return None, (None if ex == 'OK' else ex or 'the task ended without a status')
        if _mono() >= end:
            return f'the task did not end within {deadline} s', None
        _sleep(TASK_EVERY)


def _wait(mgr, node, upid, deadline):
    """None when the task ended OK within `deadline` seconds, else why not."""
    why, failed = _ended(mgr, node, upid, deadline)
    return why or (nodejobs.short(failed, 200) if failed else None)


def _state(mgr, node, vmid):
    st, data = _pve_read(mgr, f"/nodes/{quote(node, safe='')}/qemu/{vmid}/status/current")
    return data.get('status') if st == 200 and isinstance(data, dict) else None


def _stopped_by(mgr, node, vmid, deadline):
    """The state of a guest read until it reads stopped or `deadline` seconds passed; None
    when it could not be read."""
    end = _mono() + deadline
    while True:
        now = _state(mgr, node, vmid)
        if now == 'stopped' or _mono() >= end:
            return now
        _sleep(TASK_EVERY)


def run_guests_recover(run, plan):
    from pegaprox.background import ocfs2_health
    from pegaprox.core import ocfs2_flows as FL
    mgr = cluster_managers.get(run.cluster_id)
    target = plan.facts['target']
    domain = (plan.ctx.get('domain') or {}).get('name')
    moved, left = [], []
    # MK Dec 2026 - where each guest stands as far as this job saw it confirmed: a failure
    # between its steps names that, never "not touched" for a guest it stopped
    stage = {}
    what = f"Guests {', '.join(str(g['vmid']) for g in plan.facts['guests'])} onto {target}"
    try:
        if mgr is None:
            raise nodejobs.StepFailed('login', 'The cluster is gone from PegaProx')
        for g in plan.facts['guests']:
            v, node = g['vmid'], g['node']
            base = f"/nodes/{quote(node, safe='')}/qemu/{v}"
            run.check(f'stop-{v}')
            # the look the plan went by may be minutes old by now: the target is held against
            # the last one again before each stop
            why = target_unready(ocfs2_health.cached(run.cluster_id, domain) if domain else None, target,
                                 g.get('datastores') or [], g.get('wwids') or [])
            if why:
                run.log(f'stop-{v}', 'failed', f'VM {v} is not stopped: {target} {why}')
                left.append(f'{v} (not touched: {target} not confirmed ready)')
                stage[v] = 'left'
                continue
            upid, why = _post(mgr, f'{base}/status/stop', {'timeout': STOP_TIMEOUT})
            # MK Dec 2026 - a stop whose answer gave no task id to follow may run all the same
            # (in the lab it had stopped the guest a second later): then the guest's own state
            # decides, read until it reads stopped or the stop's time is up. A refused stop, or
            # a task that ended, is read once. The job never says "not stopped" of a guest it
            # did not read.
            unsure = upid is None and (why == NO_TASK or why.startswith('no answer'))
            why = why or _wait(mgr, node, upid, STOP_WAIT)
            now = _stopped_by(mgr, node, v, STOP_WAIT if unsure else 0)
            if now != 'stopped':
                # a guest that may still run is never started a second time elsewhere
                said = f"VM {v} is not confirmed stopped on {node} ({why + '; ' if why else ''}it reads " \
                       f"{now or 'unknown'}): it stays there and is not started on {target}"
                run.log(f'stop-{v}', 'failed', said)
                left.append(f"{v} ({'not stopped' if now else 'its state not read'})")
                stage[v] = 'left'
                continue
            run.log(f'stop-{v}', 'ok', f'VM {v} reads stopped on {node}')
            stage[v] = f'stopped on {node}'
            run.check(f'move-{v}')
            upid, why = _post(mgr, f'{base}/migrate', {'target': target})
            why = why or _wait(mgr, node, upid, MOVE_WAIT)
            at, now = _where(mgr, v, node, target)
            if why or at != target or now != 'stopped':
                # what the job read of it, whatever the move said: a lost answer may have moved it
                where = f'it reads {now} on {at}' if at else 'where it is cannot be read'
                run.log(f'move-{v}', 'failed', f'VM {v} did not move to {target}: {why or "it is not there"}; '
                                               f'{where}, and it is not started')
                left.append(f'{v} ({now} on {at})' if at else f'{v} (stopped, its place not read)')
                stage[v] = 'left'
                continue
            run.log(f'move-{v}', 'ok', f'VM {v} is on {target}')
            stage[v] = f'stopped on {target}'
            run.check(f'start-{v}')
            upid, why = _post(mgr, f"/nodes/{quote(target, safe='')}/qemu/{v}/status/start", {})
            failed = None
            if not why:
                why, failed = _ended(mgr, target, upid, START_WAIT)
            if failed:
                # MK Dec 2026 - the task failed: what it said, the VM start guard's line where the
                # guard refused it (another node holds the disks), audited as a start that did
                # not come up
                refused, why = start_tasks.said(mgr, target, upid, failed)
                start_tasks.audit(run.user, run.cluster_id, FL._label(mgr, run.cluster_id), target, v, 'qemu',
                                  refused, why, 'guests-recover of the OCFS2 datastores', ip=run.ip)
                if refused:
                    why = f'the VM start guard refused it: {why}'
            now = _state(mgr, target, v)
            if why or now != 'running':
                # only the state read now: a start whose answer got lost may have started it
                run.log(f'start-{v}', 'failed', f'VM {v} did not start on {target}: {why or "it does not run"}')
                left.append(f'{v} ({now} on {target})' if now else f'{v} (on {target}, its state not read)')
                stage[v] = 'left'
                continue
            run.log(f'start-{v}', 'ok', f'VM {v} runs on {target}')
            moved.append(v)
            stage[v] = 'done'
    except nodejobs.StepFailed as e:
        run.log(e.step, 'failed', e.message)
        for g in plan.facts['guests']:
            st = stage.get(g['vmid'])
            if st is None:
                left.append(f"{g['vmid']} (not touched)")
            elif st not in ('left', 'done'):
                left.append(f"{g['vmid']} ({st})")
    except Exception as e:
        log.error(f"[OCFS2] guests-recover {run.id} broke off: {type(e).__name__}: {e}", exc_info=True)
        left.append(f'the job broke off ({type(e).__name__})')
    outcome = f"{len(moved)} recovered" + (f"; left: {', '.join(left)}" if left else '')
    FL._audit(run, 'ocfs2.guests.recover', f'{what}: {outcome}')
    if not left:
        run.finish('done')
    else:
        run.finish('partial' if moved else 'failed', nodejobs.short(outcome, ocfs2_state.MESSAGE_MAX))


OPS = ('guests-recover',)
PLANS = {'guests-recover': _plan_guests_recover}
RUNNERS = {'guests-recover': run_guests_recover}
PARAMS = {'guests-recover': _params}
BLOCKERS = frozenset()
NO_PASSWORD = ()
