# -*- coding: utf-8 -*-
"""New qcow2 disks with subclusters on the OCFS2 datastores that ask for them - MK Dec 2026

Proxmox VE makes a new qcow2 disk with 64 KiB clusters, and its API takes no qcow2 option. On
OCFS2 the first write into a cluster nobody wrote yet is the expensive one; 128 KiB clusters
split into subclusters (extended_l2) save the zero fill around it and bring a thin disk there
to the level of a thin disk on ext4 (measured: small first writes 1920 against 1060 IOPS).

For a datastore whose option `subclusters` is on (ocfs2_state, default off), the two calls of
PegaProx that make a disk go through here: create() for a new VM, put() for a disk added to one
(add disk and the config change). For each drive they give that allocates a new qcow2 volume
(<storage>:<GiB>) on such a datastore:

  1. the datastore is checked against the fill limit, the switch and the node of the VM
  2. a free disk name is picked after listing what the storage holds of that VM
  3. the node of the VM makes the file with qemu-img (step 'subdisk', ocfs2_steps), the
     preallocation of the datastore mapped as it is (off, metadata, falloc, full)
  4. the call to Proxmox VE then names that volume instead of the size, with every drive
     option the caller gave (aio=native among them, see ocfs2_aio.native_on_ocfs2)
  5. the storage listing has to show the volume afterwards

Anything that refuses or fails on the way falls back to Proxmox VE's own allocation of the same
drive, and the result says so: report() {'made': [{drive, volume, verified}], 'fallback':
[{drive, code, why}]}. A volume PegaProx made is deleted again only when the VM's config does
not name it; one that cannot be told stays, and the report says that too. A call to Proxmox VE
that gets no answer at all may still be carried out there, so nothing is deleted after it: the
answer is a 504 of its own that carries the report. Nothing is deleted either after an answer
that does not say how the call ended (595, 596 or 599 of pveproxy when forwarding to the node
timed out, 502 to 504 of a proxy in front): only a 4xx or a 500 of Proxmox VE itself is a
refusal that leads to the fall-back. A second call with the config as it came that gets no
answer is a 504 too.
"""

import logging
import re
import secrets
import time
from urllib.parse import quote

from pegaprox.core import nodejobs, ocfs2_files, ocfs2_state, ocfs2_steps
from pegaprox.utils.sanitization import valid_upid

log = logging.getLogger(__name__)

GIB = 1024 ** 3
API_TIMEOUT = 15
TASK_WAIT = 120          # a create task that also starts the VM
DELETE_WAIT = 60
TASK_EVERY = 1.0
NAMES_MAX = 1000
CREATED_FORMAT = 'qcow2'

_ALLOCATE = re.compile(r'([A-Za-z][A-Za-z0-9_.-]*):([0-9]+(?:\.[0-9]+)?)')
_WHOLE = re.compile(r'[1-9][0-9]{0,5}')
_VOLNAME = re.compile(r'(?:vm|base)-([0-9]{1,9})-disk-([0-9]{1,3})\.[a-z0-9]{1,8}')

# the node logins; the tests set it
_opener = None
_mono = time.monotonic
_sleep = time.sleep


class _Fallback(Exception):
    def __init__(self, code, why):
        super().__init__(why)
        self.code, self.why = code, why


class NoAnswer:
    """The answer put() and create() give when the call that should take the images got none:
    shaped like the response their callers read."""
    status_code = 504

    def __init__(self, text):
        self.text = text

    def json(self):
        return {'data': None, 'message': self.text}


class Placement:
    """The drives of one call: what was made, what fell back, and the config as it came."""

    def __init__(self, mgr, cid, node, vmid, config):
        self.mgr, self.cid, self.node, self.vmid = mgr, cid, node, vmid
        self.original = dict(config)
        self.made = []           # [{'drive', 'storage', 'volume', 'verified'}]
        self.fallback = []       # [{'drive', 'code', 'why'}]
        self.notes = []

    def back(self, drive, code, why):
        self.fallback.append({'drive': drive, 'code': code, 'why': why})

    def report(self):
        if not self.made and not self.fallback:
            return None
        out = {'made': [{k: m[k] for k in ('drive', 'volume', 'verified')} for m in self.made],
               'fallback': list(self.fallback)}
        if self.notes:
            out['notes'] = list(self.notes)
        return out


# ---------------------------------------------------------------------------
# which drives
# ---------------------------------------------------------------------------

def _datastores(cid):
    """{storeid: (domain row, datastore row)} of the managed datastores with subclusters on."""
    out = {}
    for d in ocfs2_state.list_domains(cid):
        for s in d['datastores']:
            if s.get('subclusters'):
                out[s['storeid']] = (d, s)
    return out


def _allocates(value):
    """(storage, GiB text, parts) of a drive that makes a new volume, else None."""
    from pegaprox.background import ocfs2_aio
    try:
        parts = ocfs2_aio.drive_parts(value)
    except ocfs2_aio.DriveUnreadable:
        return None
    vols = [(k, p) for k, p in parts if k in (None, 'file', 'volume')]
    if len(vols) != 1 or any(k == 'import-from' for k, _p in parts):
        return None
    key, part = vols[0]
    m = _ALLOCATE.fullmatch(part if key is None else part.partition('=')[2])
    return (m.group(1), m.group(2), parts) if m else None


def candidates(cid, config):
    """[(key, storage, GiB text, parts, domain, datastore)] of the drives of `config` that make a
    new volume on a datastore with subclusters on. Cheap where nothing allocates."""
    from pegaprox.core import ocfs2_eval
    if not isinstance(config, dict):
        return []
    wanted = []
    for key in sorted(config):
        value = config[key]
        if not isinstance(key, str) or not ocfs2_eval.DISK_KEY.match(key) or not isinstance(value, str):
            continue
        got = _allocates(value)
        if got:
            wanted.append((key,) + got)
    if not wanted:
        return []
    stores = _datastores(cid)
    return [(k, sid, gib, parts) + stores[sid] for k, sid, gib, parts in wanted if sid in stores]


def _value(volume, parts):
    """The drive string with `volume` in place of the allocation, every other option kept as it
    came; format goes, the file names it."""
    rest = [p for k, p in parts if k not in (None, 'file', 'volume', 'format', 'size')]
    return ','.join([volume] + rest)


# ---------------------------------------------------------------------------
# making the files
# ---------------------------------------------------------------------------

def _url(mgr, path):
    return f"https://{mgr.host}:{mgr.api_port}/api2/json{path}"


def _read(mgr, path):
    from pegaprox.background import ocfs2_health
    return ocfs2_health.pve_read(mgr, path, timeout=API_TIMEOUT)


def _said(resp):
    try:
        msg = (resp.json() or {}).get('message')
    except Exception:
        msg = None
    return nodejobs.short(' '.join(str(msg or getattr(resp, 'text', '') or '').split()) or
                          f'HTTP {resp.status_code}', 200)


def _format_of(parts, entry):
    fmt = next((p.partition('=')[2] for k, p in parts if k == 'format'), None)
    return (fmt or str(entry.get('format') or 'raw')).strip()


def _used_names(mgr, node, sid, vmid):
    st, rows = _read(mgr, f"/nodes/{quote(node, safe='')}/storage/{quote(sid, safe='')}/content?vmid={vmid}")
    if st != 200 or not isinstance(rows, list):
        raise _Fallback('content_unreadable', f'what {sid} holds of VM {vmid} could not be listed')
    used = set()
    for r in rows:
        vol = str((r or {}).get('volid') or '')
        name = vol.split('/', 1)[1] if vol.startswith(f'{sid}:{vmid}/') else ''
        m = _VOLNAME.fullmatch(name)
        if m and int(m.group(1)) == vmid:
            used.add(int(m.group(2)))
    return used


def _run_step(mgr, node, call):
    opener = _opener or nodejobs.open_shell
    try:
        shell = opener(mgr, node)
    except nodejobs.NodeError as e:
        return {'ok': False, 'error': str(e), 'status': None}
    except Exception as e:
        return {'ok': False, 'error': f'node {node}: {type(e).__name__}', 'status': None}
    if shell is None:
        return {'ok': False, 'error': f'node {node}: no SSH login', 'status': None}
    try:
        return ocfs2_steps.run(shell, call)
    finally:
        shell.close()


def _make(place, key, sid, gib, parts, d, ds, storages, picked):
    """The volume id of the file the node made for drive `key`. Raises _Fallback."""
    from pegaprox.core import ocfs2_fill
    if not ocfs2_state.datastores_enabled():
        raise _Fallback('switched_off', 'OCFS2 changes are switched off on this server')
    entry = storages.get(sid)
    if not isinstance(entry, dict):
        raise _Fallback('storage_unreadable', f'the storage {sid} could not be read in Proxmox VE')
    if entry.get('type') != 'dir' or str(entry.get('path') or '').rstrip('/') != ocfs2_files.mountpoint(sid):
        raise _Fallback('storage_differs', f'the storage {sid} is not the directory of its datastore')
    if _format_of(parts, entry) != CREATED_FORMAT:
        raise _Fallback('not_qcow2', 'the disk is not a qcow2 image; subclusters are a qcow2 layout')
    if not _WHOLE.fullmatch(gib):
        raise _Fallback('size_not_whole', 'the size is not a whole number of GiB')
    size = int(gib) * GIB
    mode = ds.get('preallocation') or ocfs2_state.PREALLOC_DEFAULT
    if mode == 'full' and size > ocfs2_steps.SUBDISK_FULL_MAX:
        raise _Fallback('too_big_for_full', f'writing {gib} GiB of zeros takes longer than PegaProx waits here')
    if place.node not in {n['node'] for n in d['nodes']}:
        raise _Fallback('node_outside', f'{place.node} is no node of the domain of {sid}')
    # what the datastore takes besides: a disk made here counts like one Proxmox VE makes
    fill = ocfs2_fill.config_refusal(place.mgr, place.cid, {key: place.original[key]})
    if fill:
        raise _Fallback('fill_locked', fill)
    used = _used_names(place.mgr, place.node, sid, place.vmid) | picked.get(sid, set())
    n = next((i for i in range(NAMES_MAX) if i not in used), None)
    if n is None:
        raise _Fallback('no_free_name', f'VM {place.vmid} has no free disk name left on {sid}')
    name = f'vm-{place.vmid}-disk-{n}.qcow2'
    try:
        call = ocfs2_steps.subdisk(sid, ds['wwid'], place.vmid, name, size, mode, secrets.token_hex(8))
    except ocfs2_steps.StepError as e:
        raise _Fallback('step_refused', str(e))
    res = _run_step(place.mgr, place.node, call)
    if not res.get('ok') and res.get('status') is None:
        # MK Dec 2026 - no answer to read: the node may have linked the image before the login
        # went. The storage says whether it is there now; one there is this attempt's (the name
        # was free right before), one missing may still come, and nothing is deleted on a guess
        said = str(res.get('error') or 'no whole answer')
        try:
            now = _used_names(place.mgr, place.node, sid, place.vmid)
        except _Fallback:
            now = None
        if now is not None and n in now:
            log.warning(f"[OCFS2] {name} on {sid} for VM {place.vmid}: the answer was lost ({said}), the image is "
                        f"there and taken")
            picked.setdefault(sid, set()).add(n)
            return f'{sid}:{place.vmid}/{name}'
        raise _Fallback('step_failed', f'the node gave no answer ({said}); if {sid}:{place.vmid}/{name} shows up '
                                       f'later, the status lists it as a volume without a guest')
    if not res.get('ok'):
        said = str(res.get('error') or 'no whole answer')
        code = said.split(' ', 1)[0] if res.get('status') == 'refused' else 'step_failed'
        if not re.fullmatch(r'[a-z_]{2,30}', code):
            code = 'step_failed'
        raise _Fallback(code, f'the node did not make the image: {said}')
    picked.setdefault(sid, set()).add(n)
    return f'{sid}:{place.vmid}/{name}'


def prepare(mgr, cid, node, vmid, config):
    """Make the files for the drives of `config` that qualify and put their volumes into
    `config`; a Placement, None when no drive qualifies. Never raises."""
    try:
        found = candidates(cid, config)
    except Exception as e:
        log.warning(f"[OCFS2] subcluster disks of {cid}: {type(e).__name__}: {e}")
        return None
    if not found:
        return None
    try:
        vmid = int(str(vmid))
    except (TypeError, ValueError):
        vmid = 0
    place = Placement(mgr, cid, node, vmid, config)
    if not 1 <= vmid <= 999999999:
        for key, *_rest in found:
            place.back(key, 'vmid_unknown', 'the VM id is not known before the call')
        return place
    from pegaprox.background import ocfs2_health
    storages = {e.get('storage'): e for e in ocfs2_health.pve_list(mgr, '/storage', timeout=API_TIMEOUT) or ()}
    picked = {}
    for key, sid, gib, parts, d, ds in found:
        try:
            volume = _make(place, key, sid, gib, parts, d, ds, storages, picked)
        except _Fallback as f:
            place.back(key, f.code, f.why)
            continue
        except Exception as e:
            log.warning(f"[OCFS2] subcluster disk {key} of VM {vmid}: {type(e).__name__}: {e}")
            place.back(key, 'step_failed', f'the image could not be made ({type(e).__name__})')
            continue
        config[key] = _value(volume, parts)
        place.made.append({'drive': key, 'storage': sid, 'volume': volume, 'verified': None})
    for f in place.fallback:
        log.info(f"[OCFS2] {f['drive']} of VM {vmid} on {cid} goes to Proxmox VE's own allocation: {f['why']}")
    return place


# ---------------------------------------------------------------------------
# after the call
# ---------------------------------------------------------------------------

def _wait(mgr, node, upid, deadline):
    """None when the task ended OK within `deadline`, 'timeout' when it did not end, else its
    exit status."""
    end = _mono() + deadline
    while True:
        st, data = _read(mgr, f"/nodes/{quote(node, safe='')}/tasks/{quote(upid, safe='')}/status")
        if st == 200 and isinstance(data, dict) and data.get('status') == 'stopped':
            ex = str(data.get('exitstatus') or '')
            return None if ex == 'OK' else nodejobs.short(ex or 'no exit status', 200)
        if _mono() >= end:
            return 'timeout'
        _sleep(TASK_EVERY)


def _upid(resp):
    try:
        u = (resp.json() or {}).get('data')
    except Exception:
        u = None
    # MK Dec 2026 - checked the way every task id of PegaProx is: a closer pattern wanted eight
    # hex digits for the process start, which a node up for more than 497 days goes past
    return u if valid_upid(u) else None


def verify(place):
    """Each volume made is listed by its storage now: verified True, False when it is not,
    None when the listing could not be read."""
    lists = {}
    for m in place.made:
        sid = m['storage']
        if sid not in lists:
            st, rows = _read(place.mgr, f"/nodes/{quote(place.node, safe='')}/storage/{quote(sid, safe='')}/content"
                                        f"?vmid={place.vmid}")
            lists[sid] = {str((r or {}).get('volid')) for r in rows} if st == 200 and isinstance(rows, list) else None
        m['verified'] = None if lists[sid] is None else m['volume'] in lists[sid]
        if m['verified'] is False:
            place.notes.append(f"{m['volume']} is not listed by Proxmox VE after the call")


def _names(text, volume):
    return volume in [p.partition('=')[2] if '=' in p else p for p in str(text).split(',')]


def _referenced(place):
    """The volumes made that the VM's config or its pending changes name; set() when the VM is
    not there at all, None when that cannot be told."""
    from pegaprox.background import ocfs2_health
    listed = ocfs2_health.pve_list(place.mgr, '/cluster/resources?type=vm', timeout=API_TIMEOUT)
    if listed is None:
        return None
    row = next((r for r in listed if str(r.get('vmid')) == str(place.vmid)), None)
    if row is None:
        return set()
    # MK Dec 2026 - read where the guest lives, not on the node of the call: the caller names
    # that one, and a guest that is not there would read as unknown and keep every image
    node, kind = row.get('node'), row.get('type')
    if not isinstance(node, str) or not node or kind not in ('qemu', 'lxc'):
        return None
    base = f"/nodes/{quote(node, safe='')}/{kind}/{place.vmid}"
    st, cfg = _read(place.mgr, f'{base}/config')
    st2, rows = _read(place.mgr, f'{base}/pending')
    if st != 200 or not isinstance(cfg, dict) or st2 != 200 or not isinstance(rows, list):
        return None
    text = [v for v in cfg.values()] + [(r or {}).get('pending') or '' for r in rows]
    return {m['volume'] for m in place.made if any(_names(t, m['volume']) for t in text)}


def _remove(place, keep, say=False):
    """Delete the volumes made that nothing names; True when every one of them went. say: a
    note for each one deleted, where the drive does not fall back and nothing else tells."""
    whole = True
    for m in list(place.made):
        if m['volume'] in keep:
            continue
        path = f"/nodes/{quote(place.node, safe='')}/storage/{quote(m['storage'], safe='')}/content/" \
               f"{quote(m['volume'], safe='')}"
        try:
            resp = place.mgr._api_delete(_url(place.mgr, path), timeout=API_TIMEOUT)
        except Exception as e:
            resp, why = None, type(e).__name__
        if resp is not None and resp.status_code == 200:
            upid = _upid(resp)
            why = _wait(place.mgr, place.node, upid, DELETE_WAIT) if upid else None
        elif resp is not None:
            why = _said(resp)
        if why:
            whole = False
            place.notes.append(f"{m['volume']} could not be deleted ({why}); remove it from the storage by hand")
            log.warning(f"[OCFS2] {m['volume']} made for VM {place.vmid} stays: {why}")
        else:
            place.made.remove(m)
            if say:
                place.notes.append(f"{m['volume']} was named by nothing and is deleted again")
    return whole


def _fall_back(place, why, again):
    """The call with our volumes did not take them: remove what nothing names and call again
    with the config as it came, when every volume went. (response or None, done)"""
    keep = _referenced(place)
    if keep is None:
        place.notes.append(f'{why}; whether the VM names the new images cannot be read, so they stay')
        return None
    if keep:
        place.notes.append(f'{why}; Proxmox VE kept {", ".join(sorted(keep))} in the VM')
        # the call ended, so what it did not name stays unnamed: those go
        _remove(place, keep, say=True)
        return None
    drives = [m['drive'] for m in place.made]
    if not _remove(place, keep):
        return None
    for d in drives:
        place.back(d, 'attach_refused', f'{why}; Proxmox VE allocates the disk instead')
    try:
        return again()
    except Exception as e:
        # the repeat may still be carried out: the first answer is not the one that counts
        place.notes.append(f'calling Proxmox VE again with the config as it came got no answer '
                           f'({type(e).__name__}); it may still carry it out, check VM {place.vmid}')
        log.warning(f"[OCFS2] subcluster disks of VM {place.vmid}: the repeat call got no answer: {e}")
        return NoAnswer(str(e) or type(e).__name__)


def _refused(resp):
    """True when Proxmox VE turned the call down itself: a 4xx, or a 500 in its own JSON (the
    handler ended with an error). Anything else may come from a proxy that lost the node
    behind it (pveproxy answers 595, 596 or 599 when forwarding times out, one in front 502 to
    504), and that node may still carry the call out."""
    st = resp.status_code
    if 400 <= st < 500:
        return True
    if st != 500:
        return False
    try:
        body = resp.json()
    except Exception:
        return False
    return isinstance(body, dict) and 'data' in body


def _unanswered(place, why):
    """The call that should take the images got no answer that says how it ended (none in
    time, the connection lost, a proxy that lost the node behind it). Proxmox VE may still
    carry it out, so no image is deleted; the report names each one, and whether the VM names
    it already."""
    try:
        keep = _referenced(place)
    except Exception:
        keep = None
    vols = [m['volume'] for m in place.made]
    if keep is None:
        place.notes.append(f"{why}; whether the VM names {', '.join(vols)} cannot be read, so they stay")
    else:
        if keep:
            place.notes.append(f"{why}; the VM names {', '.join(sorted(keep))} already")
        left = [v for v in vols if v not in keep]
        if left:
            place.notes.append(f"{why}; {', '.join(left)} stay on the datastore, as Proxmox VE may still take "
                               f"them: if VM {place.vmid} does not name them, delete them in its storage")
    log.warning(f"[OCFS2] subcluster disks of VM {place.vmid}: {why}, images kept: {', '.join(vols)}")


def _raised(place, e):
    _unanswered(place, f'Proxmox VE gave no answer ({type(e).__name__})')
    return NoAnswer(str(e) or type(e).__name__)


def _unclear(place, resp):
    said = _said(resp)
    said = '' if said == f'HTTP {resp.status_code}' else f' ({said})'
    _unanswered(place, f'Proxmox VE answered {resp.status_code}{said}, which does not say whether the call was '
                       f'carried out')
    return resp


def put(mgr, cid, node, vmid, url, config):
    """PUT `config` to the VM config `url` with the qualifying drives made here first.
    (response, report or None); the response is the one of the call that counts."""
    place = prepare(mgr, cid, node, vmid, config)
    try:
        resp = mgr._api_put(url, data=config)
    except Exception as e:
        if place is None or not place.made:
            raise
        return _raised(place, e), place.report()
    if place is None or not place.made:
        return resp, place.report() if place else None
    try:
        if resp.status_code == 200:
            verify(place)
            return resp, place.report()
        if not _refused(resp):
            return _unclear(place, resp), place.report()
        again = _fall_back(place, f'Proxmox VE did not take the new images ({_said(resp)})',
                           lambda: mgr._api_put(url, data=place.original))
        return (again if again is not None else resp), place.report()
    except Exception as e:
        log.warning(f"[OCFS2] subcluster disks of VM {vmid}: {type(e).__name__}: {e}")
        place.notes.append(f'the images made could not be followed up ({type(e).__name__})')
        return resp, place.report()


def create(mgr, cid, node, vmid, url, config, post=None):
    """POST the create of VM `vmid` to `url` with the qualifying drives made here first; the
    create task is followed when it names such a volume. (response, report or None).
    post: what POSTs it, mgr._api_post when not given (a root@pam session's for a create
    only root@pam may make)."""
    post = post or mgr._api_post
    place = prepare(mgr, cid, node, vmid, config)
    try:
        resp = post(url, data=config)
    except Exception as e:
        if place is None or not place.made:
            raise
        return _raised(place, e), place.report()
    if place is None or not place.made:
        return resp, place.report() if place else None
    try:
        if resp.status_code != 200 and not _refused(resp):
            return _unclear(place, resp), place.report()
        if resp.status_code != 200:
            again = _fall_back(place, f'Proxmox VE did not create the VM with the new images ({_said(resp)})',
                               lambda: post(url, data=place.original))
            return (again if again is not None else resp), place.report()
        upid = _upid(resp)
        ended = _wait(mgr, node, upid, TASK_WAIT) if upid else 'no task'
        if ended is None:
            verify(place)
        elif ended in ('timeout', 'no task'):
            place.notes.append('the create task did not end while PegaProx waited; the new images were not checked')
        else:
            again = _fall_back(place, f'the create task ended with: {ended}',
                               lambda: post(url, data=place.original))
            if again is not None:
                return again, place.report()
            verify(place)
        return resp, place.report()
    except Exception as e:
        log.warning(f"[OCFS2] subcluster disks of VM {vmid}: {type(e).__name__}: {e}")
        place.notes.append(f'the images made could not be followed up ({type(e).__name__})')
        return resp, place.report()
