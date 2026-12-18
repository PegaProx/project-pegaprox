# -*- coding: utf-8 -*-
"""Fast clone of a stopped VM on an OCFS2 datastore: its images reflinked - MK Dec 2026

A reflink copies nothing: the clone shares the blocks of the source until either writes
them, and a full clone of any size takes milliseconds (measured 5-35 ms for 1-20 GiB, the
other node reads the clone byte for byte). The first write to a shared block copies one
cluster (1 MiB), so a clone that rewrites much of its disk is slower at first. Behind
ocfs2_fast_clone (off by default) on top of ocfs2_enabled.

The order of a job, so that the new VM id belongs to this clone before a byte is written
under it and a failure leaves nobody's disks behind:

  plan     the source read again: stopped, no lock, no snapshot, every disk an image of
           its own on the storage of one managed datastore, that datastore mounted and
           healthy on the source node by a recent status look, and below its fill limit as
           the lock counts it (core/ocfs2_fill.py) (refusals())
  create   POST /nodes/<target>/qemu with the new id and the config without its disks
           (clone_config()): Proxmox VE now holds the id in pmxcfs
  copy     the node step 'clone' on the source node: under the source's config lock, and
           only while both configs read as pinned (their sha1, the digest Proxmox VE
           gives), cp --reflink of each image into images/<newid>/
  attach   PUT config of the new VM, with its digest: the disks, aio set on each
  verify   the config read back names the new volumes, aio native or threads, new MACs

A failure up to attach removes the images this job reflinked, each by its volume, then the
new VM (purge), but only while its config still has the digest it had after the create: a
VM somebody changed meanwhile, one whose create did not end well, a copy that gave no
answer, or a failed verify are left and named, never deleted on a guess. Never with
destroy-unreferenced-disks: Proxmox VE would take every volume of that id on every storage,
the images an earlier guest of that id left included. There is no fall back to a full copy:
the caller decides ("Clone normally").

Callers: GET .../ocfs2/fast-clone (eligibility()), the clone route with method reflink
(start()) and GET .../ocfs2/fast-clone/<job_id> (view()). The job is a row of ocfs2_jobs
with the claim fastclone:<cluster>:<newid> and the domain it works on, so datastore
options and other changes of the domain wait for it.
"""

import logging
import re
import secrets
import time
import uuid as uuidlib
from urllib.parse import quote

from pegaprox.globals import cluster_managers
from pegaprox.core import ha, nodejobs, ocfs2_eval, ocfs2_jobs, ocfs2_state, ocfs2_steps

log = logging.getLogger(__name__)

KIND = 'fast-clone'
API_TIMEOUT = 30
TASK_WAIT = 120
TASK_EVERY = 2
CI_KEYS = ('ciuser', 'cipassword', 'sshkeys', 'ipconfig0', 'ipconfig1', 'nameserver', 'searchdomain')
# what a clone never takes over from its source; the disks go in with the attach. vmgenid:
# Proxmox VE lets only root set it and gives every new VM one of its own. hookscript: only root
# sets one too; the VM start guard gives the clone its own once it is there (ocfs2_vmguard)
DENY = frozenset(('digest', 'lock', 'parent', 'snaptime', 'vmstate', 'template', 'meta', 'runningmachine',
                  'runningcpu', 'vmgenid', 'hookscript'))
LATER = frozenset(('boot', 'bootdisk'))
_UNUSED = re.compile(r'^unused[0-9]{1,3}\Z')
_NET = re.compile(r'^net[0-9]{1,2}\Z')
_MAC = re.compile(r'^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}\Z')
_SIZE = re.compile(r'^([0-9]{1,15})([KMGT]?)\Z')
UNHEALTHY = ('datastore_hanging', 'datastore_read_only', 'recovery_running', 'paths_failed', 'lun_missing',
             'datastore_not_mounted')
NODE_CODES = ('bad_name', 'not_mounted', 'read_only', 'features_unknown', 'no_refcount', 'not_on_this_node',
              'new_vm_changed', 'vm_busy', 'config_changed', 'vm_not_stopped', 'no_source_dir', 'dst_dir_bad',
              'src_missing', 'exists', 'image_unreadable', 'backing_file', 'format_differs', 'reflink_unsupported')

# the clock of the waits; the tests set it
_mono = time.monotonic
_sleep = time.sleep


class CloneRefused(Exception):
    """A fast clone that does not start: the message, the HTTP status and the code."""

    def __init__(self, code, message, status=409):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def _no(code, message):
    return ocfs2_eval.item(code, 'refusal', message)


def volume_re(storeid):
    """The volume of a disk image of a VM of its own on the storage `storeid`."""
    return re.compile(rf'{re.escape(storeid)}:(?P<vmid>[0-9]{{1,9}})/(?P<file>(?:vm|base)-(?P=vmid)-disk-'
                      rf'(?P<n>[0-9]{{1,3}})\.(?P<fmt>qcow2|raw))')


def _is_disk(key, value):
    if not isinstance(value, str):
        return False
    if ocfs2_eval.SPECIAL_DISK_KEY.match(key):
        return True
    return bool(ocfs2_eval.DISK_KEY.match(key)) and ocfs2_eval.drive_options(value)[1].get('media') != 'cdrom'


def _cloudinit(key, value):
    return bool(ocfs2_eval.DISK_KEY.match(key)) and isinstance(value, str) and \
        ocfs2_eval.drive_options(value)[1].get('media') == 'cdrom' and '-cloudinit.' in value.split(',', 1)[0]


def _bytes(text):
    m = _SIZE.match(str(text or ''))
    if not m:
        return None
    return int(m.group(1)) * {'': 1, 'K': 1024, 'M': 1024 ** 2, 'G': 1024 ** 3, 'T': 1024 ** 4}[m.group(2)]


def disks_of(config):
    """[{'key', 'volume', 'storage', 'size_bytes'}] of the disks of a VM config (efidisk0 and
    tpmstate0 included, cdroms not). Raises CloneRefused for a drive it cannot read."""
    from pegaprox.background import ocfs2_aio
    out = []
    for key in sorted(config or {}):
        val = config[key]
        if not _is_disk(key, val):
            continue
        vol = ocfs2_aio.drive_volume(val)
        if ':' not in vol:
            raise CloneRefused('drive_unreadable', f'The drive {key} of the VM is not one PegaProx reads.')
        size = ocfs2_eval.drive_options(val)[1].get('size')
        out.append({'key': key, 'volume': vol, 'storage': vol.split(':', 1)[0], 'size_bytes': _bytes(size)})
    return out


def _without_mac(value):
    parts = value.split(',')
    head, sep, mac = parts[0].partition('=')
    if sep and _MAC.match(mac):
        parts[0] = head
    return ','.join(p for i, p in enumerate(parts) if i == 0 or not p.startswith('macaddr='))


def _with_uuid(value):
    return ','.join(f'uuid={uuidlib.uuid4()}' if p.startswith('uuid=') else p for p in value.split(','))


def _error_policy(value):
    have = ocfs2_eval.drive_options(value)[1]
    for k in ('werror', 'rerror'):
        if k not in have:
            value += f',{k}=stop'
    return value


def clone_config(src, vmid, newid, storeid, name=None, description=None, ci=None, error_policy=False):
    """(create, attach, pairs) for a fast clone of the config `src` of VM `vmid` into
    `newid` on the storage `storeid`: create is what POST /nodes/<n>/qemu gets with the new
    id (no disk, a new cloud-init drive, MACs and the SMBIOS uuid left for Proxmox VE to make
    new), attach what the PUT of its config gets once the images are there (the disks with
    aio set, and the boot order that names them), pairs [(source file, new file)] for the
    node step. error_policy adds werror=stop and rerror=stop where a disk names neither.
    Raises CloneRefused for a disk that is no image of the VM on that storage."""
    from pegaprox.background import ocfs2_aio
    rx = volume_re(storeid)
    create, attach, pairs = {}, {}, []
    for key in sorted(src or {}):
        val = src[key]
        if key in DENY or _UNUSED.match(key):
            continue
        if key in LATER:
            attach[key] = val
        elif _is_disk(key, val):
            try:
                parts = ocfs2_aio.drive_parts(val)
            except ocfs2_aio.DriveUnreadable as e:
                raise CloneRefused('drive_unreadable', f'The drive {key} cannot be cloned: {e}')
            vol = ocfs2_aio.drive_volume(val)
            m = rx.fullmatch(vol)
            if not m or int(m.group('vmid')) != vmid:
                raise CloneRefused('linked_clone_source', f'{key} ({vol[:80]}) is no image of VM {vmid} of its own '
                                                          f'on {storeid}.')
            new_file = f"vm-{newid}-disk-{m.group('n')}.{m.group('fmt')}"
            new_vol = f'{storeid}:{newid}/{new_file}'
            out = []
            for k, part in parts:
                if k is None:
                    out.append(new_vol)
                elif k in ('file', 'volume'):
                    out.append(f'{k}={new_vol}')
                else:
                    out.append(part)
            new = ','.join(out)
            if ocfs2_eval.DISK_KEY.match(key):
                new = ocfs2_aio.drive_aio(new)
                if error_policy:
                    new = _error_policy(new)
            attach[key] = new
            pairs.append((m.group('file'), new_file))
        elif _cloudinit(key, val):
            create[key] = f"{val.split(':', 1)[0]}:cloudinit,media=cdrom"
        elif _NET.match(key) and isinstance(val, str):
            create[key] = _without_mac(val)
        elif key == 'smbios1' and isinstance(val, str):
            create[key] = _with_uuid(val)
        else:
            create[key] = val
    create['name'] = name or f"Copy-of-VM-{src.get('name') or vmid}"
    if description is not None:
        create['description'] = description
    for k in CI_KEYS:
        if (ci or {}).get(k):
            create[k] = ci[k]
    return create, attach, pairs


# ---------------------------------------------------------------------------
# who may and what may
# ---------------------------------------------------------------------------

def _read(mgr, path):
    from pegaprox.background import ocfs2_health
    return ocfs2_health.pve_read(mgr, path, timeout=API_TIMEOUT)


def _datastore_of(cid, storages):
    """(domain, datastore) of the managed datastore whose storage id is the one of `storages`."""
    for d in ocfs2_state.list_domains(cid):
        for ds in d['datastores']:
            if ds['storeid'] in storages:
                return d, ds
    return None, None


def refusals(f):
    """The refusal items of a fast clone from the facts f eligibility() gathers. Pure."""
    out = []
    if not f['switch']:
        out.append(_no('fast_clone_off', 'Fast clones are switched off on this server (Settings, OCFS2).'))
    if f['cluster_type'] != 'proxmox' or f['vm_type'] != 'qemu':
        out.append(_no('not_qemu', 'Only VMs of a Proxmox VE cluster are cloned fast.'))
    if f['confined']:
        out.append(_no('confined', 'A fast clone writes on the nodes of the whole cluster; your access is limited '
                                   'to part of it.'))
    if f['relayed']:
        out.append(_no('relayed', 'A fast clone is started at the site that leads the cluster.'))
    if f.get('status') != 'stopped':
        out.append(_no('vm_not_stopped', 'The VM is not stopped' + (f" ({f['status']})." if f.get('status') else
                                                                   '; its state could not be read.')))
    cfg = f.get('config')
    if cfg is None:
        out.append(_no('vm_unreadable', 'The config of the VM could not be read.'))
        return out
    if not re.fullmatch(r'[0-9a-f]{40}', str(cfg.get('digest') or '')):
        # the node step pins the config file by this sha1 under the lock
        out.append(_no('vm_unreadable', 'The config of the VM came without its digest.'))
    if cfg.get('lock'):
        out.append(_no('vm_locked', f"The VM is locked ({str(cfg['lock'])[:20]})."))
    if f.get('snapshots') is None:
        out.append(_no('vm_unreadable', 'The snapshots of the VM could not be read.'))
    elif [s for s in f['snapshots'] if s.get('name') != 'current']:
        out.append(_no('vm_has_snapshots', 'The VM has snapshots: they live inside its images, unseen by the copy.'))
    if f.get('disks_error'):
        out.append(_no(f['disks_error'].code, f['disks_error'].message))
        return out
    disks = f.get('disks') or []
    if not disks:
        out.append(_no('no_disks', 'The VM has no disk to clone.'))
        return out
    stores = {x['storage'] for x in disks}
    ds = f.get('datastore')
    if ds is None:
        out.append(_no('disk_elsewhere', 'A disk of the VM is not on the storage of an OCFS2 datastore PegaProx '
                                         'manages.'))
        return out
    if stores != {ds['storeid']}:
        out.append(_no('disks_on_two_datastores' if len(stores) > 1 else 'disk_elsewhere',
                       f"The disks of the VM are on {', '.join(sorted(stores))}; a fast clone takes them all from "
                       f"the one storage of a datastore."))
        return out
    if f.get('target_storage') and f['target_storage'] != ds['storeid']:
        out.append(_no('target_storage_other', f"A fast clone stays on {ds['storeid']}."))
    rx = volume_re(ds['storeid'])
    for x in disks:
        m = rx.fullmatch(x['volume'])
        if not m or int(m.group('vmid')) != f['vmid']:
            out.append(_no('linked_clone_source', f"{x['key']} is no image of this VM of its own (a linked clone): "
                                                  f"clone it normally."))
            break
    feats = f.get('features')
    if feats is not None and feats.get('refcount') is False:
        out.append(_no('no_refcount', f"{ds['storeid']} was formatted without the refcount feature."))
    d = f['domain']
    nodes = {n['node'] for n in d['nodes']}
    if f['node'] not in nodes:
        out.append(_no('source_node_outside', f"{f['node']} is no node of the domain."))
    target = f.get('target_node') or f['node']
    if target not in nodes or (f.get('storage_nodes') and target not in f['storage_nodes']):
        out.append(_no('target_node_outside', f'{target} is no node of the domain that has {ds["storeid"]}.'))
    look = f.get('look')
    if look is None:
        out.append(_no('state_unknown', f"The status has no recent look at {ds['storeid']}."))
    else:
        # MK Dec 2026 - the new VM starts on the target: a mount there that could not be read
        # is no mount
        for n in dict.fromkeys([f['node']] + ([target] if target in nodes else [])):
            if n not in (look.get('mounted_on') or []) or (n, 'datastore_read_only') in look['codes']:
                out.append(_no('not_mounted', f"{ds['storeid']} is not mounted, or mounted read-only, on {n}."))
                break
        bad = sorted({c for _n, c in look['codes'] if c in UNHEALTHY})
        if bad:
            out.append(_no('datastore_unhealthy', f"{ds['storeid']} is not healthy: {', '.join(bad)}."))
    if f.get('fill'):
        # the lock's own answer: the windows the nodes may still claim, and unknown refuses
        out.append(_no('datastore_full', f['fill']))
    if f.get('busy'):
        out.append(_no('domain_busy', f"The job {f['busy']} works on the domain; wait until it is done."))
    if f.get('newid_taken'):
        out.append(_no('newid_taken', f"VM id {f['newid']} is taken."))
    return out


def _look_at(cid, d, ds):
    """What the last status look says of the datastore: mounted_on, size, used and the
    (node, code) of its items; None before the first look and once that is older than the
    status counts as current (a stalled loop says nothing of now)."""
    from pegaprox.background import ocfs2_health
    e = ocfs2_health.cached(cid, d['name'])
    if e is None or not isinstance(e.get('checked_at'), (int, float)) or \
            ocfs2_health._now() - e['checked_at'] > ocfs2_health.STALE_AFTER:
        return None
    v = next((x for x in e.get('datastores') or () if x.get('storeid') == ds['storeid']), None)
    if v is None:
        return None
    codes = {(i.get('node'), i.get('code')) for i in e.get('items') or ()
             if i.get('storage') == ds['storeid'] or (ds.get('wwid') and i.get('wwid') == ds['wwid'])}
    feats = ((e.get('views') or {}).get('ocfs2_datapath') or {}).get('datastores', {}).get(ds['storeid'], {})
    return {'mounted_on': v.get('mounted_on'), 'size_bytes': v.get('size_bytes'), 'used_bytes': v.get('used_bytes'),
            'codes': codes, 'features': feats.get('features')}


def eligibility(cid, mgr, node, vmid, *, vm_type='qemu', target_storage=None, target_node=None, newid=None,
                confined=False, relayed=False):
    """Whether VM `vmid` on `node` can be cloned fast, from the PVE API, the database and the
    status cache; nothing logs in to a node. Returns {'eligible', 'datastore', 'storage',
    'refusals', 'disks', 'features_known'} and, for start(), '_facts'."""
    f = {'switch': ocfs2_state.fast_clone_enabled(), 'cluster_type': getattr(mgr, 'cluster_type', 'proxmox'),
         'vm_type': vm_type, 'confined': confined, 'relayed': relayed, 'node': node, 'vmid': vmid,
         'target_storage': target_storage, 'target_node': target_node, 'newid': newid}
    if not f['switch']:
        # the clone dialog asks on every open: switched off, nothing is read
        return {'eligible': False, 'datastore': None, 'storage': None, 'refusals': refusals(dict(f, config=None))[:1],
                'disks': [], 'features_known': False, '_facts': f}
    base = f"/nodes/{quote(node, safe='')}/qemu/{vmid}"
    st, cur = _read(mgr, f'{base}/status/current')
    f['status'] = cur.get('status') if st == 200 and isinstance(cur, dict) else None
    st, cfg = _read(mgr, f'{base}/config')
    f['config'] = cfg if st == 200 and isinstance(cfg, dict) else None
    st, snaps = _read(mgr, f'{base}/snapshot')
    f['snapshots'] = [s for s in snaps if isinstance(s, dict)] if st == 200 and isinstance(snaps, list) else None
    f['disks'], f['disks_error'], f['domain'], f['datastore'] = [], None, None, None
    if f['config'] is not None:
        try:
            f['disks'] = disks_of(f['config'])
        except CloneRefused as e:
            f['disks_error'] = e
        d, ds = _datastore_of(cid, {x['storage'] for x in f['disks']})
        f['domain'], f['datastore'] = d, ds
        if ds is not None:
            look = _look_at(cid, d, ds)
            f['look'] = look
            feats = (look or {}).get('features')
            if feats is None and ds.get('fs_features'):
                names = set(ds['fs_features'].split())
                feats = {'refcount': 'refcount' in names, 'unwritten': 'unwritten' in names}
            f['features'] = feats
            from pegaprox.core import ocfs2_fill
            f['fill'] = ocfs2_fill.refusal(mgr, cid, [ds['storeid']], 'fast clone')
            _st, entry = _read(mgr, f"/storage/{quote(ds['storeid'], safe='')}")
            f['storage_nodes'] = ocfs2_eval.storage_nodes(entry) if isinstance(entry, dict) else set()
            try:
                f['busy'] = ocfs2_jobs.running(cid, d['name'])
            except Exception as e:
                log.warning(f"[OCFS2] running jobs of {cid} unreadable: {e}")
                f['busy'] = 'that could not be read'
    if newid is not None:
        st, res = _read(mgr, '/cluster/resources?type=vm')
        if st != 200 or not isinstance(res, list):
            f['newid_taken'] = True
        else:
            f['newid_taken'] = any(str(r.get('vmid')) == str(newid) for r in res if isinstance(r, dict))
    items = refusals(f)
    ds = f.get('datastore')
    return {'eligible': not items, 'datastore': ds['storeid'] if ds else None,
            'storage': ds['storeid'] if ds else None, 'refusals': items,
            'disks': [{k: x[k] for k in ('key', 'volume', 'size_bytes')} for x in f['disks']],
            'features_known': f.get('features') is not None, '_facts': f}


def public_eligibility(el):
    return {k: v for k, v in el.items() if not k.startswith('_')}


# ---------------------------------------------------------------------------
# the job
# ---------------------------------------------------------------------------

def claim_of(cid, newid):
    return f'fastclone:{cid}:{newid}'


def start(cid, mgr, node, vmid, newid, *, name=None, description=None, target_node=None, target_storage=None,
          ci=None, user='', ip=None, confined=False, relayed=False):
    """Start a fast clone of VM `vmid` on `node` into `newid`. Returns the job view; raises
    CloneRefused (403 switched off, 409 a refusal or a clone of that id running, 503 a
    standby)."""
    if not ha.is_active():
        raise CloneRefused('standby', ocfs2_jobs.STANDBY, 503)
    if not ocfs2_state.datastores_enabled():
        raise CloneRefused('switched_off', ocfs2_jobs.SWITCHED_OFF, 403)
    el = eligibility(cid, mgr, node, vmid, target_storage=target_storage, target_node=target_node, newid=newid,
                     confined=confined, relayed=relayed)
    if el['refusals']:
        first = el['refusals'][0]
        raise CloneRefused(first['code'], first['message'], 409)
    f = el['_facts']
    run = ocfs2_jobs.Run(cid, KIND, domain=f['domain']['name'], user=user, ip=ip)
    # its own claim: clones of one domain run side by side, each new id once
    run.claim = claim_of(cid, newid)
    try:
        run.start()
    except ocfs2_jobs.Refused as e:
        raise CloneRefused('claim_held', f'A fast clone into VM {newid} runs already', 409) from e
    ctx = {'node': node, 'vmid': vmid, 'newid': int(newid), 'target': target_node or node, 'name': name,
           'description': description, 'ci': {k: v for k, v in (ci or {}).items() if k in CI_KEYS and v},
           'target_storage': target_storage, 'confined': confined, 'relayed': relayed}
    try:
        ocfs2_jobs.launch(run, _run, ctx)
    except ocfs2_jobs.Refused as e:
        raise CloneRefused(e.code or 'claim_held', e.message, e.status) from e
    return ocfs2_jobs.view(run.row())


def view(cid, job_id, user, admin):
    """The job of a fast clone as its starter (or a cluster.admin) sees it, else None."""
    if not isinstance(job_id, str) or not re.fullmatch(r'[0-9a-f]{16}', job_id):
        return None
    row = ocfs2_state.get_job(job_id, cid)
    if row is None or row.get('kind') != KIND or not (admin or (user and row.get('started_by') == user)):
        return None
    out = {k: row.get(k) for k in ('id', 'state', 'error', 'created_at', 'finished_at', 'steps')}
    tail = str(row.get('claim') or '').rsplit(':', 1)[-1]
    out['newid'] = int(tail) if tail.isdigit() else None
    return out


def _call(mgr, method, path, data=None, params=None):
    """(HTTP status, data or PVE's message) of a write; (0, why) without an answer."""
    fn = {'POST': mgr._api_post, 'PUT': mgr._api_put, 'DELETE': mgr._api_delete}[method]
    kw = {'timeout': API_TIMEOUT}
    if data is not None:
        kw['data'] = data
    if params is not None:
        kw['params'] = params
    try:
        resp = fn(f"https://{mgr.host}:{mgr.api_port}/api2/json{path}", **kw)
    except Exception as e:
        return 0, f'no answer ({type(e).__name__})'
    try:
        body = resp.json() or {}
    except Exception:
        body = {}
    if resp.status_code == 200:
        return 200, body.get('data')
    return resp.status_code, nodejobs.short(body.get('message') or getattr(resp, 'text', '') or
                                            f'HTTP {resp.status_code}', 200)


NO_TASK = 'Proxmox VE answered without a task'


def _ended(mgr, node, upid):
    """(ended, why): (True, None) for a task that ended OK, (True, its exit status) for one
    that ended otherwise, (False, why) when its end was not seen."""
    if not isinstance(upid, str) or not upid.startswith('UPID:'):
        return False, NO_TASK
    end = _mono() + TASK_WAIT
    while True:
        st, data = _read(mgr, f"/nodes/{quote(node, safe='')}/tasks/{quote(upid, safe='')}/status")
        if st == 200 and isinstance(data, dict) and data.get('status') == 'stopped':
            ex = str(data.get('exitstatus') or '')
            return True, (None if ex == 'OK' else nodejobs.short(ex or 'no exit status', 200))
        if _mono() >= end:
            return False, f'the task did not end within {TASK_WAIT} s'
        _sleep(TASK_EVERY)


def _wait(mgr, node, upid):
    """None when the task ended OK, else why not."""
    _done, why = _ended(mgr, node, upid)
    return why


# answers of a gateway or proxy: the request may have reached Proxmox VE all the same
_NO_VERDICT = (0, 502, 504, 596)


def _new_config(mgr, target, newid):
    st, cfg = _read(mgr, f"/nodes/{quote(target, safe='')}/qemu/{newid}/config")
    return cfg if st == 200 and isinstance(cfg, dict) else None


def _destroy(run, mgr, target, newid, pinned, storeid=None, images=()):
    """Remove the images this job reflinked (`images`, files on `storeid`), then the new VM,
    while it is still the one this job made (its digest is `pinned`). Only those volumes go:
    another volume that carries the id (an earlier guest's) stays where it is. None when all
    of it is gone, else why something stays."""
    cfg = _new_config(mgr, target, newid)
    if cfg is None:
        return f'whether VM {newid} is still the one this job made cannot be read'
    if cfg.get('digest') != pinned:
        return f'VM {newid} changed since this job made it'
    if not ha.confirm_step(f'removing VM {newid}'):
        return 'the lease of this instance could not be confirmed'
    for name in images:
        vol = f'{storeid}:{newid}/{name}'
        st, data = _call(mgr, 'DELETE', f"/nodes/{quote(target, safe='')}/storage/{quote(storeid, safe='')}/content/"
                                         f"{quote(vol, safe='')}")
        why = (_wait(mgr, target, data) if isinstance(data, str) else None) if st == 200 else \
            f'Proxmox VE refused it: {data}'
        if why:
            return f'the image {vol} could not be removed: {why}'
    # MK Dec 2026 - the image deletes may have taken a while: an edit of the VM meanwhile makes
    # it no longer this job's to remove. Read once more right before the delete
    cfg = _new_config(mgr, target, newid)
    if cfg is None:
        return f'whether VM {newid} is still the one this job made cannot be read'
    if cfg.get('digest') != pinned:
        return f'VM {newid} changed since this job made it'
    st, data = _call(mgr, 'DELETE', f"/nodes/{quote(target, safe='')}/qemu/{newid}", params={'purge': 1})
    why = _wait(mgr, target, data) if st == 200 else f'Proxmox VE refused it: {data}'
    if why:
        return f'VM {newid} could not be removed: {why}'
    run.log('rollback', 'ok', f"VM {newid} removed" + (f", and its images {', '.join(images)}" if images else ''))
    return None


def _run(run, ctx):
    from pegaprox.core import ocfs2_flows as FL
    cid, node, vmid, newid, target = run.cluster_id, ctx['node'], ctx['vmid'], ctx['newid'], ctx['target']
    mgr = cluster_managers.get(cid)
    what = f'Fast clone of VM {vmid} into {newid}'
    made = None                 # the digest of the new VM right after the create
    shells = {}
    files = []
    ours = {'store': None, 'images': []}     # what the copy left in place, for the undo

    def end(state, message, step=None):
        if step:
            run.log(step, 'failed' if state != 'done' else 'ok', message)
        FL._audit(run, 'ocfs2.fastclone', f'{what} on {ctx.get("datastore") or "?"}: {state}'
                                          + (f' - {message}' if message else '') + f' ({len(files)} image(s))')
        if state == 'done':
            # the clone the audit log lists, once there is one; the route only started the job
            try:
                from pegaprox.utils.audit import log_audit
                log_audit(run.user or 'system', 'vm.cloned',
                          f"QEMU {vmid} cloned to {newid}" + (f" as '{ctx['name']}'" if ctx.get('name') else '')
                          + ' (fast clone)', ip_address=run.ip, cluster=FL._label(mgr, cid), cluster_id=cid)
            except Exception as e:
                log.warning(f"[OCFS2] audit of the clone {vmid} -> {newid} not written: {e}")
        run.finish(state, nodejobs.short(message, ocfs2_state.MESSAGE_MAX) if state != 'done' else '')

    def undo(step, message):
        why = _destroy(run, mgr, target, newid, made, ours['store'], ours['images']) if made else None
        if why:
            end('partial', f'{message}. VM {newid} may exist with the volumes {", ".join(files) or "it has"}: '
                           f'{why}; check it in Proxmox VE before you delete anything', step)
        else:
            end('failed', f'{message}; nothing kept', step)

    try:
        if mgr is None:
            return end('failed', 'The cluster is gone from PegaProx', 'plan')
        el = eligibility(cid, mgr, node, vmid, target_storage=ctx['target_storage'], target_node=target,
                         newid=newid, confined=ctx['confined'], relayed=ctx['relayed'])
        if el['refusals']:
            return end('failed', el['refusals'][0]['message'], 'plan')
        f = el['_facts']
        ds, d = f['datastore'], f['domain']
        ctx['datastore'] = ds['storeid']
        create, attach, pairs = clone_config(f['config'], vmid, newid, ds['storeid'], ctx['name'],
                                             ctx['description'], ctx['ci'], bool(d.get('pause_on_error')))
        run.log('plan', 'ok', f"{len(pairs)} image(s) on {ds['storeid']} into VM {newid} on {target}")

        run.check('create')
        if not ha.confirm_step(f'creating VM {newid}'):
            return end('failed', 'The lease of this instance could not be confirmed; nothing was made', 'create')
        st, data = _call(mgr, 'POST', f"/nodes/{quote(target, safe='')}/qemu", dict(create, vmid=newid))
        if st in _NO_VERDICT:
            # MK Dec 2026 - the request may have reached Proxmox VE: whether it makes the VM is
            # not known, so neither "nothing kept" nor a delete of a VM this job cannot call its own
            return end('partial', f'Proxmox VE gave no answer to making VM {newid} ({data}): check VM {newid} in '
                                  f'Proxmox VE before you clone into it again', 'create')
        if st != 200:
            return end('failed', f'Proxmox VE did not make VM {newid}: {data}; nothing kept', 'create')
        ended, why = _ended(mgr, target, data)
        cfg = _new_config(mgr, target, newid)
        if why or cfg is None or not isinstance(cfg.get('digest'), str):
            if cfg is None and why and ended:
                return end('failed', f'Making VM {newid} failed: {why}; nothing kept', 'create')
            if cfg is None and why:
                return end('partial', f'Making VM {newid} did not end in sight ({why}): Proxmox VE may make it yet; '
                                      f'check VM {newid} in Proxmox VE before you clone into it again', 'create')
            # a create that did not end well may have left a VM behind; whose it is, is not known
            return end('partial', f'Making VM {newid} did not end well ({why or "its config reads without a digest"}): '
                                  f'check VM {newid} in Proxmox VE before you delete anything', 'create')
        made = cfg['digest']
        run.log('create', 'ok', f'VM {newid} made on {target} without its disks')

        run.check('copy')
        shells = FL._open(run, mgr, [node])
        call = ocfs2_steps.clone_copy(vmid, newid, ds['storeid'], ds['fs_uuid'], f['config'].get('digest') or '',
                                      target, made, pairs, secrets.token_hex(8))
        res = FL._on(shells, [node], call)[node]
        files = [c['file'] for c in res.get('cloned') or []]
        if not res.get('ok'):
            if res.get('status') is None:
                why = _destroy(run, mgr, target, newid, made)
                return end('partial', f"The copy on {node} gave no answer ({res.get('error')}); "
                                      + (f'{why}. ' if why else f'VM {newid} was removed, but ')
                                      + f'images of VM {newid} may be left in images/{newid}/ on {ds["storeid"]}: '
                                        f'the status lists them as volumes without a guest', 'copy')
            code = str(res.get('error') or '').split(' ', 1)[0]
            return undo('copy', f"{node} refused the copy ({code if code in NODE_CODES else 'refused'}): "
                                f"{res.get('error')}" if res.get('status') == 'refused'
                        else f"The copy failed on {node}: {res.get('error')}")
        ours.update(store=ds['storeid'], images=list(files))
        run.log('copy', 'ok', f"{len(files)} image(s) reflinked: {', '.join(files)}")

        run.check('attach')
        if not ha.confirm_step(f'the disks of VM {newid}'):
            return undo('attach', 'The lease of this instance could not be confirmed')
        st, data = _call(mgr, 'PUT', f"/nodes/{quote(target, safe='')}/qemu/{newid}/config",
                         dict(attach, digest=made))
        if st != 200:
            return undo('attach', f'Proxmox VE did not attach the images: {data}')
        run.log('attach', 'ok', f"{', '.join(k for k in sorted(attach) if k not in LATER)} attached")

        got = _new_config(mgr, target, newid)
        bad = _verify(got, attach, f['config'])
        if bad:
            return end('partial', f'VM {newid} reads otherwise than made ({bad}); it is left as it is', 'verify')
        run.log('verify', 'ok', 'Volumes, aio and MACs read back as made')
        # the clone is there whatever this says: the status lists a VM without the hookscript
        from pegaprox.core import ocfs2_vmguard
        try:
            got = ocfs2_vmguard.guard_vm(mgr, cid, newid, 'fast clone')
        except Exception as e:
            got = f'failed ({type(e).__name__})'
        run.log('guard', 'ok' if got in ('set', 'already', 'skipped') else 'failed',
                {'set': 'The hookscript of the VM start guard is set', 'already': 'It has the hookscript of the VM '
                 'start guard', 'skipped': 'The VM start guard is off or does not reach it'}.get(
                    got, f'The hookscript of the VM start guard is not set ({got}); "Guard VM starts" sets it'))
        end('done', '')
    except nodejobs.StepFailed as e:
        if made:
            undo(e.step, e.message)
        else:
            end('failed', e.message, e.step)
    except CloneRefused as e:
        undo('plan', e.message) if made else end('failed', e.message, 'plan')
    except Exception as e:
        log.error(f"[OCFS2] fast clone {run.id} broke off: {type(e).__name__}: {e}", exc_info=True)
        end('partial' if made else 'failed', 'The job broke off - see the PegaProx log'
            + (f'; check VM {newid} in Proxmox VE' if made else ''), 'job')
    finally:
        nodejobs.close_all(shells)


def _verify(got, attach, src):
    """What of the new config differs from what was attached, '' when nothing."""
    from pegaprox.background import ocfs2_aio
    if not isinstance(got, dict):
        return 'its config could not be read'
    out = []
    for key, val in attach.items():
        if key in LATER:
            continue
        if ocfs2_aio.drive_volume(got.get(key)) != ocfs2_aio.drive_volume(val):
            out.append(f'{key} names another volume')
        elif ocfs2_eval.DISK_KEY.match(key) and \
                ocfs2_eval.drive_options(got.get(key))[1].get('aio') not in ('native', 'threads'):
            out.append(f'{key} has no aio=native')
    old = {_mac_of(v) for k, v in src.items() if _NET.match(k)} - {None}
    for k, v in got.items():
        if _NET.match(k) and _mac_of(v) in old:
            out.append(f'{k} kept the MAC of the source')
    return ', '.join(out)


def _mac_of(value):
    if not isinstance(value, str):
        return None
    head = value.split(',', 1)[0]
    mac = head.partition('=')[2]
    if _MAC.match(mac):
        return mac.upper()
    m = re.search(r'(?:^|,)macaddr=([0-9A-Fa-f:]{17})', value)
    return m.group(1).upper() if m else None
