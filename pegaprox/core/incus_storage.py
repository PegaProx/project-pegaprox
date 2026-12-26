# -*- coding: utf-8 -*-
"""
Incus storage - Layer 5
Storage pools, volumes and ISO uploads of an Incus cluster.

MK Dec 2026 - Incus support, phase 2 (#542). Mixed into IncusManager:

  get_storage_list   the pools of a member as /nodes/<node>/storage of Proxmox VE lists them,
                     with formats and the content filter of the create dialogs
  get_cluster_storages
                     the pools of every member for the datacenter list (get_storages, but
                     unread is no empty list)
  get_datastores     {'shared', 'local', 'nodes', 'offline_nodes'} as the datastores route
  get_datastore_content, delete_datastore_content
                     the volumes of a pool, read live (all projects in one call); a guest's
                     own volume carries its vmid, so the route scopes it. Only a custom
                     volume is deleted here, through the policy (incus_policy.volume_refusal)
  get_iso_list       the ISO volumes a member sees
  upload_to_storage  an ISO as a custom volume of type iso, streamed with its length
                     (IncusClient.upload), capped (PEGAPROX_INCUS_ISO_MAX_GB, 8 by default),
                     with twice its size free on the pool (Incus spools the body to its own
                     disk before it writes the volume) and one upload per cluster at a time
  get_node_disks     the disks of a member from /1.0/resources?target=, each with whether
                     a pool may take it: no partitions, not read-only, not removable, not the
                     source of a pool of that member
  pool_options       what the guided pool dialog offers: the drivers every member has
  create_storage_pool, delete_storage_pool
                     a pool on every member: a pending row per member (its disk or the size
                     of its loop file), then the finalize; the pending rows are taken back
                     when one of them or the finalize fails. Never a path: a dir pool goes
                     where Incus puts it, a disk is picked from the member's list
  move_volume        MK Dec 2026 - phase 4a: a custom volume to another pool, POST
                     /1.0/storage-pools/<p>/volumes/custom/<v>[?target=] {name, pool}, the
                     operation the task. Refused while a running guest uses it (409
                     INCUS_VOLUME_IN_USE: the cache says so first, and Incus answers it with
                     HTTP 500 "Volume is still in use by running instances", lab 7.0.2); a
                     stopped guest that has it gets its device pointed at the new pool by
                     Incus. A non-admin needs may_touch(vmid, type) for every guest that uses
                     it and moves none a profile uses (the profile changes for all its guests).
                     While it runs no disk or CD-ROM of the volume is attached through PegaProx
                     (volume_moving, 409 INCUS_VOLUME_MOVING), and a move of a volume being
                     attached is refused (409 INCUS_VOLUME_BUSY)

A volume id (volid) is '<pool>/<name>' for a custom volume of the default project, with
'@<project>' for another project, and '<pool>/<type>/<name>[@<project>]' for the volume of
a guest or an image. The ISO rows also carry 'iso': '<pool>/<name>', what set_cdrom and the
create of a guest take.

Reads answer an UnreadList or UnreadDict when they were not read, never an empty answer.
Each write is refused without a Caller (403, fail closed) and for a confined one; a
storage pool also for a certificate restricted to some projects, which Incus refuses.
"""

import os
import threading
import time
from urllib.parse import parse_qs, unquote, urlsplit

from pegaprox.core import incus_policy as pol
from pegaprox.core.incus_client import (
    LIST_CAP, VOLUME_TYPES, IncusError, IncusNameError, IncusResponse, api_path, pool_path, valid_name,
    valid_operation_id, valid_project, volume_path,
)
from pegaprox.core.incus_guests import _epoch, _failure, _requester, _text, parse_bytes

GIB = 1 << 30
MIB = 1 << 20
ISO_MAX_DEFAULT_GB = 8
ISO_MAX_CEILING_GB = 100        # what the app takes as a request body at all (app.py)
ISO_SPACE_FACTOR = 2            # the spool of Incus and the volume itself
UPLOAD_FORM_SLACK = 1 << 20     # what a multipart body carries besides the file (the route's cap)
UPLOAD_TMP_RESERVE = 256 * MIB  # left free in the temp dir Werkzeug spools an upload to, as for PVE
ISO_WAIT = 120.0                # an ISO import waits this long for its operation, then it is a task
ISO_EXTENSION = 'custom_volume_iso'
VOLUMES_ALL_PROJECTS = 'storage_volumes_all_projects'
POOL_WAIT = 600.0               # the finalize formats on every member, synchronously
GUIDED_DRIVERS = ('dir', 'btrfs', 'zfs', 'lvm')
LOOP_DRIVERS = ('btrfs', 'zfs', 'lvm')
LOOP_GB_MAX = 16384
DISK_MIN = GIB
MAX_VOLUMES = 20000
MAX_DISKS = 256
CONFINED = 'INCUS_CONFINED'
RESTRICTED = 'INCUS_RESTRICTED'
_CONTENT_HELD = ('images', 'rootdir', 'iso')
# MK Dec 2026 - phase 4a: the volume move. Incus refuses the volume of a running guest with
# HTTP 500 and this text (storagePoolVolumePost, lab 7.0.2), never with a 409
MOVE_IN_USE = 'Volume is still in use by running instances'
VOLUME_ACTION = 'move_volume'   # the action of the task of a volume move
MOVE_DESCRIPTION = 'Moving storage volume'
_MOVE_UP = ('Running', 'Ready', 'Frozen', 'Stopping', 'Starting', 'Freezing', 'Thawed')
LIST_MAX_USERS = 1000           # the used_by of one volume looked at
_STEP_WORDS = {'members': 'the members', 'storage': 'the storage pools and networks'}


def iso_max_bytes():
    """The largest ISO an upload takes: PEGAPROX_INCUS_ISO_MAX_GB (8 GB by default), at most
    what the app takes as a body. Read at each call."""
    raw = os.environ.get('PEGAPROX_INCUS_ISO_MAX_GB', '').strip()
    try:
        gb = float(raw) if raw else ISO_MAX_DEFAULT_GB
    except ValueError:
        gb = ISO_MAX_DEFAULT_GB
    if not gb > 0:
        gb = ISO_MAX_DEFAULT_GB
    return int(min(gb, ISO_MAX_CEILING_GB) * GIB)


# -- claims: one create of a pool or network by name, one ISO upload per cluster ----------

_claims = {}                     # (cluster, kind, name) -> (since, alive() or None)
_claims_lock = threading.Lock()
HOLD_MAX = 3600.0                # a claim handed to hold_while() lasts this long at most


def _held(key):
    """Whether the claim of key holds. One handed to hold_while() holds while its alive()
    says so (asked outside the lock), and at most HOLD_MAX; an alive() that raises lets go."""
    with _claims_lock:
        ent = _claims.get(key)
    if ent is None:
        return False
    since, alive = ent
    if alive is None:
        return True
    try:
        held = time.monotonic() - since < HOLD_MAX and bool(alive())
    except Exception:
        held = False
    if not held:
        with _claims_lock:
            if _claims.get(key) is ent:
                del _claims[key]
    return held


def claim(cluster_id, kind, name=''):
    """Claim (cluster, kind, name) in one locked step; False when it is held already."""
    key = (cluster_id, kind, name)
    _held(key)
    with _claims_lock:
        if key in _claims:
            return False
        _claims[key] = (time.monotonic(), None)
        return True


def release(cluster_id, kind, name=''):
    """Let go of a claim, unless it was handed to hold_while(): that one goes when its
    write has ended."""
    with _claims_lock:
        ent = _claims.get((cluster_id, kind, name))
        if ent is not None and ent[1] is None:
            del _claims[(cluster_id, kind, name)]


def hold_while(cluster_id, kind, alive, name=''):
    """Keep a held claim on after its request: Incus still writes what the request
    started (an ISO import answered as a task). alive() is asked by the next claim; once it
    says False, or after HOLD_MAX, the claim is free. MK Dec 2026"""
    key = (cluster_id, kind, name)
    with _claims_lock:
        if key in _claims:
            _claims[key] = (time.monotonic(), alive)


def iso_upload_busy(cluster_id):
    """True while an ISO upload to this cluster runs, or Incus still writes the volume of
    one. The upload route claims it before it reads the body and hands the manager
    claimed=True; a caller without it claims in the manager."""
    return _held((cluster_id, 'iso', ''))


def infra_refusal(mgr, caller, restricted_too=True):
    """The Refusal of a write on the cluster's own storage and networks, or None: no caller
    (or one of another cluster), a confined one, and with restricted_too a certificate
    restricted to some projects (Incus makes no pool or network for one)."""
    why = pol.caller_refusal(caller, mgr.id)
    if why:
        return why
    if caller.confined:
        return pol.Refusal('Not for a caller confined to part of the cluster', CONFINED)
    if restricted_too and mgr.restricted:
        return pol.Refusal('The certificate of this cluster is restricted to some projects, Incus makes '
                           'no storage pool or network for it', RESTRICTED)
    return None


def unread_of(kind, e, what):
    """kind (UnreadList or UnreadDict) for a read that raised the IncusError e."""
    text = f'{what}: {e.message}'
    if e.code == 'INCUS_TIMEOUT':
        return kind(text, timed_out=True)
    if e.code in ('INCUS_UNREACHABLE', 'INCUS_TLS'):
        return kind(text, offline=True)
    status = e.status if isinstance(e.status, int) and 400 <= e.status <= 599 else 0
    return kind(text, status=status)


def failure_of(e, prefix=''):
    """The failure dict of an IncusError: its status where Incus said one a caller can act
    on, 503 when Incus was not reached, else 502 (the cluster's failure, not the request's)."""
    status = e.status if e.status in (400, 403, 404, 409) else 502
    if e.code in ('INCUS_UNREACHABLE', 'INCUS_TLS', 'INCUS_TIMEOUT'):
        status = 503
    out = _failure(f'{prefix}{e.message}', status)
    out['code'] = e.code
    return out


class VolumeRows(list):
    """The rows of get_datastore_content. cut: None for the whole list, else the number it
    stops at (MAX_VOLUMES), as the pool has more."""
    cut = None


def _lost(e):
    """True for a request that got no answer: it may have reached Incus and still run there."""
    return e.status is None and e.code in ('INCUS_TIMEOUT', 'INCUS_UNREACHABLE')


def _refused(e):
    """True for a write Incus refused: it made nothing of it (one of that name that is there,
    409, is not this request's)."""
    return e.status in (400, 403, 404, 409)


def instance_of(url):
    """(project, name) of an instance URL of a used_by list, None for anything else."""
    if not isinstance(url, str) or len(url) > 600:
        return None
    parts = urlsplit(url)
    segs = parts.path.split('/')
    if len(segs) < 4 or segs[1] != '1.0' or segs[2] != 'instances':
        return None
    project = (parse_qs(parts.query).get('project') or ['default'])[0]
    return project, unquote(segs[3])


def make_volid(pool, vtype, name, project):
    head = f'{pool}/{name}' if vtype == 'custom' else f'{pool}/{vtype}/{name}'
    return head if (project or 'default') == 'default' else f'{head}@{project}'


def parse_volid(volid):
    """(pool, type, name, project) of a volid, None for one that is none."""
    if not isinstance(volid, str) or len(volid) > 400:
        return None
    head, _, project = volid.partition('@')
    project = project or 'default'
    parts = head.split('/')
    if len(parts) == 2:
        pool, name, vtype = parts[0], parts[1], 'custom'
    elif len(parts) == 3 and parts[1] in VOLUME_TYPES:
        pool, vtype, name = parts
    else:
        return None
    if not (valid_name(pool) and valid_name(project) and valid_name(name)):
        return None
    return pool, vtype, name, project


def iso_volume_name(filename):
    """The volume name of an uploaded ISO: the file name as it is where Incus takes it, else
    with every other character as '-'. None for one that leaves no name."""
    base = os.path.basename(str(filename or '')).strip()
    if valid_name(base):
        return base
    clean = ''.join(c if (c.isascii() and (c.isalnum() or c in '_.-')) else '-' for c in base)
    clean = clean.lstrip('-_.')[:63].rstrip('.')
    return clean if valid_name(clean) else None


def _disk_kind(d):
    bus = str(d.get('type') or '').lower()
    if bus == 'nvme' or str(d.get('id') or '').startswith('nvme'):
        return 'nvme'
    if bus == 'usb':
        return 'usb'
    rpm = d.get('rpm')
    if isinstance(rpm, int) and not isinstance(rpm, bool):
        return 'ssd' if rpm == 0 else 'hdd'
    return 'unknown'


def _gb(value, what, high):
    """A whole number of GiB from 1 to high, else ValueError."""
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ValueError(f'{what} is a whole number of GiB')
    text = str(value).strip()
    if not text.isdigit() or not 1 <= int(text) <= high:
        raise ValueError(f'{what} is a whole number of GiB from 1 to {high}')
    return int(text)


def _int(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


class IncusStorageMixin:
    """Pools, volumes and ISO uploads (see the module docstring)."""

    # -- what the reads share ------------------------------------------------------------

    def _st_unread(self, kind, *steps):
        """kind (UnreadList or UnreadDict) while the cluster is not connected or one of the
        refresh steps was never read, else None."""
        if not self.is_connected or self._client is None:
            return kind('the cluster is not connected', offline=True)
        for step in steps:
            if step not in self._step_ok:
                why = self._step_errors.get(step)
                said = f'{_STEP_WORDS.get(step, step)} were not read yet'
                return kind(f'{said}: {why}' if why else said)
        return None

    def _st_pool(self, name):
        return next((p for p in self._cache.get('pools') or () if p['name'] == name), None)

    def _st_member(self, node):
        return next((m for m in self._cache.get('members') or () if m['name'] == node), None)

    def _st_remote(self, pool):
        return pool['driver'] in self._remote_drivers()

    def _st_online(self, m):
        return m['status'] != 'Offline' and m['name'] not in (self._cache.get('member_errors') or {})

    def _st_rows(self, node=None):
        """get_storages() rows, a usage nobody read as None rather than 0."""
        out = []
        for r in self.get_storages(node):
            row = dict(r)
            if row.get('pool_status') == 'Created' and row.get('status') == 'unknown':
                row.update(total=None, used=None, avail=None, used_fraction=None, usage_unread=True)
            out.append(row)
        return out

    def _st_has(self, extension):
        return extension in ((self.server or {}).get('api_extensions') or ())

    # -- the pools as storages -----------------------------------------------------------

    def get_storage_list(self, node, content=None, formats=False, strict=False):
        """The pools a member holds, as /nodes/<node>/storage of Proxmox VE: storage, type,
        content, total, used, avail, active, enabled, shared; with formats each also has
        'formats' (raw only, Incus picks the format). content: only the pools a new volume
        of it can go to (active; iso needs custom_volume_iso), none for a content no Incus
        pool holds (vztmpl, backup, snippets, import). A usage that was not read is None.
        An UnreadList while the members or the pools were not read; strict is taken for the
        signature, an Incus read never answers None."""
        from pegaprox.core.manager import UnreadList
        bad = self._st_unread(UnreadList, 'members', 'storage')
        if bad is not None:
            return bad
        if self._member_api_name(node) is None:
            return _failure(f'{_text(node, 64)} is no member of this cluster', 404)
        rows = self._st_rows(node)
        if formats:
            for row in rows:
                row['formats'] = {'supported': ['raw'], 'default': 'raw'}
        if content:
            if content not in _CONTENT_HELD or (content == 'iso' and not self._st_has(ISO_EXTENSION)):
                return []
            rows = [r for r in rows if r.get('active') == 1]
        return rows

    def get_cluster_storages(self):
        """get_storages() of every member for the datacenter storage list: an UnreadList while
        the members or the pools were not read, a usage nobody read as None."""
        from pegaprox.core.manager import UnreadList
        bad = self._st_unread(UnreadList, 'members', 'storage')
        if bad is not None:
            return bad
        return self._st_rows()

    def get_datastores(self):
        """{'shared': [pool rows with active_on, inactive_on], 'local': {member: [rows]},
        'nodes', 'offline_nodes', 'iso_max_bytes'}, the shape of the datastores route, with
        the largest ISO an upload takes (iso_max_bytes(): the page refuses a larger file
        before it sends it). An UnreadDict while the members or the pools were not read."""
        from pegaprox.core.manager import UnreadDict
        bad = self._st_unread(UnreadDict, 'members', 'storage')
        if bad is not None:
            return bad
        members = list(self._cache.get('members') or ())
        names = [m['name'] for m in members]
        offline = [m['name'] for m in members if not self._st_online(m)]
        pools = {p['name']: p for p in self._cache.get('pools') or ()}
        shared, local = [], {n: [] for n in names}
        for row in self._st_rows():
            row.update(path='', nodes='')
            if row.get('shared'):
                p = pools.get(row['storage']) or {}
                where = [n for n in names if not p.get('locations') or n in p['locations']
                         or self._member_api_name(n) in p['locations']]
                row['active_on'] = [n for n in where if n not in offline and row.get('active') == 1]
                row['inactive_on'] = [n for n in where if n not in row['active_on']]
                shared.append(row)
            else:
                if row['node'] in offline:
                    row['node_offline'] = True
                local.setdefault(row['node'], []).append(row)
        return {'shared': shared, 'local': local, 'nodes': names, 'offline_nodes': offline,
                'iso_max_bytes': iso_max_bytes()}

    # -- volumes -------------------------------------------------------------------------

    def _st_volumes(self, client, pool, vtype=None):
        """Every volume of a pool (or of one type) as Incus lists them with recursion=1: all
        projects in one call where Incus has that, else project by project, a project the
        certificate may not see (403) left out. Raises IncusError."""
        path = pool_path(pool, 'volumes', vtype) if vtype else pool_path(pool, 'volumes')
        if not self.restricted and self._st_has(VOLUMES_ALL_PROJECTS):
            rows = client.get(path, all_projects=True, recursion=1, max_bytes=LIST_CAP)
            return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
        projects = list(self._cache.get('projects') or ()) if self.restricted else ['default']
        out, refused = [], None
        for project in projects:
            try:
                rows = client.get(path, project=project, recursion=1, max_bytes=LIST_CAP)
            except IncusError as e:
                if e.status == 403:
                    refused = e
                    continue
                raise
            for r in rows if isinstance(rows, list) else ():
                if isinstance(r, dict):
                    out.append(dict(r, project=r.get('project') or project))
            if len(out) > MAX_VOLUMES:
                break
        if refused is not None and not out and len(projects) == 1:
            raise refused
        return out

    def _st_guests(self):
        """({(project, name): Guest}, {uuid: Guest}) of the guest cache."""
        by_key, by_uuid = {}, {}
        for g in (self._cache.get('guests') or {}).values():
            by_key[(g.project, g.name)] = g
            if isinstance(g.uuid, str):
                by_uuid[g.uuid.lower()] = g
        return by_key, by_uuid

    def _st_volume_row(self, pool, v, by_key, by_uuid):
        name, vtype = v.get('name'), v.get('type')
        if not isinstance(name, str) or '/' in name or vtype not in VOLUME_TYPES:
            return None
        project = v.get('project') or 'default'
        if not valid_name(project):
            return None
        cfg = v.get('config') if isinstance(v.get('config'), dict) else {}
        ctype = v.get('content_type') or 'filesystem'
        used = [u for u in (v.get('used_by') or []) if isinstance(u, str)]
        guest = None
        if vtype in ('container', 'virtual-machine'):
            guest = by_key.get((project, name))
        elif vtype == 'custom' and ctype != 'iso':
            owner = cfg.get(pol.OWNER_KEY)
            guest = by_uuid.get(owner.lower()) if isinstance(owner, str) else None
            if guest is None:
                first = next((k for k in map(instance_of, used) if k), None)
                guest = by_key.get(first) if first else None
        if vtype == 'image':
            content, fmt = 'vztmpl', 'raw'
        elif ctype == 'iso':
            content, fmt = 'iso', 'iso'
        elif ctype == 'block' or vtype == 'virtual-machine':
            content, fmt = 'images', 'raw'
        else:
            content, fmt = 'rootdir', 'subvol'
        loc = v.get('location') or ''
        node = self.node_of(loc) if loc else (None if self._clustered() else self.standalone_name())
        row = {'volid': make_volid(pool, vtype, name, project), 'name': name, 'storage': pool, 'node': node,
               'project': project, 'volume_type': vtype, 'content_type': ctype, 'content': content, 'format': fmt,
               'size': parse_bytes(cfg['size']) if cfg.get('size') else None,
               'ctime': int(_epoch(v.get('created_at')) or 0) or None,
               'notes': _text(v.get('description'), 500), 'in_use': bool(used), 'used_by_count': len(used),
               'vmid': guest.vmid if guest is not None else None}
        if guest is not None:
            row['type'] = 'qemu' if guest.itype == 'virtual-machine' else 'lxc'
        if ctype == 'iso':
            row['iso'] = f'{pool}/{name}'
        return row

    def get_datastore_content(self, storage, node=None):
        """The volumes of the pool `storage` (on the member `node` for a pool of its own), in
        the rows of PVE's storage content: volid, name, content (images, rootdir, iso,
        vztmpl for an image), format, size (None where Incus sets none), ctime, notes,
        in_use, plus node, project and the Incus types. A guest's own volume carries its
        vmid and type: its instance volume, a custom volume whose user.pegaprox.owner is
        its uuid, else the first guest using it. A VolumeRows, whose cut is MAX_VOLUMES
        where the pool has more (the first of them in this order are listed); an
        UnreadList when it was not read."""
        from pegaprox.core.manager import UnreadList
        bad = self._st_unread(UnreadList, 'members', 'storage')
        if bad is not None:
            return bad
        if not valid_name(storage):
            return _failure('Invalid storage name', 400)
        pool = self._st_pool(storage)
        if pool is None:
            return _failure(f'Storage pool {storage} not found', 404)
        if node is not None and self._member_api_name(node) is None:
            return _failure(f'{_text(node, 64)} is no member of this cluster', 404)
        try:
            vols = self._st_volumes(self._client, storage)
        except IncusError as e:
            return unread_of(UnreadList, e, f'the volumes of {storage}')
        by_key, by_uuid = self._st_guests()
        local = node is not None and not self._st_remote(pool)
        out = VolumeRows()
        for v in vols:
            row = self._st_volume_row(storage, v, by_key, by_uuid)
            if row is None or (local and row['node'] != node):
                continue
            out.append(row)
        out.sort(key=lambda r: (r['content'], r['name'], r['project'], r['node'] or ''))
        if len(out) > MAX_VOLUMES or len(vols) > MAX_VOLUMES:
            # said, not dropped in silence: the route sends it as X-PegaProx-Cut
            self.logger.warning(f'Pool {storage} has more than {MAX_VOLUMES} volumes, the first are listed')
            del out[MAX_VOLUMES:]
            out.cut = MAX_VOLUMES
        return out

    def get_iso_list(self, node, storage=None):
        """The ISO volumes the member `node` sees (of the pool `storage`, else of every pool
        there): volid, iso ('<pool>/<name>'), name, storage, size, ctime, project, node. An
        UnreadList when a pool was not read."""
        from pegaprox.core.manager import UnreadList
        bad = self._st_unread(UnreadList, 'members', 'storage')
        if bad is not None:
            return bad
        api = self._member_api_name(node)
        if api is None:
            return _failure(f'{_text(node, 64)} is no member of this cluster', 404)
        if storage is not None and not valid_name(storage):
            return _failure('Invalid storage name', 400)
        if not self._st_has(ISO_EXTENSION):
            return []
        pools = [p for p in self._cache.get('pools') or ()
                 if p['status'] == 'Created' and (storage is None or p['name'] == storage)
                 and (not p['locations'] or api in p['locations'] or node in p['locations'])]
        if storage is not None and not pools:
            return _failure(f'Storage pool {storage} not found on {_text(node, 64)}', 404)
        by_key, by_uuid = self._st_guests()
        out = []
        for p in pools:
            try:
                vols = self._st_volumes(self._client, p['name'], 'custom')
            except IncusError as e:
                return unread_of(UnreadList, e, f'the ISO volumes of {p["name"]}')
            remote = self._st_remote(p)
            # every custom volume is looked at (the read itself is bounded): an ISO listed late
            # among thousands of disks is still an ISO of the pool
            for v in vols:
                if v.get('content_type') != 'iso':
                    continue
                row = self._st_volume_row(p['name'], v, by_key, by_uuid)
                if row is None or (not remote and row['node'] not in (node, None)):
                    continue
                out.append({k: row[k] for k in ('volid', 'iso', 'name', 'storage', 'size', 'ctime', 'project',
                                                'node', 'content', 'format', 'in_use')})
        out.sort(key=lambda r: (r['storage'], r['name'], r['project']))
        return out

    def _st_locate(self, client, pool, name, project, node):
        """(volume or None, target, failure or None) of a custom volume. A pool of its own
        per member needs the member: the one named, else the only one that has a volume of
        that name."""
        target = None
        if node is not None:
            api = self._member_api_name(node)
            if api is None:
                return None, None, _failure(f'{_text(node, 64)} is no member of this cluster', 404)
            target = self._target(api)
        elif self._clustered() and not self._st_remote(pool):
            rows = client.get(pool_path(pool['name'], 'volumes', 'custom'), project=project, recursion=1,
                              max_bytes=LIST_CAP)
            where = sorted({r.get('location') or '' for r in rows or ()
                            if isinstance(r, dict) and r.get('name') == name})
            if len(where) > 1:
                return None, None, _failure(f'{name} is on more than one member of pool {pool["name"]}, '
                                            f'name the node', 409)
            target = self._target(where[0]) if where and where[0] else None
        try:
            vol = client.get(volume_path(pool['name'], 'custom', name), project=project, target=target)
        except IncusError as e:
            if e.status == 404:
                return None, target, None
            raise
        return (vol if isinstance(vol, dict) else None), target, None

    def delete_datastore_content(self, storage, volid, node=None, *, caller=None):
        """Delete the custom volume `volid` of the pool `storage` (on the member `node` for a
        pool of its own). A guest's volume goes with its guest, an image's with the image.
        A non-admin deletes no ISO, nor a volume another guest uses; one that is missing and
        one that is not the caller's read the same (incus_policy.volume_refusal). A confined
        caller deletes a volume with the disk of its guest (remove_disk), not here."""
        why = infra_refusal(self, caller, restricted_too=False)
        if why:
            if why.code == CONFINED:
                return pol.Refusal('A caller confined to part of the cluster deletes a volume with the disk of '
                                   'its guest', CONFINED).result()
            return why.result()
        parsed = parse_volid(volid)
        if parsed is None or not valid_name(storage) or parsed[0] != storage:
            return _failure(f'{_text(volid, 120)} is no volume of storage {_text(storage, 64)}', 400)
        _pool, vtype, name, project = parsed
        if vtype != 'custom':
            what = 'its image' if vtype == 'image' else 'its guest'
            return _failure(f'The {vtype} volume {name} goes with {what}, not on its own', 400)
        if self.restricted and project not in (self._cache.get('projects') or ()):
            return _failure(f'Storage volume {storage}/{name} not found', 404)
        client = self._client
        if client is None or not self.is_connected:
            return _failure('The Incus cluster is not connected', 503)
        pool = self._st_pool(storage)
        if pool is None:
            return _failure(f'Storage pool {storage} not found', 404)
        try:
            vol, target, bad = self._st_locate(client, pool, name, project, node)
            if bad:
                return bad
            if not caller.is_admin:
                refused = pol.volume_refusal(caller, storage, name, vol, None, delete=True)
                if refused:
                    return refused.result()
            if vol is None:
                return _failure(f'Storage volume {storage}/{name} not found', 404)
            used = [u for u in (vol.get('used_by') or []) if isinstance(u, str)]
            if used:
                out = _failure(f'Storage volume {storage}/{name} is in use ({len(used)})', 409)
                out['in_use'] = True
                return out
            client.delete(volume_path(storage, 'custom', name), project=project, target=target)
        except IncusNameError:
            return _failure(f'{_text(volid, 120)} is no volume of storage {_text(storage, 64)}', 400)
        except IncusError as e:
            return failure_of(e, f'Deleting {storage}/{name} failed: ')
        self.logger.info(f'Storage volume {storage}/{name} ({project}) deleted')
        return {'success': True, 'message': f'Deleted {volid}'}

    # -- the move of a custom volume to another pool --------------------------------------

    def move_volume(self, pool, name, target_pool, *, project='default', caller=None, node=None, may_touch=None):
        """Move the custom volume `name` of `pool` to `target_pool` (module docstring), on the
        member `node` for a pool of its own per member. may_touch(vmid, vm_type) says whether
        the caller may change a guest that uses it (asked for a non-admin, who moves no
        volume without it). {'success': True, 'task', 'message', 'users'} or a failure dict;
        one in use carries in_use, the guests that run with it."""
        why = infra_refusal(self, caller, restricted_too=False)
        if why:
            return why.result()
        project = project or 'default'
        if not (valid_name(pool) and valid_name(name) and valid_name(target_pool)) or not valid_project(project):
            return dict(_failure('Invalid pool, volume or project name', 400), code=pol.BAD_REQUEST)
        if pool == target_pool:
            return dict(_failure(f'{name} is on {pool} already', 400), code='INCUS_SAME_POOL', field='target_pool')
        from pegaprox.core.manager import UnreadDict
        bad = self._st_unread(UnreadDict, 'members', 'storage')
        if bad is not None:
            # not read is no "nobody uses it"
            return dict(_failure(f'The volume move was not checked: {bad.text}', 503), code='INCUS_UNREAD')
        if self.restricted and project not in (self._cache.get('projects') or ()):
            return dict(_failure(f'Storage volume {pool}/{name} not found', 404), code='INCUS_NO_VOLUME')
        src, dst = self._st_pool(pool), self._st_pool(target_pool)
        if src is None:
            return dict(_failure(f'Storage pool {pool} not found', 404), code='INCUS_NO_POOL')
        if dst is None or dst.get('status') != 'Created':
            return dict(_failure(f'Storage pool {target_pool} not found', 404), code='INCUS_NO_POOL',
                        field='target_pool')
        client = self._client
        if client is None or not self.is_connected:
            return _failure('The Incus cluster is not connected', 503)
        # MK Dec 2026 - held from before its users are read until its operation ends: a disk attach of the
        # volume meanwhile pointed at the pool the move empties (volume_moving)
        busy = self._vol_hold(pool, name, target_pool, 1)
        if busy:
            return busy
        try:
            return self._st_move(client, src, dst, pool, name, target_pool, project, node, caller, may_touch)
        finally:
            self._vol_hold(pool, name, target_pool, -1)

    def _st_move(self, client, src, dst, pool, name, target_pool, project, node, caller, may_touch):
        """The rest of move_volume, while the volume is held for it (volume_moving)."""
        try:
            vol, target, bad = self._st_locate(client, src, name, project, node)
            if bad:
                return bad
            if vol is None:
                return dict(_failure(f'Storage volume {pool}/{name} not found', 404), code='INCUS_NO_VOLUME')
            where = vol.get('location') or ''
            if self._clustered() and not self._st_remote(dst) and dst.get('locations') and where \
                    and where not in dst['locations']:
                return dict(_failure(f'Storage pool {target_pool} is not on {self.node_of(where)}, where {name} is',
                                     409), code='INCUS_POOL_NOT_ON_MEMBER', field='target_pool')
            try:
                client.get(volume_path(target_pool, 'custom', name), project=project, target=target)
            except IncusError as e:
                if e.status != 404:
                    raise
            else:
                return dict(_failure(f'A volume {name} is on {target_pool} already', 409), code='INCUS_VOLUME_EXISTS')
        except IncusNameError:
            return dict(_failure('Invalid pool, volume or project name', 400), code=pol.BAD_REQUEST)
        except IncusError as e:
            return failure_of(e, f'The move of {pool}/{name} was not checked: ')
        users, refused = self._st_users(vol, caller, may_touch)
        if refused:
            return refused
        user, ip = _requester()
        body = {'name': name, 'pool': target_pool}
        node_name = self.node_of(where) if where else (None if self._clustered() else self.standalone_name())
        # what is listed before it goes out is no operation of this move (_st_move_lost)
        before = self._st_op_ids(client, project)
        try:
            resp = client.post(volume_path(pool, 'custom', name), body, project=project, target=target)
        except IncusError as e:
            if _lost(e):
                return self._st_move_lost(client, pool, name, target_pool, project, target, users, before,
                                          node_name, user, ip)
            if MOVE_IN_USE in (e.message or ''):
                # 500 from Incus: a guest started meanwhile
                return dict(_failure(f'{pool}/{name} is in use by a running guest: stop it before the volume moves',
                                     409), code='INCUS_VOLUME_IN_USE', in_use=True)
            return failure_of(e, f'Moving {pool}/{name} to {target_pool} failed: ')
        task = self._track_new_op(resp, VOLUME_ACTION, project, name, None, node_name, user, ip,
                                  extra={'volume': name, 'pool': pool, 'to': target_pool}) \
            if resp.kind == 'async' else None
        self.logger.info(f'Storage volume {pool}/{name} ({project}) moves to {target_pool} -> operation '
                         f'{task or "done"}')
        return {'success': True, 'task': task, 'users': users,
                'message': f'Moving {pool}/{name} to {target_pool}' if task else f'Moved {pool}/{name} to {target_pool}'}

    def volume_moving(self, pool, name):
        """The operation of a volume move of ours that has the custom volume `name` on `pool`,
        as its source or its target, while it runs; 'pending' from the start of its check
        until that operation is followed; None for none."""
        with self._task_lock:
            return self._vol_moving(pool, name)

    def _vol_moving(self, pool, name):
        """volume_moving(pool, name), under _task_lock."""
        for upid, ent in self._ops.items():
            extra = ent.get('_extra') if isinstance(ent.get('_extra'), dict) else {}
            if ent.get('_action') == VOLUME_ACTION and ent.get('status') == 'running' \
                    and extra.get('volume') == name and pool in (extra.get('pool'), extra.get('to')):
                return upid
        if any(n == name and pool in (p, to) for p, n, to in self.__dict__.get('_vol_holds') or {}):
            return 'pending'
        return None

    def _vol_hold(self, pool, name, to, n):
        """A volume move into (n=1) or out of (n=-1) the time volume_moving() names it as
        pending. n=1 is refused (the 409 answered) while an attach of the volume is under way,
        on either pool (_vol_attach)."""
        with self._task_lock:
            attaching = self.__dict__.setdefault('_vol_attaching', {})
            if n > 0 and (attaching.get((pool, name)) or attaching.get((to, name))):
                return dict(_failure(f'{name} is being attached to a guest right now: move it once that has ended',
                                     409), code='INCUS_VOLUME_BUSY')
            holds = self.__dict__.setdefault('_vol_holds', {})
            key = (pool, name, to)
            holds[key] = holds.get(key, 0) + n
            if holds[key] <= 0:
                del holds[key]
        return None

    def _vol_attach(self, pool, name, n):
        """An attach of the custom volume `name` of `pool` to a guest into (n=1) or out of
        (n=-1) the time a volume move of it is refused (_vol_hold). n=1 is refused (the 409
        answered) while volume_moving() names a move of it. MK Dec 2026 - Incus points the
        devices of the volume's users at the new pool and deletes it on the old one: one
        attached meanwhile pointed at a volume that was gone."""
        with self._task_lock:
            if n > 0:
                moving = self._vol_moving(pool, name)
                if moving:
                    task = '' if moving == 'pending' else f' (task {moving})'
                    return dict(_failure(f'{pool}/{name} moves to another pool right now{task}: attach it once the '
                                         f'move has ended', 409), code='INCUS_VOLUME_MOVING')
            attaching = self.__dict__.setdefault('_vol_attaching', {})
            attaching[(pool, name)] = attaching.get((pool, name), 0) + n
            if attaching[(pool, name)] <= 0:
                del attaching[(pool, name)]
        return None

    def _st_users(self, vol, caller, may_touch):
        """(users, None) of a volume that may move for the caller: the guests that use it as
        ['<project>/<name>'], or (None, refusal) when a profile uses it and the caller is no
        admin, a guest that uses it is not the caller's to change, one of them runs (Incus
        moves the volume of no running guest), or it has more users than LIST_MAX_USERS."""
        used = [u for u in (vol.get('used_by') or []) if isinstance(u, str)]
        if len(used) > LIST_MAX_USERS:
            # MK Dec 2026 - it was cut there, and a user past the cut met none of the checks below
            return None, dict(_failure(f'{vol.get("name")} has {len(used)} users, more than the {LIST_MAX_USERS} a '
                                       f'move checks: move it with the incus CLI', 409), code='INCUS_TOO_MANY_USERS')
        by_key, _by_uuid = self._st_guests()
        guests, running, other = [], [], []
        for url in used:
            hit = instance_of(url)
            if hit is None:
                other.append(url)
                continue
            g = by_key.get(hit)
            guests.append((hit, g))
            if g is not None and g.status in _MOVE_UP:
                running.append(f'{hit[0]}/{hit[1]}')
        # the grants before the guests that run: that 409 names them
        if not caller.is_admin:
            if other:
                return None, pol.Refusal(f'{vol.get("name")} is used by a profile (or another object): moving it '
                                         f'changes that profile for every guest of it, which needs an admin',
                                         pol.ADMIN_ONLY).result()
            for (project, gname), g in guests:
                vm_type = 'qemu' if g is not None and g.itype == 'virtual-machine' else 'lxc'
                if g is None or not callable(may_touch) or not may_touch(g.vmid, vm_type):
                    # MK Dec 2026 - a guest the caller may not see is named no more than that
                    return None, pol.Refusal(f'{vol.get("name")} is used by a guest you may not change: its device '
                                             f'would point at the new pool', 'INCUS_VOLUME_FOREIGN').result()
        if running:
            return None, dict(_failure(f'{vol.get("name")} is in use by a running guest ({", ".join(running[:5])}'
                                       f'{" and more" if len(running) > 5 else ""}): stop it before the volume moves',
                                       409), code='INCUS_VOLUME_IN_USE', in_use=running)
        return [f'{p}/{n}' for (p, n), _g in guests], None

    def _st_op_ids(self, client, project):
        """The ids of the operations Incus lists in the project now, None when not read."""
        try:
            groups = client.get(api_path('operations'), project=project, recursion=1)
        except IncusError:
            return None
        if not isinstance(groups, dict):
            return None
        return {op['id'] for ops in groups.values() if isinstance(ops, list)
                for op in ops if isinstance(op, dict) and isinstance(op.get('id'), str)}

    def _st_move_op(self, client, project, before):
        """The one volume move Incus lists in the project that was not listed before this
        move went out and is no task of ours; None when there is none, more than one (Incus
        names no volume in it, lab 7.0.2) or the list was not read."""
        if before is None:
            return None
        try:
            groups = client.get(api_path('operations'), project=project, recursion=1)
        except IncusError:
            return None
        with self._task_lock:
            ours = set(self._ops)
        hits = [op for ops in (groups.values() if isinstance(groups, dict) else ()) if isinstance(ops, list)
                for op in ops if isinstance(op, dict) and op.get('description') == MOVE_DESCRIPTION
                and valid_operation_id(op.get('id')) and op['id'] not in before and op['id'] not in ours]
        return hits[0] if len(hits) == 1 else None

    def _st_move_lost(self, client, pool, name, target_pool, project, target, users, before, node, user, ip):
        """A volume move whose answer was lost, read back, never sent again: on the target
        pool and gone from the source is moved, anything else is not known (504; the one
        volume move Incus started since is named, it may be this one).

        MK Dec 2026 - that operation was followed as the task, and a volume on the target
        pool was moved: Incus names no volume in the operation, so it may be the move of
        another one, and a volume of that name may have been made there meanwhile."""
        self.logger.warning(f'Moving {pool}/{name} to {target_pool}: Incus did not answer, it is not sent again')

        def there(on):
            try:
                client.get(volume_path(on, 'custom', name), project=project, target=target)
            except IncusError as e:
                return False if e.status == 404 else None
            return True
        landed = there(target_pool)
        left = there(pool) if landed else None
        if landed and left is False:
            self.invalidate('instances')
            return {'success': True, 'task': None, 'users': users,
                    'message': f'Incus did not answer the move of {pool}/{name}, it is on {target_pool} now (it was '
                               f'not sent again)'}
        said = {None: f'where it is cannot be read now, nor whether it is on {target_pool}',
                False: f'it is not on {target_pool}'}.get(landed, f'{target_pool} has a volume of that name, and it '
                                                                  f'was not seen gone from {pool}')
        # the operation list is read on its own, also when the pools were not
        op = self._st_move_op(client, project, before)
        seen = f' (Incus lists the volume move {op["id"]} that came up since, which names no volume: it may be ' \
               f'this one)' if op is not None else ''
        out = dict(_failure(f'Incus did not answer the move of {pool}/{name}, and {said}: it was not sent again, look '
                            f'at the pools before you retry{seen}', 504), code='INCUS_MOVE_UNKNOWN')
        if op is not None:
            out['operation'] = op['id']
        return out

    # -- the ISO upload ------------------------------------------------------------------

    def _st_upload_target(self, pool, node, here=False):
        """(member api name or None, target, failure or None) for an upload to `pool` on
        `node`; no node: the member we talk to for a pool of its own per member."""
        if node is not None:
            m = self._st_member(node)
            if m is None:
                return None, None, _failure(f'{_text(node, 64)} is no member of this cluster', 404)
            if not self._st_online(m):
                return None, None, _failure(f'{node} is offline', 503)
            if pool['locations'] and m['api'] not in pool['locations'] and node not in pool['locations']:
                return None, None, _failure(f'Storage pool {pool["name"]} is not on {node}', 404)
            return m['api'], self._target(m['api']), None
        if not self._clustered() or self._st_remote(pool) or here:
            return None, None, None
        # the member we talk to, which is where Incus puts a volume of a pool of its own
        name = self._environment().get('server_name')
        if self._st_member(name) is None:
            return None, None, _failure(f'Name the member to upload to: {pool["name"]} is a pool of its own '
                                        f'on each member', 400)
        return self._st_upload_target(pool, name)

    def upload_to_storage(self, node, storage, filename, file_stream, content_type='iso', *, length=None,
                          caller=None, claimed=False):
        """Upload an ISO into the pool `storage` as a custom volume of type iso, named as the
        file. Streamed, `length` bytes, never read into memory; at most iso_max_bytes(), with
        twice that free on the pool, one upload per cluster at a time. A body that breaks off
        leaves no volume (Incus makes it only from the whole body). Waits ISO_WAIT for the
        operation that writes the volume, else answers it as the task. claimed: the caller
        holds the claim of the cluster's upload (claim(id, 'iso')) and releases it, as the
        route does from before the body is read."""
        why = infra_refusal(self, caller, restricted_too=False)
        if why:
            return why.result()
        if content_type != 'iso':
            return _failure('An Incus pool takes ISO images only (content iso)', 400)
        if _int(length) is None or length <= 0:
            return _failure('An upload needs its length', 411)
        cap = iso_max_bytes()
        if length > cap:
            out = _failure(f'The ISO is larger than {cap / GIB:g} GB, what PEGAPROX_INCUS_ISO_MAX_GB allows', 413)
            out['code'] = 'INCUS_ISO_TOO_LARGE'
            return out
        if not self._st_has(ISO_EXTENSION):
            return _failure('This Incus has no ISO volumes (API extension custom_volume_iso)', 400)
        name = iso_volume_name(filename)
        if name is None:
            return _failure('The file name makes no volume name', 400)
        if not valid_name(storage):
            return _failure('Invalid storage name', 400)
        client = self._client
        if client is None or not self.is_connected:
            return _failure('The Incus cluster is not connected', 503)
        pool = self._st_pool(storage)
        if pool is None:
            return _failure(f'Storage pool {storage} not found', 404)
        if pool['status'] != 'Created':
            return _failure(f'Storage pool {storage} is {pool["status"] or "not ready"}', 409)
        api, target, bad = self._st_upload_target(pool, node)
        if bad:
            return bad
        where = self.node_of(api) if api else None
        project = (self._cache.get('projects') or [None])[0] if self.restricted else None
        if claimed:
            if not iso_upload_busy(self.id):
                return _failure('The upload claim of this cluster is not held', 409)
            return self._st_upload(client, storage, name, file_stream, length, project, target, where)
        if not claim(self.id, 'iso'):
            out = _failure('Another ISO upload to this cluster runs, try again when it is done', 409)
            out['code'] = 'INCUS_UPLOAD_RUNNING'
            return out
        try:
            return self._st_upload(client, storage, name, file_stream, length, project, target, where)
        finally:
            release(self.id, 'iso')

    def _st_upload(self, client, storage, name, stream, length, project, target, where):
        data = {'volid': make_volid(storage, 'custom', name, project), 'iso': f'{storage}/{name}',
                'name': name, 'storage': storage, 'node': where, 'size': length}
        try:
            try:
                client.get(volume_path(storage, 'custom', name), project=project, target=target)
                out = _failure(f'A volume {name} is on {storage} already', 409)
                out['code'] = 'INCUS_VOLUME_EXISTS'
                return out
            except IncusError as e:
                if e.status != 404:
                    raise
            space = client.get(pool_path(storage, 'resources'), target=target)
            space = space.get('space') if isinstance(space, dict) else None
            total, used = _int((space or {}).get('total')), _int((space or {}).get('used'))
            if total is None or used is None or total <= 0:
                return _failure(f'The free space of {storage} could not be read', 503)
            free = max(0, total - used)
            if free < ISO_SPACE_FACTOR * length:
                need = ISO_SPACE_FACTOR * length // MIB
                out = _failure(f'{storage} has {free // MIB} MiB free, the upload needs {need} MiB (Incus keeps a '
                               f'copy of the file while it writes the volume)', 507)
                out['code'] = 'INCUS_NO_SPACE'
                return out
        except IncusError as e:
            return failure_of(e, f'The upload to {storage} was not started: ')
        try:
            resp = client.upload(pool_path(storage, 'volumes', 'custom'), stream, length=length,
                                 headers={'X-Incus-type': 'iso', 'X-Incus-name': name}, project=project, target=target)
        except IncusError as e:
            self.logger.warning(f'The ISO upload of {name} to {storage} failed: {e.message}')
            return self._st_upload_lost(client, storage, name, project, target, length, data, e)
        if resp.kind != 'async':
            return {'success': True, 'message': f'{name} uploaded to {storage}', 'data': data}
        try:
            client.wait(resp, timeout=ISO_WAIT)
        except IncusError as e:
            # only an end Incus said is one: a wait that broke off leaves the import running
            if e.code in ('INCUS_OP_FAILED', 'INCUS_OP_CANCELLED'):
                return failure_of(e, f'Incus took the upload of {name} but did not make the volume: ')
            user, ip = _requester()
            task = self._track_new_op(resp, 'upload', project or 'default', name, None, where, user, ip)
            if task:
                # the one upload per cluster lasts until Incus has written the volume
                hold_while(self.id, 'iso', lambda: self.task_running(task))
            return {'success': True, 'message': f'{name} is being written to {storage}', 'task': task, 'data': data}
        self.logger.info(f'ISO {name} ({length} bytes) uploaded to {storage}' + (f' on {where}' if where else ''))
        return {'success': True, 'message': f'{name} uploaded to {storage}', 'data': data}

    def _st_upload_lost(self, client, storage, name, project, target, length, data, e):
        """The upload raised. Incus makes the import operation only once it has the whole
        body, and the volume only of that, so a body that broke off left neither. When no
        answer came, the operation or the volume tells whether Incus had it all: then the
        upload is done (or followed as the task), never sent again."""
        failed = failure_of(e, f'The upload of {name} to {storage} failed, no volume was made: ')
        if e.status is not None or e.code == 'INCUS_UPLOAD_SHORT':
            return failed
        mine = api_path('storage-pools', storage, 'volumes', 'custom', name)
        try:
            got = client.get(api_path('operations'), project=project, recursion=1)
        except IncusError:
            got = None
        for ops in got.values() if isinstance(got, dict) else ():
            for op in ops if isinstance(ops, list) else ():
                res = (op.get('resources') or {}).get('storage_volumes') if isinstance(op, dict) else None
                if not isinstance(res, list) or not any(isinstance(u, str) and urlsplit(u).path == mine for u in res):
                    continue
                if target and op.get('location') != target:
                    # a pool of its own per member: the import of that name on another member
                    continue
                code = op.get('status_code')
                if code == 200:
                    return {'success': True, 'data': data,
                            'message': f'{name} uploaded to {storage} (the answer of Incus was lost)'}
                if isinstance(code, int) and code < 200 and isinstance(op.get('id'), str):
                    user, ip = _requester()
                    task = self._track_new_op(IncusResponse('async', 202, code, op, operation=op['id']), 'upload',
                                              project or 'default', name, None, data['node'], user, ip)
                    if task:
                        # as after a wait that ran out: the one upload lasts until the volume is written
                        hold_while(self.id, 'iso', lambda: self.task_running(task))
                        return {'success': True, 'task': task, 'data': data,
                                'message': f'{name} is being written to {storage} (the answer of Incus was lost)'}
        try:
            vol = client.get(volume_path(storage, 'custom', name), project=project, target=target)
        except IncusError:
            vol = None
        cfg = vol.get('config') if isinstance(vol, dict) and isinstance(vol.get('config'), dict) else {}
        if isinstance(vol, dict) and vol.get('content_type') == 'iso' and parse_bytes(cfg.get('size')) == length:
            return {'success': True, 'data': data,
                    'message': f'{name} uploaded to {storage} (the answer of Incus was lost, the volume is there)'}
        return failed

    # -- disks of a member ---------------------------------------------------------------

    def _st_sources(self, client, target):
        """{source: pool} of the pools on one member (member keys show with ?target), None
        when Incus does not show their config (a restricted certificate)."""
        rows = client.get(api_path('storage-pools'), recursion=1, target=target, max_bytes=LIST_CAP)
        out = {}
        for p in rows if isinstance(rows, list) else ():
            cfg = p.get('config') if isinstance(p, dict) else None
            if not isinstance(cfg, dict):
                return None
            src = cfg.get('source')
            if isinstance(src, str) and src:
                out[src] = _text(p.get('name'), 64)
        return out

    def get_node_disks(self, node, max_bytes=0, quiet=False, skipsmart=False, max_seconds=None):
        """The disks of a member as /1.0/resources?target= lists them, in rows like PVE's disk
        list: devpath, name, size, model, serial, wwn, type (hdd, ssd, nvme, usb), rpm,
        used ('partitions', 'Incus pool <name>', 'read-only', 'removable', 'too small' or
        None), partitions, health, wearout, by_id_link, source (what a pool takes) and free
        (a pool may take it: no partitions and no Incus pool, all Incus tells of a disk; one
        used whole by LVM, ZFS, RAID or a file system looks free as well, which is why a
        pool create asks for wipe). Live; an UnreadList when it was not read. The other parameters
        are PegaProxManager's: with max_bytes (the SMART collector) a list that was not read
        is None, as there; Incus has no SMART read, so skipsmart changes nothing."""
        from pegaprox.core.manager import UnreadList
        got = self._st_disks(node, UnreadList)
        if max_bytes and getattr(got, 'unavailable', False):
            return None
        return got

    def _st_disks(self, node, UnreadList):
        bad = self._st_unread(UnreadList, 'members')
        if bad is not None:
            return bad
        m = self._st_member(node)
        if m is None:
            return _failure(f'{_text(node, 64)} is no member of this cluster', 404)
        if m['status'] == 'Offline':
            return UnreadList(f'{node} is offline', offline=True)
        client, target = self._client, self._target(m['api'])
        try:
            res = client.get(api_path('resources'), target=target)
            sources = self._st_sources(client, target)
        except IncusError as e:
            return unread_of(UnreadList, e, f'the disks of {node}')
        disks = ((res or {}).get('storage') or {}).get('disks') if isinstance(res, dict) else None
        if not isinstance(disks, list):
            return UnreadList(f'Incus answered the resources of {node} without a disk list')
        out = []
        for d in disks[:MAX_DISKS]:
            if not isinstance(d, dict) or not valid_name(d.get('id')):
                continue
            did = d['id']
            dev_id = d['device_id'] if valid_name(d.get('device_id')) else None
            size = _int(d.get('size')) or 0
            parts = [p for p in (d.get('partitions') or []) if isinstance(p, dict)]
            by_id = f'/dev/disk/by-id/{dev_id}' if dev_id else None
            paths = [p for p in (f'/dev/{did}', by_id) if p]
            if isinstance(d.get('device_path'), str) and d['device_path']:
                paths.append(f'/dev/disk/by-path/{d["device_path"]}')
            pool = next((sources[p] for p in paths if sources and p in sources), None)
            if parts:
                used = 'partitions'
            elif pool:
                used = f'Incus pool {pool}'
            elif d.get('read_only') is True:
                used = 'read-only'
            elif d.get('removable') is True:
                used = 'removable'
            elif size < DISK_MIN:
                used = 'too small'
            else:
                used = None
            out.append({'devpath': f'/dev/{did}', 'name': did, 'node': node, 'size': size,
                        'model': _text(d.get('model'), 120), 'serial': _text(d.get('serial'), 120),
                        'wwn': _text(d.get('wwn'), 120), 'vendor': '', 'type': _disk_kind(d), 'rpm': _int(d.get('rpm')),
                        'used': used, 'partitions': len(parts), 'health': 'UNKNOWN', 'wearout': 'N/A', 'gpt': 0,
                        'by_id_link': by_id, 'source': by_id or f'/dev/{did}',
                        # pool sources that could not be read (a restricted certificate): no disk is free
                        'free': used is None and sources is not None})
        return out

    # -- the guided pool create ----------------------------------------------------------

    def pool_options(self):
        """What the guided pool dialog offers: {'drivers': [{name, remote, guided, members,
        missing}], 'members': [{name, status, online}], 'clustered', 'loop_gb_max',
        'restricted'}. A driver is guided when PegaProx can lead its create (dir, btrfs,
        zfs, lvm) and every member has it. An UnreadDict while the members were not read."""
        from pegaprox.core.manager import UnreadDict
        bad = self._st_unread(UnreadDict, 'members')
        if bad is not None:
            return bad
        members = list(self._cache.get('members') or ())
        have, rows = {}, []
        for m in members:
            online = self._st_online(m)
            rows.append({'name': m['name'], 'status': m['status'], 'online': online})
            env = self._member_environment(m['name']) if online else {}
            for d in env.get('storage_supported_drivers') or ():
                if isinstance(d, dict) and isinstance(d.get('Name'), str):
                    ent = have.setdefault(d['Name'][:32], {'remote': d.get('Remote') is True, 'on': []})
                    ent['on'].append(m['name'])
        names = [m['name'] for m in members]
        drivers = []
        for drv in sorted(have):
            on = have[drv]['on']
            missing = [n for n in names if n not in on]
            drivers.append({'name': drv, 'remote': have[drv]['remote'], 'members': on, 'missing': missing,
                            'guided': drv in GUIDED_DRIVERS and not missing})
        return {'drivers': drivers, 'members': rows, 'clustered': self._clustered(), 'loop_gb_max': LOOP_GB_MAX,
                'restricted': bool(self.restricted)}

    def _st_pool_plan(self, name, driver, members, config):
        """(plan, None) with plan {member api name: its member config}, or (None, failure).
        Reads the member environments and, for a disk, the member's disk list."""
        if not valid_name(name):
            return None, _failure('A pool name is letters, digits, - _ and ., at most 63', 400)
        if driver not in GUIDED_DRIVERS:
            return None, _failure(f'PegaProx leads the create of a {", ".join(GUIDED_DRIVERS)} pool, not of '
                                  f'{_text(driver, 32) or "no driver"}', 400)
        if config is not None and not isinstance(config, dict):
            return None, _failure('config is an object', 400)
        config = config or {}
        odd = [k for k in config if k != 'size']
        if odd:
            return None, _failure(f'A guided pool takes no {_text(odd[0], 40)}: no path, a disk is picked per '
                                  f'member', 400)
        default_gb = None
        if config.get('size') not in (None, ''):
            if driver not in LOOP_DRIVERS:
                return None, _failure('A dir pool has no size, it grows on its file system', 400)
            try:
                default_gb = _gb(config['size'], 'size', LOOP_GB_MAX)
            except ValueError as e:
                return None, _failure(str(e), 400)
        if 'members' not in self._step_ok:
            return None, _failure('The members were not read yet', 503)
        cluster = list(self._cache.get('members') or ())
        if members is None:
            members = {m['name']: {} for m in cluster}
        if not isinstance(members, dict) or not members:
            return None, _failure('members is an object of member name: {disk} or {size}', 400)
        names = {m['name']: m for m in cluster}
        odd = [n for n in members if n not in names]
        if odd:
            return None, _failure(f'{_text(odd[0], 64)} is no member of this cluster', 400)
        missing = [n for n in names if n not in members]
        if missing:
            return None, _failure(f'A pool is made on every member: {", ".join(missing)} is missing', 400)
        down = [n for n, m in names.items() if not self._st_online(m)]
        if down:
            return None, _failure(f'{", ".join(down)} {"is" if len(down) == 1 else "are"} offline: a pool is made '
                                  f'on every member, and Incus takes nothing back while one is down', 409)
        plan = {}
        for node, want in members.items():
            want = {} if want is None else want
            if not isinstance(want, dict) or any(k not in ('disk', 'size') for k in want):
                return None, _failure(f'{node}: give disk (from its disk list) or size (GiB of a loop file)', 400)
            env = self._member_environment(node)
            if not env:
                return None, _failure(f'The drivers of {node} could not be read', 503)
            drivers = {d.get('Name') for d in env.get('storage_supported_drivers') or () if isinstance(d, dict)}
            if driver not in drivers:
                return None, _failure(f'{node} has no {driver} (its tools are not installed)', 400)
            cfg = {}
            disk, size = want.get('disk'), want.get('size')
            if disk not in (None, ''):
                if driver == 'dir':
                    return None, _failure('A dir pool goes where Incus puts it, it takes no disk', 400)
                if size not in (None, ''):
                    return None, _failure(f'{node}: a disk or a size, not both', 400)
                rows = self.get_node_disks(node)
                if getattr(rows, 'unavailable', False) or not isinstance(rows, list):
                    return None, _failure(f'The disks of {node} could not be read', 503)
                hit = next((r for r in rows if disk in (r['name'], r['source'])), None)
                if hit is None:
                    return None, _failure(f'{node} has no disk {_text(disk, 64)}', 400)
                if not hit['free']:
                    return None, _failure(f'{hit["devpath"]} on {node} is not free ({hit["used"] or "unknown"})', 409)
                cfg['source'] = hit['source']
            else:
                try:
                    gb = _gb(size, f'{node}: size', LOOP_GB_MAX) if size not in (None, '') else default_gb
                except ValueError as e:
                    return None, _failure(str(e), 400)
                if gb is not None:
                    if driver == 'dir':
                        return None, _failure('A dir pool has no size, it grows on its file system', 400)
                    cfg['size'] = f'{gb}GiB'
            plan[names[node]['api']] = cfg
        return plan, None

    def _st_take_back_pool(self, client, name):
        """Delete the pool `name` a failed create left Pending or Errored. (True, '') once it
        is gone, (False, why) when it stays."""
        try:
            pool = client.get(pool_path(name))
        except IncusError as e:
            if e.status == 404:
                return True, ''
            return False, e.message
        if isinstance(pool, dict) and pool.get('status') == 'Created':
            return False, 'it is Created, not by this create'
        try:
            client.delete(pool_path(name), total=POOL_WAIT, timeout=(5.0, POOL_WAIT))
        except IncusError as e:
            return False, e.message
        return True, ''

    def _st_pool_not_made(self, name, e, what):
        out = failure_of(e, f'{what}: ')
        out['taken_back'] = False
        self.refresh_now('storage')
        return out

    def _st_pool_failed(self, client, name, e, what):
        gone, why = self._st_take_back_pool(client, name)
        out = failure_of(e, f'{what}: ')
        if gone:
            out['error'] += '. The pending pool was taken back'
        else:
            out['error'] += f'. The pool {name} is left on the cluster ({why}), delete it when every member is online'
            self.logger.warning(f'Pool {name} not taken back after a failed create: {why}')
        out['taken_back'] = gone
        self.refresh_now('storage')
        return out

    def create_storage_pool(self, name, driver, members=None, config=None, *, description='', caller=None,
                            wipe=False):
        """Create the storage pool `name` with `driver` (dir, btrfs, zfs, lvm) on every member.

        members: {member: {'disk': <name or source of get_node_disks>} or {'size': GiB} or
                 {}} for every member of the cluster; None: every member without a disk
        config:  {'size': GiB}, the loop file of a member without disk or size (btrfs, zfs,
                 lvm); Incus picks a size when none is given. No other key: no path
        wipe:    True, the word of the caller that the disks picked may be formatted. A disk
                 is free in get_node_disks when it has no partitions and no Incus pool uses
                 it: Incus says no more of a disk, so one used whole (an LVM PV, a ZFS or RAID
                 member, a file system) looks free too. Without it a disk pick is refused

        A pending row per member, then the finalize, which formats on every member; the
        pending rows are taken back when a row or the finalize fails, never when the call
        that formats got no answer (504 INCUS_POOL_UNKNOWN: Incus may still be at it). A
        standalone server or a cluster of one member gets the pool in one call. Refused
        before anything is sent while a member is offline: Incus takes nothing back then."""
        why = infra_refusal(self, caller)
        if why:
            return why.result()
        if not isinstance(description, str) or len(description) > 500:
            return _failure('description is text of at most 500 characters', 400)
        client = self._client
        if client is None or not self.is_connected:
            return _failure('The Incus cluster is not connected', 503)
        plan, bad = self._st_pool_plan(name, driver, members, config)
        if bad:
            return bad
        if wipe is not True and any(c.get('source') for c in plan.values()):
            out = _failure('The disks picked are formatted and everything on them is lost: confirm it (wipe). '
                           'PegaProx sees partitions and Incus pools only, a disk used whole (LVM, ZFS, RAID, a '
                           'file system) looks free as well', 400)
            out['code'] = 'INCUS_POOL_WIPE_UNCONFIRMED'
            return out
        if not claim(self.id, 'pool', name):
            return _failure(f'A create of pool {name} runs already', 409)
        try:
            return self._st_create_pool(client, name, driver, plan, description)
        finally:
            release(self.id, 'pool', name)

    def _st_create_pool(self, client, name, driver, plan, description):
        try:
            client.get(pool_path(name))
            out = _failure(f'A storage pool {name} exists already', 409)
            out['code'] = 'INCUS_POOL_EXISTS'
            return out
        except IncusError as e:
            if e.status != 404:
                return failure_of(e, 'The pool could not be checked: ')
        long = {'total': POOL_WAIT, 'timeout': (5.0, POOL_WAIT)}
        if not self._clustered() or len(plan) == 1:
            cfg = next(iter(plan.values()), {})
            try:
                client.post(api_path('storage-pools'), {'name': name, 'driver': driver, 'config': cfg,
                                                        'description': description}, **long)
            except IncusError as e:
                if _lost(e):
                    return self._st_pool_unknown(name, e)
                if _refused(e):
                    return self._st_pool_not_made(name, e, f'Creating pool {name} failed')
                return self._st_pool_failed(client, name, e, f'Creating pool {name} failed')
            return self._st_pool_done(name, driver, plan)
        for i, (member, cfg) in enumerate(plan.items()):
            # a row counts as made before its request goes out: a lost answer may have made it,
            # and the take-back deletes the pool with every row it has
            try:
                client.post(api_path('storage-pools'), {'name': name, 'driver': driver, 'config': cfg},
                            target=member)
            except IncusError as e:
                what = f'Defining pool {name} on {self.node_of(member)} failed'
                if i == 0 and _refused(e):
                    # the first row refused: nothing of this create is there, a pool of that
                    # name made meanwhile is someone else's
                    return self._st_pool_not_made(name, e, what)
                return self._st_pool_failed(client, name, e, what)
        try:
            client.post(api_path('storage-pools'), {'name': name, 'driver': driver, 'config': {},
                                                    'description': description}, **long)
        except IncusError as e:
            if _lost(e):
                return self._st_pool_unknown(name, e)
            return self._st_pool_failed(client, name, e, f'Creating pool {name} on the members failed')
        return self._st_pool_done(name, driver, plan)

    def _st_pool_unknown(self, name, e):
        """The create that formats got no answer. Incus goes on without the client (its
        calls to the members take no request context) and ends the pool Created or Errored:
        a take-back now would delete it under that work, so nothing is taken back."""
        self.invalidate('storage', 'member_state')
        self.logger.warning(f'Pool {name}: Incus did not answer the create ({e.message}), it may still run')
        return {'success': False, 'http_status': 504, 'code': 'INCUS_POOL_UNKNOWN',
                'error': f'Incus did not answer the create of pool {name}: it may still be formatting on the '
                         f'members. Look at the pool list before you retry, or delete the pool there if it '
                         f'stays Errored or Pending'}

    def _st_pool_done(self, name, driver, plan):
        # MK Dec 2026 - read before the answer, so the list read next shows the pool Created
        self.refresh_now('storage', 'member_state')
        nodes = [self.node_of(m) for m in plan]
        self.logger.info(f'Storage pool {name} ({driver}) created on {", ".join(nodes)}')
        return {'success': True,
                'message': f'Storage pool {name} created on {len(nodes)} member{"s" if len(nodes) != 1 else ""}',
                'data': {'name': name, 'driver': driver, 'members': nodes,
                         'sources': {self.node_of(m): c.get('source') or c.get('size') or '' for m, c in plan.items()}}}

    def delete_storage_pool(self, name, *, caller=None):
        """Delete the storage pool `name`: refused while an instance, a profile or a custom
        volume uses it (its cached images go with it, as Incus does); a Pending or Errored
        one (a create that broke off) goes as well."""
        why = infra_refusal(self, caller)
        if why:
            return why.result()
        if not valid_name(name):
            return _failure('Invalid storage pool name', 400)
        client = self._client
        if client is None or not self.is_connected:
            return _failure('The Incus cluster is not connected', 503)
        # MK Dec 2026 - the claim of the create: a delete of a pool being made (Pending until
        # every member has it) would pull it from under that create
        if not claim(self.id, 'pool', name):
            return _failure(f'A create or delete of pool {name} runs, try again when it is done', 409)
        try:
            return self._st_delete_pool(client, name)
        finally:
            release(self.id, 'pool', name)

    def _st_delete_pool(self, client, name):
        try:
            pool = client.get(pool_path(name))
        except IncusError as e:
            if e.status == 404:
                return _failure(f'Storage pool {name} not found', 404)
            return failure_of(e, f'Storage pool {name} could not be read: ')
        used = [u for u in ((pool or {}).get('used_by') or []) if isinstance(u, str)
                and not urlsplit(u).path.startswith('/1.0/images/')]
        if used:
            kinds = {'instances': 0, 'profiles': 0, 'volumes': 0}
            for u in used:
                path = urlsplit(u).path
                kinds['volumes' if '/volumes/' in path else 'profiles' if path.startswith('/1.0/profiles/')
                      else 'instances'] += 1
            said = ', '.join(f'{n} {k}' for k, n in kinds.items() if n)
            out = _failure(f'Storage pool {name} is in use ({said})', 409)
            out['code'] = 'INCUS_POOL_IN_USE'
            return out
        try:
            client.delete(pool_path(name), total=POOL_WAIT, timeout=(5.0, POOL_WAIT))
        except IncusError as e:
            return failure_of(e, f'Deleting pool {name} failed: ')
        self.refresh_now('storage', 'member_state')
        self.logger.info(f'Storage pool {name} deleted')
        return {'success': True, 'message': f'Storage pool {name} deleted'}
