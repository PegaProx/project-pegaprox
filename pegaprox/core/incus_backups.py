# -*- coding: utf-8 -*-
"""
Incus backups - Layer 5
The backups Incus keeps of a guest, their export and the import of one as a new guest.

MK Dec 2026 - Incus support, phase 3a (#542). Mixed into IncusManager:

  get_backups      the backups of a guest (GET /1.0/instances/<name>/backups?recursion=1),
                   newest first, in the rows of the PVE backup list: volid is the name of
                   the backup, size None (Incus lists none), expires_at in Unix seconds
  backup_vm        POST .../backups {name, expires_at, instance_only, optimized_storage},
                   the operation is the task. Named backup<n> after the highest one when
                   the caller names none, as Incus would, so a lost answer is read back by
                   its name and never sent again. It expires (BACKUP_EXPIRY, the scheduler
                   gives three days). The storage of a PVE backup means nothing here, and
                   the answer says so, and that Incus moves a guest with a backup nowhere.
                   compression: none or gzip as compression_algorithm, the cluster's
                   own (backups.compression_algorithm, gzip unless set) when not given
  delete_backup    DELETE .../backups/<backup>
  export_backup    the tarball streamed to the page (GET .../backups/<backup>/export, which
                   Incus answers from the member of the guest): IncusClient.stream, never
                   read into memory, with an idle and a total deadline, one export per user
                   and PEGAPROX_INCUS_EXPORTS_MAX (4) at once, never past the length Incus
                   says (without one at most what an import takes, PEGAPROX_INCUS_BACKUP_MAX_GB).
                   An admin's only: it is the whole guest,
                   its disks and its secrets
  import_backup    a tarball streamed in as a new guest (POST /1.0/instances,
                   application/octet-stream, X-Incus-name and X-Incus-pool) to the member's
                   own address: Incus makes it on the member that gets the body and reads no
                   ?target. An admin's only, at most PEGAPROX_INCUS_BACKUP_MAX_GB (32), one
                   per cluster (incus_storage.claim for the upload, then until Incus unpacked
                   it and its guest was checked), the room import_space reads, and
                   the page may go quiet for PAGE_IDLE at most. Once the operation
                   succeeded the guest is checked by the policy as a create of the caller
                   would be (volatile.* aside, which every backup carries) and for a uuid
                   another guest has. A refused one is deleted before anyone starts it and
                   gets no vmid. Until it was checked (and while a refused one could not be
                   deleted) the refresh gives it no vmid either (_bk_held, stored: a restart
                   and a manager in the place of this one hold it too, and check it once
                   Incus unpacked it), and its task says running
  import_space     the room an import needs where Incus puts it. Incus writes the whole
                   tarball to /var/lib/incus/backups on the member first (instances_post.go
                   createFromBackup), then unpacks it onto the pool: the volume of
                   storage.backups_volume when the member has one, else the member's own
                   file system, read with df over SSH; a pool on that same file system
                   needs both. Not read is no room (fail closed), but for a plan that asks
                   (strict=False). MK Dec 2026 - phase 4a: 3a read twice the length on the
                   pool, which passes a member whose root file system is full

MK Dec 2026 - phase 4a: the moves across hypervisors (incus_transfer) import through the
same steps (_bk_claimed), capped by PEGAPROX_INCUS_XHM_MAX_GB (xhm_max_bytes) instead.

Every write is refused without a Caller (403, fail closed). A write whose answer got lost
is read back (the backup by its name, the guest by its name, the operation list), never
sent again; when nothing tells, it is a 504 that deletes nothing. Reads answer an
UnreadList when they were not read. The routes of the export and the import are
api/incus_backups_api.py; list, create and delete go through the PVE routes (api/vms.py).
"""

import errno
import itertools
import os
import re
import threading
import time
import weakref
from contextlib import nullcontext
from datetime import datetime, timezone
from urllib.parse import urlsplit

from pegaprox.core import incus_policy as pol
from pegaprox.core.incus_client import (
    UPLOAD_TOTAL_MAX, IncusError, IncusResponse, _sockets_yield, api_path, instance_path, parse_address, pool_path,
    valid_instance_name, valid_name, valid_operation_id, valid_project,
)
from pegaprox.core.incus_guests import _epoch, _failure, _held_import, _requester, _text
from pegaprox.core.incus_migrate import op_code
from pegaprox.core.incus_storage import claim, failure_of, release

GIB = 1 << 30
MIB = 1 << 20
BACKUP_EXPIRY = 7 * 86400               # api/vms.py INCUS_BACKUP_EXPIRY; the scheduler's is 3 days
EXPIRY_MIN = 3600
EXPIRY_MAX = 366 * 86400
IMPORT_MAX_DEFAULT_GB = 32
IMPORT_MAX_CEILING_GB = 100             # what the app takes as a request body at all (app.py)
# MK Dec 2026 - phase 4a: a move sends no request body, the app's cap is not its own (D5)
XHM_MAX_DEFAULT_GB = 100
XHM_MAX_CEILING_GB = 2048
IMPORT_CLAIM = 'backup-import'
# where Incus writes an uploaded tarball before it reads it (internalUtil.VarPath("backups"))
SPOOL_DIR = '/var/lib/incus/backups'
SPOOL_DF = 'df -P -B1 /var/lib/incus/backups'
SPOOL_DF_TIMEOUT = 15
COMPRESSIONS = ('none', 'gzip')
PAGE_IDLE = 60.0                        # the page sends nothing of an import body this long: cut
EXPORTS_MAX_DEFAULT = 4
EXPORT_SLOT_MAX_AGE = UPLOAD_TOTAL_MAX + 600
TAKE_BACK_WAIT = 120.0

BACKUP_ACTION, DELETE_ACTION, IMPORT_ACTION = 'backup', 'delbackup', 'import'
BACKUPS_BLOCKED = 'INCUS_BACKUPS_BLOCKED'
BACKUP_EXISTS = 'INCUS_BACKUP_EXISTS'
DISK_MOVING = 'INCUS_DISK_MOVING'        # the code a migration answers with for the same reason (api/xhm.py)
BACKUP_UNKNOWN = 'INCUS_BACKUP_UNKNOWN'
EXPORT_RUNNING = 'INCUS_EXPORT_RUNNING'
EXPORTS_BUSY = 'INCUS_EXPORTS_BUSY'
IMPORT_RUNNING = 'INCUS_IMPORT_RUNNING'
IMPORT_TOO_LARGE = 'INCUS_IMPORT_TOO_LARGE'
IMPORT_UNKNOWN = 'INCUS_IMPORT_UNKNOWN'
IMPORT_REFUSED = 'INCUS_IMPORT_REFUSED'
MEMBER_EVACUATED = 'INCUS_MEMBER_EVACUATED'
NAME_TAKEN = 'INCUS_NAME_TAKEN'
NO_SPACE = 'INCUS_NO_SPACE'
SPOOL_UNCHECKED = 'INCUS_SPOOL_UNCHECKED'
UPLOAD_SHORT = 'INCUS_UPLOAD_SHORT'
_BLOCKED = "doesn't allow for backup creation"
_LOST_CODES = ('INCUS_TIMEOUT', 'INCUS_UNREACHABLE')
_MAINTENANCE = ('Evacuated', 'Evacuating', 'Restoring')
_NEXT_RE = re.compile(r'^backup(\d{1,9})\Z')
# MK Dec 2026 - a backup name as Incus takes one (shared/validate.IsAPIName, asked on every create
# and rename): 1 to 64 characters, a letter or digit at both ends, no white space and none of
# $?&+"'`*/. Less what incus_client.segment() puts into no path (%, #, \), so what is listed can be
# deleted and exported: one rule for the list, the create, the delete and the export (api/vms.py)
_BACKUP_NAME_RE = re.compile(r'^[A-Za-z0-9](?:[^\s$?&+"\'`*/%#\\\x00-\x1f\x7f]{0,62}[A-Za-z0-9])?\Z')
_FILE_SAFE = re.compile(r'[^A-Za-z0-9_.-]')
# df -P: Filesystem 1-blocks Used Available Capacity Mounted-on
_DF_ROW = re.compile(r'(\d+)\s+(\d+)\s+(\d+)\s+\d+%\s+/\S*\s*\Z')
_unpacking = {}                         # cluster id -> WeakMethod of the manager's _bk_unpacking
# MK Dec 2026 - the import holds of each cluster as this process wrote and last read them (_bk_held):
# per cluster, so a manager in the place of another one shares them
_holds_lock = threading.RLock()
_hold_gen = itertools.count(1)
_holds = {}
BACKUP_NAME_RULE = ('A backup name is 1 to 64 characters with a letter or digit at both ends, without blanks '
                    'and without $ ? & + " \' ` * / % # \\')
# the compression of a tarball by its first bytes, for the file name of an export
_MAGIC = ((b'\x1f\x8b', '.tar.gz'), (b'\x28\xb5\x2f\xfd', '.tar.zst'), (b'\xfd7zXZ\x00', '.tar.xz'),
          (b'BZh', '.tar.bz2'), (b'\x04\x22\x4d\x18', '.tar.lz4'), (b'\x5d\x00\x00', '.tar.lzma'),
          (b'hsqs', '.squashfs'))


class _Unread(str):
    """Why a check refused what it could not read: a refusal of the import that asked, a check to
    try again for a hold nobody checks any more (_bk_recheck)."""


def valid_backup_name(name):
    return isinstance(name, str) and bool(_BACKUP_NAME_RE.match(name))


def import_max_bytes():
    """The largest tarball an import takes, and an export of one without a length: PEGAPROX_INCUS_BACKUP_MAX_GB
    (32 GB by default), at most what the app takes as a body. Read at each call."""
    raw = os.environ.get('PEGAPROX_INCUS_BACKUP_MAX_GB', '').strip()
    try:
        gb = float(raw) if raw else IMPORT_MAX_DEFAULT_GB
    except ValueError:
        gb = IMPORT_MAX_DEFAULT_GB
    if not gb > 0:
        gb = IMPORT_MAX_DEFAULT_GB
    return int(min(gb, IMPORT_MAX_CEILING_GB) * GIB)


def xhm_max_bytes():
    """The largest guest a move across hypervisors takes, its disk or the tar of its root file
    system: PEGAPROX_INCUS_XHM_MAX_GB (100 GB by default, at most 2048). Read at each call."""
    raw = os.environ.get('PEGAPROX_INCUS_XHM_MAX_GB', '').strip()
    try:
        gb = float(raw) if raw else XHM_MAX_DEFAULT_GB
    except ValueError:
        gb = XHM_MAX_DEFAULT_GB
    if not gb > 0:
        gb = XHM_MAX_DEFAULT_GB
    return int(min(gb, XHM_MAX_CEILING_GB) * GIB)


def df_row(text):
    """(total, free) bytes of the last line of `df -P -B1`, None for anything else."""
    lines = [ln for ln in str(text or '').splitlines() if ln.strip()]
    m = _DF_ROW.search(lines[-1]) if len(lines) >= 2 else None
    if not m:
        return None
    total, avail = int(m.group(1)), int(m.group(3))
    return (total, avail) if total > 0 else None


def exports_max():
    """How many exports run at once in this process: PEGAPROX_INCUS_EXPORTS_MAX (4)."""
    raw = os.environ.get('PEGAPROX_INCUS_EXPORTS_MAX', '').strip()
    try:
        n = int(raw) if raw else EXPORTS_MAX_DEFAULT
    except ValueError:
        n = EXPORTS_MAX_DEFAULT
    return max(1, min(n, 64))


def forget_holds():
    """What this process read and wrote of the import holds of every cluster, as at its start
    (the table keeps them)."""
    with _holds_lock:
        _holds.clear()


def import_busy(cluster_id):
    """True while an import to this cluster holds its claim, or Incus still unpacks the
    last one and its guest is being checked (D7: one import per cluster)."""
    from pegaprox.core import incus_storage
    with incus_storage._claims_lock:
        if (cluster_id, IMPORT_CLAIM, '') in incus_storage._claims:
            return True
    ask = _unpacking.get(cluster_id)
    ask = ask() if ask is not None else None
    return bool(ask is not None and ask())


def rfc3339(t):
    return datetime.fromtimestamp(int(t), timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def backup_row(b, vmid=None):
    """One backup as the PVE backup list has it, None for one that is not one."""
    if not isinstance(b, dict) or not isinstance(b.get('name'), str):
        return None
    name = b['name'].rsplit('/', 1)[-1]
    if not valid_backup_name(name):
        return None
    created, expires = _epoch(b.get('created_at')), _epoch(b.get('expires_at'))
    return {'volid': name, 'name': name, 'filename': name, 'storage': '', 'format': 'incus', 'size': None,
            'ctime': int(created or 0), 'created_at': _text(b.get('created_at'), 40),
            'expires_at': int(expires) if expires else None, 'instance_only': b.get('instance_only') is True,
            'optimized_storage': b.get('optimized_storage') is True, 'notes': '', 'vmid': vmid}


def next_backup_name(names):
    """backup<n> after the highest one, the name Incus gives when none is asked for."""
    top = -1
    for n in names:
        m = _NEXT_RE.match(n)
        if m:
            top = max(top, int(m.group(1)))
    return f'backup{top + 1}'


def export_filename(vmid, guest, backup, first):
    """The file name of an export: Incus sends none (Content-Disposition "inline;filename=")."""
    ext = next((e for magic, e in _MAGIC if first.startswith(magic)), '.tar')
    # a backup name may hold ':' or '@' and more: the header gets plain characters only
    return f'incus-{int(vmid)}-{_FILE_SAFE.sub("_", guest)}-{_FILE_SAFE.sub("_", backup)}{ext}'


def _fail(e, **more):
    return dict(failure_of(e), **more)


def _lost(e):
    return e.status is None and e.code in _LOST_CODES


def _claims_lock():
    from pegaprox.core.incus_lifecycle import _CLAIMS_LOCK
    return _CLAIMS_LOCK


# -- the export slots: one per user, exports_max() in this process ----------------------------

_exports = {}
_exports_lock = threading.Lock()


def _take_export_slot(username, cluster_id):
    """(key, None) of a slot for an export, or (None, failure). A slot older than any export
    may run is taken as given back."""
    now = time.monotonic()
    with _exports_lock:
        for key in [k for k, v in _exports.items() if now - v[2] > EXPORT_SLOT_MAX_AGE]:
            del _exports[key]
        if any(v[0] == username for v in _exports.values()):
            return None, dict(_failure('An export of yours runs: one at a time, try again when it is done', 409),
                              code=EXPORT_RUNNING)
        if len(_exports) >= exports_max():
            return None, dict(_failure(f'{exports_max()} exports run already (PEGAPROX_INCUS_EXPORTS_MAX), '
                                       f'try again when one is done', 429), code=EXPORTS_BUSY)
        key = object()
        _exports[key] = (username, cluster_id, now)
        return key, None


def _give_export_slot(key):
    with _exports_lock:
        _exports.pop(key, None)


def exports_running():
    with _exports_lock:
        return len(_exports)


class ExportBroken(BrokenPipeError):
    """The tarball stopped coming from Incus while it went to the page. A socket error on
    purpose: the server closes the page's connection on it without a traceback, and the
    page sees a download that came short of its Content-Length, not a whole one."""

    def __init__(self, text):
        super().__init__(errno.EPIPE, text)


class BackupExport:
    """The tarball of an export in pieces, for the page's response: iterate it once. length
    is the Content-Length Incus said (None without one), sent what went out so far. close()
    ends the stream from Incus and gives the slot back, also when nobody iterated it."""

    def __init__(self, stream, first, slot, on_close):
        self._stream, self._first, self._slot, self._on_close = stream, first, slot, on_close
        self.length = stream.length
        self.sent = 0
        self.complete = False
        self.broken = None

    def __iter__(self):
        return self

    def __next__(self):
        if self._first is not None:
            piece, self._first = self._first, None
        else:
            try:
                piece = next(self._stream)
            except StopIteration:
                self.complete = True
                self.close()
                raise
            except IncusError as e:
                self.broken = e.message
                self.close()
                raise ExportBroken(e.message) from None
        self.sent += len(piece)
        return piece

    def close(self):
        slot, self._slot = self._slot, None
        if slot is None:
            return
        self._stream.close()
        _give_export_slot(slot)
        try:
            self._on_close(self)
        except Exception:
            pass


class PageBody:
    """The body of an import as the page sends it, for IncusClient.upload: `length` bytes at
    most, each read within `idle` seconds (under gevent; the server's own body clock ends
    with the sign-in). A read that runs out, and one that fails, raise IncusError
    UPLOAD_SHORT: the upload is cut, so Incus never takes a short body for the whole one.
    got: what came from the page."""

    def __init__(self, src, length, idle=None):
        self._src, self.length = src, length
        self._idle = PAGE_IDLE if idle is None else idle
        self.got = 0

    def read(self, n=-1):
        left = self.length - self.got
        if left <= 0:
            return b''
        n = left if n is None or n < 0 else min(n, left)
        timer = None
        if _sockets_yield():
            import gevent
            from pegaprox.utils.concurrent import clock_now
            clock_now()
            timer = gevent.Timeout(self._idle)
            timer.start()
        try:
            piece = self._src.read(n)
        except BaseException as e:
            if timer is not None and e is timer:
                raise IncusError(f'The page sent nothing of the upload for {self._idle:.0f} s, after {self.got} of '
                                 f'{self.length} bytes', code=UPLOAD_SHORT) from None
            if not isinstance(e, Exception):
                raise
            raise IncusError(f'The upload from the page broke off after {self.got} of {self.length} bytes',
                             code=UPLOAD_SHORT) from None
        finally:
            if timer is not None:
                timer.close()
        piece = piece or b''
        self.got += len(piece)
        return piece


class IncusBackupsMixin:
    """The backups of a guest (see the module docstring)."""

    def _bk_guest(self, vmid, vm_type):
        """_fetch_guest, with an UnreadDict (offline) while the cluster is not connected."""
        if self._client is None or not self.is_connected:
            from pegaprox.core.manager import UnreadDict
            return None, None, None, UnreadDict('the cluster is not connected', offline=True)
        return self._fetch_guest(vmid, None if vm_type in ('', 'vm') else vm_type)

    @staticmethod
    def _bk_failed(err):
        return _failure('The Incus cluster is not connected', 503) if getattr(err, 'unavailable', False) else err

    def _bk_op(self, client, project, description, path, unread=None):
        """The operation of `description` whose resources name `path`, a running one before one
        that ended; None for none, and `unread` (None by default) when the list did not come."""
        try:
            groups = client.get(api_path('operations'), project=project, recursion=1)
        except IncusError:
            return unread
        found = None
        for ops in groups.values() if isinstance(groups, dict) else ():
            for op in ops if isinstance(ops, list) else ():
                if not isinstance(op, dict) or op.get('description') != description \
                        or not valid_operation_id(op.get('id')):
                    continue
                res = op.get('resources') if isinstance(op.get('resources'), dict) else {}
                urls = [u for v in res.values() if isinstance(v, list) for u in v if isinstance(u, str)]
                if any(urlsplit(u).path == path for u in urls):
                    if found is None or int(op.get('status_code') or 0) < 200:
                        found = op
        return found

    @staticmethod
    def _bk_answer(op):
        return IncusResponse('async', 202, int(op.get('status_code') or 103), op, operation=op['id'])

    # -- list, create, delete -------------------------------------------------------------

    def get_backups(self, node, vmid, vm_type):
        """The backups of a guest, newest first (module docstring). An UnreadList when the
        cluster is not connected or did not answer, a failure dict for a guest that is gone."""
        from pegaprox.core.manager import UnreadList
        inst, _etag, ref, err = self._bk_guest(vmid, vm_type)
        if err is not None:
            return UnreadList(err.text, offline=True) if getattr(err, 'unavailable', False) else err
        try:
            got = self._client.get(instance_path(ref['name'], 'backups'), project=ref['project'], recursion=1)
        except IncusError as e:
            if e.status is None:
                return UnreadList(e.message, offline=e.code == 'INCUS_UNREACHABLE', timed_out=e.code == 'INCUS_TIMEOUT')
            return _fail(e)
        if not isinstance(got, list):
            return UnreadList('Incus answered the backup list with something else')
        rows = [r for r in (backup_row(b, ref['vmid']) for b in got) if r is not None]
        return sorted(rows, key=lambda r: (r['ctime'], r['name']), reverse=True)

    def backup_vm(self, node, vmid, vm_type='qemu', *, storage=None, caller=None, name=None, expires_in=None,
                  instance_only=False, optimized=False, compression=None):
        """A backup of the guest, kept by Incus with it (module docstring). expires_in: seconds
        from now, BACKUP_EXPIRY when not given. compression: 'none' or 'gzip', the cluster's
        setting when None. {'success': True, 'task', 'data', 'name', 'expires_at' (Unix
        seconds), 'message', 'warning', 'warnings'} or a failure."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        if name not in (None, '') and not valid_backup_name(name):
            return dict(_failure(BACKUP_NAME_RULE, 400), code=pol.BAD_REQUEST, field='name')
        if compression is not None and compression not in COMPRESSIONS:
            return dict(_failure(f'compression is {" or ".join(COMPRESSIONS)}, or not given for the setting of the '
                                 f'cluster', 400), code=pol.BAD_REQUEST, field='compression')
        expires_in = BACKUP_EXPIRY if expires_in is None else expires_in
        if isinstance(expires_in, bool) or not isinstance(expires_in, int) \
                or not EXPIRY_MIN <= expires_in <= EXPIRY_MAX:
            return dict(_failure(f'expires_in is whole seconds from {EXPIRY_MIN} to {EXPIRY_MAX}', 400),
                        code=pol.BAD_REQUEST, field='expires_in')
        for field, value in (('instance_only', instance_only), ('optimized', optimized)):
            if not isinstance(value, bool):
                return dict(_failure(f'{field} is true or false', 400), code=pol.BAD_REQUEST, field=field)
        inst, _etag, ref, err = self._bk_guest(vmid, vm_type)
        if err is not None:
            return self._bk_failed(err)
        # MK Dec 2026 - the check of a Move Disk below and the POST under the lock of the guest that the
        # last read of that move takes too: a backup that passed the check just before the move was held
        # went out after that read, and the move deleted it
        guard = getattr(self, 'pool_guard', None)
        with guard(ref['vmid']) if callable(guard) else nullcontext():
            return self._bk_create(inst, ref, vmid, storage, name, expires_in, instance_only, optimized, compression)

    def _bk_create(self, inst, ref, vmid, storage, name, expires_in, instance_only, optimized, compression):
        """The rest of backup_vm, its arguments checked: under the guest's pool_guard."""
        # MK Dec 2026 - Incus deletes the backups of a guest with the move of its disk to another pool:
        # none is made through PegaProx while a Move Disk holds the guest (incus_migrate.pool_move_running)
        moving = getattr(self, 'pool_move_running', None)
        if callable(moving) and moving(ref['vmid']):
            kind = 'VM' if ref['itype'] == 'virtual-machine' else 'CT'
            return dict(_failure(f'The disk of {kind} {vmid} moves to another pool right now, and Incus deletes its '
                                 f'backups with that move: back it up once the move has ended', 409),
                        code=DISK_MOVING)
        client = self._client
        here = instance_path(ref['name'], 'backups')
        try:
            have = client.get(here, project=ref['project'], recursion=1)
        except IncusError as e:
            return _fail(e)
        names = [r['name'] for r in (backup_row(b) for b in have or ()) if r is not None]
        if name and name in names:
            return dict(_failure(f'Backup {name} of VM {vmid} exists already', 409), code=BACKUP_EXISTS, field='name')
        name = name or next_backup_name(names)
        expires = int(self._wall()) + expires_in
        body = {'name': name, 'expires_at': rfc3339(expires), 'instance_only': instance_only,
                'optimized_storage': optimized}
        if compression is not None:
            body['compression_algorithm'] = compression
        where = self.node_of(inst.get('location'))
        user, ip = _requester()
        warnings = self._bk_warnings(inst, vmid, storage, optimized)
        done = {'success': True, 'name': name, 'expires_at': expires, 'warnings': warnings,
                'warning': '; '.join(warnings)}
        try:
            resp = client.post(here, body, project=ref['project'])
        except IncusError as e:
            if _BLOCKED in e.message:
                return dict(_failure(f"Project {ref['project']} does not allow backups (restricted.backups=block)",
                                     403), code=BACKUPS_BLOCKED)
            if not _lost(e):
                return _fail(e)
            return self._bk_create_lost(client, ref, name, where, user, ip, done, e)
        upid = self._track_op(resp, BACKUP_ACTION, ref, where, user=user, ip=ip, extra={'backup': name})
        self.logger.info(f"Backup {name} of {ref['itype']} {vmid} ({ref['project']}/{ref['name']}), expires "
                         f"{rfc3339(expires)} -> operation {upid or 'done'}")
        return dict(done, task=upid, data=upid, message=f'Backup {name} started')

    def _bk_warnings(self, inst, vmid, storage, optimized):
        kind = 'VM' if inst.get('type') == 'virtual-machine' else 'CT'
        out = []
        if storage:
            out.append(f'Incus keeps the backup with the guest: the storage {_text(storage, 64)} is not used')
        if optimized:
            devs = inst.get('expanded_devices') if isinstance(inst.get('expanded_devices'), dict) else {}
            pool = next((d.get('pool') for d in devs.values() if isinstance(d, dict) and pol.is_root(d)), None)
            driver = next((p['driver'] for p in self._cache.get('pools') or () if p.get('name') == pool), None)
            if driver not in ('btrfs', 'zfs'):
                out.append(f'An optimized backup needs a btrfs or zfs pool, {_text(pool, 64) or "this one"} is '
                           f'{driver or "of another kind"}: Incus makes a plain one')
        out.append(f'While it has a backup, Incus moves {kind} {vmid} to no other member: a migration is refused, '
                   f'and the restore after an evacuation leaves it where the evacuation put it')
        return out

    def _bk_create_lost(self, client, ref, name, node, user, ip, done, e):
        """The create of `name` got no answer: its operation or the backup tells."""
        path = instance_path(ref['name'], 'backups', name)
        op = self._bk_op(client, ref['project'], 'Backing up instance', path)
        code = int(op.get('status_code') or 0) if op is not None else 0
        if op is not None and code < 200:
            upid = self._track_op(self._bk_answer(op), BACKUP_ACTION, ref, node, user=user, ip=ip,
                                  extra={'backup': name})
            return dict(done, task=upid, data=upid,
                        message=f'Backup {name} started (the answer of Incus was lost, it was not sent again)')
        if op is not None and code != 200:
            return dict(_failure(f'Backup {name} failed: {_text(op.get("err"), 300) or "no reason said"}', 502),
                        code='INCUS_OP_FAILED')
        try:
            client.get(path, project=ref['project'])
        except IncusError:
            return dict(_failure(f'Incus did not answer the backup of VM {ref["vmid"]} ({e.message}) and no backup '
                                 f'{name} is seen: it was not sent again, look at the backups of the guest before you '
                                 f'retry', 504), code=BACKUP_UNKNOWN)
        return dict(done, task=None, data=None, message=f'Backup {name} made (the answer of Incus was lost)')

    def delete_backup(self, node, vmid, vm_type, name, *, caller=None):
        """Delete a backup of the guest: {'success': True, 'task', 'message'} or a failure (404
        for one that is not there)."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        if not valid_backup_name(name):
            return dict(_failure(f'Backup {_text(name, 64)} not found', 404), field='volid')
        inst, _etag, ref, err = self._bk_guest(vmid, vm_type)
        if err is not None:
            return self._bk_failed(err)
        client = self._client
        path = instance_path(ref['name'], 'backups', name)
        where = self.node_of(inst.get('location'))
        user, ip = _requester()
        try:
            resp = client.delete(path, project=ref['project'])
        except IncusError as e:
            if e.status == 404:
                return dict(_failure(f'Backup {name} of VM {vmid} not found', 404), field='volid')
            if not _lost(e):
                return _fail(e)
            return self._bk_delete_lost(client, ref, name, path, where, user, ip, e)
        upid = self._track_op(resp, DELETE_ACTION, ref, where, user=user, ip=ip, extra={'backup': name})
        self.logger.info(f"Delete of backup {name} of VM {vmid} ({ref['project']}/{ref['name']}) -> operation "
                         f"{upid or 'done'}")
        return {'success': True, 'task': upid, 'data': upid, 'message': f'Delete of backup {name} started'}

    def _bk_delete_lost(self, client, ref, name, path, node, user, ip, e):
        """The delete got no answer: a running operation is the task, gone is done."""
        op = self._bk_op(client, ref['project'], 'Removing instance backup', instance_path(ref['name']))
        code = int(op.get('status_code') or 0) if op is not None else 0
        if op is not None and code < 200:
            upid = self._track_op(self._bk_answer(op), DELETE_ACTION, ref, node, user=user, ip=ip,
                                  extra={'backup': name})
            return {'success': True, 'task': upid, 'data': upid,
                    'message': f'Delete of backup {name} started (the answer of Incus was lost, it was not sent '
                               f'again)'}
        try:
            client.get(path, project=ref['project'])
        except IncusError as gone:
            if gone.status == 404:
                return {'success': True, 'task': None, 'data': None,
                        'message': f'Backup {name} deleted (the answer of Incus was lost)'}
        if op is not None and code != 200:
            return dict(_failure(f'The delete of backup {name} failed: {_text(op.get("err"), 300) or "no reason said"}',
                                 502), code='INCUS_OP_FAILED')
        return dict(_failure(f'Incus did not answer the delete of backup {name} ({e.message}) and it is still '
                             f'there: it was not sent again', 504), code=BACKUP_UNKNOWN)

    # -- export ---------------------------------------------------------------------------

    def export_backup(self, vmid, vm_type, name, *, caller=None):
        """The tarball of a backup for the page (module docstring): (chunks, length or None,
        filename), chunks a BackupExport whose close() gives everything back; or a failure
        dict. An admin's only."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        if not caller.is_admin:
            return pol.Refusal('Only an admin exports a backup: it holds the whole guest', pol.ADMIN_ONLY).result()
        if not valid_backup_name(name):
            return dict(_failure(f'Backup {_text(name, 64)} not found', 404), field='name')
        inst, _etag, ref, err = self._bk_guest(vmid, vm_type)
        if err is not None:
            return self._bk_failed(err)
        slot, busy = _take_export_slot(caller.username, self.id)
        if busy:
            return busy
        what = f"backup {name} of VM {ref['vmid']} ({ref['project']}/{ref['name']})"
        stream, cap = None, import_max_bytes()
        try:
            # MK Dec 2026 - bounded in bytes too: a member that sends without end held a slot for hours.
            # The length Incus says is the bound; without one, what an import takes
            stream = self._client.stream(instance_path(ref['name'], 'backups', name, 'export'), project=ref['project'],
                                         limit=cap)
            first = next(stream)
        except (StopIteration, IncusError) as e:
            if stream is not None:
                stream.close()
            _give_export_slot(slot)
            if getattr(e, 'status', None) == 404:
                return dict(_failure(f'Backup {name} of VM {vmid} not found', 404), field='name')
            if isinstance(e, StopIteration):
                return dict(_failure(f'The export of {what} did not start: Incus sent no tarball', 502),
                            code='INCUS_STREAM_SHORT')
            return dict(failure_of(e, f'The export of {what} did not start: '))
        except BaseException:
            if stream is not None:
                stream.close()
            _give_export_slot(slot)
            raise
        user, log = caller.username, self.logger

        def closed(export):
            if export.complete:
                log.info(f'Export of {what} to {user} done: {export.sent} bytes')
            else:
                log.warning(f"Export of {what} to {user} ended after {export.sent} of "
                            f"{export.length if export.length is not None else '?'} bytes"
                            f"{': ' + export.broken if export.broken else ' (the page stopped reading)'}")
        return (BackupExport(stream, first, slot, closed), stream.length,
                export_filename(ref['vmid'], ref['name'], name, first))

    # -- import ---------------------------------------------------------------------------

    def _bk_hooks(self):
        self.on_op_done(IMPORT_ACTION, self._bk_import_done)

    def _bk_member(self, member):
        """(member row, None) of the member an import goes to, or (None, failure)."""
        if 'members' not in self._step_ok:
            return None, dict(_failure('The members of the cluster were not read yet', 503), code='INCUS_UNREAD')
        members = self._cache.get('members') or []
        if not self._clustered():
            m = members[0] if members else None
            if m is None or member not in (None, '', 'none', m['name']):
                return None, dict(_failure(f'{_text(member, 64)} is not this Incus server', 400),
                                  code='INCUS_BAD_MEMBER', field='node')
            return m, None
        if not member:
            return None, dict(_failure('Name the member the guest goes to: Incus makes it on the member that gets '
                                       'the tarball', 400), code=pol.BAD_REQUEST, field='node')
        m = next((m for m in members if m['name'] == member), None)
        if m is None:
            return None, dict(_failure(f'{_text(member, 64)} is no member of this cluster', 404),
                              code='INCUS_NOT_A_MEMBER', field='node')
        if m['status'] in _MAINTENANCE:
            return None, dict(_failure(f'Member {member} is {m["status"].lower()}: no guest is imported there', 409),
                              code=MEMBER_EVACUATED, field='node')
        if m['status'] != 'Online':
            return None, dict(_failure(f'Member {member} is {m["status"].lower() or "not online"}', 503),
                              code='INCUS_MEMBER_OFFLINE', field='node')
        return m, None

    def _bk_member_client(self, m):
        """(client, None) that talks to the member's own address, as its URL says, or (None,
        failure): the cluster's client for a standalone server, else one of its own with the
        pin and identity of the cluster (close it)."""
        if not self._clustered():
            return self._client, None
        host = self.member_node_ip(m['name'])
        url = m.get('url') or ''
        hp = parse_address(url[len('https://'):].split('/', 1)[0], default_port=self._port()) \
            if host and url.startswith('https://') else None
        if hp is None or self._identity is None:
            return None, dict(_failure(f'Member {m["name"]} is at no address PegaProx dials', 409),
                              code='INCUS_MEMBER_UNREACHABLE', field='node')
        try:
            return self._client_for(self._identity, host, hp[1]), None
        except IncusError as e:
            return None, _fail(e)

    def _bk_pool(self, client, pool, project, m):
        """(pool, None) the guest goes to: the one asked for, else the pool of the root disk of
        the project's default profile; or (None, failure)."""
        if pool in (None, ''):
            got = self._lc_profiles(client, project, ['default'])
            if isinstance(got, dict):
                return None, got
            pool = next((d.get('pool') for d in got[1].values() if pol.is_root(d)), None)
            if not valid_name(pool):
                return None, dict(_failure(f'The default profile of {project} names no pool: pick one', 400),
                                  code=pol.BAD_REQUEST, field='storage')
        if not valid_name(pool):
            return None, dict(_failure('Invalid storage name', 400), code=pol.BAD_REQUEST, field='storage')
        row = self._st_pool(pool)
        if row is None:
            return None, dict(_failure(f'Storage pool {pool} not found', 404), field='storage')
        if row['status'] != 'Created':
            return None, dict(_failure(f'Storage pool {pool} is {row["status"] or "not ready"}', 409), field='storage')
        if self._clustered() and row['locations'] and m['api'] not in row['locations']:
            return None, dict(_failure(f'Storage pool {pool} is not on {m["name"]}', 404), field='storage')
        return pool, None

    # -- the room of an import ---------------------------------------------------------------

    def _bk_pool_room(self, client, pool, m):
        """{'free', 'total'} of `pool` on member m, or {'failure'} when it was not read."""
        try:
            got = client.get(pool_path(pool, 'resources'), target=self._target(m['api']))
        except IncusError as e:
            return {'failure': failure_of(e, f'The free space of {pool} could not be read: ')}
        space = got.get('space') if isinstance(got, dict) else None
        total, used = (space or {}).get('total'), (space or {}).get('used')
        if not all(isinstance(v, int) and not isinstance(v, bool) for v in (total, used)) or total <= 0:
            return {'failure': _failure(f'The free space of {pool} could not be read', 503)}
        return {'free': max(0, total - used), 'total': total}

    def _bk_spool_room(self, client, m):
        """Where Incus writes an upload on member m and the room there: {'where', 'free',
        'total', 'pool'} (pool: the one of storage.backups_volume, None for the member's own
        file system), or {'where', 'why'} when it was not read."""
        where = f'{SPOOL_DIR} on {m["name"]}'
        if not self.restricted:
            # a restricted certificate is shown no config: df tells it all the same
            try:
                info = client.server(target=self._target(m['api']))
            except IncusError as e:
                return {'where': where, 'why': f'the config of {m["name"]} could not be read ({e.message})'}
            vol = (info.get('config') or {}).get('storage.backups_volume') if isinstance(info, dict) else None
            if vol:
                pool, _, name = str(vol).partition('/')
                if not valid_name(pool) or not name:
                    return {'where': where, 'why': f'storage.backups_volume of {m["name"]} names no volume'}
                room = self._bk_pool_room(client, pool, m)
                if 'failure' in room:
                    return {'where': f'the volume {_text(vol, 130)} on {m["name"]}', 'why': room['failure']['error']}
                return dict(room, where=f'the volume {_text(vol, 130)} on {m["name"]} (storage.backups_volume)',
                            pool=pool)
        failure = {}
        rc, out, _err = self._ssh_exec(m['name'], SPOOL_DF, timeout=SPOOL_DF_TIMEOUT, failure=failure, quiet=True)
        if rc == -1:
            status, code, why = self._ssh_failed(failure, plain=True)
            return {'where': where, 'why': why, 'ssh_code': code}
        row = df_row(out) if rc == 0 else None
        if row is None:
            return {'where': where, 'why': f'df answered {"exit code " + str(rc) if rc else "something else"}'}
        return {'where': where, 'free': row[1], 'total': row[0], 'pool': None}

    def _bk_member_row(self, member):
        if isinstance(member, dict):
            return member
        members = self._cache.get('members') or []
        if not self._clustered():
            return members[0] if members else None
        return next((m for m in members if m['name'] == member), None)

    def import_space(self, client, pool, member, length, *, disk=None, strict=True):
        """The room for the import of a tarball of `length` bytes that unpacks to `disk` bytes
        (length when not given) into `pool` on `member` (its row or name), at the place Incus
        spools it and on the pool (module docstring). {'ok', 'checked', 'failure', 'text',
        'spool', 'pool'}: ok False with the failure for too little room, and for a place
        that could not be read unless strict=False (a plan shows it as not checked)."""
        m = self._bk_member_row(member)
        if m is None:
            bad = dict(_failure(f'{_text(member, 64)} is no member of this cluster', 404), code='INCUS_NOT_A_MEMBER')
            return {'ok': False, 'checked': False, 'failure': bad, 'text': bad['error'], 'spool': {}, 'pool': {}}
        disk = length if disk is None else disk
        room = self._bk_pool_room(client, pool, m)
        if 'failure' in room:
            return {'ok': False, 'checked': False, 'failure': room['failure'], 'text': room['failure']['error'],
                    'spool': {}, 'pool': room}
        spool = self._bk_spool_room(client, m)
        out = {'ok': True, 'checked': 'why' not in spool, 'failure': None, 'spool': spool, 'pool': room}
        if 'why' in spool:
            text = (f'Incus writes the whole upload to {spool["where"]} before it unpacks it, and the room there could '
                    f'not be read: {spool["why"]}. Store the SSH key of the cluster (Re-configure > SSH) or set '
                    f'storage.backups_volume of the member')
            if strict:
                out.update(ok=False, failure=dict(_failure(text, 409), code=SPOOL_UNCHECKED))
            out['text'] = text
            if room['free'] < disk:
                out.update(ok=False, failure=dict(_failure(
                    f'{pool} on {m["name"]} has {room["free"] // MIB} MiB free, the import needs {disk // MIB} MiB',
                    507), code=NO_SPACE))
                out['text'] = out['failure']['error']
            return out
        driver = (self._st_pool(pool) or {}).get('driver')
        same = spool['pool'] == pool or (spool['pool'] is None and driver == 'dir'
                                         and abs(spool['total'] - room['total']) * 200 <= max(spool['total'],
                                                                                                  room['total']))
        if same:
            need, free = length + disk, min(spool['free'], room['free'])
            if free < need:
                out.update(ok=False, failure=dict(_failure(
                    f'{pool} on {m["name"]} has {free // MIB} MiB free, the import needs {need // MIB} MiB (Incus '
                    f'keeps the tarball on that disk while it unpacks it)', 507), code=NO_SPACE))
        elif spool['free'] < length:
            out.update(ok=False, failure=dict(_failure(
                f'{spool["where"]} has {spool["free"] // MIB} MiB free, the upload needs {length // MIB} MiB: Incus '
                f'writes the whole tarball there before it unpacks it', 507), code=NO_SPACE))
        elif room['free'] < disk:
            out.update(ok=False, failure=dict(_failure(
                f'{pool} on {m["name"]} has {room["free"] // MIB} MiB free, the import needs {disk // MIB} MiB',
                507), code=NO_SPACE))
        out['text'] = out['failure']['error'] if out['failure'] else (
            f'{spool["where"]}: {spool["free"] // MIB} MiB free; {pool}: {room["free"] // MIB} MiB free; the import '
            f'needs {length // MIB} MiB there' + (f' and {disk // MIB} MiB on the pool' if not same else
                                                   f' and {disk // MIB} MiB more on that disk'))
        return out

    def import_backup(self, stream, length, *, name, project='default', member=None, pool=None, caller=None):
        """A tarball of `length` bytes, read from `stream` as it is sent, as the new guest
        `name` in `project` on `member` (module docstring). {'success': True, 'task', 'data',
        'name', 'project', 'node', 'pool', 'message', 'warnings'} or a failure. Nothing of the
        body is read before every check passed and the cluster's import is claimed."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        if not caller.is_admin:
            return pol.Refusal('Only an admin imports a backup', pol.ADMIN_ONLY).result()
        if isinstance(length, bool) or not isinstance(length, int) or length <= 0:
            return dict(_failure('An import needs its length (Content-Length)', 411), code=pol.BAD_REQUEST)
        cap = import_max_bytes()
        if length > cap:
            return dict(_failure(f'The tarball is larger than {cap / GIB:g} GB, what PEGAPROX_INCUS_BACKUP_MAX_GB '
                                 f'allows', 413), code=IMPORT_TOO_LARGE)
        if not callable(getattr(stream, 'read', None)):
            return dict(_failure('There is no tarball to read', 400), code=pol.BAD_REQUEST)
        if not valid_instance_name(name):
            return dict(_failure('The name of a guest is a host name: letters, digits and dashes', 400),
                        code=pol.BAD_REQUEST, field='name')
        project = project or 'default'
        if 'storage' not in self._step_ok:
            # the projects come with the pools: not read is no project that is not there
            return dict(_failure('The projects and pools of the cluster were not read yet', 503), code='INCUS_UNREAD')
        if not valid_project(project) or project not in (self._cache.get('projects') or ()):
            return dict(_failure(f'Project {_text(project, 64)} not found', 404), field='project')
        client = self._client
        if client is None or not self.is_connected:
            return _failure('The Incus cluster is not connected', 503)
        m, bad = self._bk_member(member)
        if bad:
            return bad
        key = (project, name)
        held, busy = self._lc_claim(key)
        if busy:
            return busy
        user, ip = _requester()
        return self._bk_claimed(client, held, PageBody(stream, length), length, length, name, project, m, pool,
                                caller, user, ip)

    def _bk_claimed(self, client, held, body, length, disk, name, project, m, pool, caller, user, ip, more=None,
                    total=None):
        """With the name of the new guest claimed (held, _lc_claim): the import of the
        cluster, then the upload of `body` (length bytes, `disk` on the pool). The import claim
        goes once the upload is over, the name and the hold stay while Incus unpacks it.
        MK Dec 2026 - phase 4a: import_backup and xhm_import (incus_transfer) both come here."""
        key = (project, name)
        if not claim(self.id, IMPORT_CLAIM):
            self._lc_release(key, held)
            return dict(_failure('Another import runs on this cluster, try again when it is done', 409),
                        code=IMPORT_RUNNING)
        try:
            # the upload of the last one is over, Incus may still unpack it: the free space was
            # read without it
            unpacking = self._bk_unpacking()
            if not unpacking:
                unpacking, bad = self._bk_unpacking_in_incus(client)
                if bad:
                    return bad
            if unpacking:
                return dict(_failure('Incus still unpacks the last import of this cluster, try again when it is '
                                     'done', 409), code=IMPORT_RUNNING, task=unpacking)
            return self._bk_import(client, held, body, length, disk, name, project, m, pool, caller, user, ip,
                                   more or {}, total)
        finally:
            release(self.id, IMPORT_CLAIM)
            if held.get('upid') is None:
                self._lc_release(key, held)
                self._bk_free(key)

    def _bk_import(self, client, held, body, length, disk, name, project, m, pool, caller, user, ip, more, total):
        try:
            client.get(instance_path(name), project=project)
            return dict(_failure(f'A guest named {name} is in project {project} already', 409), code=NAME_TAKEN,
                        field='name')
        except IncusError as e:
            if e.status != 404:
                return _fail(e)
        pool, bad = self._bk_pool(client, pool, project, m)
        if bad:
            return bad
        space = self.import_space(client, pool, m, length, disk=disk)
        if not space['ok']:
            return space['failure']
        target, bad = self._bk_member_client(m)
        if bad:
            return bad
        node = self.node_of(m['api'])
        extra = dict(more, caller=caller, pool=pool, length=length, settled=False)
        out = {'success': True, 'name': name, 'project': project, 'node': node, 'pool': pool,
               'warnings': ['The guest keeps what the backup holds: its uuid, its MAC addresses and its config. One '
                            'whose config the policy refuses, or whose uuid another guest has, is deleted once it is '
                            'imported']}
        self._bk_hooks()
        # no vmid for what this makes until it was checked: the refresh would hand one out
        self._bk_hold((project, name), None, by_user=user, owner=True)
        try:
            resp = target.upload(api_path('instances'), body, length=length,
                                 headers={'X-Incus-name': name, 'X-Incus-pool': pool}, project=project, total=total)
        except IncusError as e:
            return self._bk_import_failed(target, e, body, out, extra, user, ip, held)
        finally:
            if target is not client:
                target.close()
        upid = self._track_new_op(resp, IMPORT_ACTION, project, name, None, node, user, ip, extra=extra)
        if upid is None:
            # answered at once, without an operation: the guest is there, checked now
            taken_back = self._bk_settle(project, name, caller, None, user)
            if taken_back:
                return dict(_failure(taken_back, 409), code=IMPORT_REFUSED)
            return dict(out, task=None, data=None, message=f'{name} imported to {node}')
        with _claims_lock():
            held['upid'] = upid
        self._bk_unpacks(upid)
        self.logger.info(f'Import of a backup ({length} bytes) as {project}/{name} on {node} ({pool}) -> operation '
                         f'{upid}')
        return dict(out, task=upid, data=upid, message=f'The import of {name} to {node} runs')

    def _bk_import_failed(self, target, e, body, out, extra, user, ip, held):
        """The upload raised. A body that did not go out whole made nothing; one that did and
        got no answer is read back: the operation of the import, else the guest."""
        # an answer of Incus may come before it read the whole body (an evacuated member, a name it
        # refuses): its reason is said, not the cut it made
        if e.code == UPLOAD_SHORT or (e.status is None and body.got < body.length):
            return dict(_failure(f'The import was cut, no guest was made: {e.message}',
                                 400 if e.code == UPLOAD_SHORT else 502), code=UPLOAD_SHORT)
        if e.status is not None:
            if e.status == 403 and 'evacuated' in e.message.lower():
                return dict(_failure(f'Member {out["node"]} is evacuated: {e.message}', 409), code=MEMBER_EVACUATED)
            return dict(failure_of(e, f'Incus refused the import of {out["name"]}: '))
        project, name = out['project'], out['name']
        op = self._bk_op(target, project, 'Restoring backup', instance_path(name))
        code = int(op.get('status_code') or 0) if op is not None else 0
        if op is not None and code < 200:
            upid = self._track_new_op(self._bk_answer(op), IMPORT_ACTION, project, name, None, out['node'], user, ip,
                                      extra=extra)
            if upid:
                with _claims_lock():
                    held['upid'] = upid
                self._bk_unpacks(upid)
                return dict(out, task=upid, data=upid,
                            message=f'The import of {name} runs (the answer of Incus was lost, it was not sent again)')
        if op is not None and code != 200:
            return dict(_failure(f'The import of {name} failed: {_text(op.get("err"), 300) or "no reason said"}', 502),
                        code='INCUS_OP_FAILED')
        try:
            self._client.get(instance_path(name), project=project)
        except IncusError as gone:
            if gone.status == 404 and op is None:
                return dict(_failure(f'Incus did not answer the import of {name} ({e.message}) and no guest of that '
                                     f'name is seen: nothing was sent again, look at the guests before you upload it '
                                     f'again', 504), code=IMPORT_UNKNOWN)
            if gone.status != 404:
                return dict(_failure(f'Incus did not answer the import of {name} and the guest could not be read: '
                                     f'{gone.message}', 504), code=IMPORT_UNKNOWN)
        taken_back = self._bk_settle(project, name, extra['caller'], None, user)
        if taken_back:
            return dict(_failure(taken_back, 409), code=IMPORT_REFUSED)
        return dict(out, task=None, data=None,
                    message=f'{name} imported to {out["node"]} (the answer of Incus was lost)')

    def _bk_held(self):
        """{(project, name): uuid or None} of what an import made that gets no vmid yet: None
        while it is made and checked, the uuid of a refused one that could not be deleted (''
        when it was not read). The refresh leaves them out (incus_guests), so nobody starts them
        through PegaProx. MK Dec 2026 - kept in incus_import_holds (names and who imported, nothing
        secret): a manager in the place of this one, a restart and a standby that takes over hold
        them as well. A hold this process could not store is kept beside the table, and one that
        could not be read is the last one read (fail closed)."""
        from pegaprox.core.db import get_db
        st = self._bk_holds()
        try:
            rows = get_db().incus_import_holds(self.id)
        except Exception as e:
            self.logger.warning(f'The import holds could not be read, the last ones read are kept: {type(e).__name__}')
            rows = None
        with _holds_lock:
            if rows is not None:
                st['last'] = {k: r['uuid'] for k, r in rows.items()}
                st['by'].update({k: r['by_user'] for k, r in rows.items()})
            out = dict(st['last'])
            out.update(st['unsaved'])
            return out

    def _bk_holds(self):
        with _holds_lock:
            return _holds.setdefault(self.id, {'last': {}, 'unsaved': {}, 'gens': {}, 'owners': {}, 'by': {}})

    def _bk_hold(self, key, uuid, *, by_user=None, owner=False):
        """Hold the guest of key (uuid as _bk_held has it). owner: this manager checks it now.
        Written by the active only: a standby writes no table it is handed (core/ha.py)."""
        from pegaprox.core import ha
        from pegaprox.core.db import get_db
        st = self._bk_holds()
        with _holds_lock:
            # MK Dec 2026 - the generation of this hold: a list asked for before it is no news of it
            st['gens'][key] = next(_hold_gen)
            if owner:
                st['owners'][key] = weakref.ref(self)
            if by_user is not None:
                st['by'][key] = by_user
            saved = False
            if ha.is_active():
                try:
                    get_db().incus_hold_import(self.id, key[0], key[1], uuid, by_user=st['by'].get(key) or '')
                    saved = True
                except Exception as e:
                    self.logger.error(f'The hold of the import {key[0]}/{key[1]} was not stored, it is held in this '
                                      f'process only: {type(e).__name__}')
            if saved:
                st['unsaved'].pop(key, None)
                st['last'][key] = uuid
            else:
                st['unsaved'][key] = uuid

    def _bk_release(self, key, uuid, mark=None):
        """Drop the hold of key while it is the one of uuid. mark: only a hold written before the
        generation `mark` (_bk_hold_mark): the list that tells it may go was asked for after it.
        True when it went."""
        from pegaprox.core import ha
        from pegaprox.core.db import get_db
        st = self._bk_holds()
        with _holds_lock:
            if mark is not None and st['gens'].get(key, 0) >= mark:
                return False
            now = dict(st['last'])
            now.update(st['unsaved'])
            if key in now and now[key] != uuid:
                return False
            if key in st['last']:
                if not ha.is_active():
                    # the active drops it, the sync brings that here
                    return False
                try:
                    get_db().incus_release_import(self.id, key[0], key[1], uuid)
                except Exception as e:
                    self.logger.error(f'The hold of the import {key[0]}/{key[1]} could not be dropped, it stays: '
                                      f'{type(e).__name__}')
                    return False
                st['last'].pop(key, None)
            st['unsaved'].pop(key, None)
            st['gens'].pop(key, None)
            st['owners'].pop(key, None)
            return True

    def _bk_free(self, key, refused=False):
        """The guest of key is no import being checked any more. refused: also one that was
        refused and could not be deleted."""
        held = self._bk_held()
        if key in held and (refused or held[key] is None):
            self._bk_release(key, held[key])

    def _bk_followed(self, key):
        """Whether a manager of this process that runs checks the import of key."""
        ref = self._bk_holds()['owners'].get(key)
        mgr = ref() if ref is not None else None
        return mgr is not None and not mgr.stop_event.is_set()

    def _bk_hold_mark(self, client):
        """Before the instance list of a refresh is asked for: {'mark': the generation it is read
        at, 'orphans': the holds being checked that nobody checks any more (the manager that
        imported stopped: a re-configure, a pause, a restart), 'busy': {(project, name)} of the
        imports Incus unpacks now, None when that was not read}. Read from what was last read,
        the table is read after the list (_bk_hold_rows)."""
        st = self._bk_holds()
        with _holds_lock:
            mark = next(_hold_gen)
            held = dict(st['last'])
            held.update(st['unsaved'])
        orphans = {k for k, v in held.items() if v is None and not self._bk_followed(k)}
        busy = self._bk_unpacked_now(client) if orphans else set()
        return {'mark': mark, 'orphans': orphans, 'busy': busy}

    def _bk_hold_rows(self, client, rows, kept, pass_):
        """The instance list of a refresh without what an import made that gets no vmid yet. A
        hold whose guest a whole list asked for after it no longer has goes; a hold nobody checks
        is checked now (_bk_recheck), once Incus no longer unpacks it."""
        held = self._bk_held()
        if not held:
            return rows
        there = {(i.get('project') or 'default', i.get('name')): i for i in rows if isinstance(i, dict)}
        busy, changed = pass_['busy'], False
        for key, uid in held.items():
            orphan = uid is None and key in pass_['orphans']
            if key[0] in kept or (uid is None and not orphan) or (orphan and (busy is None or key in busy)):
                continue
            inst = there.get(key)
            cfg = inst.get('config') if isinstance(inst, dict) and isinstance(inst.get('config'), dict) else None
            if inst is None or (uid and cfg is not None and str(cfg.get('volatile.uuid') or '').lower() != uid):
                # not there (deleted, or never made), or another guest under its name now
                if self._bk_release(key, uid, mark=pass_['mark']):
                    changed = True
                    self.logger.info(f'The held import {key[0]}/{key[1]} is gone, its hold with it')
            elif orphan and cfg is not None:
                changed = self._bk_recheck(client, key) or changed
        if changed:
            held = self._bk_held()
        return [i for i in rows if not _held_import(i, held)]

    def _bk_recheck(self, client, key):
        """An import nobody checks any more, made by Incus: checked now as its done-hook would
        have, as an import of the admin who sent it (D6), without the delete. Accepted, its hold
        goes and the guest gets its vmid; refused, it stays held by its uuid and the audit log
        says to delete it; what was not read is asked again at the next pass. On the active only.
        True when its hold changed."""
        from pegaprox.core import ha
        if not ha.is_active():
            return False
        project, name = key
        by = self._bk_holds()['by'].get(key) or 'system'
        inst, why = self._bk_refusal(client, project, name, pol.Caller(pol.ADMIN, by, self.id))
        if isinstance(why, _Unread):
            self.logger.info(f'The import {project}/{name} could not be checked yet, it stays held: {why}')
            return False
        if why is None:
            if not self._bk_release(key, None):
                return False
            self.logger.info(f'The import {project}/{name}, which PegaProx stopped following, was checked and stays')
            return True
        cfg = inst.get('config') if isinstance(inst, dict) and isinstance(inst.get('config'), dict) else {}
        self._bk_hold(key, str(cfg.get('volatile.uuid') or '').lower(), by_user=by)
        text = (f'{project}/{name} was imported while PegaProx did not follow it and is refused ({why}). It was not '
                f'deleted and gets no vmid: delete it before anyone starts it')
        self.logger.error(text)
        try:
            from pegaprox.utils.audit import log_audit
            log_audit(by, 'backup.import_refused', text[:500], cluster=getattr(self.config, 'name', None) or self.id,
                      cluster_id=self.id, severity='warning')
        except Exception as e:
            self.logger.warning(f'The refused import of {project}/{name} was not audited: {type(e).__name__}')
        return True

    def _bk_restoring(self, client):
        """([operation, ...] of the imports Incus unpacks in this cluster now, None), or (None, the
        failure when the operations could not be read). MK Dec 2026 - a list of another shape
        tells nothing of a running import either ({} is none), and one whose status is no number
        may still run."""
        out = []
        for p in (self._cache.get('projects') or ['default']) if self.restricted else [None]:
            try:
                groups = client.get(api_path('operations'), recursion=1,
                                    **({'project': p} if p else {'all_projects': True}))
            except IncusError as e:
                return None, failure_of(e, 'The operations of the cluster could not be read, no import was sent: ')
            if not isinstance(groups, dict) or any(not isinstance(ops, list) for ops in groups.values()):
                return None, dict(_failure('Incus answered the operations of the cluster with something else, no '
                                           'import was sent', 502), code='INCUS_UNREAD')
            for ops in groups.values():
                for op in ops:
                    code = op_code(op) if isinstance(op, dict) else 0
                    if isinstance(op, dict) and op.get('description') == 'Restoring backup' \
                            and (code is None or code < 200) and valid_operation_id(op.get('id')):
                        out.append(op)
        return out, None

    def _bk_unpacking_in_incus(self, client):
        """(the id of an import Incus unpacks in this cluster now or None, None), or (None, the
        failure when the operations could not be read). MK Dec 2026 - asked of Incus as well:
        a manager that took the place of the one that sent the last import (a re-configure,
        a restart) has no task of it."""
        ops, bad = self._bk_restoring(client)
        if bad:
            return None, bad
        return (ops[0]['id'] if ops else None), None

    def _bk_unpacked_now(self, client):
        """{(project, name)} of the guests Incus unpacks an import of now, None when that was not
        read or an import names none (any may be it then)."""
        from pegaprox.core.incus_tasks import instance_of
        ops, bad = self._bk_restoring(client)
        if bad:
            return None
        out = set()
        for op in ops:
            urls = (op.get('resources') or {}).get('instances') if isinstance(op.get('resources'), dict) else None
            hits = [instance_of(u) for u in urls] if isinstance(urls, list) else []
            if not hits or None in hits:
                return None
            out.update((hit[1] or 'default', hit[0]) for hit in hits)
        return out

    def _bk_unpacks(self, upid):
        """upid is the import Incus unpacks now: the next one waits for it (_bk_unpacking)."""
        self.__dict__['_bk_import_upid'] = upid
        _unpacking[self.id] = weakref.WeakMethod(self._bk_unpacking)

    def _bk_unpacking(self):
        """The task of this cluster's last import while Incus unpacks it or its guest is being
        checked, else None. One whose task ended without its done-hook (PegaProx stopped
        following it) holds nothing."""
        upid = self.__dict__.get('_bk_import_upid')
        if not upid:
            return None
        with self._task_lock:
            ent = self._ops.get(upid)
            busy = ent is not None and (ent['status'] == 'running' or (
                ent['status'] == 'OK' and not (ent.get('_extra') or {}).get('settled')))
        return upid if busy else None

    # -- what an import made --------------------------------------------------------------

    def _bk_import_done(self, task, op):
        """Done-hook of an import: the guest it made is checked, deleted when refused, and
        gets its vmid when not; the task says which. _extra['settled'] once that is done."""
        new, extra = task.get('_new') or {}, task.get('_extra')
        try:
            if task.get('status') == 'OK' and new.get('project') and new.get('name'):
                self._bk_settle(new['project'], new['name'], (extra or {}).get('caller'), task['upid'],
                                task.get('pegaprox_user'))
            elif new.get('project') and new.get('name'):
                # Incus made nothing of a failed import
                self._bk_free((new['project'], new['name']))
        finally:
            if isinstance(extra, dict):
                extra['settled'] = True

    def _bk_mark(self, upid, text):
        if not upid:
            return
        with self._task_lock:
            ent = self._ops.get(upid)
            if ent is not None:
                ent.update(status='failed', exitstatus=text, error=text)

    def _bk_settle(self, project, name, caller, upid, user):
        """Check the guest an import made: None when it stays (with its vmid then), else the
        text of why it was taken back. MK Dec 2026 - the task of the import said OK the moment
        Incus ended it (incus_tasks flips it before the hooks run): it says failed as soon as
        the check refused the guest, before the delete, which may take a while."""
        client = self._client
        if client is None:
            inst, why = None, 'the cluster is not connected to check it'
        else:
            inst, why = self._bk_refusal(client, project, name, caller)
        if why is None:
            self._bk_landed(project, name, inst, upid)
            return None
        self._bk_mark(upid, f'{project}/{name} was imported and is refused, it is being deleted again: {why}')
        text = self._bk_take_back(client, project, name, inst, why, user)
        self._bk_mark(upid, text)
        return text

    def _bk_refusal(self, client, project, name, caller):
        """(instance, None) for a guest an import made that may stay, (instance or None, why)
        for one that may not: what the policy refuses a create of the caller, a uuid another
        guest has, and one that cannot be read (fail closed)."""
        try:
            inst = client.get(instance_path(name), project=project)
        except IncusError as e:
            return None, _Unread(f'it could not be read to be checked: {e.message}')
        if not isinstance(inst, dict) or inst.get('type') not in pol.INSTANCE_TYPES:
            return None, 'Incus shows it as no guest'
        cfg = inst.get('config') if isinstance(inst.get('config'), dict) else {}
        devs = inst.get('devices') if isinstance(inst.get('devices'), dict) else {}
        profiles = inst.get('profiles') if isinstance(inst.get('profiles'), list) else []
        # the state Incus keeps came with the backup; the rest is checked as a create of it
        mine = {k: v for k, v in cfg.items() if not str(k).startswith('volatile.')}
        refusal = pol.check_config(caller, {}, mine, itype=inst['type'], create=True) \
            or pol.check_devices(caller, {}, devs, itype=inst['type'], base={}) \
            or pol.check_profiles(caller, ['default'], profiles)
        if refusal is not None:
            return inst, refusal.message
        uid = str(cfg.get('volatile.uuid') or '').lower()
        twin = self._bk_twin(client, uid, project, name) if uid else None
        return inst, twin

    def _bk_twin(self, client, uid, project, name):
        """Why the uuid `uid` is another guest's, None when it is no other's: the instances of
        every project, read now. MK Dec 2026 - not the cache: a guest renamed since the last
        pass is there under its new name. Not read is no "no other" (fail closed)."""
        from pegaprox.core.incus_guests import LIST_CAP
        try:
            if self.restricted:
                rows, kept = self._instances_per_project(client)
                if kept:
                    return _Unread(f'the guests of {", ".join(sorted(kept))} could not be read to check its uuid')
            else:
                rows = client.get(api_path('instances'), all_projects=True, recursion=1, max_bytes=LIST_CAP)
        except IncusError as e:
            return _Unread(f'the guests of the cluster could not be read to check its uuid: {e.message}')
        if not isinstance(rows, list):
            return _Unread('Incus answered the guest list with something else: its uuid was not checked')
        unread = []
        for inst in rows:
            other = (inst.get('project') or 'default', inst.get('name')) if isinstance(inst, dict) else None
            if not other or other == (project, name):
                continue
            cfg = inst.get('config')
            if not isinstance(cfg, dict):
                # MK Dec 2026 - a guest whose member does not answer is listed without its config. The uuid
                # the vmid map has under its name is no proof: renamed outside PegaProx, that name may be
                # another guest's now. Not read is no "not this uuid" (fail closed)
                unread.append(f'{_text(other[0], 64)}/{_text(other[1], 64)}')
                continue
            if str(cfg.get('volatile.uuid') or '').lower() == uid:
                return (f'it has the uuid of {_text(other[0], 64)}/{_text(other[1], 64)} ({uid}), which is still '
                        f'there: two guests of one uuid would share a vmid')
        if unread:
            more = f' and {len(unread) - 5} more' if len(unread) > 5 else ''
            return _Unread(f'the uuid of {", ".join(sorted(unread)[:5])}{more} could not be read (its member does '
                           f'not answer), so its own was not checked')
        return None

    def _bk_landed(self, project, name, inst, upid):
        """The guest an import made stays: its vmid (handed out on the active only) and the
        type of its kind into the task."""
        from pegaprox.core import ha
        from pegaprox.core.db import get_db
        from pegaprox.core.incus_tasks import pve_type
        cfg = inst.get('config') if isinstance(inst.get('config'), dict) else {}
        uid = str(cfg.get('volatile.uuid') or '').lower()
        try:
            vmid = get_db().incus_get_vmid(self.id, uid, project, name, inst['type'], create=ha.is_active())
        except Exception as e:
            self.logger.error(f'No vmid for the imported {project}/{name}: {type(e).__name__}')
            vmid = None
        if upid:
            with self._task_lock:
                ent = self._ops.get(upid)
                if ent is not None:
                    ent['type'] = pve_type(IMPORT_ACTION, inst['type'])
                    if vmid is not None:
                        ent.update(vmid=vmid, id=str(vmid), _ref={'vmid': vmid, 'uuid': uid, 'project': project,
                                                                  'name': name, 'itype': inst['type']})
        self._bk_free((project, name))
        self.invalidate('instances')
        self.logger.info(f'The imported {project}/{name} was checked and stays' + (f' as VM {vmid}' if vmid else ''))

    def _bk_take_back(self, client, project, name, inst, why, user):
        """Delete the guest an import made before anyone starts it, its delete protection off
        first (a backup may carry security.protection.delete). The text of what happened."""
        err = 'the cluster is not connected' if client is None else None
        if client is not None:
            try:
                expanded = inst.get('expanded_config') if isinstance(inst, dict) else None
                if isinstance(expanded, dict) and str(expanded.get('security.protection.delete')).lower() == 'true':
                    resp = client.patch(instance_path(name), {'config': {'security.protection.delete': 'false'}},
                                        project=project)
                    if resp.kind == 'async':
                        client.wait(resp, timeout=TAKE_BACK_WAIT)
                resp = client.delete(instance_path(name), project=project)
                if resp.kind == 'async':
                    client.wait(resp, timeout=TAKE_BACK_WAIT)
            except IncusError as e:
                if e.status != 404:
                    err = e.message
        if err is None:
            text = f'{project}/{name} was imported and deleted again: {why}'
            self.logger.warning(text)
            self._bk_free((project, name), refused=True)
        else:
            # it stays without a vmid: nobody starts it through PegaProx
            cfg = inst.get('config') if isinstance(inst, dict) and isinstance(inst.get('config'), dict) else {}
            self._bk_hold((project, name), str(cfg.get('volatile.uuid') or '').lower(), by_user=user)
            text = (f'{project}/{name} was imported and is refused ({why}), but it could not be deleted: {err}. '
                    f'Delete it before anyone starts it')
            self.logger.error(text)
        self.invalidate('instances')
        try:
            from pegaprox.utils.audit import log_audit
            log_audit(user or 'system', 'backup.import_refused', text[:500],
                      cluster=getattr(self.config, 'name', None) or self.id, cluster_id=self.id, severity='warning')
        except Exception as e:
            self.logger.warning(f'The refused import of {project}/{name} was not audited: {type(e).__name__}')
        return text
