# -*- coding: utf-8 -*-
"""
Incus transfer - Layer 5
A guest out of and into an Incus cluster for a move across hypervisors: what the guest is,
its disk or root file system read from a temporary backup, and a new guest made from a
tarball of incus_tarball.

MK Dec 2026 - Incus support, phase 4a (#542). Mixed into IncusManager:

  xhm_guest_spec(vmid, vm_type)
                 {'name', 'project', 'member', 'type', 'arch', 'cpus', 'memory_mib',
                 'secureboot', 'csm', 'disks', 'nics', 'os', 'release', 'status',
                 'privileged', 'nesting', 'idmap_shifted'} and 'vmid', 'uuid', 'profiles',
                 'description', what the plans of the moves read; an UnreadDict when there
                 is none (its status 404 for a guest that is gone, 400 for another type, 0
                 or 503 when it was not read)
  xhm_export(vmid, vm_type, *, caller, name) -> TempExport
                 a temporary backup named xhm-<id of the move> of a stopped guest: instance
                 only, not optimized, gzip, expiring after 6 h as a safety net. A context
                 with .index, .root_disk() -> (size, reader) of a VM and .rootfs() yielding
                 the entries under backup/container/rootfs of a CT (relative names, owners
                 as Incus wrote them: 0-based). close() deletes the backup on every exit, a
                 cut stream and a cancel too, and gives the export slot back. A cancel while
                 Incus makes the backup takes effect once it is made (Incus cannot stop one):
                 it is deleted then, unread
  xhm_import(source, *, name, project, member, pool, vm_type, spec, caller, xhm_id)
                 -> {'success', 'task', 'vmid', 'uuid', 'name', 'project', 'node', 'pool'}
                 a new guest from source: VmDisk(size, reader, scratch), or CtTree(entries,
                 scratch), spooled in the move's scratch directory first. Through the
                 internals of import_backup (incus_backups._bk_claimed): the name claim, the
                 one import of the cluster and its persisted hold, PEGAPROX_INCUS_XHM_MAX_GB,
                 import_space, the policy check of the new guest and the check for a uuid
                 another guest has; a refused guest is deleted. It goes to the member's own
                 address (an import ignores ?target), so it lands on the member asked for.
                 Gzip where its length can be known (a compressed spool on the PegaProx host,
                 its room read first), else raw: a raw disk spools at its whole size on the
                 member (lab: 10 GiB at disk speed took a member's heartbeat). Returns once
                 the guest is checked and has its vmid, read back by name and uuid

Admin only, as export and import are: every call is refused without an admin's Caller
(403, fail closed), and toward an Incus below 7.0 (incus_tarball.layout_refusal). A lost
answer is read back (the backup and the guest by their names), never sent again; an import
whose end is not seen is a 504 that deletes nothing. The waits run in the caller's thread
(the job of a move), no thread of their own.
"""

import os
import re
import threading
import time

from pegaprox.core import incus_policy as pol
from pegaprox.core import incus_tarball as tb
from pegaprox.core.incus_backups import (BACKUP_UNKNOWN, IMPORT_REFUSED, IMPORT_TOO_LARGE, IMPORT_UNKNOWN, NAME_TAKEN,
                                         UPLOAD_SHORT,
                                         _give_export_slot, _take_export_slot, rfc3339, valid_backup_name,
                                         xhm_max_bytes)
from pegaprox.core.incus_client import (UPLOAD_TOTAL_MAX, IncusError, instance_path, valid_instance_name,
                                        valid_project)
from pegaprox.core.incus_guests import STATUS, VM_DEFAULT_CPUS, VM_DEFAULT_MEM, _failure, _text, cpu_count, parse_bytes
from pegaprox.core.incus_identity import server_version
from pegaprox.core.incus_migrate import op_ids
from pegaprox.core.incus_storage import failure_of

MIB = 1 << 20
XHM_EXPIRY = 6 * 3600                   # the temp backup expires on its own after this (D3)
BACKUP_WAIT = 6 * 3600.0                # the lab made 10 GiB raw in 14 min, gzip in 2
DELETE_WAIT = 300.0
SETTLE_WAIT = 6 * 3600.0
WAIT_STEP = 0.25
LATE_WAIT = XHM_EXPIRY                  # a temp backup whose create got no answer is looked for so long
LATE_STEP = 15.0
EXPORT_SLACK = 64 << 20                 # what a tarball holds besides the disk or the rootfs
CANCELLED = tb.CANCELLED
SOURCE_RUNNING = 'XHM_SOURCE_RUNNING'
TOO_OLD = 'XHM_INCUS_TOO_OLD'
_BACKUP_NAME_RE = re.compile(r'^xhm-[A-Za-z0-9][A-Za-z0-9-]{0,59}\Z')
_XHM_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9-]{0,63}\Z')
_SPECIAL = ('cloud-init:', 'agent:')
_TRUE = ('true', '1', 'yes', 'on')


class VmDisk:
    """The root disk of a VM to import: `size` bytes read from `reader` as they come. scratch:
    a directory of the move's own (task.scratch) where the tarball is spooled gzip compressed
    when the PegaProx host has the room, so the member spools what the disk holds and not its
    whole size; None sends it raw."""

    def __init__(self, size, reader, scratch=None):
        self.size, self.reader, self.scratch = size, reader, scratch


class CtTree:
    """The root file system of a CT to import: entries as incus_tarball.tree() and
    TempExport.rootfs() give them, spooled gzip compressed in scratch (task.scratch) first,
    since its length is known only then. id_limit: owners past it are refused (a root file
    system with the ids of a host)."""

    def __init__(self, entries, scratch=None, id_limit=None):
        self.entries, self.scratch, self.id_limit = entries, scratch, id_limit


class _Pieces:
    """An IncusStream as read(n), one piece of it held at most; got counts what was read."""

    def __init__(self, stream):
        self._s, self._buf, self.got = stream, b'', 0

    def read(self, n=-1):
        while not self._buf:
            try:
                self._buf = next(self._s)
            except StopIteration:
                return b''
        n = len(self._buf) if n is None or n < 0 else n
        out, self._buf = self._buf[:n], self._buf[n:]
        self.got += len(out)
        return out


class _SpoolFile:
    """A spooled tarball as the body of an upload: read(n) of `length` bytes, a cancel and a
    file that ends early cut it (INCUS_UPLOAD_SHORT); got counts what went out."""

    def __init__(self, path, length, cancel=None, progress=None):
        self._fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0))
        self.length, self.got = int(length), 0
        self._cancel, self._progress = cancel, progress

    def read(self, n=-1):
        if self._cancel is not None and self._cancel.is_set():
            raise IncusError('The move was cancelled', code=UPLOAD_SHORT)
        left = self.length - self.got
        if left <= 0:
            return b''
        # off the hub, as the spool was written (tb._off_hub)
        piece = tb._off_hub(os.read, self._fd, min(tb.PIECE, left if n is None or n < 0 else min(n, left)))
        if not piece:
            raise IncusError(f'The spool ended after {self.got} of {self.length} bytes', code=UPLOAD_SHORT)
        self.got += len(piece)
        if self._progress is not None:
            try:
                self._progress(self.got, self.length)
            except Exception:
                pass
        return piece

    def close(self):
        fd, self._fd = self._fd, None
        if fd is not None:
            os.close(fd)


class TempExport:
    """The temporary backup of a guest that leaves Incus (xhm_export): a context. index (the
    top-level fields of its index.yaml), root_disk() -> (size, reader) of a VM, rootfs() the
    entries of a CT; got the bytes of the tarball read so far. close() deletes the backup on
    every exit and gives the export slot back; left says what stayed when the delete did not
    go through (the backup expires on its own then)."""

    def __init__(self, mgr, ref, vm_type, name, caller, expires_at):
        self._mgr, self.ref, self.vm_type, self.name, self._caller = mgr, ref, vm_type, name, caller
        self.vmid, self.expires_at = ref['vmid'], expires_at
        self.index, self.left = None, None
        self._stream = self._tar = self._src = self._slot = None
        self._closed = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    @property
    def got(self):
        return self._src.got if self._src is not None else 0

    def _open(self):
        """Read the tarball up to its index: None, or the failure."""
        mgr, ref = self._mgr, self.ref
        what = f"the backup {self.name} of {ref['project']}/{ref['name']}"
        self._slot, busy = _take_export_slot(self._caller.username, mgr.id)
        if busy:
            return busy
        cap = xhm_max_bytes()
        try:
            self._stream = mgr._client.stream(instance_path(ref['name'], 'backups', self.name, 'export'),
                                              project=ref['project'], limit=cap + EXPORT_SLACK)
            self._src = _Pieces(self._stream)
            self._tar = tb.read(self._src, cap=cap)
        except IncusError as e:
            return failure_of(e, f'The export of {what} did not start: ')
        except tb.TarballError as e:
            return e.failure()
        if self._tar.index.get('type') != ref['itype'] or self._tar.index.get('name') != ref['name']:
            return dict(_failure(f'The export of {what} is the tarball of another guest', 502), code=tb.REFUSED)
        self.index = dict(self._tar.index)
        return None

    def root_disk(self):
        """(size, reader) of the root disk of a VM, raw: read it whole before close()."""
        return self._tar.disk()

    def rootfs(self):
        """(info, data) of each entry of the root file system of a CT (incus_tarball.tree)."""
        return self._tar.rootfs()

    def close(self):
        if self._closed:
            return
        self._closed = True
        for part in (self._tar, self._stream):
            if part is not None:
                try:
                    part.close()
                except Exception:
                    pass
        slot, self._slot = self._slot, None
        if slot is not None:
            _give_export_slot(slot)
        self.left = self._mgr._xfer_drop_backup(self.ref, self.vm_type, self.name, self._caller, self.expires_at)


def _true(value):
    return str(value or '').lower() in _TRUE


class IncusTransferMixin:
    """A guest out of and into Incus for a move across hypervisors (see the module docstring)."""

    def _xfer_refusal(self, caller, what):
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        if not caller.is_admin:
            return pol.Refusal(f'Only an admin {what}: it is the whole guest, its disks and its secrets',
                               pol.ADMIN_ONLY).result()
        why = tb.layout_refusal(server_version(self.server))
        if why:
            return dict(_failure(why, 409), code=TOO_OLD)
        return None

    def _xfer_wait(self, upid, timeout, settled=False):
        """The task row of operation upid once it ended (with settled, once its done-hook
        checked what it made), None when that was not seen within timeout."""
        end = time.monotonic() + timeout
        while True:
            with self._task_lock:
                ent = self._ops.get(upid)
                row = dict(ent) if ent is not None else None
            if row is None:
                return None
            if row['status'] != 'running' and (not settled or (row.get('_extra') or {}).get('settled')):
                return row
            if time.monotonic() >= end or self.stop_event.is_set():
                return None
            self.stop_event.wait(WAIT_STEP)

    # -- what a guest is ----------------------------------------------------------------------

    def xhm_guest_spec(self, vmid, vm_type):
        """What a move reads of a guest (module docstring), read from Incus now."""
        from pegaprox.core.manager import UnreadDict
        if self._client is None or not self.is_connected:
            return UnreadDict('the cluster is not connected', offline=True)
        inst, _etag, ref, err = self._fetch_guest(vmid, None if vm_type in ('', 'vm', None) else vm_type)
        if err:
            return UnreadDict(err.get('error') or 'the guest was not read', status=err.get('http_status') or 0,
                              code=err.get('code'))
        cfg = inst.get('expanded_config') if isinstance(inst.get('expanded_config'), dict) else {}
        devs = inst.get('expanded_devices') if isinstance(inst.get('expanded_devices'), dict) else {}
        own = inst.get('config') if isinstance(inst.get('config'), dict) else {}
        vm = ref['itype'] == 'virtual-machine'
        mem = parse_bytes(cfg.get('limits.memory'))
        disks, nics = [], []
        for dev, d in sorted(devs.items()):
            if not isinstance(d, dict):
                continue
            if d.get('type') == 'disk':
                source = str(d.get('source') or '')
                if source.startswith(_SPECIAL):
                    continue        # made by Incus for the guest, nothing to move
                root = pol.is_root(d)
                kind = 'root' if root else 'host' if source and not d.get('pool') else \
                    'iso' if source.endswith('.iso') or dev == 'cdrom' else 'volume'
                disks.append({'id': _text(dev, 64), 'kind': kind, 'root': root, 'pool': _text(d.get('pool'), 64),
                              'path': _text(d.get('path'), 255), 'source': _text(source, 255),
                              'size_bytes': parse_bytes(d.get('size'))})
            elif d.get('type') == 'nic':
                nics.append({'id': _text(dev, 64), 'network': _text(d.get('network'), 64),
                             'nictype': _text(d.get('nictype'), 32), 'parent': _text(d.get('parent'), 64),
                             'name': _text(d.get('name'), 32),
                             'hwaddr': _text(d.get('hwaddr') or own.get(f'volatile.{dev}.hwaddr'), 32)})
        shifted = None
        if not vm and isinstance(own.get('volatile.last_state.idmap'), str):
            shifted = own['volatile.last_state.idmap'].strip() not in ('', '[]', 'null')
        return {
            'vmid': ref['vmid'], 'uuid': ref['uuid'], 'name': ref['name'], 'project': ref['project'],
            'member': self.node_of(inst.get('location')), 'type': 'qemu' if vm else 'lxc',
            'arch': _text(inst.get('architecture'), 32),
            'cpus': cpu_count(cfg.get('limits.cpu')) or (VM_DEFAULT_CPUS if vm else None),
            'memory_mib': -(-mem // MIB) if mem else (VM_DEFAULT_MEM // MIB if vm else None),
            'secureboot': vm and str(cfg.get('security.secureboot', 'true')).lower() not in ('false', '0', 'no', 'off'),
            'csm': vm and _true(cfg.get('security.csm')),
            'disks': disks, 'nics': nics,
            'os': _text(cfg.get('image.os'), 64), 'release': _text(cfg.get('image.release'), 64),
            'status': STATUS.get(inst.get('status'), 'unknown'),
            'privileged': not vm and _true(cfg.get('security.privileged')),
            'nesting': not vm and _true(cfg.get('security.nesting')),
            'idmap_shifted': shifted,
            'profiles': [p for p in inst.get('profiles') or [] if isinstance(p, str)],
            'description': _text(inst.get('description'), 2000),
        }

    # -- out of Incus ---------------------------------------------------------------------------

    def xhm_export(self, vmid, vm_type, *, caller, name, cancel=None):
        """The TempExport of a stopped guest (module docstring), or a failure dict. Whatever
        fails after the backup was made deletes it before the answer."""
        bad = self._xfer_refusal(caller, 'moves a guest out of Incus')
        if bad:
            return bad
        if not isinstance(name, str) or not _BACKUP_NAME_RE.match(name) or not valid_backup_name(name):
            return dict(_failure('The backup of a move is named xhm-<the id of the move>', 400), code=pol.BAD_REQUEST,
                        field='name')
        inst, _etag, ref, err = self._bk_guest(vmid, vm_type)
        if err is not None:
            return self._bk_failed(err)
        kind = 'VM' if ref['itype'] == 'virtual-machine' else 'CT'
        if inst.get('status') != 'Stopped':
            return dict(_failure(f'{kind} {vmid} is {_text(inst.get("status"), 32).lower() or "not stopped"}: a move '
                                 f'is cold, stop it first', 409), code=SOURCE_RUNNING)
        made = self.backup_vm(None, vmid, vm_type, caller=caller, name=name, expires_in=XHM_EXPIRY,
                              instance_only=True, optimized=False, compression='gzip')
        if not made.get('success'):
            if made.get('code') == BACKUP_UNKNOWN:
                # MK Dec 2026 - Incus may make it yet, and nothing deleted it before its expiry
                from pegaprox.core import ha
                threading.Thread(target=ha.as_job(self._xfer_drop_late, f'the temporary backup {name}'),
                                 args=(ref, vm_type, name, caller), daemon=True).start()
            return made
        exp = TempExport(self, ref, vm_type, name, caller, made.get('expires_at'))
        try:
            bad = self._xfer_backup_made(ref, name, made.get('task'))
            if bad is None and cancel is not None and cancel.is_set():
                # MK Dec 2026 - Incus cannot stop a backup (may_cancel false) and a delete races the write
                # of its tarball: a cancel waits for its end, and then nothing of it is read
                bad = dict(_failure(f'The move was cancelled: the temporary backup {name} is deleted unread', 409),
                           code=CANCELLED)
            if bad is None:
                bad = exp._open()
        except BaseException:
            exp.close()
            raise
        if bad is not None:
            exp.close()
            return dict(bad, left=exp.left) if exp.left else bad
        self.logger.info(f"The move of {kind} {vmid} ({ref['project']}/{ref['name']}) reads its temporary backup "
                         f"{name}")
        return exp

    def _xfer_backup_made(self, ref, name, upid):
        """None once the backup `name` is there (its operation ended and it is read back),
        else the failure."""
        row = self._xfer_wait(upid, BACKUP_WAIT) if upid else None
        if row is not None and row['status'] != 'OK':
            return dict(_failure(f'The backup {name} of {ref["project"]}/{ref["name"]} failed: '
                                 f'{_text(row.get("error"), 300) or "no reason said"}', 502), code='INCUS_OP_FAILED')
        try:
            self._client.get(instance_path(ref['name'], 'backups', name), project=ref['project'])
        except IncusError as e:
            if upid and row is None:
                return dict(_failure(f'The backup {name} of {ref["project"]}/{ref["name"]} did not end in time', 504),
                            code='INCUS_OP_TIMEOUT')
            return failure_of(e, f'The backup {name} of {ref["project"]}/{ref["name"]} is not there: ')
        return None

    def _xfer_drop_late(self, ref, vm_type, name, caller):
        """The temporary backup `name` whose create got no answer and that was not seen: looked
        for every LATE_STEP s until it expires (LATE_WAIT), and deleted once it is there and the
        operation list, read, shows no create of it running (a delete races the write of its
        tarball). Its create is never sent again."""
        path = instance_path(ref['name'], 'backups', name)
        end = time.monotonic() + LATE_WAIT
        while not self.stop_event.wait(LATE_STEP) and time.monotonic() < end:
            client = self._client
            if client is None:
                continue
            # MK Dec 2026 - _bk_op says None for a list it did not read as well: read first, an unread list
            # is no "no create runs"
            if op_ids(client, project=ref['project']) is None:
                continue
            op = self._bk_op(client, ref['project'], 'Backing up instance', path)
            if op is not None and int(op.get('status_code') or 0) < 200:
                continue
            try:
                client.get(path, project=ref['project'])
            except IncusError as e:
                if op is not None and e.status == 404:
                    return          # its create ended, and there is none: it failed
                continue
            self._xfer_drop_backup(ref, vm_type, name, caller, None)
            return

    def _xfer_drop_backup(self, ref, vm_type, name, caller, expires_at):
        """Delete the temporary backup `name`: None once it is gone (read back), else the text
        of what stays (logged). A guest that is gone took it with it."""
        why = None
        r = self.delete_backup(None, ref['vmid'], vm_type, name, caller=caller)
        if r.get('success'):
            row = self._xfer_wait(r['task'], DELETE_WAIT) if r.get('task') else None
            if row is not None and row['status'] != 'OK':
                why = _text(row.get('error'), 300) or 'the delete failed'
        elif r.get('http_status') == 404:
            return None
        else:
            why = _text(r.get('error'), 300) or 'the delete was refused'
        client = self._client
        try:
            if client is None:
                raise IncusError('the cluster is not connected')
            client.get(instance_path(ref['name'], 'backups', name), project=ref['project'])
            why = why or 'it is still there'
        except IncusError as e:
            if e.status == 404:
                return None
            why = why or e.message
        until = f'until it expires at {rfc3339(expires_at)}' if expires_at else 'until it is deleted'
        text = f"The temporary backup {name} of {ref['project']}/{ref['name']} stays {until}: {why}"
        self.logger.warning(text)
        return text

    # -- into Incus -----------------------------------------------------------------------------

    def xhm_import(self, source, *, name, project, member, pool, vm_type, spec, caller, xhm_id, cancel=None,
                   progress=None):
        """The new guest `name` from `source` (module docstring). progress(stage, done, total)
        on the way, stage 'spool' (the tarball made on the PegaProx host) or 'upload'. A
        failure dict when it was not made, or was made and taken back."""
        bad = self._xfer_refusal(caller, 'moves a guest into Incus')
        if bad:
            return bad
        if not isinstance(xhm_id, str) or not _XHM_ID_RE.match(xhm_id):
            return dict(_failure('A move has an id of letters, digits and dashes', 400), code=pol.BAD_REQUEST)
        vm = vm_type == 'qemu'
        if vm_type not in ('qemu', 'lxc') or not isinstance(source, VmDisk if vm else CtTree):
            return dict(_failure('A VM comes as its disk, a CT as its root file system', 400), code=pol.BAD_REQUEST)
        cap = xhm_max_bytes()
        if vm:
            if isinstance(source.size, bool) or not isinstance(source.size, int) or source.size <= 0:
                return dict(_failure('The size of the disk is a whole number of bytes', 400), code=pol.BAD_REQUEST)
            if source.size > cap:
                return dict(_failure(f'The disk is larger than {cap / (1 << 30):g} GB, what PEGAPROX_INCUS_XHM_MAX_GB '
                                     f'allows', 413), code=IMPORT_TOO_LARGE)
        elif not isinstance(source.scratch, str) or not source.scratch:
            return dict(_failure('The root file system of a CT is spooled first: the move has no scratch directory',
                                 400), code=pol.BAD_REQUEST)
        if not valid_instance_name(name):
            return dict(_failure('The name of a guest is a host name: letters, digits and dashes', 400),
                        code=pol.BAD_REQUEST, field='name')
        project = project or 'default'
        if 'storage' not in self._step_ok:
            return dict(_failure('The projects and pools of the cluster were not read yet', 503), code='INCUS_UNREAD')
        if not valid_project(project) or project not in (self._cache.get('projects') or ()):
            return dict(_failure(f'Project {_text(project, 64)} not found', 404), field='project')
        client = self._client
        if client is None or not self.is_connected:
            return _failure('The Incus cluster is not connected', 503)
        m, bad = self._bk_member(member)
        if bad:
            return bad
        pool, bad = self._bk_pool(client, pool, project, m)
        if bad:
            return bad
        try:
            index = tb.index_for(name, vm_type, pool, spec, (spec or {}).get('arch') or 'x86_64', project=project)
        except tb.TarballError as e:
            return e.failure()
        key = (project, name)
        held, busy = self._lc_claim(key)
        if busy:
            return busy
        body = spool = None
        try:
            # the room of the place Incus spools to, read before the disk or the vzdump is: a place that
            # cannot be read or is full fails now, not after hours of spooling (its size is known later)
            bad = self._xfer_free_name(client, project, name) or \
                self.import_space(client, pool, m, 0, disk=source.size if vm else 0)['failure']
            if bad is None:
                body, length, disk, spool, bad = self._xfer_body(source, index, cap, xhm_id, cancel, progress)
            if bad is not None:
                self._lc_release(key, held)
                return bad
            self.logger.info(f'The move {xhm_id} imports {project}/{name} to {m["name"]} ({pool}): {length} bytes'
                             f'{", gzip" if spool else " raw"}, {disk} on the pool')
            out = self._bk_claimed(client, held, body, length, disk, name, project, m, pool, caller,
                                   caller.username, None, more={'xhm': xhm_id}, total=UPLOAD_TOTAL_MAX)
        except BaseException:
            if held.get('upid') is None:
                self._lc_release(key, held)
            raise
        finally:
            if isinstance(body, _SpoolFile):
                body.close()
            if spool:
                tb.unlink_spool(spool)
        if not out.get('success'):
            if cancel is not None and cancel.is_set():
                return dict(out, code=CANCELLED, error=f'The move was cancelled, no guest was made: {out.get("error")}')
            return out
        return self._xfer_landed(client, out, vm_type, caller, cancel)

    def _xfer_free_name(self, client, project, name):
        try:
            client.get(instance_path(name), project=project)
        except IncusError as e:
            return None if e.status == 404 else failure_of(e)
        return dict(_failure(f'A guest named {name} is in project {project} already', 409), code=NAME_TAKEN,
                    field='name')

    def _xfer_body(self, source, index, cap, xhm_id, cancel, progress):
        """(body, length, disk bytes, spool path or None, None) of the tarball of source, or
        (..., failure): a gzip spool in the scratch directory where its length can be known
        and the host has the room, else the raw stream."""
        def stage(name):
            return None if progress is None else (lambda done, total: progress(name, done, total))
        vm = isinstance(source, VmDisk)
        path = None
        try:
            if source.scratch:
                # made 0700 and marked (the CT made it before the vzdump), or refused when not its own
                tb.make_scratch(source.scratch)
            if vm:
                room = tb.free_bytes(source.scratch) if source.scratch else None
                if room is None or room < tb.gzip_bound(tb.vm_length_bound(source.size)) + tb.ROOM_RESERVE:
                    if source.scratch:
                        self.logger.info(f'The move {xhm_id} sends its disk raw: the PegaProx host has too little '
                                         f'room to spool it compressed')
                    chunks, length = tb.vm_stream(index, source.size, source.reader, cancel=cancel,
                                                  progress=stage('upload'))
                    return chunks, length, source.size, None, None
                path = os.path.join(source.scratch, f'incus-{xhm_id}.tar.gz')
                length = tb.vm_spool(index, source.size, source.reader, path, cancel=cancel, progress=stage('spool'))
                disk = source.size
            else:
                path = os.path.join(source.scratch, f'incus-{xhm_id}-rootfs.tar.gz')
                length = tb.ct_spool(index, source.entries, path, cap, compress=True, cancel=cancel,
                                     progress=stage('spool'), id_limit=source.id_limit)
                disk = length.raw
            return _SpoolFile(path, length, cancel, stage('upload')), int(length), disk, path, None
        except tb.TarballError as e:
            if path:
                tb.unlink_spool(path)
            return None, 0, 0, None, e.failure()
        except OSError as e:
            if path:
                tb.unlink_spool(path)
            return None, 0, 0, None, dict(_failure(f'The scratch directory of the move could not be used '
                                                   f'({type(e).__name__})', 500), code='XHM_SPOOL_FAILED')

    def _xfer_landed(self, client, out, vm_type, caller, cancel):
        """The import was sent: wait until Incus made the guest and PegaProx checked it, then
        read it back by name and uuid. A cancel that came meanwhile deletes it again."""
        name, project, upid = out['name'], out['project'], out.get('task')
        vmid = None
        if upid:
            row = self._xfer_wait(upid, SETTLE_WAIT, settled=True)
            if row is None:
                return dict(_failure(f'The import of {project}/{name} did not end in time, or PegaProx lost sight of '
                                     f'it: nothing was sent again and nothing deleted, look at the guests of the '
                                     f'cluster', 504), code=IMPORT_UNKNOWN, task=upid)
            if row['status'] != 'OK':
                said = _text(row.get('error'), 500) or 'no reason said'
                # Incus made it and the checks took it back (_bk_settle), or Incus failed it
                refused = f'{project}/{name} was imported and' in said
                return dict(_failure(f'The import of {project}/{name} failed: {said}', 409 if refused else 502),
                            code=IMPORT_REFUSED if refused else 'INCUS_OP_FAILED', task=upid)
            vmid = row.get('vmid')
        try:
            inst = client.get(instance_path(name), project=project)
        except IncusError as e:
            return dict(failure_of(e, f'The imported {project}/{name} could not be read back: '), task=upid)
        cfg = inst.get('config') if isinstance(inst, dict) and isinstance(inst.get('config'), dict) else {}
        uid = str(cfg.get('volatile.uuid') or '').lower()
        from pegaprox.core.db import get_db
        if vmid is None and uid and not upid:
            # answered at once: checked already, its vmid is the one of its uuid
            try:
                vmid = get_db().incus_get_vmid(self.id, uid, project, name, inst.get('type'), create=False)
            except Exception as e:
                self.logger.warning(f'No vmid read for the imported {project}/{name}: {type(e).__name__}')
        elif vmid is not None and uid:
            # MK Dec 2026 - the vmid is the one of the guest the import made; the name may hold another one now
            try:
                same = get_db().incus_get_vmid(self.id, uid, project, name, inst.get('type'), create=False) == vmid
            except Exception:
                same = False
            if not same:
                return dict(_failure(f'{project}/{name} is not the guest the import made any more: it was not checked',
                                     502), code=IMPORT_UNKNOWN, task=upid)
        if vmid is None or not uid:
            return dict(_failure(f'{project}/{name} was imported but has no vmid yet: it was not checked', 502),
                        code=IMPORT_UNKNOWN, task=upid)
        self.refresh_now('instances')
        got = {'success': True, 'task': upid, 'vmid': vmid, 'uuid': uid, 'name': name, 'project': project,
               'node': self.node_of(inst.get('location')), 'pool': out['pool']}
        if cancel is not None and cancel.is_set():
            left = self._xfer_take_back(vmid, vm_type, name, project, caller)
            text = f'The move was cancelled: {project}/{name} was imported and ' + (
                'deleted again' if left is None else f'could not be deleted ({left}): delete it before anyone starts it')
            return dict(_failure(text, 409), code=CANCELLED, task=upid, left=left)
        self.logger.info(f"The move imported {project}/{name} as {'VM' if vm_type == 'qemu' else 'CT'} {vmid} on "
                         f"{got['node']}")
        return got

    def _xfer_take_back(self, vmid, vm_type, name, project, caller):
        """Delete the guest a cancelled move made: None once it is gone, else why not."""
        r = self.delete_vm(None, vmid, vm_type, caller=caller)
        if not r.get('success'):
            return None if r.get('http_status') == 404 else _text(r.get('error'), 300) or 'the delete was refused'
        row = self._xfer_wait(r['task'], DELETE_WAIT) if r.get('task') else None
        try:
            self._client.get(instance_path(name), project=project)
        except IncusError as e:
            if e.status == 404:
                return None
            return e.message
        return _text((row or {}).get('error'), 300) or 'it is still there'
