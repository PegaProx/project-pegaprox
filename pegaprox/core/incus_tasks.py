# -*- coding: utf-8 -*-
"""
Incus operations as tasks - Layer 5
What Incus does in the background, as the task list of PegaProx knows it from Proxmox VE.

MK Dec 2026 - Incus support, phase 1 (#542). Mixed into IncusManager. Checked against
lxc/incus main (cmd/incusd/operations.go, internal/server/db/operationtype):

  * every call that changes an instance answers 202 with an operation: a uuid, a
    description ("Starting instance"), status and status_code (103 running, 200
    success, 400 failure, 401 cancelled), err, may_cancel, location (the member it runs
    on) and resources (the instance URL, without ?project= for a state change)
  * GET /1.0/operations?recursion=1 groups them by status; all-projects=true takes every
    project, a member asks the others that have running ones. A finished operation
    stays listed for a few seconds only, there is no task log
  * /1.0/operations/<id>/wait?timeout=N answers once it ended or after N seconds,
    DELETE cancels one that may be cancelled

The ones PegaProx starts are kept here (_ops, at most TASKS_KEPT, a finished one for
DONE_KEPT_S) and followed to their end in a thread each, which never holds a request:
the route answers with the operation id at once, as Proxmox VE answers with a UPID. The
'operations' refresh step lists the rest every 8 s, so what someone started with the CLI
shows up too. Reads answer from these two, get_task_status and get_task_log also ask
Incus about one operation.

A row is what PegaProxManager.get_tasks hands out: upid (the operation id), node, type
(qmstart, vzstop, ... where the guest is known, else the description), status (running,
OK or failed), exitstatus and error once it ended, starttime and endtime (Unix seconds),
user, id and vmid of the guest, plus project, name, description, may_cancel and source
(pegaprox or incus). Nothing of the metadata goes out but the progress texts: a console
or exec operation carries the secrets of its websockets there, a token one its secret.
"""

import re
import threading
import time
from urllib.parse import parse_qs, unquote, urlsplit

from pegaprox.core.incus_client import (
    IncusCertChanged, IncusError, IncusNameError, api_path, instance_path, scrub, valid_instance_name,
    valid_member, valid_operation_id, valid_project,
)
from pegaprox.core.incus_guests import _epoch, _requesting_token, _text
from pegaprox.core.incus_ha import HEAL_OP

TASKS_KEPT = 500
DONE_KEPT_S = 1800
LISTED_MAX = 1000               # operations of the cluster kept from one listing
FOLLOWERS_MAX = 64              # operations of ours followed by a thread each, the rest by the step
FOLLOW_ROUND = 30               # seconds one /wait may take (the request limits of #1347)
FOLLOW_MAX_S = 6 * 3600
FOLLOW_MISSES = 5
CHECKS_PER_PASS = 32            # own operations the step asks about one by one, per pass
LANDING_TRIES = 30              # passes that look up the vmid of a new guest whose read failed
REREAD_RETRIES = (1.0, 2.0, 4.0)    # a guest list not read before a task said OK is read again after these
LOG_LINES_MAX = 200
TEXT_MAX = 500

# what Incus calls an operation on an instance -> the stem of the Proxmox VE task type.
# MK Dec 2026 - phase 2: rollback, rename, config change, snapshot delete and the image pull
# (internal/server/db/operationtype, the same texts in stable-6.0)
_KINDS = {'Starting instance': 'start', 'Stopping instance': 'stop', 'Restarting instance': 'reboot',
          'Freezing instance': 'suspend', 'Unfreezing instance': 'resume', 'Creating instance': 'create',
          'Deleting instance': 'destroy', 'Migrating instance': 'migrate',
          'Live-migrating instance': 'migrate', 'Snapshotting instance': 'snapshot',
          'Backing up instance': 'backup', 'Restoring snapshot': 'rollback', 'Renaming instance': 'rename',
          'Updating instance': 'config', 'Deleting snapshot': 'delsnapshot', 'Downloading image': 'download'}
# the actions the manager names an operation by, where the stem is another word
_STEMS = {'delete': 'destroy', 'restore': 'rollback', 'update': 'config', 'image download': 'download',
          'image_download': 'download'}
# a task of no guest: its type has no qm/vz in front (PVE's template download is 'download')
_GUESTLESS = ('download',)
HOOKS_MAX = 16                  # done-hooks per action
_PROGRESS_KEY = re.compile(r'^[a-z0-9_]{0,64}progress\Z')
_PUBLIC = ('upid', 'node', 'type', 'status', 'exitstatus', 'error', 'starttime', 'endtime', 'user',
           'pegaprox_user', 'id', 'vmid', 'project', 'name', 'description', 'may_cancel', 'progress',
           'source')


def pve_type(kind, itype):
    """The Proxmox VE task type of an action on a guest: qmstart, vzshutdown, qmigrate,
    vzdump, ...; 'download' for an image pull, which acts on no guest."""
    kind = _STEMS.get(kind, kind)
    if kind in _GUESTLESS:
        return kind
    if kind == 'migrate':
        return 'qmigrate' if itype == 'virtual-machine' else 'vzmigrate'
    if kind == 'backup':
        return 'vzdump'
    return ('qm' if itype == 'virtual-machine' else 'vz') + kind


def instance_of(url):
    """(name, project or None) of an instance URL in the resources of an operation, None
    for any other URL."""
    if not isinstance(url, str) or len(url) > 600:
        return None
    parts = urlsplit(url)
    segs = parts.path.split('/')
    if len(segs) < 4 or segs[1] != '1.0' or segs[2] not in ('instances', 'containers', 'virtual-machines'):
        return None
    name = unquote(segs[3])
    project = (parse_qs(parts.query).get('project') or [None])[0]
    if not valid_instance_name(name) or (project is not None and not valid_project(project)):
        return None
    return name, project


def progress_of(md):
    """The progress texts of an operation's metadata ('..._progress' keys, and percent
    and stage of 'progress'), nothing else of it. 'progress' is left out when a text
    names its stage already: Incus 7.0.2 sends create_instance_from_image_unpack_progress
    "Unpacking image: 100% (1.22kB/s)" next to the stage create_instance_from_image_unpack."""
    if not isinstance(md, dict):
        return ''
    out = []
    for k in sorted(k for k in md if isinstance(k, str) and _PROGRESS_KEY.match(k)):
        v = md[k]
        if isinstance(v, str):
            out.append(_text(v, 120))
        elif k == 'progress' and isinstance(v, dict):
            stage, pct = _text(v.get('stage'), 60), _text(v.get('percent'), 8)
            if stage and isinstance(md.get(f'{stage}_progress'), str):
                continue
            if stage or pct:
                out.append(' '.join(x for x in (stage, f'{pct}%' if pct else '') if x))
        if len(out) >= 4:
            break
    return '; '.join(out)


class IncusTasksMixin:

    # -- the operations PegaProx starts ---------------------------------------------------

    def _track_op(self, resp, action, ref, node, user=None, ip=None, extra=None):
        """Keep the operation `resp` (the 202 of a call about the guest `ref`) as a task
        and follow it to its end. Returns its id, None when Incus answered at once.
        extra: what a done-hook of the action needs and the operation does not say (the new
        name of a rename), handed to it as task['_extra']."""
        op = resp.metadata if isinstance(resp.metadata, dict) else {}
        upid = resp.operation if resp.kind == 'async' else None
        if not valid_operation_id(upid):
            self.invalidate('instances')
            return None
        return self._keep_new(upid, op, action, ref['itype'], node, user, ip, extra, ref=dict(ref),
                              project=ref['project'], name=ref['name'], vmid=ref['vmid'])

    def _track_new_op(self, resp, action, project, name, itype, node, user=None, ip=None, extra=None):
        """The same for an operation that makes what has no vmid yet: a create or a clone
        (itype the Incus type of the new instance), or an image pull (itype None, name the
        alias). The vmid is looked up once it succeeded, by the uuid the new instance has,
        and handed out on the active only (incus_get_vmid(create=ha.is_active())): until
        then the task has none. MK Dec 2026 - phase 2. Returns the operation id, None when
        Incus answered at once."""
        op = resp.metadata if isinstance(resp.metadata, dict) else {}
        upid = resp.operation if resp.kind == 'async' else None
        if not valid_operation_id(upid):
            self.invalidate('instances', 'images')
            return None
        return self._keep_new(upid, op, action, itype, node, user, ip, extra, ref=None, project=project,
                              name=name, vmid=None, new={'project': project, 'name': name, 'itype': itype})

    def _keep_new(self, upid, op, action, itype, node, user, ip, extra, *, ref, project, name, vmid, new=None):
        started = _epoch(op.get('created_at')) or self._wall()
        ent = {'upid': upid, 'node': node, 'type': pve_type(action, itype), 'status': 'running',
               'exitstatus': None, 'error': None, 'starttime': int(started), 'endtime': None,
               'user': self.cert_name or 'incus', 'pegaprox_user': user or None,
               'id': str(vmid) if vmid is not None else '', 'vmid': vmid, 'project': project, 'name': name,
               'description': _text(op.get('description'), 120), 'may_cancel': op.get('may_cancel') is True,
               'progress': progress_of(op.get('metadata')), 'source': 'pegaprox',
               '_action': action, '_ref': ref, '_new': new, '_extra': extra, '_ip': ip, '_followed': False,
               '_done_at': None, '_token': _requesting_token() if new is not None else None}
        with self._task_lock:
            self._ops[upid] = ent
            self._keep_ops()
        self._spawn_follower(upid)
        return upid

    def on_op_done(self, action, fn):
        """Have fn(task, op) called when an operation of ours of `action` ended, before the
        guest is read anew (_guest_landed): task is the row with its private keys (status
        'OK' or 'failed', _ref the guest, _new and _extra), op the last operation object of
        Incus or None when it was not seen to end. A hook decides by task['status'] what to
        do; it may set task['_ref'] to the guest as it is now (the new name of a rename) or
        to None when there is none to read (deleted). It runs in the follower or the refresh
        step: what it raises is logged and holds up nothing. One hook once per action."""
        if not callable(fn):
            raise TypeError('on_op_done needs a callable')
        with self._task_lock:
            hooks = self.__dict__.setdefault('_op_done_hooks', {})
            have = hooks.setdefault(_STEMS.get(action, action), [])
            if fn not in have:
                if len(have) >= HOOKS_MAX:
                    raise ValueError(f'More than {HOOKS_MAX} hooks for {action}')
                have.append(fn)

    def _hooks_for(self, action):
        with self._task_lock:
            return list((self.__dict__.get('_op_done_hooks') or {}).get(_STEMS.get(action, action)) or ())

    def read_guests_before_ok(self, action):
        """Have the guest list read again before an operation of `action` that ended OK says
        so in its task.

        MK Dec 2026 - Incus moves a root disk to another pool as a copy under a name of its
        own (move-of-<n>) and renames it back as the operation ends. A pass inside that
        window maps the vmid to the copy's name, and whoever acted on the guest as soon as
        the task said OK got a 404 until the next pass (lab, about half a second)."""
        with self._task_lock:
            self.__dict__.setdefault('_reread_actions', set()).add(_STEMS.get(action, action))

    def _rereads(self, action):
        with self._task_lock:
            return _STEMS.get(action, action) in (self.__dict__.get('_reread_actions') or ())

    def _reread_guests(self, in_pass):
        """The guest list, read now: in the refresh pass, which holds its lock, directly;
        elsewhere as a refresh of that one step (it waits for a pass under way). One that
        fails is read again shortly (_reread_soon)."""
        ok = False
        try:
            if in_pass:
                client = self._client
                if client is not None:
                    self._refresh_instances(client)
                    ok = True
            else:
                ok = bool(self.refresh_now('instances'))
        except Exception as e:
            self.logger.debug(f'The guests were not read again before the task said OK: {scrub(e)[:200]}')
        if not ok:
            self._reread_soon()

    def _reread_soon(self):
        """The guest list read again after each of REREAD_RETRIES until one read works, in a
        thread of its own, one per manager at a time. MK Dec 2026 - the task says OK all the
        same (it may not stay running through an outage of Incus), and until a pass read the
        list the vmid could still name the copy of a disk move (incus_guests._fetch_guest
        answers 409 for it meanwhile)."""
        from pegaprox.utils.concurrent import clock_now
        with self._task_lock:
            if self.__dict__.get('_rereading'):
                return
            self.__dict__['_rereading'] = True

        def run():
            try:
                for pause in REREAD_RETRIES:
                    clock_now()
                    if self.stop_event.wait(pause):
                        return
                    try:
                        if self.refresh_now('instances'):
                            return
                    except Exception as e:
                        self.logger.debug(f'The guests were not read again: {scrub(e)[:200]}')
                self.logger.info('The guest list was not read again after a task ended: the next pass reads it')
            finally:
                with self._task_lock:
                    self.__dict__['_rereading'] = False
        try:
            threading.Thread(target=run, daemon=True, name='incus-reread').start()
        except Exception as e:
            self.logger.warning(f'The guest list is left to the next pass: no thread ({type(e).__name__})')
            with self._task_lock:
                self.__dict__['_rereading'] = False

    def _keep_ops(self):
        """Under _task_lock: a finished operation goes DONE_KEPT_S after it ended (by our
        clock, not by the one of Incus), the oldest finished ones first once more than
        TASKS_KEPT are kept."""
        cut = self._wall() - DONE_KEPT_S
        for upid in [u for u, e in self._ops.items() if e['_done_at'] is not None and e['_done_at'] < cut]:
            del self._ops[upid]
        if len(self._ops) <= TASKS_KEPT:
            return
        done = [u for u, e in self._ops.items() if e['status'] != 'running']
        for upid in done[:len(self._ops) - TASKS_KEPT]:
            del self._ops[upid]
        while len(self._ops) > TASKS_KEPT:
            del self._ops[next(iter(self._ops))]

    def _spawn_follower(self, upid):
        with self._task_lock:
            ent = self._ops.get(upid)
            if ent is None or self._followers >= FOLLOWERS_MAX:
                return False
            self._followers += 1
            ent['_followed'] = True
        try:
            threading.Thread(target=self._follow_op, args=(upid,), daemon=True,
                             name=f'incus-op-{upid[:8]}').start()
        except Exception as e:
            self.logger.warning(f'Operation {upid} is left to the refresh: no thread ({type(e).__name__})')
            self._follower_gone(upid)
            return False
        return True

    def _follower_gone(self, upid):
        with self._task_lock:
            self._followers = max(0, self._followers - 1)
            ent = self._ops.get(upid)
            if ent is not None:
                ent['_followed'] = False

    def _follow_op(self, upid):
        """Wait for one of our operations to end, FOLLOW_ROUND seconds a round. A wait that
        keeps failing leaves it to the refresh step."""
        try:
            end, misses = time.monotonic() + FOLLOW_MAX_S, 0
            while not self.stop_event.is_set() and time.monotonic() < end:
                client = self._client
                if client is None:
                    self.stop_event.wait(5)
                    continue
                try:
                    op = client.wait(upid, timeout=FOLLOW_ROUND, check=False)
                except IncusError as e:
                    if e.code == 'INCUS_OP_TIMEOUT':
                        continue
                    if e.status == 404:
                        self._op_vanished(upid)
                        return
                    misses += 1
                    if misses >= FOLLOW_MISSES:
                        return
                    self.stop_event.wait(min(30, 2 ** misses))
                    continue
                self._op_ended(upid, op)
                return
        except Exception as e:
            self.logger.warning(f'Following operation {upid} broke off: {scrub(f"{type(e).__name__}: {e}")[:200]}')
        finally:
            self._follower_gone(upid)

    def _op_ended(self, upid, op, patch=True):
        """One of our operations ended as `op` (the operation object of Incus) says."""
        code = _int(op.get('status_code')) if isinstance(op, dict) else 0
        if code < 200:
            return
        with self._task_lock:
            ent = self._ops.get(upid)
            new = ent.get('_new') if ent is not None and ent['status'] == 'running' else None
        if code == 200 and new and new.get('itype'):
            # the vmid before the task says it ended: who follows the task reads it there
            self._new_landed(upid, new)
        if code == 200 and ent is not None and self._rereads(ent.get('_action')):
            # patch is False only in the refresh step, inside the pass
            self._reread_guests(in_pass=not patch)
        with self._task_lock:
            ent = self._ops.get(upid)
            if ent is None or ent['status'] != 'running':
                return
            ent['_done_at'] = self._wall()
            # MK Dec 2026 - when we saw it end: Incus 7.0.2 leaves updated_at at the start of
            # an operation whose metadata never changed (a snapshot, a restart)
            ent['endtime'] = int(ent['_done_at'])
            ent['progress'] = progress_of(op.get('metadata')) or ent['progress']
            if code == 200:
                ent['status'] = ent['exitstatus'] = 'OK'
            else:
                err = _text(scrub(op.get('err')), TEXT_MAX) or ('Cancelled' if code == 401 else 'Failed')
                ent['status'], ent['exitstatus'], ent['error'] = 'failed', err, err
            ended = dict(ent)
        self._after_op(ended, cancelled=code == 401, patch=patch, op=op)

    def _op_vanished(self, upid):
        """Incus no longer knows one of our operations and nobody saw it end (a member or
        incusd restarted meanwhile)."""
        why = 'Incus no longer lists this operation, its outcome was not seen'
        with self._task_lock:
            ent = self._ops.get(upid)
            if ent is None or ent['status'] != 'running':
                return
            ent.update(status='failed', exitstatus=why, error=why, endtime=int(self._wall()), _done_at=self._wall())
            ended = dict(ent)
        self.logger.warning(f"Operation {upid} ({ended['description'] or ended['type']}) is gone from Incus")
        self._after_op(ended, cancelled=False, patch=True, audit=False)

    def _abandon_ops(self):
        """The manager stops (a pause, a re-configure, a delete): nobody follows our open
        operations any more, and their outcome is not seen."""
        why = 'PegaProx stopped following this operation, its outcome was not seen'
        now = self._wall()
        with self._task_lock:
            for ent in self._ops.values():
                if ent['status'] == 'running':
                    ent.update(status='failed', exitstatus=why, error=why, endtime=int(now), _done_at=now)

    def _after_op(self, ent, cancelled, patch, audit=True, op=None):
        """An operation of ours ended: a new guest gets its vmid, the done-hooks of the
        action run, the guest is read anew for the lists, and one that failed goes to the
        audit log for whoever asked for it."""
        self.invalidate('instances')
        new = ent.get('_new')
        if new is not None:
            self.invalidate('images')
        for fn in self._hooks_for(ent.get('_action')):
            try:
                fn(ent, op)
            except Exception as e:
                self.logger.error(f"A done-hook of {ent.get('_action')} failed after {ent['upid']}: "
                                  f"{scrub(f'{type(e).__name__}: {e}')[:300]}")
        ref = ent.get('_ref')
        if patch and ref and new is None:
            try:
                self._guest_landed(ref, ent['upid'], ent.get('pegaprox_user'))
            except Exception as e:
                self.logger.debug(f'Guest {ref.get("vmid")} not read after {ent["upid"]}: {scrub(e)[:200]}')
        if ent['status'] == 'OK':
            return
        action = ent.get('_action') or ''
        self.logger.warning(f"{action or ent['type']} of {ent.get('project')}/{ent.get('name')} "
                            f"(operation {ent['upid']}) {'was cancelled' if cancelled else 'failed'}: {ent['error']}")
        if not audit or cancelled or not (ref or new):
            return
        try:
            from pegaprox.utils.audit import log_audit
            if ref:
                vm_type = 'qemu' if ref.get('itype') == 'virtual-machine' else 'lxc'
                what = f"{vm_type.upper()} {ref.get('vmid')} on {ent['node']}"
            else:
                vm_type = {'virtual-machine': 'qemu', 'container': 'lxc'}.get(new.get('itype'), 'image')
                what = f"{vm_type.upper()} {new.get('project')}/{new.get('name')} on {ent['node']}"
            user = ent.get('pegaprox_user') or 'system'
            name = getattr(self.config, 'name', None) or self.id
            if action == 'start' and ref:
                # what start_tasks writes for a start of Proxmox VE that failed in its task
                log_audit(user, 'vm.start_failed', f"{what} - start failed: {ent['error']}", ip_address=ent.get('_ip'),
                          cluster=name, cluster_id=self.id)
                from pegaprox.utils.realtime import broadcast_action
                broadcast_action('start_failed', vm_type, str(ref.get('vmid')),
                                 {'node': ent['node'], 'upid': ent['upid'], 'error': ent['error']}, self.id, user)
            else:
                log_audit(user, f'vm.{action or "action"}_failed', f"{what} - {action} failed: {ent['error']}",
                          ip_address=ent.get('_ip'), cluster=name, cluster_id=self.id, severity='warning')
        except Exception as e:
            self.logger.warning(f"The failure of operation {ent['upid']} was not audited: {type(e).__name__}")

    def _new_landed(self, upid, new):
        """A create or clone of ours succeeded: the vmid of the new instance, by its uuid,
        into its task (incus_get_vmid, handed out on the active only)."""
        client = self._client
        if client is None:
            return
        try:
            inst = client.get(instance_path(new['name']), project=new['project'])
        except IncusError as e:
            self.logger.warning(f"The new instance {new['project']}/{new['name']} was not read after "
                                f"{upid}: {e.message}")
            return
        cfg = inst.get('config') if isinstance(inst, dict) and isinstance(inst.get('config'), dict) else {}
        uid = cfg.get('volatile.uuid')
        if not isinstance(uid, str) or inst.get('type') != new['itype']:
            return
        from pegaprox.core import ha
        from pegaprox.core.db import get_db
        try:
            vmid = get_db().incus_get_vmid(self.id, uid.lower(), new['project'], new['name'], new['itype'],
                                           create=ha.is_active())
        except Exception as e:
            self.logger.error(f"No vmid for {new['project']}/{new['name']}: {scrub(f'{type(e).__name__}: {e}')[:200]}")
            return
        if vmid is None:
            return
        ref = {'vmid': vmid, 'uuid': uid.lower(), 'project': new['project'], 'name': new['name'],
               'itype': new['itype']}
        with self._task_lock:
            kept = self._ops.get(upid)
            if kept is not None:
                kept.update(vmid=vmid, id=str(vmid), _ref=ref)

    # -- the operations of the cluster (refresh step) -------------------------------------

    def _refresh_operations(self, client):
        groups, errors = [], []
        if self.restricted:
            # a restricted certificate lists its own projects one by one, like the instances
            for p in self._cache.get('projects') or self._list_projects(client):
                try:
                    groups.append((p, client.get(api_path('operations'), project=p, recursion=1)))
                except IncusNameError:
                    continue
                except IncusError as e:
                    if isinstance(e, IncusCertChanged):
                        raise
                    if e.status != 403:
                        errors.append(e)
            if errors and not groups:
                raise errors[0]
        else:
            groups.append((None, client.get(api_path('operations'), all_projects=True, recursion=1)))
        rows, raw, names = {}, {}, {}
        for project, got in groups:
            if not isinstance(got, dict):
                raise IncusError('Incus answered the operation list with something else', code='INCUS_BAD_RESPONSE')
            for ops in got.values():
                for op in ops if isinstance(ops, list) else ():
                    row = self._op_row(op, project, names)
                    if row is not None and len(rows) < LISTED_MAX:
                        rows[row['upid']] = row
                        raw[row['upid']] = op
        with self._task_lock:
            for upid, row in rows.items():
                seen = self._listed_ops.get(upid)
                if row['endtime'] and seen and seen.get('endtime'):
                    row['endtime'] = seen['endtime']
            self._listed_ops = rows
            # MK Dec 2026 - a heal lives while it runs plus 5 s: seen once is kept for the
            # healing status, the stream may be off (incus_ha)
            if any(r.get('description') == HEAL_OP for r in rows.values()):
                self._ha_heal_seen = self._mono()
            # ours that nobody follows (more than FOLLOWERS_MAX at once, or a wait that kept
            # failing), CHECKS_PER_PASS of them a pass: the ones asked about longest ago first,
            # or the first ones in the map would be the only ones ever asked about
            open_ = sorted(((e.get('_checked', 0), u) for u, e in self._ops.items()
                            if e['status'] == 'running' and not e['_followed']))[:CHECKS_PER_PASS]
            self._op_checks += 1
            for _at, u in open_:
                self._ops[u]['_checked'] = self._op_checks
            open_ = [u for _at, u in open_]
        for upid in open_:
            op = raw.get(upid)
            if op is None:
                try:
                    op = client.operation(upid)
                except IncusError as e:
                    if e.status == 404:
                        self._op_vanished(upid)
                    continue
            self._op_ended(upid, op, patch=False)
        # MK Dec 2026 - a create or clone of ours that succeeded while its guest or the map
        # could not be read has no vmid yet: looked up again, the operation is not sent again
        with self._task_lock:
            landing = [(u, e['_new']) for u, e in self._ops.items()
                       if e['status'] == 'OK' and e['vmid'] is None and (e.get('_new') or {}).get('itype')
                       and e.get('_landing', 0) < LANDING_TRIES][:CHECKS_PER_PASS]
            for u, _new in landing:
                self._ops[u]['_landing'] = self._ops[u].get('_landing', 0) + 1
        for upid, new in landing:
            self._new_landed(upid, new)

    def _op_row(self, op, project=None, names=None):
        """The task row of an operation object of Incus, None for one that is no task: a
        token (of a trust or a join, it holds a secret) or one without a valid id."""
        if not isinstance(op, dict) or op.get('class') == 'token' or not valid_operation_id(op.get('id')):
            return None
        code = _int(op.get('status_code'))
        desc = _text(scrub(op.get('description')), 120)
        guest = None
        res = op.get('resources') if isinstance(op.get('resources'), dict) else {}
        for key in ('instances', 'containers', 'virtual-machines'):
            urls = res.get(key)
            if isinstance(urls, list) and urls:
                guest = instance_of(urls[0])
                break
        vmid, itype, name, proj = None, None, '', project or ''
        if guest is not None:
            name, proj = guest[0], guest[1] or project or ''
            vmid = self._vmid_named(name, proj or None, names)
            g = (self._cache.get('guests') or {}).get(vmid) if vmid is not None else None
            itype = g.itype if g is not None else None
            if g is not None and not proj:
                proj = g.project
        location = op.get('location')
        kind = _KINDS.get(op.get('description'))
        row = {'upid': op['id'], 'node': self.node_of(location if valid_member(location) else None),
               'type': pve_type(kind, itype) if kind and (itype or kind in _GUESTLESS) else (desc or 'incus'),
               'status': 'running', 'exitstatus': None, 'error': None,
               'starttime': _int(_epoch(op.get('created_at'))) or None, 'endtime': None, 'user': 'incus',
               'pegaprox_user': None, 'id': str(vmid) if vmid is not None else '', 'vmid': vmid,
               'project': proj, 'name': name, 'description': desc, 'may_cancel': op.get('may_cancel') is True,
               'progress': progress_of(op.get('metadata')), 'source': 'incus'}
        if code >= 200:
            # when we saw it ended (see _op_ended), the listing keeps the first one
            row['endtime'] = int(self._wall())
            if code == 200:
                row['status'] = row['exitstatus'] = 'OK'
            else:
                err = _text(scrub(op.get('err')), TEXT_MAX) or ('Cancelled' if code == 401 else 'Failed')
                row['status'], row['exitstatus'], row['error'] = 'failed', err, err
        return row

    def _vmid_named(self, name, project, names):
        """The vmid of an instance named in an operation. Without its project (a state
        change names none in an all-projects list) only a name no other project has."""
        keys = self._cache.get('guest_keys') or {}
        if project:
            return keys.get((project, name))
        if names is not None and not names:
            for (p, n), v in keys.items():
                names.setdefault(n, []).append(v)
            names.setdefault('', [])
        hits = (names or {}).get(name) or []
        return hits[0] if len(hits) == 1 else None

    # -- reads ----------------------------------------------------------------------------

    def get_tasks(self, limit=50, force=False) -> list:
        """The task rows (module text), newest first: ours and what the last listing of
        the cluster had. From memory only, the live view asks every second; force is
        taken for the callers of PegaProxManager and changes nothing."""
        try:
            limit = max(1, min(int(limit), TASKS_KEPT + LISTED_MAX))
        except (TypeError, ValueError):
            limit = 50
        with self._task_lock:
            own = [_public(e) for e in self._ops.values()]
            # MK Dec 2026 - and one whose guests are read again before it says OK (read_guests_before_ok):
            # the listing of Incus says it ended before that read
            again = self.__dict__.get('_reread_actions') or ()
            held = {e['upid'] for e in self._ops.values() if _unsettled(e) or e['status'] == 'running'
                    and _STEMS.get(e.get('_action'), e.get('_action')) in again}
            listed = dict(self._listed_ops) if self.is_connected else {}
        rows = dict(listed)
        for row in own:
            seen = rows.get(row['upid'])
            if seen is not None:
                # an import is running until PegaProx checked what it made, whatever Incus lists
                if row['status'] == 'running' and seen['status'] != 'running' and row['upid'] not in held:
                    for k in ('status', 'exitstatus', 'error', 'endtime'):
                        row[k] = seen[k]
                row['progress'] = seen['progress'] or row['progress']
            rows[row['upid']] = row
        out = sorted(rows.values(), key=_newest_first)[:limit]
        return [dict(r) for r in out]

    def get_node_tasks(self, node, start=0, limit=50, errors=False) -> list:
        """The task rows of one member (the one an operation runs on), the failed ones
        only with errors."""
        start = max(0, _int(start))
        limit = max(1, min(_int(limit) or 50, TASKS_KEPT + LISTED_MAX))
        rows = [r for r in self.get_tasks(limit=TASKS_KEPT + LISTED_MAX)
                if r['node'] == node and (not errors or r['status'] == 'failed')]
        return rows[start:start + limit]

    def task_running(self, upid):
        """True while an operation of ours runs, from memory only (the quota hold of a new
        guest lasts that long)."""
        with self._task_lock:
            ent = self._ops.get(upid) if isinstance(upid, str) else None
            return ent is not None and ent['status'] == 'running'

    def new_task_outcome(self, upid):
        """(status, vmid) of an operation of ours that makes a new guest: running, OK or
        failed, and its vmid once it is known; (None, None) for one not kept (any more). The
        quota hold of a create or a clone lasts by it until the guest is counted."""
        with self._task_lock:
            ent = self._ops.get(upid) if isinstance(upid, str) else None
            if ent is None:
                return None, None
            return ent['status'], ent.get('vmid')

    def new_task_owner(self, upid):
        """(True, user) for an operation of ours that makes what has no vmid yet (a create, a
        clone, an image pull, an ISO import; _track_new_op) while it has none: user is the
        PegaProx account that started it, None for one started outside a request. (False,
        None) for any other. What the cancel route gates such a task by, as it has no guest.
        MK Dec 2026"""
        if not valid_operation_id(upid):
            return False, None
        with self._task_lock:
            ent = self._ops.get(upid)
            if ent is None or ent.get('_new') is None or ent.get('vmid') is not None:
                return False, None
            return True, ent.get('pegaprox_user') or None

    def new_task_starter(self, upid):
        """The PegaProx account that started an operation of ours that makes a new guest
        (_track_new_op), also once it has its vmid, for as long as it is kept; None for any
        other. MK Dec 2026 - phase 3b: the receipt of a create, which its starter reads to its
        end while the guest is not in its pool yet (api/nodes.py, the task status)."""
        if not valid_operation_id(upid):
            return None
        with self._task_lock:
            ent = self._ops.get(upid)
            if ent is None or ent.get('_new') is None:
                return None
            return ent.get('pegaprox_user') or None

    def new_task_token(self, upid):
        """The id of the API token whose request started an operation of ours that makes a
        new guest, None for one a signed-in session or no request started, and for any other.
        MK Jan 2027 - with new_task_starter it tells a token of the starter's own name that
        started it from one that did not (api/helpers.started_incus_task)."""
        if not valid_operation_id(upid):
            return None
        with self._task_lock:
            ent = self._ops.get(upid)
            if ent is None or ent.get('_new') is None:
                return None
            return ent.get('_token')

    def task_vmid(self, upid):
        """The vmid of the guest an operation acts on, None when it names none (or none
        PegaProx knows): what the task routes gate a confined caller by."""
        if not valid_operation_id(upid):
            return None
        with self._task_lock:
            row = self._ops.get(upid) or self._listed_ops.get(upid)
            return row.get('vmid') if row else None

    def _task_row(self, node, upid, live=True):
        """The row of one operation: ours, or asked of Incus (live), or the last listing's."""
        if not (valid_member(node) and valid_operation_id(upid)):
            return None
        with self._task_lock:
            ent = self._ops.get(upid)
            ent = dict(ent) if ent is not None else None
            listed = self._listed_ops.get(upid)
        if ent is not None and ent['status'] != 'running':
            return _public(ent)
        client = self._client
        if live and client is not None and self.is_connected:
            try:
                op = client.operation(upid)
            except IncusError as e:
                if e.status == 404 and ent is not None:
                    self._op_vanished(upid)
                    with self._task_lock:
                        got = self._ops.get(upid)
                        return _public(got) if got else None
            else:
                if ent is not None:
                    if _int(op.get('status_code')) >= 200:
                        self._op_ended(upid, op)
                        with self._task_lock:
                            got = self._ops.get(upid)
                            return _public(got) if got else None
                    row = _public(ent)
                    row['progress'] = progress_of(op.get('metadata')) or row['progress']
                    return row
                row = self._op_row(op, None, {})
                # MK Dec 2026 - one of the CLI that ended keeps the end first seen, as the listing
                # does: a row made per read said the time of each read, and two reads told two ends
                if row is not None and row.get('endtime'):
                    with self._task_lock:
                        seen = self._listed_ops.get(upid)
                        if seen and seen.get('endtime'):
                            row['endtime'] = seen['endtime']
                        else:
                            self._listed_ops[upid] = dict(row)
                return row
        if ent is not None:
            return _public(ent)
        return dict(listed) if listed else None

    def get_task_status(self, node, upid):
        """{status: running or stopped, exitstatus (OK or the error, once stopped), type,
        id, node, starttime, endtime, upid}: what Proxmox VE answers for a task, so the
        callers that follow a task by it need no case of their own. None when the
        operation is not known."""
        row = self._task_row(node, upid)
        if row is None:
            return None
        out = {k: row.get(k) for k in ('upid', 'type', 'id', 'node', 'starttime', 'endtime')}
        if row['status'] == 'running':
            out['status'] = 'running'
        else:
            out['status'], out['exitstatus'] = 'stopped', row['exitstatus']
        return out

    def get_task_log(self, node, upid, limit=1000) -> str:
        """A log made of what Incus says of the operation (it keeps none): what, where,
        which guest, when, its progress and how it ended, the last line as in Proxmox VE."""
        row = self._task_row(node, upid)
        if row is None:
            return f'Task {upid} not found'
        lines = [row['description'] or row['type'], f"Incus operation {row['upid']} on {row['node']}"]
        if row['name']:
            lines.append(f"Instance {row['project'] or '?'}/{row['name']}"
                         + (f" (vmid {row['vmid']})" if row['vmid'] is not None else ''))
        if row['starttime']:
            lines.append(f"Started {_stamp(row['starttime'])}"
                         + (f" by {row['pegaprox_user']}" if row['pegaprox_user'] else ''))
        if row['progress']:
            lines.append(f"Progress: {row['progress']}")
        if row['status'] == 'running':
            lines.append('Running' + (', may be cancelled' if row['may_cancel'] else ''))
        else:
            if row['endtime']:
                lines.append(f"Ended {_stamp(row['endtime'])}")
            lines.append('TASK OK' if row['status'] == 'OK' else f"TASK ERROR: {row['error']}")
        try:
            limit = max(1, int(limit))
        except (TypeError, ValueError):
            limit = LOG_LINES_MAX
        return '\n'.join(lines[:min(limit, LOG_LINES_MAX)])

    def get_node_task_log(self, node, upid, start=0, limit=500) -> list:
        """The log of get_task_log as lines, from `start` on, as PegaProxManager has it."""
        if not (valid_member(node) and valid_operation_id(upid)):
            return []
        lines = self.get_task_log(node, upid).split('\n')
        start = max(0, _int(start))
        return lines[start:start + max(1, _int(limit) or 500)]

    def stop_task(self, node, upid) -> bool:
        """Cancel an operation: DELETE /1.0/operations/<id>, sent only when Incus says it
        is running, may be cancelled and acts on a guest PegaProx maps, or is one of ours
        that makes what has no vmid yet (new_task_owner: the route lets its starter or an
        admin through; an image download Incus may cancel while it reads). Not a token, nor a
        websocket one: those are the console and exec sessions of whoever opened them, and
        vm.stop on a guest is no right to end someone's shell. True when Incus took it."""
        if not (valid_member(node) and valid_operation_id(upid)):
            return False
        client = self._client
        if client is None or not self.is_connected:
            return False
        try:
            op = client.operation(upid)
            if not isinstance(op, dict) or op.get('class') in ('token', 'websocket') \
                    or _int(op.get('status_code')) >= 200:
                self.logger.info(f'Operation {upid} is no task to cancel')
                return False
            with self._task_lock:
                mine = self._ops.get(upid)
                vmid = mine['vmid'] if mine else None
                new = mine is not None and mine.get('_new') is not None
            if vmid is None and not new:
                row = self._op_row(op, None, {})
                vmid = row['vmid'] if row else None
            if vmid is None and not new:
                self.logger.info(f'Operation {upid} names no guest PegaProx knows, it is not cancelled from here')
                return False
            if op.get('may_cancel') is not True:
                self.logger.info(f'Operation {upid} may not be cancelled')
                return False
            client.cancel(upid)
        except IncusError as e:
            self.logger.warning(f'Cancelling operation {upid} failed: {e.message}')
            return False
        self.logger.info(f'Operation {upid} cancelled')
        return True


def _unsettled(ent):
    # MK Dec 2026 - an import is done once PegaProx checked what it made, not when Incus unpacked it
    extra = ent.get('_extra')
    return ent.get('status') == 'OK' and isinstance(extra, dict) and extra.get('settled') is False


def _public(ent):
    row = {k: ent.get(k) for k in _PUBLIC}
    if _unsettled(ent):
        row.update(status='running', exitstatus=None, endtime=None)
    return row


def _newest_first(row):
    return -(row.get('starttime') or 0)


def _stamp(t):
    return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t))


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0
