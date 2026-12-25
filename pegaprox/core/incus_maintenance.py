# -*- coding: utf-8 -*-
"""
Incus maintenance - Layer 5
Taking a member of an Incus cluster out for maintenance and bringing it back.

MK Dec 2026 - Incus support, phase 3a (#542). Mixed into IncusManager. Read in lxc/incus
v7.0.2 (cmd/incusd/api_cluster.go clusterNodeStatePost, api_cluster_evacuation.go):

  enter_maintenance_mode      POST /1.0/cluster/members/<name>/state {action: evacuate,
                              mode}, an operation without project on that member. The mode is
                              one of EVACUATION_MODES (refresh-migrate is not offered), none
                              leaves it to each guest's cluster.evacuate. Refused before
                              anything goes out (a failed task, not registered): the last
                              online member, a member Incus evacuates or restores right now,
                              and a guest Incus would move that has backups (D5: the restore
                              would not bring it back). The task's counters are read from the
                              guests after the operation, never taken from its success: Incus
                              stops a guest in place that it cannot move (a device bound to
                              the member, no member to go to) and still succeeds, and such a
                              guest is a failed one here (completed_with_errors). A failed
                              evacuation puts the member back Online, what moved stays moved
  exit_maintenance_mode       the restore (action restore): the guests that left come back
                              and the ones it stopped start again; restore_mode skip leaves
                              them where they are (D3). wait=True (the rolling update) waits
                              for the operation and says whether it went through
  get_maintenance_status, refresh_maintenance_status
                              the state of each member as Incus has it: a member someone
                              evacuated with the CLI shows as in maintenance, also after a
                              restart of PegaProx, and one restored outside of it no more.
                              _refresh_maintenance is the same as a refresh step

skip_evacuation is a maintenance of PegaProx alone: Incus is not asked, the member stays
Online there and its guests stay. A lost answer of the evacuate or the restore is resolved
by reading the member and the operation list back, never by sending again.

As on Proxmox VE these take no caller: the routes check node.maintenance and
require_unconfined before they call (tests/test_incus_maintenance_takes_no_caller.py).
A registered task names no guest outside failed_vms, pending_vms and current_vm, which a
confined caller does not get (api/helpers.MAINTENANCE_GUEST_FIELDS).
"""

import re
import threading
import time

from pegaprox.core.incus_client import (
    IncusError, IncusNameError, api_path, instance_path, member_path, scrub, valid_member, valid_operation_id,
)
from pegaprox.core.incus_guests import _text
from pegaprox.core.incus_migrate import MAINTENANCE_STATES, _in_request, device_kind, is_on, named, op_code, op_ids
from pegaprox.models.tasks import MaintenanceTask

EVACUATION_MODES = ('auto', 'migrate', 'live-migrate', 'stop', 'stateful-stop', 'force-stop')
STOP_MODES = ('stop', 'stateful-stop', 'force-stop')
RESTORE_MODES = ('skip',)
OP_MAX_S = 6 * 3600             # an evacuation or restore followed this long at most
UPDATE_END_WAIT = 3600 + 600    # what an exit waits for an update of the member: the upgrade's deadline and a reboot
PROGRESS_EVERY = 5.0
FOLLOW_MISSES = 5
LOST_CODES = ('INCUS_TIMEOUT', 'INCUS_UNREACHABLE')
EVACUATE_OP, RESTORE_OP = 'Evacuating cluster member', 'Restoring cluster member'
_GUEST_LINE = re.compile(r'^\s*-\s*([^/\s]+)/([^:\s]+):\s*(.*)$')
_PROGRESS_GUEST = re.compile(r'"([^"]+)" in project "([^"]+)"')


class IncusMaintenanceTask(MaintenanceTask):
    """A MaintenanceTask of an Incus member: what the routes and the rolling update read of
    any maintenance, and what the member state API adds."""

    def __init__(self, node, mode=None, who='system'):
        super().__init__(node)
        self.mode = mode
        self.who = who or 'system'
        self.code = None                # why it was refused or failed
        self.skip_evacuation = False
        self.restore_mode = None
        self.incus_status = None        # the member status as last read
        self.operation = None           # the operation of the evacuation, then of the restore
        self.discovered = False         # evacuated outside PegaProx
        self._sent = False              # Incus was asked to evacuate
        self._guests = {}               # (project, name) -> what the member held before
        self._moved = []                # (project, name) the evacuation took away
        self._done_at = None            # monotonic, when PegaProx saw it end
        self._restore_done = None
        self._restore_ok = None
        self._restore_try = None        # {'done': Event, 'ok'} of the restore that went out last

    def refused(self, error, code):
        self.status, self.error, self.code = 'failed', error, code
        return self

    def to_dict(self):
        out = super().to_dict()
        out.update(mode=self.mode, code=self.code, skip_evacuation=self.skip_evacuation,
                   restore_mode=self.restore_mode, incus_status=self.incus_status, operation=self.operation,
                   discovered=self.discovered)
        return out


def _guest_errors(err):
    """{(project, name): text} of the guests an operation error names ("Failed to evacuate
    instances:\\n - default/web1: ...")."""
    out = {}
    for line in str(err or '').splitlines():
        m = _GUEST_LINE.match(line)
        if m:
            out[(m.group(1), m.group(2))] = _text(scrub(m.group(3)), 300)
    return out


class IncusMaintenanceMixin:
    """Evacuation and restore of a member (see the module docstring)."""

    def _mnt_left(self):
        return self.__dict__.setdefault('_mnt_left_at', {})

    def _mnt_member(self, client, name):
        """(member status, None) as Incus has it now, (None, None) for no member, (None, why)."""
        try:
            got = client.get(member_path(name))
        except IncusNameError:
            return None, None
        except IncusError as e:
            return (None, None) if e.status == 404 else (None, e.message)
        return _text((got or {}).get('status') if isinstance(got, dict) else '', 32) or 'Unknown', None

    def _mnt_find_op(self, client, node, description, before):
        """The id of the operation `description` on the member `node` Incus lists (a running
        one first), None. A member state operation has no project: every list has it. MK Dec
        2026 - only one that was not listed right before the write went out (`before`, the ids
        then, incus_migrate.op_ids): the restore or evacuation before, however recent, is not
        this one. None when that list was not read: then the member state alone tells."""
        if before is None:
            return None
        try:
            groups = client.get(api_path('operations'), recursion=1)
        except IncusError:
            return None
        found, running = None, False
        for ops in (groups.values() if isinstance(groups, dict) else ()):
            for op in ops if isinstance(ops, list) else ():
                if not isinstance(op, dict) or op.get('description') != description \
                        or op.get('location') != node or not valid_operation_id(op.get('id')) \
                        or op['id'] in before or op_code(op) is None:
                    continue
                now_running = op_code(op) < 200
                if found is None or (now_running and not running):
                    found, running = op['id'], now_running
        return found

    # -- the guests of a member ------------------------------------------------------------

    def _mnt_read_guest(self, client, row):
        """The instance of a guest row as Incus has it now; raises IncusError, a 404 also for
        a name that holds another instance (its uuid)."""
        inst = client.get(instance_path(row['name']), project=row['project'])
        if not isinstance(inst, dict):
            raise IncusError('Incus answered an instance with something else', code='INCUS_BAD_RESPONSE')
        cfg = inst.get('config') if isinstance(inst.get('config'), dict) else {}
        if row.get('uuid') and str(cfg.get('volatile.uuid') or '').lower() != row['uuid']:
            raise IncusError(f"{row['name']} is another instance now", status=404)
        return inst

    def _mnt_guests(self, client, node):
        """({(project, name): guest}, None) of the guests on the member now, or (None, why).
        Which guests are there comes from the list read now (a guest made or moved there since
        the last pass would leave unchecked and uncounted), each one is read with its backups."""
        began = self._mono()
        if not self.refresh_now('instances') or self._step_ok.get('instances', began - 1) < began:
            why = self.refresh_errors().get('instances') or 'no answer'
            return None, f'the guests of the cluster were not read now ({_text(why, 200)})'
        rows = self.get_vm_resources()
        if getattr(rows, 'unavailable', False):
            return None, f'the guests of the cluster were not read ({getattr(rows, "text", "") or "no answer"})'
        mine = [r for r in rows if r.get('node') == node and r.get('name') and r.get('project')]

        def one(item):
            row = item['row']
            inst = self._mnt_read_guest(client, row)
            backups = client.get(instance_path(row['name'], 'backups'), project=row['project'])
            return inst, backups if isinstance(backups, list) else []
        got = self._each_member(one, [{'name': f"{r['project']}/{r['name']}", 'row': r} for r in mine])
        out = {}
        for r in mine:
            key = (r['project'], r['name'])
            res = got.get(f'{key[0]}/{key[1]}')
            if isinstance(res, IncusError) and res.status == 404:
                continue
            if res is None or isinstance(res, Exception):
                why = res.message if isinstance(res, IncusError) else 'no answer'
                return None, f"{r['project']}/{r['name']} could not be read ({why})"
            inst, backups = res
            if self.node_of(inst.get('location')) != node:
                continue
            out[key] = {'vmid': r.get('vmid'), 'name': r['name'], 'project': r['project'],
                        'uuid': r.get('uuid'), 'running': inst.get('status') in ('Running', 'Ready', 'Frozen'),
                        'config': inst.get('expanded_config') if isinstance(inst.get('expanded_config'), dict) else {},
                        'devices': inst.get('expanded_devices') if isinstance(inst.get('expanded_devices'),
                                                                              dict) else {},
                        'backups': len(backups)}
        return out, None

    @staticmethod
    def _mnt_action(guest, mode):
        """What the evacuation does with a guest by the mode or its cluster.evacuate: a mode
        of EVACUATION_MODES, 'auto' left to the CanMigrate rule of Incus."""
        if mode and mode != 'auto':
            return mode
        return str(guest['config'].get('cluster.evacuate') or 'auto')

    def _mnt_moves(self, guest, mode):
        """Whether the evacuation may move the guest. Where the rule of Incus is not known
        here (a disk on a custom volume) it counts as one that moves: a guest with backups
        would not come back."""
        action = self._mnt_action(guest, mode)
        if action in STOP_MODES:
            return False
        if action != 'auto':
            return True
        nets = self._mig_networks()
        return not any(device_kind(d, nets) == 'bound' for d in guest['devices'].values())

    # -- in ----------------------------------------------------------------------------------

    def enter_maintenance_mode(self, node_name, skip_evacuation=False, allow_local_disks=False, migrate_templates=False,
                               relax_anti_affinity=False, who='system', evacuation_parallel=1, *, mode=None):
        """Evacuate the member node_name (module docstring). Returns its IncusMaintenanceTask,
        never None: one that is in place already, a new one (status evacuating, or completed
        with skip_evacuation), or a failed one with error and code when it was refused before
        anything went out (that one is not registered). The parameters of Proxmox VE that
        come after skip_evacuation change nothing here: Incus copies a local disk anyway, has
        no templates nor HA rules of Proxmox VE, and moves the guests at its own pace."""
        task = IncusMaintenanceTask(node_name, mode=mode, who=who)
        if mode is not None and mode not in EVACUATION_MODES:
            return task.refused(f"mode is one of {', '.join(EVACUATION_MODES)}", 'INCUS_BAD_MODE')
        if not isinstance(skip_evacuation, bool):
            return task.refused('skip_evacuation is true or false', 'INCUS_BAD_REQUEST')
        with self.maintenance_lock:
            held = self.nodes_in_maintenance.get(node_name)
            if held is not None:
                return held
            busy = self.__dict__.setdefault('_mnt_entering', set())
            if node_name in busy:
                return task.refused(f'{node_name} is being taken into maintenance already', 'INCUS_MAINTENANCE_BUSY')
            busy.add(node_name)
        try:
            return self._mnt_enter(task, node_name, skip_evacuation)
        finally:
            with self.maintenance_lock:
                busy.discard(node_name)

    def _mnt_enter(self, task, node, skip_evacuation):
        client = self._client
        if client is None or not self.is_connected:
            return task.refused('The Incus cluster is not connected', 'INCUS_UNREACHABLE')
        if not self._clustered():
            return task.refused('A standalone Incus server has no member its guests could go to', 'INCUS_NOT_CLUSTERED')
        if self.restricted:
            return task.refused('The certificate of this cluster is restricted to projects, and Incus evacuates a '
                                'member for an unrestricted one only', 'INCUS_RESTRICTED')
        try:
            rows = client.get(api_path('cluster', 'members'), recursion=1)
        except IncusError as e:
            return task.refused(f'The members of the cluster could not be read: {e.message}', 'INCUS_UNREAD')
        members = {r.get('server_name'): _text(r.get('status'), 32) for r in rows or ()
                   if isinstance(r, dict) and valid_member(r.get('server_name'))}
        status = members.get(node)
        task.incus_status = status
        if status is None:
            return task.refused(f'{node} is no member of this cluster', 'INCUS_NOT_A_MEMBER')
        if status in ('Evacuating', 'Restoring'):
            return task.refused(f'Incus is {"evacuating" if status == "Evacuating" else "restoring"} {node} right now',
                                'INCUS_MEMBER_BUSY')
        if status not in ('Online', 'Evacuated'):
            return task.refused(f'{node} is {status.lower()}: Incus evacuates a member that is online',
                                'INCUS_MEMBER_OFFLINE')
        if status == 'Evacuated':
            # evacuated outside PegaProx, or before it restarted: shown as it is, nothing is sent again
            return self._mnt_found(node, status)
        if skip_evacuation:
            # a maintenance of PegaProx alone: nothing goes out
            task.skip_evacuation, task.status = True, 'completed'
            task.note = (f'Not evacuated: the guests stay on {node}, and Incus was not asked, it keeps the member '
                         f'online and may place new guests there')
            return self._mnt_register(task, f'without evacuation, by {task.who}')
        with self.maintenance_lock:
            # a member PegaProx evacuates now takes no guest, also while Incus still says Online:
            # two evacuations at once would leave none
            leaving = set(self.__dict__.get('_mnt_entering', ())) | {
                n for n, t in self.nodes_in_maintenance.items()
                if not getattr(t, 'skip_evacuation', False) and getattr(t, 'status', None) != 'failed'}
        if not any(n != node and s == 'Online' and n not in leaving for n, s in members.items()):
            return task.refused(f'{node} is the last online member of the cluster: its guests would have nowhere to '
                                f'go', 'INCUS_LAST_MEMBER')
        guests, why = self._mnt_guests(client, node)
        if why:
            return task.refused(f'Nothing was sent: {why}', 'INCUS_UNREAD')
        backed = [f"{g['name']} ({g['vmid']})" for g in guests.values()
                  if g['backups'] and self._mnt_moves(g, task.mode)]
        if backed:
            # D5: Incus moves these off now, and the restore refuses to bring them back
            return task.refused(f'{len(backed)} guest(s) on {node} have backups, and Incus does not move a guest with '
                                f'backups back when the member is restored: {named(backed)}. Delete their backups '
                                f'first, or evacuate with mode stop', 'INCUS_HAS_BACKUPS')
        for g in guests.values():
            g['counted'] = g['running'] and self._mnt_action(g, task.mode) not in STOP_MODES
        counted = [g for g in guests.values() if g['counted']]
        task._guests = guests
        task.total_vms = len(counted)
        task.pending_vms = [{'vmid': g['vmid'], 'name': g['name']} for g in counted]
        stays = sum(1 for g in guests.values() if g['running'] and not g['counted'])
        if stays:
            task.note = f'{stays} running guest(s) stop on {node}, as the mode or their cluster.evacuate says'
        body = {'action': 'evacuate'}
        if task.mode:
            body['mode'] = task.mode
        op_id, before = None, op_ids(client)
        try:
            resp = client.post(member_path(self._target(node) or node, 'state'), body)
        except IncusError as e:
            if not (e.status is None and e.code in LOST_CODES):
                return task.refused(f'Incus refused the evacuation of {node}: {e.message}', 'INCUS_MAINTENANCE_REFUSED')
            # no answer: what Incus does now says whether it took it, it is not sent again
            op_id = self._mnt_find_op(client, node, EVACUATE_OP, before)
            now, _why = self._mnt_member(client, node)
            if op_id is None and now != 'Evacuated':
                return task.refused(f'Incus did not answer the evacuation of {node}, and it is {str(now).lower()}: it '
                                    f'was not sent again, try once more', 'INCUS_EVACUATE_LOST')
        else:
            op_id = resp.operation if resp.kind == 'async' and valid_operation_id(resp.operation) else None
        task._sent, task.operation, task.status = True, op_id, 'evacuating'
        self._mnt_register(task, f"{('mode ' + task.mode) if task.mode else 'as each guest says'}, by {task.who}")
        self._mnt_spawn(task, op_id, restore=False)
        return task

    def _mnt_register(self, task, said):
        with self.maintenance_lock:
            self.nodes_in_maintenance[task.node] = task
        self.logger.info(f'[MAINT] {task.node} goes into maintenance ({said}): {task.total_vms} running guest(s) '
                         f'to move' + (f', operation {task.operation}' if task.operation else ''))
        return task

    # -- following the operation -------------------------------------------------------------

    def _mnt_spawn(self, task, op_id, restore, attempt=None):
        try:
            threading.Thread(target=self._mnt_follow, args=(task, op_id, restore, attempt), daemon=True,
                             name=f"incus-{'restore' if restore else 'evacuate'}-{task.node[:20]}").start()
        except Exception as e:
            self.logger.error(f'[MAINT] {task.node}: no thread follows the operation ({type(e).__name__})')
            self._mnt_follow(task, op_id, restore, attempt)

    def _mnt_follow(self, task, op_id, restore, attempt=None):
        ok = False
        try:
            op = self._mnt_wait(task, op_id) if op_id else None
            ok = (self._mnt_restored if restore else self._mnt_evacuated)(task, op)
        except Exception as e:
            why = scrub(f'{type(e).__name__}: {e}')[:300]
            self.logger.error(f"[MAINT] following the {'restore' if restore else 'evacuation'} of {task.node} broke "
                              f"off: {why}")
            if restore:
                task._restore_ok = False
            else:
                task.status, task.error, task.code = 'failed', f'PegaProx stopped following it: {why}', \
                    'INCUS_EVACUATION_FAILED'
        finally:
            # MK Dec 2026 - the attempt this follower is for: a retry meanwhile has one of its own
            if restore and attempt is not None:
                attempt['ok'] = ok is True
                attempt['done'].set()
            elif restore and task._restore_done is not None:
                task._restore_done.set()

    def _mnt_wait(self, task, op_id):
        """The operation once it ended, None when Incus lost it or it could not be read for a
        while; its progress goes into the task meanwhile."""
        from pegaprox.utils.concurrent import clock_now
        end, misses = time.monotonic() + OP_MAX_S, 0
        while not self.stop_event.is_set() and time.monotonic() < end:
            client = self._client
            if client is None:
                self.stop_event.wait(5)
                continue
            try:
                op = client.operation(op_id)
            except IncusError as e:
                if e.status == 404:
                    return None
                misses += 1
                if misses >= FOLLOW_MISSES:
                    return None
                clock_now()
                self.stop_event.wait(min(30, 2 ** misses))
                continue
            misses = 0
            self._mnt_progress(task, op)
            if int(op.get('status_code') or 0) >= 200:
                return op
            try:
                client.wait(op_id, timeout=PROGRESS_EVERY, check=False)
            except IncusError:
                pass
        return None

    def _mnt_progress(self, task, op):
        """The progress text of the operation (evacuation_progress, a plain string) as the
        guest it names, in current_vm only: it names a guest."""
        md = op.get('metadata') if isinstance(op.get('metadata'), dict) else {}
        text = md.get('evacuation_progress')
        if not isinstance(text, str) or not text:
            return
        m = _PROGRESS_GUEST.search(text)
        name, vmid = '', None
        if m:
            name = m.group(1)
            vmid = (self._cache.get('guest_keys') or {}).get((m.group(2), m.group(1)))
        task.current_vm = {'vmid': vmid, 'name': name, 'progress': _text(scrub(text), 200)}

    def _mnt_after(self, task):
        """{(project, name): (member, status) or None} of the guests the member held before,
        read now; None for one that cannot be read, missing for one that is gone."""
        client = self._client
        if client is None:
            return {k: None for k in task._guests}

        def one(item):
            g = task._guests[item['key']]
            inst = self._mnt_read_guest(client, g)
            return self.node_of(inst.get('location')), _text(inst.get('status'), 32)
        got = self._each_member(one, [{'name': f'{k[0]}/{k[1]}', 'key': k} for k in task._guests])
        out = {}
        for k in task._guests:
            res = got.get(f'{k[0]}/{k[1]}')
            if isinstance(res, IncusError) and res.status == 404:
                continue
            out[k] = res if isinstance(res, tuple) else None
        return out

    def _mnt_evacuated(self, task, op):
        """The evacuation ended (op None: Incus lost it): the counters from the guests as they
        are now, the status from those and the member."""
        node = task.node
        code = int(op.get('status_code') or 0) if isinstance(op, dict) else 0
        self.refresh_now('members', 'instances')
        client = self._client
        now, _why = self._mnt_member(client, node) if client is not None else (None, None)
        task.incus_status = now
        said = _guest_errors(op.get('err')) if isinstance(op, dict) else {}
        after = self._mnt_after(task)
        moved, failed, migrated = [], [], 0
        for key, g in task._guests.items():
            if key not in after:
                g['counted'] = False        # deleted meanwhile
                continue
            got = after[key]
            if got is not None and got[0] != node:
                moved.append(key)
                if g['counted'] and (key in said or got[1] == 'Stopped'):
                    # moved, and not started on its new member: down, not moved (seen on Incus 7.0.2: web1 of tenant-a
                    # moved next to a running web1 of default on the same network). Not Error: Incus lists
                    # the guests of a member busy with a live move that way for a moment
                    failed.append({'vmid': g['vmid'], 'name': g['name'], 'error': said.get(key) or (
                        f'moved to {got[0]}, but stopped there: Incus did not start it')})
                    continue
                migrated += 1 if g['counted'] else 0
                continue
            if not g['counted']:
                continue
            if got is None:
                why = 'not read after the evacuation: where it is is not known'
            elif key in said:
                why = said[key]
            elif got[1] == 'Stopped':
                why = (f'stopped on {node}: Incus did not move it (a device bound to the member, or no member could '
                       f'take it)')
            else:
                why = f'still {got[1].lower() or "there"} on {node}'
            failed.append({'vmid': g['vmid'], 'name': g['name'], 'error': why})
        task._moved = moved
        task.total_vms = sum(1 for g in task._guests.values() if g['counted'])
        task.migrated_vms, task.failed_vms = migrated, failed
        task.pending_vms, task.current_vm = [], None
        if code == 200 or (code == 0 and now == 'Evacuated'):
            task.status = 'completed_with_errors' if failed else 'completed'
        else:
            n = len(failed) or len(said)
            if code >= 400:
                task.error = (f'Incus could not evacuate {node} ({n} guest(s) did not move or start), the member is '
                              f'{(now or "not read").lower()} again; the guests that moved stay where they are')
            else:
                task.error = (f'The evacuation of {node} ended without PegaProx seeing how (Incus no longer lists its '
                              f'operation); the member is {(now or "not read").lower()}')
            task.status, task.code = 'failed', 'INCUS_EVACUATION_FAILED'
        task._done_at = self._mono()
        log = self.logger.info if task.status == 'completed' else self.logger.warning
        log(f'[MAINT] evacuation of {node}: {task.status}, {migrated}/{task.total_vms} moved'
            + (f", {len(failed)} not: {named(f['name'] for f in failed)}" if failed else ''))

    # -- out ---------------------------------------------------------------------------------

    def exit_maintenance_mode(self, node_name, who='system', ocfs2='async', task=None, *, restore_mode=None,
                              wait=False):
        """Take the member out of maintenance: Incus restores it (module docstring). True once
        Incus took the restore, with wait once it went through; True for a maintenance of
        PegaProx alone, which nothing restores. False while the evacuation runs, when the
        member is not in maintenance, cannot be read or Incus refused; why is in the task's
        error and the log. task: the maintenance this exit is for, as on Proxmox VE (another
        one in its place is left alone); ocfs2 changes nothing, a member is in no domain."""
        if restore_mode not in (None,) + RESTORE_MODES:
            self.logger.warning(f'[MAINT] {node_name}: restore mode {_text(restore_mode, 32)!r} is not taken')
            return False
        asked_for = task
        with self.maintenance_lock:
            task = self.nodes_in_maintenance.get(node_name)
            state = getattr(task, 'status', None)
            # MK Dec 2026 - the restore this exit follows, read with the state: one that failed may have a
            # retry the moment the lock is let go, and that one is not this exit's
            joined = task._restore_try if state == 'restoring' and isinstance(task, IncusMaintenanceTask) else None
        if asked_for is not None and task is not asked_for:
            self.logger.warning(f'[MAINT] {node_name}: the exit is for a maintenance that ended, the one in place '
                                f'stays')
            return False
        if state in ('starting', 'evacuating'):
            task.error = f'{node_name} is still being evacuated: it leaves maintenance once that ended'
            self.logger.warning(f'[MAINT] {task.error}')
            return False
        if joined is not None:
            return self._mnt_wait_restore(task, joined) if wait else True
        if not self._mnt_update_over(node_name, task, wait):
            return False
        client = self._client
        if client is None or not self.is_connected:
            return False
        status, why = self._mnt_member(client, node_name)
        if why:
            if task is not None:
                task.error = f'{node_name} could not be read, it was not restored: {why}'
            self.logger.warning(f'[MAINT] {node_name} could not be read, it was not restored: {why}')
            return False
        if status is None:
            # no member any more: nothing to restore
            return self._mnt_drop(node_name, task, 'is no member any more') if task is not None else False
        if not isinstance(task, IncusMaintenanceTask):
            if status != 'Evacuated':
                return self._mnt_drop(node_name, task, 'leaves maintenance (nothing to restore)') if task else False
            with self.maintenance_lock:
                if task is not None and self.nodes_in_maintenance.get(node_name) is task:
                    self.nodes_in_maintenance.pop(node_name, None)
            task = self._mnt_found(node_name, status)
        task.incus_status = status
        if status == 'Online' and (task.skip_evacuation or restore_mode == 'skip' or not task._sent):
            return self._mnt_drop(node_name, task, 'leaves maintenance (nothing to restore)')
        if status in ('Evacuating', 'Restoring'):
            task.error = f'Incus is {status.lower()} {node_name} right now: it was not restored'
            return False
        if status not in ('Online', 'Evacuated'):
            task.error = f'{node_name} is {status.lower()}: Incus restores a member that is online'
            return False
        return self._mnt_restore(client, task, who, restore_mode, wait)

    def _mnt_update_over(self, node, task, wait):
        """True when no update of the member runs (incus_ssh), or the one that ran has ended. MK
        Dec 2026 - one that runs may still send a command or its reboot once the guests are back:
        a manual exit is refused meanwhile. A rolling run that gave up on it (wait) has it send
        nothing after the command that runs, then waits until it ended (UPDATE_END_WAIT); in a
        request, which is not held that long, the exit is refused instead."""
        upd = (getattr(self, 'nodes_updating', None) or {}).get(node)
        if upd is None or getattr(upd, 'status', None) in ('completed', 'failed'):
            return True
        if wait:
            upd._halt = f'the maintenance of {node} ends'
            if not _in_request() and self._mnt_wait_update(upd):
                return True
        why = f'{node} is being updated ({getattr(upd, "phase", None) or "starting"}): it leaves maintenance ' \
              f'once the update ended'
        if task is not None:
            task.error = why
        self.logger.warning(f'[MAINT] {why}')
        return False

    def _mnt_wait_update(self, upd):
        """Whether the update `upd` ended within UPDATE_END_WAIT."""
        from pegaprox.utils.concurrent import clock_now
        end = time.monotonic() + UPDATE_END_WAIT
        while getattr(upd, 'status', None) not in ('completed', 'failed'):
            clock_now()
            if time.monotonic() >= end or self.stop_event.wait(1.0):
                return False
        return True

    def _mnt_restore(self, client, task, who, restore_mode, wait):
        node, was = task.node, task.incus_status
        body = {'action': 'restore'}
        if restore_mode:
            body['mode'] = restore_mode
        with self.maintenance_lock:
            joined = task._restore_try if task.status == 'restoring' else None
            if joined is None:
                before = task.status
                attempt = {'done': threading.Event(), 'ok': None}
                task.restore_mode, task.status, task.error = restore_mode, 'restoring', None
                task._restore_try, task._restore_done, task._restore_ok = attempt, attempt['done'], None
        if joined is not None:
            # another exit sent the restore while this one read the member: it follows that one
            return self._mnt_wait_restore(task, joined) if wait else True

        def not_sent(text):
            # what follows this attempt learns it at once, not when its wait runs out
            task.status, task.error, task._restore_ok = before, text, False
            attempt['ok'] = False
            attempt['done'].set()
            self.logger.warning(f'[MAINT] {text}')
            return False
        listed = op_ids(client)
        try:
            resp = client.post(member_path(self._target(node) or node, 'state'), body)
        except IncusError as e:
            if not (e.status is None and e.code in LOST_CODES):
                return not_sent(f'Incus refused the restore of {node}: {e.message}')
            # no answer: what Incus does now says whether it took it, it is not sent again
            try:
                op_id = self._mnt_find_op(client, node, RESTORE_OP, listed)
                now, _why = self._mnt_member(client, node)
            except Exception as broke:
                # MK Dec 2026 - the read back broke off: not known whether Incus took it, and what waits for this
                # attempt hears it now instead of after hours
                return not_sent(f'Incus did not answer the restore of {node}, and what it does now could not be read '
                                f'({type(broke).__name__}): it was not sent again, look at the member before you try '
                                f'once more')
            # a member that was online before (a failed evacuation) says nothing by being online now
            if op_id is None and (now != 'Online' or was == 'Online'):
                return not_sent(f'Incus did not answer the restore of {node}, and it is {str(now).lower()}'
                                f'{" as before" if was == now else ""}: it was not sent again, try once more')
        except Exception as e:
            not_sent(f'The restore of {node} was not sent: {type(e).__name__}')
            raise
        else:
            op_id = resp.operation if resp.kind == 'async' and valid_operation_id(resp.operation) else None
        task.operation = op_id
        skip = ' (skip: the guests stay where they are)' if restore_mode else ''
        self.logger.info(f"[MAINT] {node} is restored{skip}, by {who or 'system'}"
                         + (f', operation {op_id}' if op_id else ''))
        self._mnt_spawn(task, op_id, restore=True, attempt=attempt)
        return self._mnt_wait_restore(task, attempt) if wait else True

    def _mnt_wait_restore(self, task, attempt):
        """Whether the restore of `attempt` went through, once it ended."""
        from pegaprox.utils.concurrent import clock_now
        clock_now()
        attempt['done'].wait(OP_MAX_S)
        return attempt['ok'] is True

    def _mnt_restored(self, task, op):
        """The restore ended (op None: Incus lost it). Through: the task goes, and a guest the
        evacuation took that is not back is said. Not: the member stays evacuated, the task
        says which guests did not come back."""
        node = task.node
        code = int(op.get('status_code') or 0) if isinstance(op, dict) else 0
        self.refresh_now('members', 'instances')
        client = self._client
        now, _why = self._mnt_member(client, node) if client is not None else (None, None)
        task.incus_status = now
        if code == 200 or (code == 0 and now == 'Online'):
            away = []
            if task.restore_mode != 'skip' and task._moved:
                after = self._mnt_after(task)
                away = [k for k in task._moved if after.get(k) is not None and after[k][0] != node]
            if away:
                self.logger.warning(f"[MAINT] {node} is restored, and {named(f'{p}/{n}' for p, n in away)} did not "
                                    f"come back to it")
            task._restore_ok = True
            self._mnt_drop(node, task, 'is restored')
            return True
        said = _guest_errors(op.get('err')) if isinstance(op, dict) else {}
        task.failed_vms = [{'vmid': (task._guests.get(k) or {}).get('vmid')
                            or (self._cache.get('guest_keys') or {}).get(k), 'name': k[1], 'error': why}
                           for k, why in sorted(said.items())]
        if code >= 400:
            task.error = (f'The restore of {node} failed ({len(said)} guest(s) did not come back), the member is '
                          f'{(now or "not read").lower()}')
        else:
            task.error = (f'The restore of {node} ended without PegaProx seeing how (Incus no longer lists its '
                          f'operation); the member is {(now or "not read").lower()}')
        task.status, task.code, task._restore_ok = 'completed_with_errors', 'INCUS_RESTORE_FAILED', False
        task.current_vm = None
        self.logger.warning(f'[MAINT] {task.error}')
        return False

    def _mnt_drop(self, node, task, said):
        with self.maintenance_lock:
            if self.nodes_in_maintenance.get(node) is task:
                self.nodes_in_maintenance.pop(node, None)
            self._mnt_left()[node] = self._mono()
        self.logger.info(f'[MAINT] {node} {said}')
        return True

    def _mnt_found(self, node, status):
        """A maintenance PegaProx did not start: the member is evacuated (or being evacuated
        or restored) in Incus. Registered as discovered."""
        task = IncusMaintenanceTask(node)
        task.discovered, task._sent, task.incus_status = True, True, status
        task.status = {'Evacuated': 'completed', 'Evacuating': 'evacuating', 'Restoring': 'restoring'}.get(status,
                                                                                                         'completed')
        task.note = f'{node} was taken into maintenance outside PegaProx (incus cluster evacuate)'
        task._done_at = self._mono()
        with self.maintenance_lock:
            held = self.nodes_in_maintenance.get(node)
            if held is not None:
                return held
            self.nodes_in_maintenance[node] = task
        self.logger.info(f'[MAINT] {node} is {status.lower()} in Incus: shown as in maintenance')
        return task

    # -- the state as Incus has it -----------------------------------------------------------

    def refresh_maintenance_status(self):
        """The members read now and the maintenance of each one brought in line with what
        Incus says (_mnt_sync). Returns the names in maintenance. Never raises."""
        try:
            self.refresh_now('members')
            return self._mnt_sync()
        except Exception as e:
            self.logger.debug(f'[MAINT] refresh failed: {scrub(e)[:200]}')
            return set()

    def _refresh_maintenance(self, client):
        """A refresh step of its own when IncusCore lists 'maintenance' in REFRESH_STEPS: the
        same as refresh_maintenance_status, from the members the pass read."""
        self._mnt_sync()

    def _mnt_sync(self):
        """A member evacuated outside PegaProx gets a discovered maintenance, one restored
        outside loses the one it had. Only from a member list read after PegaProx last
        changed that member's maintenance, so a list from before is never taken as news."""
        if 'members' not in self._step_ok:
            return set()
        read_at = self._step_ok['members']
        members = {m['name']: m['status'] for m in self._cache.get('members') or ()}
        left = self._mnt_left()
        out, found, gone = set(), [], []
        with self.maintenance_lock:
            for name, status in members.items():
                task = self.nodes_in_maintenance.get(name)
                if isinstance(task, IncusMaintenanceTask):
                    task.incus_status = status
                if status in MAINTENANCE_STATES:
                    out.add(name)
                    if task is None and read_at > left.get(name, float('-inf')):
                        found.append((name, status))
                    elif isinstance(task, IncusMaintenanceTask) and task.discovered:
                        if status == 'Evacuated' and task.status == 'evacuating':
                            task.status = 'completed'
                        elif status == 'Restoring' and task.status != 'restoring':
                            task.status = 'restoring'
                    continue
                if task is None:
                    continue
                mine = isinstance(task, IncusMaintenanceTask)
                if status == 'Online' and mine and not task.skip_evacuation and task._done_at is not None \
                        and read_at > task._done_at and (task.discovered or task.status in ('completed',
                                                                                         'completed_with_errors')):
                    gone.append((name, task))
                    continue
                out.add(name)
            for name in [n for n in self.nodes_in_maintenance if n not in members]:
                gone.append((name, self.nodes_in_maintenance[name]))
        for name, task in gone:
            self._mnt_drop(name, task, 'left maintenance outside PegaProx (incus cluster restore), or is no member '
                                       'any more')
        for name, status in found:
            self._mnt_found(name, status)
        return out

    def get_maintenance_status(self, node_name):
        """The maintenance of the member as to_dict() gives it, None for none."""
        with self.maintenance_lock:
            task = self.nodes_in_maintenance.get(node_name)
            return task.to_dict() if task is not None else None
