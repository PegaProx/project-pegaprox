# -*- coding: utf-8 -*-
"""
Incus migration - Layer 5
Moving an Incus guest to another member of its cluster.

MK Dec 2026 - Incus support, phase 3a (#542). Mixed into IncusManager. Read in lxc/incus
v7.0.2 (cmd/incusd/instance_post.go, the CanMigrate of internal/server/device):

  migrate_vm_manual   POST /1.0/instances/<name>?target=<member> {migration: true, live}.
                      A stopped guest moves cold and stays stopped; a running VM with
                      migration.stateful moves live when online is asked; any other running
                      guest moves only with restart: it is shut down (cleanly, at most
                      RESTART_SHUTDOWN seconds, nothing moves when it does not stop), moved
                      cold and started again where it ended, also when the move failed. A
                      container never moves live here (Incus needs CRIU for that). The
                      operation is the task (action migrate, _extra from and to); its
                      done-hook reads the guest back and keeps the member it ended on in
                      _extra ended_on, nothing is retired (the vmid stays with the uuid). A
                      lost 202 is resolved from the guest's location and the operation list,
                      never by sending again
  migration_check     what the migrate dialog shows before anything is sent: {live_ok, blocks
                      [{code, text}], warnings}. The codes: INCUS_HAS_BACKUPS (Incus moves no
                      guest with a backup), INCUS_DEVICE_PINNED (a disk on a local custom
                      volume that does not go along), INCUS_SOURCE_OFFLINE, INCUS_NOT_A_MEMBER,
                      INCUS_SAME_MEMBER, INCUS_TARGET_OFFLINE, INCUS_TARGET_MAINTENANCE (Incus
                      takes a move to an evacuated member, PegaProx does not send one), and for
                      a running guest INCUS_NOT_STATEFUL and INCUS_RUNNING, which a move with
                      restart lifts
  move_root_pool      MK Dec 2026 - phase 4a: Move Disk, the root disk of a guest to another
                      pool of its member, POST /1.0/instances/<name> {migration: true, pool},
                      cold. Incus moves no running container's disk and a running VM's only
                      with a member change (instance_post.go), so a running guest moves with
                      restart only (shut down, moved, started again where it is, also when the
                      move failed), else 409 INCUS_RUNNING. The move DELETES the backups of
                      the guest (lab, Incus 7.0.2): one with backups is refused with
                      INCUS_HAS_BACKUPS and their names unless drop_backups names each of
                      them, read again right before the move goes out; the temporary backup of a move across
                      hypervisors (xhm-...) refuses it always, and so does a backup of it that
                      runs then. The snapshots and the uuid stay. One Move Disk of a guest at a
                      time. A lost answer is read back (where the disk is, the operation list),
                      never sent again

Read before a move: the guest and its backups, the member it goes to (now, not from the
cache) and the custom volumes of its local disks. Every move is refused without a Caller
(403, fail closed); vm.migrate on the guest and the target node were checked by the route
(vm.config for Move Disk, which refuses a confined caller as well).
"""

import threading
import time
from contextlib import contextmanager
from urllib.parse import unquote

from pegaprox.core import incus_policy as pol
from pegaprox.core.incus_client import (
    LIST_CAP, IncusError, IncusNameError, IncusResponse, api_path, instance_path, member_path, pool_path,
    valid_member, valid_name, valid_operation_id, volume_path,
)
from pegaprox.core.incus_guests import _epoch, _failure, _requester, _text

MIGRATE_ACTION = 'migrate'
POOL_ACTION = 'move'            # Move Disk: the root disk to another pool (task type qmmove, vzmove)
XHM_BACKUP_PREFIX = 'xhm-'      # the temporary backup of a move across hypervisors (incus_transfer)
NETWORK_CONFLICT = 'INCUS_NETWORK_CONFLICT'  # a running namesake of another project on a shared network
RESTART_SHUTDOWN = 120          # seconds Incus has to shut down a guest that moves with restart
STOP_GRACE = 15.0               # what the wait for that stop adds
RESTART_HOLD = 60.0             # a Move Disk that ended holds its guest this long at most until its start
REQUEST_STOP_WAIT = 20.0        # what a request waits for that stop, the rest is a job of its own
RECOVER_WAITS = (5, 10, 20, 30, 60)     # a guest shut down for a move whose answer was lost is read again
RECOVER_SLOW = 60.0             # and a disk move whose outcome is still not known after them, this often
UNREAD = object()               # what _mig_find_op answers, when asked to, for a list that tells nothing
MOVE_OPS = ('Migrating instance', 'Live-migrating instance')
BACKUP_OP = 'Backing up instance'
POOL_COPY = 'move-of-'          # the name of the copy Incus 7.0.2 makes of a guest whose disk moves
COPIES_READ = 32                # copies of that name a recovery reads for the uuid of its guest, at most
LOST_CODES = ('INCUS_TIMEOUT', 'INCUS_UNREACHABLE')
MAINTENANCE_STATES = ('Evacuated', 'Evacuating', 'Restoring')
OPTION_KEYS = frozenset(('restart', 'with_local_disks', 'targetstorage'))
NAMED_MAX = 5                   # what a text names before "and N more"
_UP = ('Running', 'Ready')
# disk sources that are no disk of a member (IsSpecialDisk)
_SPECIAL_DISKS = ('cloud-init:config', 'agent:config', 'tmpfs:', 'tmpfs-overlay:')
_NIC_NETWORKS = ('bridge', 'macvlan', 'ovn')
_ON = ('true', '1', 'yes', 'on')
# what Incus answers a move it refuses with -> (status, code)
_REFUSED = (('Instances with backups cannot be moved', 409, 'INCUS_HAS_BACKUPS'),
            ('Target cluster member is offline', 409, 'INCUS_TARGET_OFFLINE'),
            ('Requested target server is the same as current server', 400, 'INCUS_SAME_MEMBER'),
            ('Instance must be stopped for a stateless move', 409, 'INCUS_RUNNING'),
            # a pool move of a guest that was started meanwhile (lab, Incus 7.0.2)
            ('Live storage pool changes', 409, 'INCUS_RUNNING'))


def is_on(value):
    return str(value or '').strip().lower() in _ON


def device_kind(dev, networks=None):
    """What a move does with a device of a guest (the CanMigrate of Incus): 'follows' (the
    root disk, a special disk, a NIC on a managed bridge, macvlan or OVN network, tpm),
    'volume' (a disk on a custom volume: it goes along when its pool is remote or it is
    `dependent`, else the move fails) or 'bound' (a host path, proxy, gpu, usb, a NIC on a
    host interface, ...: it stays with the member, and neither a live move nor an
    evacuation by moving takes it). networks: {name: (type, managed)} as far as they were
    read; a network not in it counts as one that follows."""
    if not isinstance(dev, dict):
        return 'bound'
    kind = dev.get('type')
    if kind == 'disk':
        if dev.get('path') == '/':
            return 'follows'
        if str(dev.get('source') or '') in _SPECIAL_DISKS:
            return 'follows'
        return 'volume' if dev.get('pool') else 'bound'
    if kind == 'nic':
        net = dev.get('network')
        if net:
            got = (networks or {}).get(net)
            if got is None:
                return 'follows'
            return 'follows' if got[1] and got[0] in _NIC_NETWORKS else 'bound'
        return 'follows' if dev.get('nictype') == 'ovn' else 'bound'
    return 'follows' if kind in ('tpm', 'none') else 'bound'


def named(items, limit=NAMED_MAX):
    """'a, b, c and 2 more'."""
    items = list(items)
    more = f' and {len(items) - limit} more' if len(items) > limit else ''
    return ', '.join(str(i) for i in items[:limit]) + more


def op_list(client, **query):
    """The operations Incus lists now (query: project= or all_projects=), None when the list
    was not read."""
    try:
        groups = client.get(api_path('operations'), recursion=1, **query)
    except IncusError:
        return None
    if not isinstance(groups, dict):
        return None
    out = []
    for ops in groups.values():
        if not isinstance(ops, list):
            return None
        out.extend(op for op in ops if isinstance(op, dict))
    return out


def op_ids(client, **query):
    """The ids of the operations Incus lists now (query: project= or all_projects=), None when
    the list was not read. MK Dec 2026 - read right before a write whose answer may get lost:
    what was listed then is no operation of that write, however recent (one of the CLI, the
    move or restore before)."""
    ops = op_list(client, **query)
    return None if ops is None else {op['id'] for op in ops if isinstance(op.get('id'), str)}


def names_guest(op, ref):
    """Whether the resources of an operation name the guest of ref (its name, in its project)."""
    from pegaprox.core.incus_tasks import instance_of
    res = op.get('resources') if isinstance(op.get('resources'), dict) else {}
    for urls in res.values():
        for url in urls if isinstance(urls, list) else ():
            hit = instance_of(url)
            if hit and hit[0] == ref['name'] and (hit[1] or ref['project']) == ref['project']:
                return True
    return False


def op_code(op):
    """The status code of an operation Incus lists, None for one that has no number there."""
    try:
        return int(op.get('status_code') or 0)
    except (TypeError, ValueError):
        return None


def _in_request():
    try:
        from flask import has_request_context
        return has_request_context()
    except Exception:
        return False


def _block(code, text, http=409):
    return {'code': code, 'text': text, 'http': http}


def _refusal(block, **more):
    out = dict(_failure(block['text'], block['http']), code=block['code'])
    out.update(more)
    return out


def _fail(e, what):
    """The failure dict of a move Incus refused: the code of its text where it has one."""
    for text, status, code in _REFUSED:
        if text in (e.message or ''):
            return dict(_failure(f'{what} was refused by Incus: {e.message}', status), code=code)
    status = e.status if e.status in (400, 403, 404, 409) else 502
    return dict(_failure(f'{what} was refused by Incus: {e.message}', status), code='INCUS_MOVE_REFUSED')


class IncusMigrateMixin:
    """The moves of a guest between members (see the module docstring)."""

    def _mig_hooks(self):
        self.on_op_done(MIGRATE_ACTION, self._mig_done)

    # -- what a move meets ---------------------------------------------------------------

    def _mig_member(self, client, name):
        """(member object, None) as Incus has it now, (None, None) for a name that is no
        member, (None, failure) when it cannot be read."""
        try:
            got = client.get(member_path(name))
        except IncusNameError:
            return None, None
        except IncusError as e:
            if e.status == 404:
                return None, None
            return None, dict(_failure(f'The member {name} could not be read: {e.message}', 502),
                              code='INCUS_UNREAD')
        return (got if isinstance(got, dict) else {}), None

    def _mig_backups(self, client, ref):
        """The names of the backups Incus keeps of the guest, whole; raises IncusError.

        MK Dec 2026 - read as records (recursion=1), the names the backup list of the dialog shows:
        the tails of the URL list were compared as they came, cut to 64, while Incus 7.0.2 puts a
        name into its URL unescaped (a '?' cut it short) and others escape it. A URL that comes all
        the same is decoded."""
        rows = client.get(instance_path(ref['name'], 'backups'), project=ref['project'], recursion=1)
        out = []
        for row in rows if isinstance(rows, list) else ():
            name = row.get('name') if isinstance(row, dict) else \
                unquote(str(row).split('?', 1)[0].rstrip('/').rsplit('/', 1)[-1])
            if isinstance(name, str) and name:
                out.append(_text(name.rsplit('/', 1)[-1], 255))
        return out

    def _mig_networks(self):
        return {n['name']: (n.get('type'), n.get('managed')) for n in self._cache.get('networks') or ()
                if isinstance(n, dict) and n.get('name')}

    def _mig_pool_driver(self, client, pool):
        if not valid_name(pool):
            return None
        for p in self._cache.get('pools') or ():
            if p.get('name') == pool:
                return p.get('driver')
        try:
            got = client.get(pool_path(pool))
        except IncusError:
            return None
        return got.get('driver') if isinstance(got, dict) else None

    def _mig_name_clash(self, client, inst, ref, target):
        """The guests of another project with the same name (any case) that run on `target`
        with a NIC on a managed bridge this guest is on too: Incus does not start it there
        while they run ('Instance DNS name "x" already used on network', seen on Incus 7.0.2). Read now;
        a failure dict when one of them could not be read. MK Dec 2026 - the texts say no guest
        of another project is there, nor that one could not be read: the caller may see none of
        it. The log has them."""
        nets = self._mig_networks()
        mine = {d.get('network') or d.get('parent') for d in (inst.get('expanded_devices') or {}).values()
                if isinstance(d, dict) and d.get('type') == 'nic'}
        mine = {n for n in mine if nets.get(n) == ('bridge', True)}
        name = str(ref['name']).lower()
        others = [(g.project, g.name) for g in list((self._cache.get('guests') or {}).values())
                  if g.name.lower() == name and g.project != ref['project']] if mine else []
        clash = []
        for project, other in sorted(others):
            try:
                got = client.get(instance_path(other), project=project)
            except IncusError as e:
                if e.status == 404:
                    continue
                self.logger.warning(f'{project}/{other} (the name of {ref["name"]}) could not be read: {e.message}')
                return dict(_failure('What the networks of that member hold could not be read, the move was not '
                                     'checked', 502), code='INCUS_UNREAD')
            if not isinstance(got, dict):
                continue
            devs = got.get('expanded_devices') if isinstance(got.get('expanded_devices'), dict) else {}
            if got.get('location') == target and got.get('status') in _UP + ('Frozen',) and any(
                    isinstance(d, dict) and d.get('type') == 'nic' and (d.get('network') or d.get('parent')) in mine
                    for d in devs.values()):
                clash.append(f'{project}/{other}')
        return clash

    def _mig_devices(self, client, inst, ref):
        """(pinned, bound, unread) of the devices of a guest: a pinned one fails its move (a
        disk on a local custom volume that does not go along), a bound one stays with the
        member, the volume of an unread one could not be read."""
        devs = inst.get('expanded_devices') if isinstance(inst.get('expanded_devices'), dict) else {}
        nets = self._mig_networks()
        remote = self._remote_drivers()
        pinned, bound, unread = [], [], []
        loc = inst.get('location')
        target = self._target(loc) if valid_member(loc) else None
        for name, dev in sorted(devs.items()):
            kind = device_kind(dev, nets)
            if kind == 'bound':
                bound.append(f"{name} ({_text(dev.get('type'), 32) or '?'})")
                continue
            if kind != 'volume':
                continue
            if self._mig_pool_driver(client, dev.get('pool')) in remote or is_on(dev.get('dependent')):
                continue
            vol = str(dev.get('source') or '').split('/', 1)[0]
            if not valid_name(dev.get('pool')) or not valid_name(vol):
                unread.append(name)
                continue
            try:
                got = client.get(volume_path(dev['pool'], 'custom', vol), project=ref['project'], target=target)
            except IncusError as e:
                (pinned if e.status == 404 else unread).append(name)
                continue
            cfg = got.get('config') if isinstance(got, dict) and isinstance(got.get('config'), dict) else {}
            if not is_on(cfg.get('migration.follow_instance')):
                pinned.append(name)
        return pinned, bound, unread

    def _mig_look(self, client, inst, ref, target):
        """What a move of the guest to `target` (None: to any member) meets, read now:
        {'hard': what no way of moving lifts, 'state': the block of a running guest that
        restart lifts or None, 'warnings', 'live_ok', 'source', 'target' (for ?target=),
        'target_name'}; or a failure dict when what decides it could not be read."""
        hard, warnings = [], []
        vmid, kind = ref['vmid'], 'VM' if ref['itype'] == 'virtual-machine' else 'CT'
        source = self.node_of(inst.get('location'))
        out = {'hard': hard, 'state': None, 'warnings': warnings, 'live_ok': False, 'source': source,
               'target': None, 'target_name': target}
        if not self._clustered():
            hard.append(_block('INCUS_NOT_CLUSTERED', 'A standalone Incus server has no other member to move to', 400))
            return out
        if 'members' not in self._step_ok:
            return dict(_failure('The members of the cluster were not read yet', 503), code='INCUS_UNREAD')
        if target is not None:
            m, bad = self._mig_member(client, target)
            if bad:
                return bad
            status = _text((m or {}).get('status'), 32)
            if m is None:
                hard.append(_block('INCUS_NOT_A_MEMBER', f'{_text(target, 64)} is no member of this cluster', 400))
            elif target == source:
                hard.append(_block('INCUS_SAME_MEMBER', f'{kind} {vmid} is on {target} already', 400))
            elif status in MAINTENANCE_STATES or target in self.nodes_in_maintenance:
                # Incus itself takes a move to an evacuated member: the create on it is a
                # request between members, which its evacuated check lets through
                hard.append(_block('INCUS_TARGET_MAINTENANCE', f'{target} is in maintenance '
                                   f'({status.lower() or "in PegaProx"}): no guest moves there', 409))
            elif status != 'Online':
                hard.append(_block('INCUS_TARGET_OFFLINE', f'{target} is {status.lower() or "not online"}', 409))
            else:
                out['target'] = self._target(target)
        devs = inst.get('expanded_devices') if isinstance(inst.get('expanded_devices'), dict) else {}
        src = next((x for x in self._cache.get('members') or () if x['name'] == source), None)
        root = next((d for d in devs.values() if isinstance(d, dict) and pol.is_root(d)), {})
        if src is not None and src['status'] == 'Offline' \
                and self._mig_pool_driver(client, root.get('pool')) not in self._remote_drivers():
            hard.append(_block('INCUS_SOURCE_OFFLINE', f'{source} is offline: the disk of {kind} {vmid} is on its '
                                                       f'local storage and cannot be copied off it now'))
        try:
            backups = self._mig_backups(client, ref)
        except IncusError as e:
            # not read is no "it has none"
            return dict(_failure(f'The backups of {kind} {vmid} could not be read: {e.message}', 502),
                        code='INCUS_UNREAD')
        if backups:
            hard.append(_block('INCUS_HAS_BACKUPS', f'{kind} {vmid} has backups ({named(backups)}): Incus moves no '
                                                    f'guest that has one. Delete them, or wait until they expire'))
        pinned, bound, unread = self._mig_devices(client, inst, ref)
        if pinned:
            hard.append(_block('INCUS_DEVICE_PINNED', f'{named(pinned)} of {kind} {vmid} '
                                                      f'{"is a disk" if len(pinned) == 1 else "are disks"} on a local '
                                                      f'custom volume that does not move along (not dependent, no '
                                                      f'migration.follow_instance): detach it first'))
        if unread:
            # not read is no "it goes along": Incus 7.0.2 moves a guest cold without asking, the volume
            # stays on the old member and the guest does not start on the new one (seen on Incus 7.0.2)
            return dict(_failure(f'The volume of {named(unread)} of {kind} {vmid} could not be read: whether it moves '
                                 f'along is not known, and Incus would move the guest without it', 502),
                        code='INCUS_UNREAD')
        cfg = inst.get('expanded_config') if isinstance(inst.get('expanded_config'), dict) else {}
        stateful = is_on(cfg.get('migration.stateful'))
        status = inst.get('status')
        running = status in _UP
        clash = self._mig_name_clash(client, inst, ref, out['target']) if out['target'] else []
        if isinstance(clash, dict):
            return clash
        if clash:
            # MK Dec 2026 - the same words for a block and a warning, and none of the guest it meets
            # there (another project's, the caller may see none of it): the log names it
            self.logger.info(f"{ref['project']}/{ref['name']} would not start on {target}: {named(clash)} runs "
                             f"there under its name on a network it is on too")
            text = (f'Incus would not start {kind} {vmid} on that member now: one of its networks has a conflict '
                    f'there. Pick another member')
            if running:
                hard.append(_block(NETWORK_CONFLICT, text))
            else:
                warnings.append(text)
        is_vm = ref['itype'] == 'virtual-machine'
        out['live_ok'] = bool(running and is_vm and stateful and not bound and not hard)
        if status == 'Frozen':
            out['state'] = _block('INCUS_RUNNING', f'{kind} {vmid} is paused: resume or stop it before it moves')
        elif status not in _UP + ('Stopped',):
            now = _text(status, 32).lower() or 'in no known state'
            out['state'] = _block('INCUS_RUNNING', f'{kind} {vmid} is {now} right now: it moves once it is running or '
                                                   f'stopped')
        elif running and not out['live_ok']:
            if is_vm and not stateful:
                out['state'] = _block('INCUS_NOT_STATEFUL', f'VM {vmid} runs without migration.stateful, so it does '
                                                            f'not move live: move it with restart (shut down, moved, '
                                                            f'started)')
            elif is_vm and bound:
                out['state'] = _block('INCUS_RUNNING', f'VM {vmid} runs with {named(bound)} bound to {source}, so it '
                                                       f'does not move live: move it with restart (shut down, moved, '
                                                       f'started)')
            elif not is_vm:
                out['state'] = _block('INCUS_RUNNING', f'CT {vmid} is running: a container moves stopped (a live '
                                                       f'move of a container needs CRIU): move it with restart (shut '
                                                       f'down, moved, started)')
        if bound and not hard:
            warnings.append(f'{named(bound)} {"is" if len(bound) == 1 else "are"} bound to {source}: on the new '
                            f'member {"it points" if len(bound) == 1 else "they point"} at what that member has')
        return out

    def migration_check(self, vmid, vm_type, target=None):
        """{'live_ok', 'blocks': [{'code', 'text'}], 'warnings'} of a move of the guest to
        `target` (a member; None: what any move meets), read now. An UnreadDict while the
        cluster is not connected, its members were not read or what decides it could not be
        read; a failure dict for a guest that is gone. Sends nothing."""
        from pegaprox.core.manager import UnreadDict
        if not self.is_connected or self._client is None:
            return UnreadDict('the cluster is not connected', offline=True)
        unread = self._members_unread(UnreadDict)
        if unread is not None:
            return unread
        if vm_type not in ('qemu', 'lxc'):
            return _failure(f'Unknown guest type: {_text(vm_type, 40)}', 400)
        if target is not None and not valid_member(target):
            return {'live_ok': False, 'warnings': [],
                    'blocks': [{'code': 'INCUS_NOT_A_MEMBER', 'text': 'That is no member of this cluster'}]}
        inst, _etag, ref, err = self._fetch_guest(vmid, vm_type)
        if err:
            return err
        look = self._mig_look(self._client, inst, ref, target)
        if look.get('success') is False:
            return UnreadDict(look['error']) if look.get('code') == 'INCUS_UNREAD' else look
        blocks = [{'code': b['code'], 'text': b['text']} for b in look['hard']]
        if look['state'] is not None:
            blocks.append({'code': look['state']['code'], 'text': look['state']['text']})
        return {'live_ok': look['live_ok'], 'blocks': blocks, 'warnings': list(look['warnings'])}

    # -- the move ------------------------------------------------------------------------

    def migrate_vm_manual(self, node, vmid, vm_type, target_node, online=True, options=None, *, caller=None,
                          live_from=None):
        """Move the guest of vmid to the member target_node (module docstring). online: live
        where it goes live; options: {'restart': bool} (a running guest that does not move
        live is shut down, moved and started), with_local_disks is taken and changes nothing
        (Incus copies a local disk anyway), a targetstorage is refused. `node` is the URL's
        and is not looked at, the guest is found by its vmid. {'success': True, 'task', 'data'
        (the operation), 'target', 'message', 'warnings'} or {'success': False, 'error',
        'http_status', 'code'}. live_from (the balancer): the move goes live from that member
        or not at all, as the fresh read of the guest here finds it; a guest that stopped or
        left it meanwhile is INCUS_NOT_LIVE and nothing is sent."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        options = {} if options is None else options
        if not isinstance(options, dict):
            return dict(_failure('options is an object', 400), code=pol.BAD_REQUEST)
        odd = sorted(str(k)[:40] for k in options if k not in OPTION_KEYS)
        if odd:
            return dict(_failure(f'An Incus move takes no {odd[0]}', 400), code=pol.BAD_REQUEST)
        if options.get('targetstorage') not in (None, ''):
            return dict(_failure('An Incus guest moves with its storage: targetstorage is not taken', 400),
                        code='INCUS_NO_TARGETSTORAGE')
        restart = options.get('restart', False)
        if not isinstance(restart, bool) or not isinstance(online, bool):
            return dict(_failure('online and restart are true or false', 400), code=pol.BAD_REQUEST)
        if vm_type not in ('qemu', 'lxc'):
            return _failure(f'Unknown guest type: {_text(vm_type, 40)}', 400)
        if not valid_member(target_node):
            return dict(_failure('Invalid target node', 400), code='INCUS_NOT_A_MEMBER')
        inst, _etag, ref, err = self._fetch_guest(vmid, vm_type)
        if err:
            return err
        client = self._client
        if client is None:
            return _failure('The Incus cluster is not connected', 503)
        look = self._mig_look(client, inst, ref, target_node)
        if look.get('success') is False:
            return look
        if look['hard']:
            return _refusal(look['hard'][0], blocks=[{'code': b['code'], 'text': b['text']} for b in look['hard']])
        kind = 'VM' if ref['itype'] == 'virtual-machine' else 'CT'
        warnings = list(look['warnings'])
        how = 'cold'
        if inst.get('status') in _UP:
            if online and look['live_ok']:
                how = 'live'
            elif restart:
                how = 'restart'
                if online and look['state'] is not None:
                    warnings.append(look['state']['text'].split(':', 1)[0] + ': it moves with restart instead')
            else:
                # D4: a running guest moves cold only when it may be shut down for it
                return _refusal(look['state'] or _block('INCUS_RUNNING', f'{kind} {vmid} is running: it moves live '
                                                                         f'(online) or with restart (shut down, '
                                                                         f'moved, started)'))
        elif look['state'] is not None:
            return _refusal(look['state'])
        # MK Dec 2026 - a VM of the balancer that stopped after its check moved cold and stayed
        # stopped: the balancer moves only live, and only from the member its check saw
        if live_from is not None and (how != 'live' or look['source'] != live_from):
            where = '' if look['source'] == live_from else f' (it is on {look["source"] or "no member"} now)'
            return _refusal(_block('INCUS_NOT_LIVE', f'{kind} {vmid} does not move live from {live_from} now{where}: '
                                                     f'nothing was sent'))
        user, ip = _requester()
        if how == 'restart':
            return self._mig_restart(client, ref, look, warnings, user, ip)
        return self._mig_send(client, ref, look, how == 'live', False, warnings, user, ip)

    def _mig_send(self, client, ref, look, live, restart, warnings, user, ip):
        """Send the move once and follow its operation as the task."""
        extra = {'from': look['source'], 'to': look['target_name'], 'live': live, 'restart': restart}
        kind = 'VM' if ref['itype'] == 'virtual-machine' else 'CT'
        self._mig_hooks()
        # what is listed before the move went out is not its operation (_mig_find_op)
        before = op_ids(client, project=ref['project'])
        try:
            resp = client.post(instance_path(ref['name']), {'migration': True, 'live': live}, project=ref['project'],
                               target=look['target'])
        except IncusError as e:
            if e.status is None and e.code in LOST_CODES:
                return self._mig_lost(client, ref, look, extra, warnings, user, ip, before)
            self.logger.warning(f"Move of {ref['project']}/{ref['name']} to {look['target_name']} refused: {e.message}")
            if restart:
                self._mig_start_again(ref, user, ip)
            return _fail(e, f"The move of {kind} {ref['vmid']}")
        except Exception:
            # refused at the exit (no HA or federation lease): nothing went out
            if restart:
                self._mig_start_again(ref, user, ip)
            raise
        upid = self._track_op(resp, MIGRATE_ACTION, ref, look['source'], user=user, ip=ip, extra=extra)
        if upid is None:
            # answered at once: what it did is read back now
            self._mig_done({'_ref': dict(ref), '_extra': extra, 'status': 'OK', 'pegaprox_user': user, '_ip': ip},
                           None)
        how = 'live' if live else ('with restart' if restart else 'cold')
        self.logger.info(f"Move ({how}) of {ref['project']}/{ref['name']} (vmid {ref['vmid']}) from {look['source']} "
                         f"to {look['target_name']} -> operation {upid or 'done'}")
        return {'success': True, 'task': upid, 'data': upid, 'target': look['target_name'], 'warnings': warnings,
                'message': f"{'Live move' if live else 'Move'} of {kind} {ref['vmid']} to {look['target_name']} "
                           f"started" + (' (shut down, it starts again there)' if restart else '')}

    def _mig_restart(self, client, ref, look, warnings, user, ip):
        """A running guest that moves with restart: shut down (once, cleanly, at most
        RESTART_SHUTDOWN s), moved cold, started again by the done-hook where it ended. When
        it does not stop nothing moves, and it runs on. A request waits REQUEST_STOP_WAIT s
        for that stop at most (a proxy in front of PegaProx ends it at 60 s, say): then the
        answer is the task of the stop (stop_task) and the move follows in a job of its own."""
        kind = 'VM' if ref['itype'] == 'virtual-machine' else 'CT'
        upid = None
        try:
            resp = client.put(instance_path(ref['name'], 'state'),
                              {'action': 'stop', 'force': False, 'timeout': RESTART_SHUTDOWN}, project=ref['project'])
        except IncusError as e:
            if not (e.status is None and e.code in LOST_CODES):
                return dict(_failure(f'{kind} {ref["vmid"]} could not be shut down for its move: {e.message}',
                                     e.status if e.status in (400, 403, 404, 409) else 502), code='INCUS_STOP_FAILED')
            # its answer was lost: whether it stops is read back below, it is not sent again
        else:
            upid = self._track_op(resp, 'shutdown', ref, look['source'], user=user, ip=ip)
        deadline = time.monotonic() + RESTART_SHUTDOWN + STOP_GRACE
        first = min(deadline, time.monotonic() + REQUEST_STOP_WAIT) if _in_request() else deadline
        stopped = self._mig_wait_stopped(client, ref, upid, first)
        if stopped is False and first < deadline:
            from pegaprox.core import ha
            threading.Thread(target=ha.as_job(self._mig_after_stop, f"move of {ref['name']} after its shutdown"),
                             args=(ref, look, warnings, user, ip, upid, deadline), daemon=True).start()
            self.logger.info(f"Move with restart of {ref['project']}/{ref['name']}: it is still shutting down, the "
                             f"move to {look['target_name']} follows once it is down")
            return {'success': True, 'task': upid, 'data': upid, 'stop_task': upid, 'target': look['target_name'],
                    'warnings': warnings,
                    'message': f"{kind} {ref['vmid']} is shutting down: it moves to {look['target_name']} once it is "
                               f"down and starts there (nothing moves when it does not stop within "
                               f"{RESTART_SHUTDOWN} s)"}
        return self._mig_stopped_then(client, ref, look, warnings, user, ip, upid, stopped)

    def _mig_after_stop(self, ref, look, warnings, user, ip, upid, deadline):
        """The rest of a move with restart a request handed on: the wait for the stop, then
        the move. Never raises; what it did is in the log and the task list."""
        what = f"{ref['project']}/{ref['name']}"
        try:
            client = self._client
            if client is None:
                self.logger.warning(f'Move with restart of {what}: the cluster is not connected, nothing was moved')
                return
            # what did not go is logged where it was refused
            self._mig_stopped_then(client, ref, look, warnings, user, ip, upid,
                                   self._mig_wait_stopped(client, ref, upid, deadline))
        except Exception as e:
            self.logger.error(f'Move with restart of {what} after its shutdown broke off: '
                              f'{_text(f"{type(e).__name__}: {e}", 300)}')

    def _mig_stopped_then(self, client, ref, look, warnings, user, ip, upid, stopped):
        """The move once the wait for the stop ended: sent when it stopped, else nothing."""
        kind = 'VM' if ref['itype'] == 'virtual-machine' else 'CT'
        if stopped is not True:
            text = (f'{kind} {ref["vmid"]} did not shut down within {RESTART_SHUTDOWN} s, nothing was moved'
                    + ('' if stopped is False else f': {stopped}'))
            self.logger.warning(f"Move with restart of {ref['project']}/{ref['name']}: {text}")
            return dict(_failure(text, 409), code='INCUS_STOP_FAILED', task=upid)
        # MK Dec 2026 - the member was asked before the shutdown, which took a while: asked again, a
        # move to one that went into maintenance or offline meanwhile is not sent
        target = look['target_name']
        m, bad = self._mig_member(client, target)
        status = _text((m or {}).get('status'), 32)
        if bad or status != 'Online' or target in self.nodes_in_maintenance:
            held = status in MAINTENANCE_STATES or target in self.nodes_in_maintenance
            why = bad['error'] if bad else f'{target} is {"in maintenance" if held else status.lower() or "no member"} now'
            self.logger.warning(f"Move with restart of {ref['project']}/{ref['name']}: not sent, {why}")
            started = self._mig_start_again(ref, user, ip) is not False
            after = (f'starts again on {look["source"]}' if started else
                     f'stays stopped on {look["source"]}, its start failed (see the audit log)')
            return dict(_failure(f'Nothing was moved, {kind} {ref["vmid"]} {after}: {why}', 502 if bad else 409),
                        code='INCUS_UNREAD' if bad else 'INCUS_TARGET_MAINTENANCE' if held else 'INCUS_TARGET_OFFLINE',
                        task=upid)
        got = self._mig_send(client, ref, look, False, True, warnings, user, ip)
        if upid:
            got['stop_task'] = upid
        return got

    def _mig_wait_stopped(self, client, ref, upid, deadline):
        """True once the guest is stopped, False when the deadline passed with it running, a
        text when its stop failed."""
        from pegaprox.utils.concurrent import clock_now
        if upid:
            try:
                op = client.wait(upid, timeout=max(1.0, deadline - time.monotonic()), check=False)
                if int(op.get('status_code') or 0) >= 400:
                    return _text(op.get('err'), 200) or 'its stop failed'
            except IncusError as e:
                self.logger.debug(f"Waiting for the stop of {ref['name']}: {e.message}")
        while True:
            where = self._mig_where(ref)
            if where is not None and where[1] == 'Stopped':
                return True
            clock_now()
            if time.monotonic() >= deadline or self.stop_event.is_set():
                return False
            self.stop_event.wait(1.0)

    def _mig_lost(self, client, ref, look, extra, warnings, user, ip, before, recover=True, where=None):
        """The move got no answer: it is not sent again. Where the guest is and what the
        operation list says tell what happened (before: the operation ids listed right before
        it was sent, None when not read). recover: a guest shut down for it whose place cannot
        be read is read again later (_mig_recover)."""
        what = f"{'VM' if ref['itype'] == 'virtual-machine' else 'CT'} {ref['vmid']}"
        self.logger.warning(f"Move of {ref['project']}/{ref['name']}: Incus did not answer, it is not sent again")
        where = where or self._mig_where(ref)
        if where is None:
            later = ''
            if extra.get('restart') and not recover:
                self._mig_not_started(ref, user, ip, 'where it is after its move could not be read')
            elif extra.get('restart'):
                # it was shut down for this move: a job of its own reads it again and settles it
                from pegaprox.core import ha
                threading.Thread(target=ha.as_job(self._mig_recover, f"start of {ref['name']} after its move"),
                                 args=(ref, look, extra, warnings, user, ip, before), daemon=True).start()
                later = ', it starts again once it can be read'
            return dict(_failure(f'Incus did not answer the move of {what}, and where it is now cannot be read: it was '
                                 f'not sent again, look at the guest before you retry{later}', 504),
                        code='INCUS_MOVE_UNKNOWN')
        op = self._mig_find_op(client, ref, before)
        if op is not None and int(op.get('status_code') or 0) == 200 and where[0] != extra['to']:
            # MK Dec 2026 - a move that went through and left the guest elsewhere is the one before this
            where = self._mig_where(ref) or where
            if where[0] != extra['to']:
                op = None
        if op is not None:
            # followed as if the 202 had come: its done-hook reads where it ended
            upid = self._track_op(IncusResponse('async', 202, 103, op, None, op['id']), MIGRATE_ACTION, ref,
                                  look['source'], user=user, ip=ip, extra=extra)
            if int(op.get('status_code') or 0) >= 400:
                return dict(_failure(f'The move of {what} failed: {_text(op.get("err"), 300) or "no reason given"}',
                                     400), code='INCUS_OP_FAILED', task=upid)
            return {'success': True, 'task': upid, 'data': upid, 'target': extra['to'], 'warnings': warnings,
                    'message': f'Incus did not answer the move of {what}, it took it (it was not sent again)'}
        if where[0] == extra['to']:
            # it moved, and its operation is listed no more
            self._mig_done({'_ref': dict(ref), '_extra': extra, 'status': 'OK', 'pegaprox_user': user, '_ip': ip},
                           None)
            return {'success': True, 'task': None, 'data': None, 'target': extra['to'], 'warnings': warnings,
                    'message': f'Incus did not answer the move of {what}, it is on {extra["to"]} now (it was not '
                               f'sent again)'}
        if extra.get('restart'):
            self._mig_start_again(ref, user, ip)
        return dict(_failure(f'Incus did not answer the move of {what}, and it is still on {where[0]} with no move '
                             f'under way: it was not sent again, try once more', 504), code='INCUS_MOVE_LOST')

    def _mig_recover(self, ref, look, extra, warnings, user, ip, before):
        """A move with restart whose answer was lost while the guest could not be read: read
        again for a while (RECOVER_WAITS), then settled as _mig_lost settles it, never sent
        again. One that stays unread is logged and audited as not started."""
        from pegaprox.utils.concurrent import clock_now
        for pause in RECOVER_WAITS:
            clock_now()
            if self.stop_event.wait(pause):
                break
            client = self._client
            where = self._mig_where(ref) if client is not None else None
            if where is not None:
                # MK Dec 2026 - with what it read: one more read here that failed gave the guest up
                self._mig_lost(client, ref, look, extra, warnings, user, ip, before, recover=False, where=where)
                return
        self._mig_not_started(ref, user, ip, 'where it is after its move could not be read')

    def _mig_find_op(self, client, ref, before, unread=None, ops=None):
        """The operation of a move Incus lists for the guest (a running one first), None. MK Dec
        2026 - only one that was not listed right before this move went out (`before`, the ids
        then): a move of the CLI that still runs, or the one before, is not this one. None when
        that list was not read, nothing tells this move's apart then.

        unread: answered instead of None when the list tells nothing: not read now, or not read
        before the move went out while a move of the guest runs (a disk move holds its guest on
        that, see _pool_lost). ops: what _mig_move_ops read already, read here when not given."""
        if before is None and unread is None:
            return None
        ops = self._mig_move_ops(client, ref) if ops is None else ops
        if ops is UNREAD:
            return unread
        with self._task_lock:
            # MK Dec 2026 - the operation of a move PegaProx followed already is that move's, not this one
            ours = set(self._ops)
        found, best = None, None
        for op in ops:
            if op['id'] in ours or before is not None and op['id'] in before:
                continue
            if before is None:
                # whose it is cannot be told: one that runs keeps it unknown, one that ended is old
                if op_code(op) < 200:
                    return unread
                continue
            # a running one first, else the newest
            key = (op_code(op) < 200, _epoch(op.get('created_at')) or 0)
            if found is None or key > best:
                found, best = op, key
        return found

    def _mig_move_ops(self, client, ref):
        """The move operations Incus lists now that name the guest of ref, ended ones too;
        UNREAD when the list was not read (an answer that is no list counts as not read)."""
        try:
            groups = client.get(api_path('operations'), project=ref['project'], recursion=1)
        except IncusError:
            return UNREAD
        if not isinstance(groups, dict):
            return UNREAD
        return [op for ops in groups.values() if isinstance(ops, list) for op in ops
                if isinstance(op, dict) and valid_operation_id(op.get('id')) and op_code(op) is not None
                and op.get('description') in MOVE_OPS and names_guest(op, ref)]

    def _mig_where(self, ref):
        """(member, status) of the guest of ref as Incus has it now; None when it cannot be
        read or the name holds another guest."""
        client = self._client
        if client is None:
            return None
        try:
            inst = client.get(instance_path(ref['name']), project=ref['project'])
        except IncusError:
            return None
        cfg = inst.get('config') if isinstance(inst, dict) and isinstance(inst.get('config'), dict) else {}
        if str(cfg.get('volatile.uuid') or '').lower() != ref['uuid']:
            return None
        return self.node_of(inst.get('location')), _text(inst.get('status'), 32)

    # -- after the move ------------------------------------------------------------------

    def _mig_done(self, task, op):
        """Done-hook of a move: where the guest ended, read back (into _extra ended_on and the
        cache); and one that moved with restart starts again where it is, also when the move
        failed. Nothing is retired: the vmid stays with the uuid."""
        ref, extra = task.get('_ref'), task.get('_extra')
        if not ref or not isinstance(extra, dict):
            return
        where = self._mig_where(ref)
        extra['ended_on'] = where[0] if where else None
        what = f"{ref['project']}/{ref['name']}"
        if where is None:
            self.logger.warning(f'After its move {what} could not be read back')
        else:
            self._mig_landed(ref, where[0])
            if task.get('status') == 'OK' and where[0] != extra.get('to'):
                self.logger.warning(f"The move of {what} ended OK and it is on {where[0]}, not on {extra.get('to')}")
            elif task.get('status') != 'OK' and where[0] == extra.get('to'):
                self.logger.warning(f'The move of {what} did not end OK, and it is on {where[0]} all the same')
        if extra.get('restart') and (where is None or where[1] == 'Stopped'):
            from pegaprox.core import ha
            # the follower is no request: a write of it is a job of its own
            ha.as_job(self._mig_start_again, f"start of {ref['name']} after its move")(
                ref, task.get('pegaprox_user'), task.get('_ip'))

    def _mig_landed(self, ref, node):
        """The member a guest is on now into the cache and its row, before the next pass."""
        api = self._member_api_name(node) or node
        with self._cache_lock:
            g = (self._cache.get('guests') or {}).get(ref['vmid'])
            if g is None or g.uuid != ref['uuid']:
                return
            g.location = api
        held = self._vm_resources_cache
        if held is None:
            return
        rows = [dict(r, node=node) if r.get('vmid') == ref['vmid'] else r for r in held[1]]
        if self._vm_resources_cache is held:
            self._vm_resources_cache = (held[0], rows)

    def _mig_start_again(self, ref, user=None, ip=None, where=None):
        """Start a guest PegaProx shut down for its move with restart, wherever it is now: the
        operation id (None when Incus answered at once), False when no start went through.
        Never raises: one that does not start is logged and audited, it stays stopped. where:
        (member, status) of a read just made with the uuid checked, read here when not given."""
        what = f"{ref['project']}/{ref['name']} (vmid {ref['vmid']})"
        client, why = self._client, None
        # MK Dec 2026 - the start goes by name: only while that name still holds this guest (its uuid)
        if where is None:
            where = self._mig_where(ref) if client is not None else None
        if client is None:
            why = 'the cluster is not connected'
        elif where is None:
            why = 'it could not be read, or its name holds another guest now'
        else:
            try:
                resp = client.put(instance_path(ref['name'], 'state'), {'action': 'start'}, project=ref['project'])
            except IncusError as e:
                why = e.message
            except Exception as e:
                # refused at the exit: what refused the move refuses this too
                why = _text(f'{type(e).__name__}: {e}', 300)
            else:
                upid = self._track_op(resp, 'start', ref, where[0], user=user, ip=ip)
                self.logger.info(f'{what} is started again after its move -> operation {upid or "done"}')
                return upid
        return self._mig_not_started(ref, user, ip, why)

    def _mig_not_started(self, ref, user, ip, why):
        """Log and audit a guest shut down for its move that is not started again. False."""
        what = f"{ref['project']}/{ref['name']} (vmid {ref['vmid']})"
        self.logger.error(f'{what} was shut down for its move and could not be started again: {why}')
        try:
            from pegaprox.utils.audit import log_audit
            log_audit(user or 'system', 'vm.start_failed', f'{what} was shut down for its move and did not start '
                      f'again: {why}', ip_address=ip, cluster=getattr(self.config, 'name', None) or self.id,
                      cluster_id=self.id, severity='warning')
        except Exception as e:
            self.logger.warning(f'The failed start of {what} was not audited: {type(e).__name__}')
        return False

    # -- Move Disk: the root disk to another pool ----------------------------------------

    def move_root_pool(self, vmid, vm_type, pool, *, restart=False, drop_backups=(), disk=None, caller=None,
                       busy=None):
        """Move the root disk of the guest of vmid to the pool `pool` of its member (module
        docstring). disk: the device the caller named (root or rootfs, or the device's name),
        None for the root disk; a disk that is no root disk is refused, a custom volume moves
        on its own (move_volume). restart: a running guest is shut down, moved and started
        again. drop_backups: the names of its backups that may go (Incus deletes them with
        the move), as the caller was shown them; a backup it does not name refuses the move,
        at the first read and at the last one before the POST. busy():
        the id of a running migration of the guest to another cluster, None for none (asked
        once pool_move_running() names this move, see there).
        {'success': True, 'task', 'data', 'message', 'warnings'[, 'backups_dropped',
        'stop_task']} or a failure dict with http_status and code; INCUS_HAS_BACKUPS and
        INCUS_XHM_BACKUP carry 'backups', the names of the guest's backups."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        if caller.confined:
            return pol.Refusal('A caller confined to part of the cluster moves no disk: the move stops and starts '
                               'the guest and rewrites where its disk lives', 'INCUS_CONFINED').result()
        drop = pol.drop_names(drop_backups)
        if not isinstance(restart, bool) or drop is None:
            return dict(_failure(f'restart is true or false, and {pol.DROP_RULE}', 400), code=pol.BAD_REQUEST)
        if vm_type not in ('qemu', 'lxc'):
            return _failure(f'Unknown guest type: {_text(vm_type, 40)}', 400)
        if not valid_name(pool):
            return dict(_failure('Invalid storage pool name', 400), code=pol.BAD_REQUEST, field='storage')
        if disk is not None and not pol.valid_device_name(disk):
            return dict(_failure('Invalid disk name', 400), code=pol.BAD_REQUEST, field='disk')
        inst, _etag, ref, err = self._fetch_guest(vmid, vm_type)
        if err:
            return err
        client = self._client
        if client is None:
            return _failure('The Incus cluster is not connected', 503)
        look = self._pool_look(client, inst, ref, pool, disk)
        if look.get('success') is False:
            return look
        kind = 'VM' if ref['itype'] == 'virtual-machine' else 'CT'
        # MK Dec 2026 - the names the caller sent, not every backup read now: one made after its read went unnamed
        refused = self._pool_backups_refusal(ref, look['backups'], drop)
        if refused:
            return refused
        status = inst.get('status')
        if status == 'Frozen':
            return dict(_failure(f'{kind} {vmid} is paused: resume or stop it before its disk moves', 409),
                        code='INCUS_RUNNING')
        if status in _UP and not restart:
            # D13: a disk moves cold, Incus moves a running one only with a member change
            return dict(_failure(f'{kind} {vmid} is running: its disk moves cold, move it with restart (shut down, '
                                 f'moved, started again)', 409), code='INCUS_RUNNING')
        if status not in _UP + ('Stopped',):
            now = _text(status, 32).lower() or 'in no known state'
            return dict(_failure(f'{kind} {vmid} is {now} right now: its disk moves once it is running or stopped',
                                 409), code='INCUS_RUNNING')
        warnings = []
        if look['backups']:
            warnings.append(f'Its backups ({named(look["backups"])}) go with the move: Incus deletes them')
        extra = {'from': look['from'], 'to': pool, 'device': look['device'], 'node': look['node'],
                 'restart': status in _UP, 'backups': list(look['backups'])}
        user, ip = _requester()
        # MK Dec 2026 - one Move Disk of a guest at a time: a second one beside a move whose outcome
        # was not known yet got a recovery of its own, and both held and started the guest
        held = self._pool_hold(ref['vmid'], 1, unless_held=True)
        if held:
            task = '' if held == 'pending' else f' (task {held})'
            return dict(_failure(f'Another disk move of {kind} {vmid} is under way{task}: move its disk once that '
                                 f'has ended', 409), code='INCUS_DISK_MOVING')
        try:
            # MK Dec 2026 - asked once the hold is up: a migration that starts after this sees the hold
            mid = busy() if callable(busy) else None
            if mid:
                return dict(_failure(f'{kind} {vmid} is moving to another cluster (migration {mid}): move its disk '
                                     f'once that has ended', 409), code='XHM_SOURCE_BUSY', migration_id=mid)
            if extra['restart']:
                return self._pool_restart(client, ref, extra, warnings, user, ip)
            return self._pool_send(client, ref, extra, warnings, user, ip)
        finally:
            self._pool_hold(ref['vmid'], -1)

    def pool_move_running(self, vmid):
        """The operation of a Move Disk of the guest vmid while it runs, 'pending' from its last
        check until that operation is sent and followed (a shutdown first, a lost answer read
        back), None for none: a move across hypervisors does not start meanwhile (the pool move
        would take its temporary backup along, and its export would read a volume that moves).
        One with restart counts until its done-hook started the guest again."""
        with self._task_lock:
            return self._pool_running(vmid)

    def _pool_running(self, vmid):
        """pool_move_running(vmid), under _task_lock."""
        for upid, ent in self._ops.items():
            if ent.get('_action') != POOL_ACTION or ent.get('vmid') != vmid:
                continue
            extra = ent.get('_extra') if isinstance(ent.get('_extra'), dict) else {}
            if ent.get('status') == 'running':
                return upid
            # MK Dec 2026 - the task says it ended before its done-hook starts the guest: until
            # then a migration found it stopped and moved it cold beside that start
            if extra.get('restart') and not extra.get('restart_done') and ent.get('_done_at') \
                    and self._wall() - ent['_done_at'] < RESTART_HOLD:
                return upid
        if (self.__dict__.get('_pool_holds') or {}).get(vmid):
            return 'pending'
        return None

    def _pool_hold(self, vmid, n, unless_held=False):
        """A Move Disk of vmid into (n=1) or out of (n=-1) the time pool_move_running() names
        it as pending. MK Dec 2026 - the migration checked for an operation of the move only,
        and a shutdown of up to 120 s came before it. unless_held: nothing is held while
        pool_move_running() names a move already, that is answered instead (None otherwise)."""
        with self._task_lock:
            if unless_held:
                running = self._pool_running(vmid)
                if running:
                    return running
            holds = self.__dict__.setdefault('_pool_holds', {})
            holds[vmid] = holds.get(vmid, 0) + n
            if holds[vmid] <= 0:
                del holds[vmid]
        return None

    @contextmanager
    def pool_guard(self, vmid):
        """The lock of the guest vmid that a backup through PegaProx holds from its check of
        pool_move_running() to its POST, and the last read of a Move Disk (its backups, the
        operation list) to the POST of the move. MK Dec 2026 - a backup that passed that check
        just before the hold was set went out after that read, and the move deleted it."""
        with self._task_lock:
            guards = self.__dict__.setdefault('_pool_guards', {})
            ent = guards.setdefault(vmid, [threading.Lock(), 0])
            ent[1] += 1
        try:
            with ent[0]:
                yield
        finally:
            with self._task_lock:
                ent[1] -= 1
                if ent[1] <= 0 and guards.get(vmid) is ent:
                    del guards[vmid]

    def _pool_job(self, fn, what, ref, *args):
        """fn(ref, *args) as a job of its own that holds the move as pending until it ends."""
        from pegaprox.core import ha

        def held():
            try:
                fn(ref, *args)
            finally:
                self._pool_hold(ref['vmid'], -1)
        self._pool_hold(ref['vmid'], 1)
        try:
            threading.Thread(target=ha.as_job(held, what), daemon=True).start()
        except BaseException:
            self._pool_hold(ref['vmid'], -1)
            raise

    def _pool_look(self, client, inst, ref, pool, disk):
        """{'device', 'from', 'to', 'node', 'backups'} of a pool move of the guest's root disk,
        read now (the backups from Incus), or a failure dict."""
        kind, vmid = ('VM' if ref['itype'] == 'virtual-machine' else 'CT'), ref['vmid']
        devs = inst.get('expanded_devices') if isinstance(inst.get('expanded_devices'), dict) else {}
        if disk in (None, 'root', 'rootfs') and not (disk in devs and not pol.is_root(devs[disk])):
            name = next((n for n, d in sorted(devs.items()) if pol.is_root(d)), None)
            if name is None:
                return dict(_failure(f'{kind} {vmid} has no root disk', 409), code='INCUS_NO_DISK')
        elif disk in devs and isinstance(devs[disk], dict) and devs[disk].get('type') == 'disk':
            name = disk
        else:
            return dict(_failure(f'{kind} {vmid} has no disk {_text(disk, 64)}', 404), code='INCUS_NO_DISK')
        if not pol.is_root(devs[name]):
            return dict(_failure(f'{name} of {kind} {vmid} is no root disk: Move Disk moves the root disk of an Incus '
                                 f'guest, a custom volume moves on its own (the volume move of its pool)', 400),
                        code='INCUS_NOT_ROOT_DISK')
        old = devs[name].get('pool')
        if old == pool:
            return dict(_failure(f'The root disk of {kind} {vmid} is on {pool} already', 400), code='INCUS_SAME_POOL',
                        field='storage')
        if 'storage' not in self._step_ok:
            return dict(_failure('The storage pools of the cluster were not read yet', 503), code='INCUS_UNREAD')
        p = next((x for x in self._cache.get('pools') or () if x.get('name') == pool), None)
        if p is None or p.get('status') != 'Created':
            return dict(_failure(f'Storage pool {pool} not found', 404), code='INCUS_NO_POOL', field='storage')
        node = self.node_of(inst.get('location'))
        api = self._member_api_name(node)
        if self._clustered() and p.get('driver') not in self._remote_drivers() and p.get('locations') \
                and api not in p['locations']:
            return dict(_failure(f'Storage pool {pool} is not on {node}, the member {kind} {vmid} is on', 409),
                        code='INCUS_POOL_NOT_ON_MEMBER', field='storage')
        try:
            backups = self._mig_backups(client, ref)
        except IncusError as e:
            # not read is no "it has none": the move would delete them unasked
            return dict(_failure(f'The backups of {kind} {vmid} could not be read: {e.message}', 502),
                        code='INCUS_UNREAD')
        return {'device': name, 'from': old, 'to': pool, 'node': node, 'backups': backups}

    def _pool_backups_refusal(self, ref, backups, dropped):
        """The refusal of a pool move of a guest with these backups when only those in
        `dropped` may go, None when it may move. The temporary backup of a move across
        hypervisors never goes: that move reads it."""
        kind, vmid = ('VM' if ref['itype'] == 'virtual-machine' else 'CT'), ref['vmid']
        held = [b for b in backups if b.startswith(XHM_BACKUP_PREFIX)]
        if held:
            return dict(_failure(f'{kind} {vmid} has the temporary backup of a move to another hypervisor '
                                 f'({named(held)}): its disk moves once that move has ended (the backup expires on '
                                 f'its own within 6 hours)', 409), code='INCUS_XHM_BACKUP', backups=list(backups))
        left = [b for b in backups if b not in dropped]
        if left:
            return dict(_failure(f'{kind} {vmid} has backups ({named(left)}), and a pool move deletes them: name them '
                                 f'in drop_backups to let them go, or export them first', 409),
                        code='INCUS_HAS_BACKUPS', backups=list(backups))
        return None

    def _pool_restart(self, client, ref, extra, warnings, user, ip):
        """A running guest whose disk moves: shut down (once, cleanly, at most RESTART_SHUTDOWN
        s), moved, started again by the done-hook. As _mig_restart: a request waits
        REQUEST_STOP_WAIT s for the stop at most, then a job of its own goes on."""
        kind = 'VM' if ref['itype'] == 'virtual-machine' else 'CT'
        upid = None
        try:
            resp = client.put(instance_path(ref['name'], 'state'),
                              {'action': 'stop', 'force': False, 'timeout': RESTART_SHUTDOWN}, project=ref['project'])
        except IncusError as e:
            if not (e.status is None and e.code in LOST_CODES):
                return dict(_failure(f'{kind} {ref["vmid"]} could not be shut down for its disk move: {e.message}',
                                     e.status if e.status in (400, 403, 404, 409) else 502), code='INCUS_STOP_FAILED')
            # its answer was lost: whether it stops is read back below, it is not sent again
        else:
            upid = self._track_op(resp, 'shutdown', ref, extra['node'], user=user, ip=ip)
        deadline = time.monotonic() + RESTART_SHUTDOWN + STOP_GRACE
        first = min(deadline, time.monotonic() + REQUEST_STOP_WAIT) if _in_request() else deadline
        stopped = self._mig_wait_stopped(client, ref, upid, first)
        if stopped is False and first < deadline:
            self._pool_job(self._pool_after_stop, f"disk move of {ref['name']} after its shutdown", ref, extra,
                           warnings, user, ip, upid, deadline)
            return {'success': True, 'task': upid, 'data': upid, 'stop_task': upid, 'warnings': warnings,
                    'message': f"{kind} {ref['vmid']} is shutting down: its disk moves to {extra['to']} once it is "
                               f"down, then it starts again (nothing moves when it does not stop within "
                               f"{RESTART_SHUTDOWN} s)"}
        return self._pool_stopped_then(client, ref, extra, warnings, user, ip, upid, stopped)

    def _pool_after_stop(self, ref, extra, warnings, user, ip, upid, deadline):
        """The rest of a disk move with restart a request handed on. Never raises."""
        what = f"{ref['project']}/{ref['name']}"
        try:
            client = self._client
            if client is None:
                self.logger.warning(f'Disk move of {what}: the cluster is not connected, nothing was moved')
                return
            self._pool_stopped_then(client, ref, extra, warnings, user, ip, upid,
                                    self._mig_wait_stopped(client, ref, upid, deadline))
        except Exception as e:
            self.logger.error(f'Disk move of {what} after its shutdown broke off: '
                              f'{_text(f"{type(e).__name__}: {e}", 300)}')

    def _pool_stopped_then(self, client, ref, extra, warnings, user, ip, upid, stopped):
        """The disk move once the wait for the stop ended: sent when it stopped and has no
        backup the caller did not let go (one made while it shut down, by a schedule, say),
        else nothing and it starts again."""
        kind = 'VM' if ref['itype'] == 'virtual-machine' else 'CT'
        if stopped is not True:
            text = (f'{kind} {ref["vmid"]} did not shut down within {RESTART_SHUTDOWN} s, its disk was not moved'
                    + ('' if stopped is False else f': {stopped}'))
            self.logger.warning(f"Disk move of {ref['project']}/{ref['name']}: {text}")
            return dict(_failure(text, 409), code='INCUS_STOP_FAILED', task=upid)
        got = self._pool_send(client, ref, extra, warnings, user, ip)
        if upid:
            got['stop_task'] = upid
            if not got.get('success'):
                got.setdefault('task', upid)
        return got

    def _pool_send(self, client, ref, extra, warnings, user, ip):
        """Send the pool move once and follow its operation as the task. Its backups and the
        operation list are read again first (_pool_last_look), under the guest's pool_guard
        with the POST: what refuses there sends nothing, and a guest shut down for it starts
        again."""
        kind = 'VM' if ref['itype'] == 'virtual-machine' else 'CT'
        failed = resp = None
        with self.pool_guard(ref['vmid']):
            refused, before = self._pool_last_look(client, ref, extra)
            if not refused:
                self.on_op_done(POOL_ACTION, self._pool_done)
                self.read_guests_before_ok(POOL_ACTION)
                try:
                    resp = client.post(instance_path(ref['name']), {'migration': True, 'pool': extra['to']},
                                       project=ref['project'])
                except Exception as e:
                    failed = e
        if refused:
            self.logger.warning(f"Disk move of {ref['project']}/{ref['name']}: not sent, {refused['error']}")
            if not extra['restart']:
                return refused
            started = self._mig_start_again(ref, user, ip) is not False
            after = 'it starts again' if started else 'it stays stopped, its start failed (see the audit log)'
            return dict(refused, error=f'Nothing was moved and {after}: {refused["error"]}')
        if isinstance(failed, IncusError):
            if failed.status is None and failed.code in LOST_CODES:
                return self._pool_lost(client, ref, extra, warnings, user, ip, before)
            self.logger.warning(f"Disk move of {ref['project']}/{ref['name']} to {extra['to']} refused: "
                                f"{failed.message}")
            if extra['restart']:
                self._mig_start_again(ref, user, ip)
            return _fail(failed, f"The disk move of {kind} {ref['vmid']}")
        if failed is not None:
            # refused at the exit (no HA or federation lease): nothing went out
            if extra['restart']:
                self._mig_start_again(ref, user, ip)
            raise failed
        upid = self._track_op(resp, POOL_ACTION, ref, extra['node'], user=user, ip=ip, extra=extra)
        if upid is None:
            self._pool_done({'_ref': dict(ref), '_extra': extra, 'status': 'OK', 'pegaprox_user': user, '_ip': ip},
                            None)
        self.logger.info(f"Disk move of {ref['project']}/{ref['name']} (vmid {ref['vmid']}) from {extra['from']} to "
                         f"{extra['to']}{' with restart' if extra['restart'] else ''} -> operation {upid or 'done'}")
        return self._pool_answer(ref, extra, warnings, upid, f"Disk move of {kind} {ref['vmid']} to {extra['to']} "
                                 f"started" + (' (shut down, it starts again once moved)' if extra['restart'] else ''))

    def _pool_last_look(self, client, ref, extra):
        """(refusal or None, the ids of the operations listed) of the read right before the
        POST of a pool move: a backup that is not among those the caller let go
        (extra['backups']: the first read's, each named in drop_backups), a backup of the
        guest that runs, or backups or an operation list that cannot be read refuse it.

        MK Dec 2026 - Incus deletes the backups with the move: one made after the first read (a
        schedule, another admin) was deleted unasked, and one whose operation still ran when the
        backups were read was not listed yet. One read of the list gives both that and the ids a
        lost answer is told apart by (op_ids)."""
        try:
            now = self._mig_backups(client, ref)
        except IncusError as e:
            return dict(_failure(f'its backups could not be read again: {e.message}', 502), code='INCUS_UNREAD'), None
        refused = self._pool_backups_refusal(ref, now, extra['backups'])
        if refused:
            return refused, None
        ops = op_list(client, project=ref['project'])
        if ops is None:
            return dict(_failure('the operation list could not be read: whether a backup of it is being made is not '
                                 'known', 502), code='INCUS_UNREAD'), None
        running = next((op for op in ops if op.get('description') == BACKUP_OP and op_code(op) is not None
                        and op_code(op) < 200 and names_guest(op, ref)), None)
        if running is not None:
            kind = 'VM' if ref['itype'] == 'virtual-machine' else 'CT'
            return dict(_failure(f'a backup of {kind} {ref["vmid"]} is being made (operation '
                                 f'{_text(running.get("id"), 64)}), and the move would delete it: move its disk once '
                                 f'it has ended', 409), code='INCUS_BACKUP_RUNNING'), None
        return None, {op['id'] for op in ops if isinstance(op.get('id'), str)}

    @staticmethod
    def _pool_answer(ref, extra, warnings, upid, message):
        out = {'success': True, 'task': upid, 'data': upid, 'warnings': warnings, 'message': message}
        if extra['backups']:
            out['backups_dropped'] = list(extra['backups'])
        return out

    def _pool_lost(self, client, ref, extra, warnings, user, ip, before, recover=True, where=None, op=None):
        """The pool move got no answer: it is not sent again. Where the disk is (`where`, read
        here when not given) and the operation of the move (`op`: an operation, None for none,
        UNREAD when the list tells nothing; read here on the first call, recover) tell what
        happened. While neither
        settles it the outcome is not known: no start is sent, and with recover a job reads
        both again until they tell (_pool_recover), the move held for a migration meanwhile."""
        what = f"{'VM' if ref['itype'] == 'virtual-machine' else 'CT'} {ref['vmid']}"
        self.logger.warning(f"Disk move of {ref['project']}/{ref['name']}: Incus did not answer, it is not sent again")
        where = where or self._pool_where(ref)
        if op is None and recover:
            op = self._mig_find_op(client, ref, before, unread=UNREAD)
        if op is not None and op is not UNREAD:
            # followed as if the 202 had come: its done-hook reads where the disk ended
            upid = self._track_op(IncusResponse('async', 202, 103, op, None, op['id']), POOL_ACTION, ref,
                                  extra['node'], user=user, ip=ip, extra=extra)
            if (op_code(op) or 0) >= 400:
                return dict(_failure(f'The disk move of {what} failed: {_text(op.get("err"), 300) or "no reason given"}',
                                     400), code='INCUS_OP_FAILED', task=upid)
            return self._pool_answer(ref, extra, warnings, upid, f'Incus did not answer the disk move of {what}, it '
                                                                 f'took it (it was not sent again)')
        if where is not None and where[0] == extra['to']:
            self._pool_done({'_ref': dict(ref), '_extra': extra, 'status': 'OK', 'pegaprox_user': user, '_ip': ip},
                            None)
            return self._pool_answer(ref, extra, warnings, None, f'Incus did not answer the disk move of {what}, its '
                                                                  f'disk is on {extra["to"]} now (it was not sent again)')
        if where is None or op is UNREAD:
            # MK Dec 2026 - an operation list that tells nothing is no "no move under way": nothing
            # starts and the hold stays until a read tells (it was given up after two minutes)
            later = ''
            if recover:
                self._pool_job(self._pool_recover, f"start of {ref['name']} after its disk move", ref, extra,
                               warnings, user, ip, before)
                later = (', it starts again once that is known' if extra['restart'] else
                         ', PegaProx reads it again until that is known') + ' and holds it meanwhile (no migration)'
            elif extra['restart']:
                self._mig_not_started(ref, user, ip, 'whether its disk moved could not be read')
            said = 'where its disk is now cannot be read' if where is None else \
                'whether a move of it runs cannot be read (the operation list)'
            return dict(_failure(f'Incus did not answer the disk move of {what}, and {said}: it was not sent again'
                                 f'{later}. Look at the guest and the operations of its project (incus operation '
                                 f'list) before you retry', 504), code='INCUS_MOVE_UNKNOWN')
        if extra['restart']:
            self._mig_start_again(ref, user, ip)
        return dict(_failure(f'Incus did not answer the disk move of {what}, and its disk is still on {where[0]} with '
                             f'no move under way: it was not sent again, try once more', 504), code='INCUS_MOVE_LOST')

    def _pool_rounds(self, slow):
        """The reads of a job that reads a guest again until a read settles it: a client after
        each of RECOVER_WAITS, then one every RECOVER_SLOW s (`slow` is logged once then).
        Ends when the manager stops."""
        from itertools import chain, repeat
        from pegaprox.utils.concurrent import clock_now
        for n, pause in enumerate(chain(RECOVER_WAITS, repeat(RECOVER_SLOW))):
            if n == len(RECOVER_WAITS):
                self.logger.warning(slow)
            clock_now()
            if self.stop_event.wait(pause):
                return
            client = self._client
            if client is not None:
                yield client

    def _pool_recover(self, ref, extra, warnings, user, ip, before):
        """A disk move whose outcome is not known (its answer lost, and the guest or the
        operation list not read): both read again (_pool_rounds) until they settle it
        (_pool_lost with what was read), never sent again. It stays held for a migration
        meanwhile and no start is sent; a guest that is gone for good (_pool_gone) ends it, and
        so does the manager stopping (a guest shut down for the move is audited as not started
        then)."""
        what = f"{ref['project']}/{ref['name']}"
        for client in self._pool_rounds(f'Disk move of {what}: whether it moved is still not known, the guest stays '
                                        f'held (no migration, no start) and is read again every {RECOVER_SLOW:.0f} s'):
            where = self._pool_where(ref, gone=True)
            ops = self._mig_move_ops(client, ref)
            if where == 'gone':
                if self._pool_gone(client, ref, ops):
                    self.logger.warning(f'Disk move of {what}: the guest is gone (or its name holds another), nothing '
                                        f'to settle')
                    if extra['restart']:
                        self._mig_not_started(ref, user, ip, 'it is gone after its disk move, or its name holds '
                                                             'another guest')
                    return
                # MK Dec 2026 - Incus deletes the original before it renames the copy back: a 404
                # while a move of it may run is no guest that is gone
                where = None
            op = self._mig_find_op(client, ref, before, unread=UNREAD, ops=ops)
            if op is not None and op is not UNREAD or where is not None and (op is None or where[0] == extra['to']):
                self._pool_lost(client, ref, extra, warnings, user, ip, before, recover=False, where=where, op=op)
                return
        if extra['restart']:
            self._mig_not_started(ref, user, ip, 'whether its disk moved could not be read')

    def _pool_gone(self, client, ref, ops):
        """Whether the guest of ref, whose name answered 404 or holds another guest, is gone for
        good: only when the operation list was read (ops, of _mig_move_ops) and names no move of
        it that runs, and no copy of its disk move (move-of-<n>) carries its uuid.

        MK Dec 2026 - in the move window of Incus 7.0.2 (the copy made, the original deleted,
        the copy not renamed back yet) the name answers 404: that was taken as gone, the hold
        went and a guest shut down for the move stayed stopped."""
        from pegaprox.core.incus_tasks import instance_of
        if ops is UNREAD or any(op_code(op) < 200 for op in ops):
            return False
        try:
            urls = client.get(api_path('instances'), project=ref['project'], max_bytes=LIST_CAP)
        except IncusError:
            return False
        if not isinstance(urls, list):
            return False
        copies = [hit[0] for hit in (instance_of(u) for u in urls) if hit and hit[0].startswith(POOL_COPY)]
        if len(copies) > COPIES_READ:
            return False
        for name in copies:
            try:
                inst = client.get(instance_path(name), project=ref['project'])
            except IncusError as e:
                if e.status == 404:
                    continue
                return False
            cfg = inst.get('config') if isinstance(inst, dict) and isinstance(inst.get('config'), dict) else {}
            if str(cfg.get('volatile.uuid') or '').lower() == ref['uuid']:
                return False
        return True

    def _pool_where(self, ref, gone=False):
        """(pool of its root disk, status, member) of the guest of ref as Incus has it now;
        None when it cannot be read or the name holds another guest (with gone: 'gone' for
        that, and when Incus says it is not there; whether it is gone for good, _pool_gone)."""
        client = self._client
        if client is None:
            return None
        try:
            inst = client.get(instance_path(ref['name']), project=ref['project'])
        except IncusError as e:
            return 'gone' if gone and e.status == 404 else None
        if not isinstance(inst, dict):
            return None
        cfg = inst.get('config') if isinstance(inst.get('config'), dict) else {}
        if str(cfg.get('volatile.uuid') or '').lower() != ref['uuid']:
            return 'gone' if gone else None
        devs = inst.get('expanded_devices') if isinstance(inst.get('expanded_devices'), dict) else {}
        root = next((d for _n, d in sorted(devs.items()) if pol.is_root(d)), {})
        return _text(root.get('pool'), 64) or None, _text(inst.get('status'), 32), self.node_of(inst.get('location'))

    def _pool_done(self, task, op):
        """Done-hook of a disk move: where the root disk ended, read back (into _extra
        ended_on); a guest that moved with restart starts again, also when the move failed,
        with that read. One that cannot be read then is read again by a job of its own that
        holds it until a read tells (_pool_start_later)."""
        ref, extra = task.get('_ref'), task.get('_extra')
        if not ref or not isinstance(extra, dict) or 'to' not in extra:
            return
        where = self._pool_where(ref)
        extra['ended_on'] = where[0] if where else None
        what = f"{ref['project']}/{ref['name']}"
        if where is None:
            self.logger.warning(f'After its disk move {what} could not be read back')
        elif task.get('status') == 'OK' and where[0] != extra['to']:
            self.logger.warning(f"The disk move of {what} ended OK and its root disk is on {where[0]}, not on "
                                f"{extra['to']}")
        elif task.get('status') != 'OK' and where[0] == extra['to']:
            self.logger.warning(f"The disk move of {what} did not end OK, and its root disk is on {where[0]} all the "
                                f"same")
        try:
            if extra.get('restart') and where is None:
                # MK Dec 2026 - no start can be sent to a guest that was not read (its uuid not
                # checked), and none was sent once it could be: it is read again, held meanwhile
                self._pool_job(self._pool_start_later, f"start of {ref['name']} after its disk move", ref, extra,
                               task.get('pegaprox_user'), task.get('_ip'))
            elif extra.get('restart') and where[1] == 'Stopped':
                from pegaprox.core import ha
                ha.as_job(self._mig_start_again, f"start of {ref['name']} after its disk move")(
                    ref, task.get('pegaprox_user'), task.get('_ip'), where=(where[2], where[1]))
        finally:
            extra['restart_done'] = True

    def _pool_start_later(self, ref, extra, user, ip):
        """A guest shut down for its disk move that could not be read when the move ended (or
        its name held another guest): read again (_pool_rounds) until a read tells, held for a
        migration meanwhile (_pool_job). Started where it is once it reads stopped, its uuid
        checked; audited as not started once it is gone for good (_pool_gone) or the manager
        stops."""
        what = f"{ref['project']}/{ref['name']}"
        for client in self._pool_rounds(f'Disk move of {what}: the guest still cannot be read after its move, it stays '
                                        f'held (no migration) and is read again every {RECOVER_SLOW:.0f} s'):
            where = self._pool_where(ref, gone=True)
            if where == 'gone':
                if self._pool_gone(client, ref, self._mig_move_ops(client, ref)):
                    self._mig_not_started(ref, user, ip, 'it is gone after its disk move, or its name holds another '
                                                         'guest')
                    return
                continue
            if where is None:
                continue
            extra['ended_on'] = where[0]
            if where[1] == 'Stopped':
                self._mig_start_again(ref, user, ip, where=(where[2], where[1]))
            else:
                self.logger.info(f'{what} is {where[1].lower() or "in no known state"} after its disk move: it is '
                                 f'not started again')
            return
        self._mig_not_started(ref, user, ip, 'it could not be read after its disk move')
