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

Read before a move: the guest and its backups, the member it goes to (now, not from the
cache) and the custom volumes of its local disks. Every move is refused without a Caller
(403, fail closed); vm.migrate on the guest and the target node were checked by the route.
"""

import threading
import time

from pegaprox.core import incus_policy as pol
from pegaprox.core.incus_client import (
    IncusError, IncusNameError, IncusResponse, api_path, instance_path, member_path, pool_path, valid_member,
    valid_name, valid_operation_id, volume_path,
)
from pegaprox.core.incus_guests import _epoch, _failure, _requester, _text

MIGRATE_ACTION = 'migrate'
NETWORK_CONFLICT = 'INCUS_NETWORK_CONFLICT'  # a running namesake of another project on a shared network
RESTART_SHUTDOWN = 120          # seconds Incus has to shut down a guest that moves with restart
STOP_GRACE = 15.0               # what the wait for that stop adds
REQUEST_STOP_WAIT = 20.0        # what a request waits for that stop, the rest is a job of its own
RECOVER_WAITS = (5, 10, 20, 30, 60)     # a guest shut down for a move whose answer was lost is read again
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
            ('Instance must be stopped for a stateless move', 409, 'INCUS_RUNNING'))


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


def op_ids(client, **query):
    """The ids of the operations Incus lists now (query: project= or all_projects=), None when
    the list was not read. MK Dec 2026 - read right before a write whose answer may get lost:
    what was listed then is no operation of that write, however recent (one of the CLI, the
    move or restore before)."""
    try:
        groups = client.get(api_path('operations'), recursion=1, **query)
    except IncusError:
        return None
    if not isinstance(groups, dict):
        return None
    out = set()
    for ops in groups.values():
        if not isinstance(ops, list):
            return None
        out.update(op['id'] for op in ops if isinstance(op, dict) and isinstance(op.get('id'), str))
    return out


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
        """The names of the backups Incus keeps of the guest; raises IncusError."""
        rows = client.get(instance_path(ref['name'], 'backups'), project=ref['project'])
        out = []
        for row in rows if isinstance(rows, list) else ():
            name = row.get('name') if isinstance(row, dict) else \
                str(row).split('?', 1)[0].rstrip('/').rsplit('/', 1)[-1]
            if isinstance(name, str) and name:
                out.append(_text(name, 64))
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

    def _mig_lost(self, client, ref, look, extra, warnings, user, ip, before, recover=True):
        """The move got no answer: it is not sent again. Where the guest is and what the
        operation list says tell what happened (before: the operation ids listed right before
        it was sent, None when not read). recover: a guest shut down for it whose place cannot
        be read is read again later (_mig_recover)."""
        what = f"{'VM' if ref['itype'] == 'virtual-machine' else 'CT'} {ref['vmid']}"
        self.logger.warning(f"Move of {ref['project']}/{ref['name']}: Incus did not answer, it is not sent again")
        where = self._mig_where(ref)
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
            if client is not None and self._mig_where(ref) is not None:
                self._mig_lost(client, ref, look, extra, warnings, user, ip, before, recover=False)
                return
        self._mig_not_started(ref, user, ip, 'where it is after its move could not be read')

    def _mig_find_op(self, client, ref, before):
        """The operation of a move Incus lists for the guest (a running one first), None. MK Dec
        2026 - only one that was not listed right before this move went out (`before`, the ids
        then): a move of the CLI that still runs, or the one before, is not this one. None when
        that list was not read, nothing tells this move's apart then."""
        from pegaprox.core.incus_tasks import instance_of
        if before is None:
            return None
        try:
            groups = client.get(api_path('operations'), project=ref['project'], recursion=1)
        except IncusError:
            return None
        with self._task_lock:
            # MK Dec 2026 - the operation of a move PegaProx followed already is that move's, not this one
            ours = set(self._ops)
        found, best = None, None
        for ops in (groups.values() if isinstance(groups, dict) else ()):
            for op in ops if isinstance(ops, list) else ():
                if not isinstance(op, dict) or not valid_operation_id(op.get('id')) or op['id'] in ours \
                        or op['id'] in before or op_code(op) is None \
                        or op.get('description') not in ('Migrating instance', 'Live-migrating instance'):
                    continue
                urls = (op.get('resources') or {}).get('instances') if isinstance(op.get('resources'), dict) else None
                for url in urls if isinstance(urls, list) else ():
                    hit = instance_of(url)
                    if hit and hit[0] == ref['name'] and (hit[1] or ref['project']) == ref['project']:
                        # a running one first, else the newest
                        key = (op_code(op) < 200, _epoch(op.get('created_at')) or 0)
                        if found is None or key > best:
                            found, best = op, key
        return found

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

    def _mig_start_again(self, ref, user=None, ip=None):
        """Start a guest PegaProx shut down for its move with restart, wherever it is now: the
        operation id (None when Incus answered at once), False when no start went through.
        Never raises: one that does not start is logged and audited, it stays stopped."""
        what = f"{ref['project']}/{ref['name']} (vmid {ref['vmid']})"
        client, why = self._client, None
        # MK Dec 2026 - the start goes by name: only while that name still holds this guest (its uuid)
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
