# -*- coding: utf-8 -*-
"""
Incus remote move - Layer 5
A guest moved cold from one Incus cluster (or server) to another by the migration of
Incus itself, in pull mode: the target dials the source, no byte passes PegaProx.

MK Dec 2026 - Incus support, phase 4a (#542). Mixed into IncusManager, called on the
source's manager. Read in lxc/incus v7.0.2 (client/incus_instances.go CopyInstance and
tryCreateInstance, cmd/incusd/instances_post.go createFromMigration, instance_post.go) and
probed on the lab (Incus 7.0.2, 26.12.2026):

  remote_move(vmid, vm_type, target_mgr, *, project, pool, member, network_map,
              keep_source, caller, target_caller)
                 POST /1.0/instances/<name> {migration: true, live: false} on the source,
                 whose answer alone carries the secrets of its websocket operation (a GET of
                 it shows none), then at once POST /1.0/instances on the target with source
                 {type: migration, mode: pull, operation, secrets, certificate}: the URL of
                 that operation at the address PegaProx reaches the source on, and the
                 certificate the source was pinned with. Incus gives the target 30 s to
                 dial in, so nothing is read between the two. The target gets profiles
                 ['default'], the expanded config (no volatile key but a uuid of the
                 move's own, so the read-back tells its guest from any other) and the
                 expanded devices with the root on `pool` and every NIC on the network
                 network_map gives it; the snapshots go along. A MAC (and the cloud-init
                 instance id) stays only when the source goes, else the copy gets new ones
  remote_move_check(...)
                 the same checks, read on both clusters, nothing sent: what the plan of
                 the dialog shows, and what it may offer on the target

Refused before anything is sent: a running guest without restart (with it, it is shut down
and started again where it ends), a paused one, a disk that is no root disk (D9: custom
volumes, host paths), a device bound to the hardware of its member, a config key PegaProx
does not write (raw.*), a NIC without a network on the target, a project, pool or network
the target lacks, a name taken there, a target member that is evacuated, offline or of
another architecture (Incus itself takes ?target= of an evacuated member: the create is
forwarded as a request between members), and with keep_source off a guest with backups
(the pull does not ask, and they would go with the source; drop_backups lets those it names
go) or one protected from deletion.

The source goes last: only once the target guest was read back by its name and its uuid,
and started and seen running when asked. On a failure what the move made goes again (the
source operation is cancelled, the copy deleted) and a guest it shut down starts again. A
lost answer is not sent again: on the source the operation it may have made is cancelled
(its secrets came with the answer only); on the target the create operation, else the
guest by its uuid, tells what happened; when nothing tells, nothing is deleted (504).

The secrets and the operation URL never reach a log, a task row, the audit, an error text
or the browser: every text that leaves a move goes through its _Hidden. Admin only: each
side is refused without an admin's Caller (403, fail closed). The waits run in the caller's
thread (the job of the move), no thread of their own.
"""

import re
import time
import types
import uuid

from pegaprox.core import incus_policy as pol
from pegaprox.core.incus_catalog import _PERSONALITIES, arch_name
from pegaprox.core.incus_client import (IncusError, api_path, instance_path, scrub,
                                        valid_instance_name, valid_member, valid_name, valid_network_name,
                                        valid_operation_id, valid_project)
from pegaprox.core.incus_guests import _failure, _text, cpu_count, parse_bytes
from pegaprox.core.incus_migrate import (LOST_CODES, MAINTENANCE_STATES, RESTART_SHUTDOWN, STOP_GRACE,
                                         XHM_BACKUP_PREFIX, is_on, named, op_code, op_ids)

MIGRATE_SECRETS = ('control', 'fs', 'criu')   # shared/api/migration.go
PULL_WAIT = 6 * 3600.0          # what a pull may take before the move stops looking
WAIT_ROUND = 2.0                # one /wait of the pull, so that a cancel is seen between two
WAIT_MISSES = 5                 # waits that fail in a row before the pull is not known
START_WAIT = 300.0
DELETE_WAIT = 300.0
WAIT_STEP = 0.25
CANCELLED = 'XHM_CANCELLED'
SOURCE_RUNNING = 'XHM_SOURCE_RUNNING'
ARCH_MISMATCH = 'XHM_ARCH_MISMATCH'
PULL_FAILED = 'XHM_PULL_FAILED'
MOVE_LOST = 'XHM_MOVE_LOST'
MOVE_UNKNOWN = 'XHM_MOVE_UNKNOWN'
_UP = ('Running', 'Ready')
_SPECIAL = ('cloud-init:', 'agent:', 'tmpfs:', 'tmpfs-overlay:')
# what of a device goes along as it is; the rest of a NIC is its network's (an address, a parent)
_ROOT_KEYS = ('size', 'size.state', 'io.bus', 'io.cache', 'boot.priority')
_NIC_KEYS = ('name', 'mtu', 'boot.priority', 'queue.tx.length')
_KEPT_TYPES = ('tpm', 'none', 'proxy')
_OP_PATH_RE = re.compile(r'/1\.0/operations/[^\s"\'<>?&]+')


class _Hidden:
    """What a move holds that no text may show: the secrets of the source operation, its id
    and its URL. Calling it on a text gives the text without them."""

    def __init__(self):
        self.values = []

    def add(self, *values):
        self.values.extend(str(v) for v in values if v)

    def __call__(self, text):
        return _OP_PATH_RE.sub('/1.0/operations/[hidden]', scrub(text, self.values))


def _block(code, text, http=409, **more):
    return dict({'code': code, 'text': text, 'http': http}, **more)


def _refusal(block, **more):
    out = dict(_failure(block['text'], block['http']), code=block['code'])
    out.update({k: v for k, v in block.items() if k not in ('code', 'text', 'http')})
    out.update(more)
    return out


def _set(event):
    return event is not None and event.is_set()


def _kind(itype):
    return 'VM' if itype == 'virtual-machine' else 'CT'


def runs_on(arch, member_arch, itype):
    """Whether a guest of `arch` runs on a member of `member_arch`: a VM only on its own, a
    container also on a member whose personalities have it (shared/osarch)."""
    m = arch_name(member_arch)
    if not arch or not m:
        return False
    return m == arch or (itype == 'container' and arch in _PERSONALITIES.get(m, ()))


class IncusRemoteMixin:
    """A guest moved to another Incus cluster (see the module docstring)."""

    # -- what a move meets ----------------------------------------------------------------

    def remote_move_check(self, vmid, vm_type, target_mgr, *, caller, target_caller, project=None, pool=None,
                          member=None, network_map=None, keep_source=None, name=None, restart=False,
                          drop_backups=()):
        """What remote_move meets, read now on both clusters, nothing sent: {'guest', 'blocks'
        (what refuses the move whatever is chosen), 'needs' (what the start must say: each
        with lifted_by, the field that lifts it, and applies_with, the field it applies
        with), 'warnings', 'target' (what the target offers: projects, pools, members,
        networks), 'network_map' (a network of the same name on the target for each NIC,
        else None)}. A choice left None is not checked. A failure dict when it cannot be
        read."""
        look = self._rmt_look(vmid, vm_type, target_mgr, caller=caller, target_caller=target_caller, project=project,
                              pool=pool, member=member, network_map=network_map,
                              keep_source=True if keep_source is None else keep_source, name=name)
        if look.get('success') is False:
            return look
        needs = []
        if look['running']:
            needs.append({'code': SOURCE_RUNNING, 'lifted_by': 'restart',
                          'text': f'{look["what"]} is running: it moves stopped, with restart it is shut down for the '
                                  f'move and started again where it ends'})
        if look['backups']:
            needs.append({'code': 'INCUS_HAS_BACKUPS', 'lifted_by': 'drop_backups', 'applies_with': 'remove_source',
                          'backups': list(look['backups']),
                          'text': f'{look["what"]} has backups ({named(look["backups"])}): they stay with the source, '
                                  f'and go once it is removed'})
        if look['protected']:
            needs.append({'code': 'INCUS_PROTECTED', 'applies_with': 'remove_source',
                          'text': f'{look["what"]} is protected from deletion (security.protection.delete): it '
                                  f'cannot be removed after the move'})
        blocks = [{k: v for k, v in b.items() if k != 'http'} for b in look['blocks']]
        drop = pol.drop_names(drop_backups) or []
        if keep_source is not None or restart or drop:
            blocks += [{k: v for k, v in b.items() if k != 'http'}
                       for b in self._rmt_conditions(look, keep_source is not False, restart, drop)]
        return {'guest': look['guest'], 'blocks': blocks, 'needs': needs, 'warnings': list(look['warnings']),
                'target': look['offer'], 'network_map': look['suggested']}

    def remote_backups_refusal(self, vmid, vm_type, drop_backups, *, caller):
        """The start of a move whose source goes, before it answers: the refusal of a guest
        with a backup drop_backups does not name (409 INCUS_HAS_BACKUPS, 'backups' every name
        read, which the dialog asks for again), None when it may start. One read of the
        backups; the move reads them again before anything is sent, and before the source
        goes. MK Dec 2026 - the start answered 202 and the move failed later with a text, so
        the dialog never showed the backup made after the plan."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        if not caller.is_admin:
            return pol.Refusal('Only an admin moves a guest to another Incus cluster', pol.ADMIN_ONLY).result()
        drop = pol.drop_names(drop_backups)
        if drop is None:
            return dict(_failure(pol.DROP_RULE, 400), code=pol.BAD_REQUEST, field='drop_backups')
        _inst, _etag, ref, err = self._fetch_guest(vmid, vm_type)
        if err:
            return err
        client = self._client
        if client is None:
            return dict(_failure('The source cluster is not connected', 503), code='INCUS_UNREACHABLE')
        what = f'{_kind(ref["itype"])} {vmid}'
        try:
            backups = self._mig_backups(client, ref)
        except IncusError as e:
            return dict(_failure(f'The backups of {what} could not be read: {e.message}', 502), code='INCUS_UNREAD')
        left = [b for b in backups if b not in drop]
        if not left:
            return None
        return dict(_failure(f'{what} has backups ({named(left)}), and they go with the source once it is removed: '
                             f'name them in drop_backups to let them go, keep the source, or export them first', 409),
                    code='INCUS_HAS_BACKUPS', backups=list(backups))

    def _rmt_conditions(self, look, keep_source, restart, drop):
        """The blocks of what the start said about a running guest, its backups (drop: the
        names of those that may go) and its protection."""
        out, what = [], look['what']
        if look['running'] and not restart:
            out.append(_block(SOURCE_RUNNING, f'{what} is running: it moves stopped, move it with restart (shut '
                                              f'down for the move, started again where it ends)'))
        # MK Dec 2026 - by name: a backup made after the plan was read is not among those the start names
        left = [b for b in look['backups'] if b not in drop]
        if not keep_source and left:
            out.append(_block('INCUS_HAS_BACKUPS', f'{what} has backups ({named(left)}), and they go with the source '
                                                   f'once it is removed: name them in drop_backups to let them go, '
                                                   f'keep the source, or export them first',
                              backups=list(look['backups'])))
        if not keep_source and look['protected']:
            out.append(_block('INCUS_PROTECTED', f'{what} is protected from deletion (security.protection.delete): '
                                                 f'it cannot be removed after the move, keep the source or lift the '
                                                 f'protection first'))
        return out

    def _rmt_look(self, vmid, vm_type, tgt, *, caller, target_caller, project, pool, member, network_map,
                  keep_source, name):
        """What a move of the guest of vmid to `tgt` meets, read now (the guest and its
        backups from Incus, the target's projects, pools, networks and members from its last
        pass, the name and the default profile from Incus). A failure dict when it cannot
        go on: a caller, a side not connected or not read, the guest."""
        for c, mgr in ((caller, self), (target_caller, tgt)):
            why = pol.caller_refusal(c, getattr(mgr, 'id', None))
            if why:
                return why.result()
            if not c.is_admin:
                return pol.Refusal('Only an admin moves a guest to another Incus cluster: it is the whole guest, its '
                                   'disks and its secrets', pol.ADMIN_ONLY).result()
        if getattr(tgt, 'cluster_type', None) != 'incus' or not callable(getattr(tgt, '_lc_claim', None)):
            return dict(_failure('The target is no Incus cluster', 400), code=pol.BAD_REQUEST)
        if tgt is self or tgt.id == self.id:
            return dict(_failure('Source and target are the same Incus cluster: move the guest to another member '
                                 'with Migrate', 400), code='XHM_SAME_CLUSTER')
        if vm_type not in ('qemu', 'lxc'):
            return _failure(f'Unknown guest type: {_text(vm_type, 40)}', 400)
        for mgr, side in ((self, 'source'), (tgt, 'target')):
            if mgr._client is None or not mgr.is_connected:
                return dict(_failure(f'The {side} cluster is not connected', 503), code='INCUS_UNREACHABLE')
            if any(s not in mgr._step_ok for s in ('members', 'storage')):
                # not read is no "nothing there"
                return dict(_failure(f'The members, pools and networks of the {side} cluster were not read yet', 503),
                            code='INCUS_UNREAD')
        inst, _etag, ref, err = self._fetch_guest(vmid, vm_type)
        if err:
            return err
        itype, what = ref['itype'], f'{_kind(ref["itype"])} {vmid}'
        try:
            backups = self._mig_backups(self._client, ref)
        except IncusError as e:
            return dict(_failure(f'The backups of {what} could not be read: {e.message}', 502), code='INCUS_UNREAD')
        cfg = inst.get('expanded_config') if isinstance(inst.get('expanded_config'), dict) else {}
        own = inst.get('config') if isinstance(inst.get('config'), dict) else {}
        devs = inst.get('expanded_devices') if isinstance(inst.get('expanded_devices'), dict) else {}
        status = _text(inst.get('status'), 32)
        arch = arch_name(inst.get('architecture')) or _text(inst.get('architecture'), 32)
        node = self.node_of(inst.get('location'))
        blocks, warnings = [], []
        look = {'inst': inst, 'ref': ref, 'itype': itype, 'what': what, 'arch': arch, 'node': node,
                'running': status in _UP, 'backups': backups, 'protected': is_on(cfg.get('security.protection.delete')),
                'blocks': blocks, 'warnings': warnings, 'target_caller': target_caller}
        if status == 'Frozen':
            blocks.append(_block(SOURCE_RUNNING, f'{what} is paused: resume or stop it before it moves'))
        elif status not in _UP + ('Stopped',):
            blocks.append(_block(SOURCE_RUNNING, f'{what} is {status.lower() or "in no known state"} right now: it '
                                                 f'moves once it is running or stopped'))
        src_member = next((m for m in self._cache.get('members') or () if m['name'] == node), None)
        if self._clustered() and (src_member is None or src_member['status'] != 'Online'):
            blocks.append(_block('INCUS_SOURCE_OFFLINE', f'{node}, the member {what} is on, is not online: the '
                                                         f'target cannot pull it from there'))
        held = [b for b in backups if b.startswith(XHM_BACKUP_PREFIX)]
        if held:
            blocks.append(_block('INCUS_XHM_BACKUP', f'{what} has the temporary backup of a move to another '
                                                     f'hypervisor ({named(held)}): it moves once that move has ended'))
        out_cfg = {k: v for k, v in cfg.items() if isinstance(k, str) and isinstance(v, str)
                   and not k.startswith('volatile.')}
        why = pol.check_config(target_caller, {}, out_cfg, itype=itype, create=True)
        if why:
            blocks.append(_block(why.code, f'{what} cannot be made on the target as it is: {why.message}', 400))
        root, out_devs, nics, refused, bound = self._rmt_devices(devs, network_map, keep_source, pool)
        if root is None:
            blocks.append(_block('INCUS_NO_DISK', f'{what} has no root disk', 409))
        if refused:
            blocks.append(_block('XHM_DISKS_REFUSED', f'{what} has disks besides its root disk ({named(refused)}): '
                                                      f'only the root disk moves to another cluster, detach them '
                                                      f'first', 400, disks=refused))
        if bound:
            blocks.append(_block('XHM_DEVICES_REFUSED', f'{named(bound)} of {what} '
                                                        f'{"is" if len(bound) == 1 else "are"} bound to the hardware '
                                                        f'of its member: remove {"it" if len(bound) == 1 else "them"} '
                                                        f'before the move', 400, devices=bound))
        if any(d.get('type') == 'proxy' for d in out_devs.values()):
            warnings.append('A proxy device of the guest listens on the member the guest lands on')
        for n in nics:
            n['hwaddr'] = _text((devs.get(n['id']) or {}).get('hwaddr') or own.get(f"volatile.{n['id']}.hwaddr"), 32)
        look.update(root=root, devices=out_devs, nics=nics, config=out_cfg)
        look['guest'] = {
            'vmid': ref['vmid'], 'name': ref['name'], 'project': ref['project'], 'uuid': ref['uuid'],
            'type': vm_type, 'status': status, 'running': look['running'], 'member': node, 'arch': arch,
            'cpus': cpu_count(cfg.get('limits.cpu')), 'memory_bytes': parse_bytes(cfg.get('limits.memory')),
            'root': {'device': root, 'pool': _text((devs.get(root) or {}).get('pool'), 64) if root else '',
                     'size_bytes': parse_bytes((devs.get(root) or {}).get('size')) if root else None},
            'nics': [{k: n[k] for k in ('id', 'network', 'nictype', 'name', 'hwaddr')} for n in nics],
            'disks_refused': refused, 'devices_refused': bound, 'backups': list(backups),
            'protected': look['protected'], 'profiles': [p for p in inst.get('profiles') or [] if isinstance(p, str)]}
        bad = self._rmt_target(look, tgt, project=project, pool=pool, member=member, name=name)
        if bad:
            return bad
        return look

    @staticmethod
    def _rmt_devices(devs, network_map, keep_source, pool):
        """(root device name, the devices of the copy, nic rows, refused disks, bound devices)
        of the expanded devices of a guest: the root on `pool`, each NIC on the network the
        map gives it (pol.nic_targets: by its device name, else the network it is on or its
        place among the NICs), special disks, tpm, proxy and none devices as they are. A NIC
        keeps its own hwaddr only when the source goes."""
        out, nics, refused, bound, root = {}, [], [], [], None
        targets = iter(pol.nic_targets(network_map, [
            (n, _text(d.get('network') or d.get('parent'), 64)) for n, d in sorted(devs.items())
            if isinstance(d, dict) and isinstance(n, str) and d.get('type') == 'nic']))
        for dname, d in sorted(devs.items()):
            if not isinstance(d, dict) or not isinstance(dname, str):
                continue
            kind = d.get('type')
            if kind == 'disk':
                source = str(d.get('source') or '')
                if pol.is_root(d) and root is None:
                    root = dname
                    out[dname] = dict({'type': 'disk', 'path': '/', 'pool': pool or ''},
                                      **{k: str(d[k]) for k in _ROOT_KEYS if d.get(k) not in (None, '')},
                                      **{str(k): str(v) for k, v in d.items() if str(k).startswith('limits.')})
                elif source.startswith(_SPECIAL):
                    out[dname] = {str(k): str(v) for k, v in d.items()}
                else:
                    refused.append(f'{dname} ({"a custom volume" if d.get("pool") else "a path of the host"})')
            elif kind == 'nic':
                net = _text(d.get('network') or d.get('parent'), 64)
                to = next(targets)
                nics.append({'id': _text(dname, 64), 'network': net, 'nictype': _text(d.get('nictype'), 32),
                             'name': _text(d.get('name'), 32), 'hwaddr': '', 'target': to})
                new = {'type': 'nic', 'network': to or ''}
                new.update({k: str(d[k]) for k in _NIC_KEYS if d.get(k) not in (None, '')})
                new.update({str(k): str(v) for k, v in d.items() if str(k).startswith('limits.')})
                if not keep_source and d.get('hwaddr'):
                    new['hwaddr'] = str(d['hwaddr'])
                out[dname] = new
            elif kind in _KEPT_TYPES:
                out[dname] = {str(k): str(v) for k, v in d.items()}
            else:
                bound.append(f'{dname} ({_text(kind, 32) or "?"})')
        return root, out, nics, refused, bound

    def _rmt_target(self, look, tgt, *, project, pool, member, name):
        """Into look: what the target offers ('offer'), the network a NIC may keep
        ('suggested'), and the blocks of what was chosen (project, pool, member, name,
        networks). A failure dict when what decides it could not be read."""
        blocks, warnings, itype, what = look['blocks'], look['warnings'], look['itype'], look['what']
        networks = {n['name']: n for n in tgt._cache.get('networks') or () if isinstance(n, dict)
                    and n.get('managed') and n.get('name')}
        pools = [p for p in tgt._cache.get('pools') or () if p.get('status') == 'Created']
        clustered = tgt._clustered()
        rows = []
        for m in tgt._cache.get('members') or ():
            why = None
            if m['status'] in MAINTENANCE_STATES or m['name'] in tgt.nodes_in_maintenance:
                why = 'in maintenance (evacuated)'
            elif m['status'] != 'Online':
                why = _text(m['status'], 32).lower() or 'not online'
            elif not runs_on(look['arch'], m.get('architecture'), itype):
                why = f'of another architecture ({_text(m.get("architecture"), 32) or "not known"})'
            rows.append({'name': m['name'], 'status': m['status'], 'architecture': m.get('architecture'),
                         'usable': why is None, 'why': why})
        look['offer'] = {'clustered': clustered, 'projects': list(tgt._cache.get('projects') or ()),
                         'pools': [{'name': p['name'], 'driver': p.get('driver'),
                                    'remote': p.get('driver') in tgt._remote_drivers(),
                                    'locations': list(p.get('locations') or ())} for p in pools],
                         'members': rows,
                         'networks': [{'name': n['name'], 'type': n.get('type')} for n in networks.values()]}
        look['suggested'] = {n['id']: (n['network'] if n['network'] in networks else None) for n in look['nics']}
        # the member: one named must take the guest, else one of them
        target, landing = None, None
        if member:
            hit = next((r for r in rows if r['name'] == member), None)
            if not valid_member(member) or (clustered and hit is None) or (not clustered and member not in (
                    tgt.standalone_name(), 'none')):
                blocks.append(_block('INCUS_NOT_A_MEMBER', f'{_text(member, 64)} is no member of the target', 400))
            elif clustered and hit['why'] is not None:
                code = 'INCUS_MEMBER_EVACUATED' if 'maintenance' in hit['why'] else \
                    ARCH_MISMATCH if 'architecture' in hit['why'] else 'INCUS_MEMBER_OFFLINE'
                blocks.append(_block(code, f'{member} of the target is {hit["why"]}: the guest does not go there'))
            elif clustered:
                api = next(m['api'] for m in tgt._cache.get('members') or () if m['name'] == member)
                target, landing = tgt._target(api), member
        if not any(r['usable'] for r in rows):
            if rows and all(r['why'] and 'architecture' in r['why'] for r in rows):
                blocks.append(_block(ARCH_MISMATCH, f'No member of the target runs {look["arch"]}, the architecture '
                                                    f'of {what}'))
            elif not member:
                blocks.append(_block('INCUS_MEMBER_OFFLINE', 'No member of the target takes a guest now (offline or '
                                                             'in maintenance)'))
        look.update(target=target, landing=landing)
        # the project, the pool, the networks and the name of the copy
        look['project'] = project or 'default'
        if project is not None and (not valid_project(project) or project not in (tgt._cache.get('projects') or ())):
            blocks.append(_block('INCUS_NO_PROJECT', f'The target has no project {_text(project, 64)}', 404))
        if pool is not None:
            p = next((x for x in pools if x['name'] == pool), None)
            if not valid_name(pool) or p is None:
                blocks.append(_block('INCUS_NO_POOL', f'The target has no storage pool {_text(pool, 64)}', 404))
            elif landing and clustered and p.get('driver') not in tgt._remote_drivers() and p.get('locations') \
                    and tgt._member_api_name(landing) not in p['locations']:
                blocks.append(_block('INCUS_POOL_NOT_ON_MEMBER', f'Storage pool {pool} is not on {landing}'))
        if pool is not None:
            unmapped = [n['id'] for n in look['nics'] if not n['target']]
            unknown = sorted({n['target'] for n in look['nics'] if n['target'] and n['target'] not in networks})
            if unmapped:
                blocks.append(_block('XHM_NETWORK_UNMAPPED', f'{named(unmapped)} of {what} '
                                                             f'{"has" if len(unmapped) == 1 else "have"} no network on '
                                                             f'the target: map each NIC to one', 400, nics=unmapped))
            if unknown or any(not valid_network_name(n['target']) for n in look['nics'] if n['target']):
                blocks.append(_block('INCUS_NO_NETWORK', f'The target has no managed network {named(unknown)}', 404))
            if not unmapped and not unknown:
                why = pol.check_devices(look['target_caller'], {}, look['devices'], itype=itype, base={})
                if why:
                    blocks.append(_block(why.code, f'{what} cannot be made on the target as it is: {why.message}',
                                         400))
        tname = name or look['ref']['name']
        look['tname'] = tname
        if not valid_instance_name(tname):
            blocks.append(_block(pol.BAD_REQUEST, 'The name of the copy is a host name: letters, digits and dashes',
                                 400))
        elif project is not None and valid_project(look['project']):
            try:
                tgt._client.get(instance_path(tname), project=look['project'])
            except IncusError as e:
                if e.status != 404:
                    return dict(_failure(f'Whether {tname} is taken on the target could not be read: {e.message}',
                                         502), code='INCUS_UNREAD')
            else:
                blocks.append(_block('INCUS_NAME_TAKEN', f'A guest named {tname} is in project {look["project"]} of '
                                                         f'the target already'))
        # what the default profile of the target gives the copy besides its own devices
        got = tgt._lc_profiles(tgt._client, look['project'] if valid_project(look['project']) else 'default',
                               ['default'])
        if isinstance(got, dict):
            warnings.append('The default profile of the target could not be read: what it adds to the guest is not '
                            'known')
        else:
            extra = sorted(n for n, d in got[1].items() if n not in look['devices'] and isinstance(d, dict)
                           and d.get('type') != 'none')
            if extra:
                warnings.append(f'The default profile of the target gives the guest {named(extra)} as well')
        return None

    # -- the move --------------------------------------------------------------------------

    def remote_move(self, vmid, vm_type, target_mgr, *, project, pool, member, network_map, keep_source, caller,
                    target_caller, name=None, restart=False, drop_backups=(), start=False, cancel=None, log=None,
                    step=None, ip=None):
        """Move the guest of vmid to the Incus cluster of target_mgr (module docstring).
        project, pool, member: where the copy goes (member None: the target picks one);
        network_map {NIC device name, the network it is on, or its index: target network}, by
        device name only when it names a NIC so (pol.nic_targets);
        keep_source: the source stays (a copy), else it is deleted once the copy was read back
        (and runs, with start); name: of the copy, the source's by default; restart: a running
        guest is shut down for the move; drop_backups: the names of the backups of a source
        that goes which may go with it; start: the copy is started and seen running before
        the source goes.
        cancel: an Event the move looks at between its steps (during the pull it cancels the
        source operation); log(text) and step(phase) say what it does ('transfer',
        'creating'). {'success': True, 'vmid', 'uuid', 'name', 'project', 'node', 'pool',
        'source_removed', 'warnings', 'message'} or a failure dict with http_status and
        code."""
        hide = _Hidden()

        def say(text):
            text = hide(text)
            self.logger.info(text)
            if callable(log):
                try:
                    log(text)
                except Exception:
                    pass
        for flag, field in ((keep_source, 'keep_source'), (restart, 'restart'), (start, 'start')):
            if not isinstance(flag, bool):
                return dict(_failure(f'{field} is true or false', 400), code=pol.BAD_REQUEST, field=field)
        drop = pol.drop_names(drop_backups)
        if drop is None:
            return dict(_failure(pol.DROP_RULE, 400), code=pol.BAD_REQUEST, field='drop_backups')
        if not valid_name(pool):
            return dict(_failure('The pool is the name of a storage pool of the target', 400), code=pol.BAD_REQUEST,
                        field='target_storage')
        project = project or 'default'
        look = self._rmt_look(vmid, vm_type, target_mgr, caller=caller, target_caller=target_caller, project=project,
                              pool=pool, member=member or None, network_map=network_map, keep_source=keep_source,
                              name=name)
        if look.get('success') is False:
            return look
        blocks = look['blocks'] + self._rmt_conditions(look, keep_source, restart, drop)
        if blocks:
            return _refusal(blocks[0], blocks=[{'code': b['code'], 'text': b['text']} for b in blocks])
        tgt = target_mgr
        key = (look['project'], look['tname'])
        claim, busy = tgt._lc_claim(key)
        if busy:
            return busy
        st = types.SimpleNamespace(src_op=None, made=False, unknown=False, stopped=False, gone=False, uid=None,
                                   deleting=False)
        out = None
        try:
            out = self._rmt_run(look, tgt, st, hide, say, cancel, step, keep_source, start, drop, caller, ip)
        except Exception as e:
            from pegaprox.core.federation import LeaseRefused
            from pegaprox.core.ha import NoLease
            said = hide(f'{type(e).__name__}: {e}')[:300]
            self.logger.error(f"The move of {look['what']} to {getattr(tgt.config, 'name', tgt.id)} broke off: {said}")
            if isinstance(e, (NoLease, LeaseRefused)):
                out = dict(_failure('The move was refused at the exit: this PegaProx holds no lease to write there',
                                    503), code='XHM_NO_LEASE')
            else:
                out = dict(_failure('The move broke off, see the server log', 500), code='XHM_MOVE_BROKE')
        finally:
            try:
                if out is None or not out.get('success'):
                    left = self._rmt_undo(look, tgt, st, hide, caller, target_caller, ip)
                    if out is not None and left:
                        out = dict(out, error=f"{out.get('error')}. Left: {'; '.join(left)}", left=left)
            finally:
                # MK Dec 2026 - also when the undo raised: the claim of the name has no end of its own
                tgt._lc_release(key, claim)
        return self._rmt_scrubbed(out, hide)

    @staticmethod
    def _rmt_scrubbed(out, hide):
        out = dict(out)
        for k in ('error', 'message'):
            if isinstance(out.get(k), str):
                out[k] = hide(out[k])
        for k in ('warnings', 'left'):
            if isinstance(out.get(k), list):
                out[k] = [hide(x) if isinstance(x, str) else x for x in out[k]]
        return out

    def _rmt_run(self, look, tgt, st, hide, say, cancel, step, keep_source, start, drop, caller, ip):
        """The steps of a move, in order. st says what they made, for _rmt_undo."""
        ref, what = look['ref'], look['what']
        src, dst = self._client, tgt._client
        user = caller.username
        where_to = f"{getattr(tgt.config, 'name', None) or tgt.id}/{look['project']}"
        if _set(cancel):
            return dict(_failure('The move was cancelled before anything was done', 409), code=CANCELLED)
        if look['running']:
            say(f'{what} runs: it is shut down for the move')
            st.stopped = True
            stopped = self._rmt_stop(src, ref, look['node'], user, ip)
            if stopped is not True:
                return dict(_failure(f'{what} did not shut down within {RESTART_SHUTDOWN} s, nothing was moved'
                                     + ('' if stopped is False else f': {stopped}'), 409), code='INCUS_STOP_FAILED')
        where = self._mig_where(ref)
        if where is None:
            return dict(_failure(f'{what} could not be read again before the move', 502), code='INCUS_UNREAD')
        if where[1] != 'Stopped':
            return dict(_failure(f'{what} is {where[1].lower() or "not stopped"} now: it moves stopped', 409),
                        code=SOURCE_RUNNING)
        if _set(cancel):
            return dict(_failure('The move was cancelled before the pull', 409), code=CANCELLED)
        if callable(step):
            step('transfer')
        st.uid = str(uuid.uuid4())
        body = self._rmt_body(look, st.uid, keep_source)
        before = op_ids(src, project=ref['project'])
        say(f'The target {where_to} pulls {what} from {look["node"]}')
        try:
            resp = src.post(instance_path(ref['name']), {'migration': True, 'live': False, 'instance_only': False},
                            project=ref['project'])
        except IncusError as e:
            if e.status is None and e.code in LOST_CODES:
                return self._rmt_source_lost(src, ref, before, hide)
            return dict(_failure(f'The source refused the move of {what}: {hide(e.message)}',
                                 e.status if e.status in (400, 403, 404, 409) else 502), code='XHM_SOURCE_REFUSED')
        md = resp.metadata if isinstance(resp.metadata, dict) else {}
        found = md.get('metadata') if isinstance(md.get('metadata'), dict) else {}
        secrets = {k: v for k, v in found.items() if k in MIGRATE_SECRETS and isinstance(v, str) and v}
        op_id = resp.operation if resp.kind == 'async' else None
        hide.add(op_id, *secrets.values())
        st.src_op = op_id if valid_operation_id(op_id) else None
        if st.src_op is None or 'control' not in secrets or 'fs' not in secrets:
            return dict(_failure('The source gave the move no migration secrets: nothing was sent to the target', 502),
                        code=PULL_FAILED)
        url = f'{src.base_url}/1.0/operations/{op_id}'
        hide.add(url)
        body['source'] = {'type': 'migration', 'mode': 'pull', 'operation': url, 'certificate': src.server_cert_pem,
                          'secrets': secrets, 'instance_only': False}
        upid = None
        # at once: the source operation waits 30 s for the target to dial in (lab)
        try:
            tresp = dst.post(api_path('instances'), body, project=look['project'], target=look['target'])
        except IncusError as e:
            if not (e.status is None and e.code in LOST_CODES):
                from pegaprox.core.incus_projects import mark_limit
                return mark_limit(dict(_failure(f'The target refused the copy of {what}: {hide(e.message)}',
                                                e.status if e.status in (400, 403, 404, 409) else 502),
                                       code='XHM_TARGET_REFUSED'))
            upid, bad = self._rmt_target_lost(tgt, dst, look, st)
            if bad:
                return bad
        else:
            st.made = True
            # MK Dec 2026 - waited for here, not handed to the task list of the target: what Incus says
            # of a failed pull goes through hide() before it reaches a log, a row or the audit
            upid = tresp.operation if tresp.kind == 'async' and valid_operation_id(tresp.operation) else None
        finally:
            # the secrets go with the body
            body.pop('source', None)
            secrets.clear()
        if upid:
            op = self._rmt_wait(dst, upid, cancel, lambda: self._rmt_cancel_source(src, st, hide))
            if op is None:
                st.unknown = True
                return dict(_failure(f'The pull of {what} was not seen to end: nothing was deleted on either side, '
                                     f'look at both clusters before you retry', 504), code=MOVE_UNKNOWN)
            if not op.get('gone') and op_code(op) != 200:
                if _set(cancel):
                    return dict(_failure(f'The move was cancelled during the pull, {what} stays as it was', 409),
                                code=CANCELLED)
                said = hide(_text(op.get('err'), 500) or 'no reason said')
                return dict(_failure(f'The pull of {what} failed: {said}. It stays as it was on the source', 502),
                            code=PULL_FAILED)
        st.src_op = None            # it ended with the pull
        landed = self._rmt_landed(tgt, dst, look, st)
        if landed.get('success') is False:
            return landed
        say(f'The copy {look["project"]}/{look["tname"]} is on {landed["node"]} of the target (vmid '
            f'{landed["vmid"]}), checked by its uuid')
        if callable(step):
            step('creating')
        if _set(cancel):
            return dict(_failure('The move was cancelled after the pull: the copy is taken back', 409), code=CANCELLED)
        if start:
            why = self._rmt_start(dst, look)
            if why:
                return dict(_failure(f'The copy of {what} did not start on the target: {hide(why)}. The source stays',
                                     502), code='XHM_TARGET_NOT_STARTED')
            say('The copy runs on the target')
        if _set(cancel):
            return dict(_failure('The move was cancelled before the source was removed: the copy is taken back', 409),
                        code=CANCELLED)
        warnings, after = list(look['warnings']), ' (the source stays)'
        if not keep_source:
            # MK Dec 2026 - from here on the copy stays whatever happens: once the delete of the
            # source may have gone out, nothing uncertain takes back the other half (_rmt_undo)
            st.deleting = True
            why = self._rmt_backups_now(ref, [b for b in look['backups'] if b in drop])
            try:
                gone, why = (False, why) if why else self._rmt_delete_source(ref, look['itype'], caller)
            except Exception as e:
                gone, why = None, _text(f'{type(e).__name__}: {e}', 300)
            if gone:
                st.gone, after = True, ''
                say(f'{what} was removed from the source')
            elif gone is False:
                warnings.append(f'{what} could not be removed from the source ({why}): it stays stopped there, '
                                f'delete it once the copy is checked')
            else:
                # MK Dec 2026 - and the last line of the task says so too, not "the source stays"
                after = ' (whether the source was removed is not known: look at it)'
                warnings.append(f'Whether {what} was removed from the source is not known ({why}): the copy stays, '
                                f'look at the source before you start or delete it')
        elif st.stopped:
            st.stopped = False
            if self._mig_start_again(ref, user, ip) is False:
                warnings.append(f'{what} was shut down for the move and did not start again on the source')
        return {'success': True, 'vmid': landed['vmid'], 'uuid': st.uid, 'name': look['tname'],
                'project': look['project'], 'node': landed['node'], 'pool': look['devices'][look['root']]['pool'],
                'source_removed': st.gone, 'warnings': warnings,
                'message': f'{what} moved to {where_to} as {look["tname"]}{after}'}

    def _rmt_body(self, look, uid, keep_source):
        """The create on the target, without its source: the guest's config (a uuid of the
        move's own; with keep_source off the MACs and the cloud-init instance id it had),
        profiles ['default'], the devices of the copy."""
        own = look['inst'].get('config') if isinstance(look['inst'].get('config'), dict) else {}
        cfg = dict(look['config'], **{'volatile.uuid': uid})
        if not keep_source:
            for n in look['nics']:
                mac = own.get(f"volatile.{n['id']}.hwaddr")
                if isinstance(mac, str) and mac and 'hwaddr' not in look['devices'][n['id']]:
                    cfg[f"volatile.{n['id']}.hwaddr"] = mac
            if isinstance(own.get('volatile.cloud-init.instance-id'), str):
                cfg['volatile.cloud-init.instance-id'] = own['volatile.cloud-init.instance-id']
        return {'name': look['tname'], 'type': look['itype'], 'architecture': look['arch'], 'profiles': ['default'],
                'config': cfg, 'devices': {k: dict(v) for k, v in look['devices'].items()},
                'description': _text(look['inst'].get('description'), 2000)}

    def _rmt_stop(self, client, ref, node, user, ip):
        """Shut the guest down for its move (once, cleanly): True once it is stopped, False
        when it still ran after RESTART_SHUTDOWN s, a text when its stop failed."""
        upid = None
        try:
            resp = client.put(instance_path(ref['name'], 'state'),
                              {'action': 'stop', 'force': False, 'timeout': RESTART_SHUTDOWN}, project=ref['project'])
        except IncusError as e:
            if not (e.status is None and e.code in LOST_CODES):
                return e.message
            # its answer was lost: whether it stops is read below, it is not sent again
        else:
            upid = self._track_op(resp, 'shutdown', ref, node, user=user, ip=ip)
        return self._mig_wait_stopped(client, ref, upid, time.monotonic() + RESTART_SHUTDOWN + STOP_GRACE)

    def _rmt_wait(self, client, upid, cancel, on_cancel):
        """The operation of the copy once it ended ({'gone': True} when Incus lists it no
        more, the copy then tells), None when its end was not seen within PULL_WAIT. A cancel
        cancels the source operation once (on_cancel), and the pull ends with it."""
        end, asked, misses = time.monotonic() + PULL_WAIT, False, 0
        while True:
            if _set(cancel) and not asked:
                asked = True
                on_cancel()
            left = end - time.monotonic()
            if left <= 0 or self.stop_event.is_set():
                return None
            try:
                return client.wait(upid, timeout=min(WAIT_ROUND, left), check=False)
            except IncusError as e:
                if e.code == 'INCUS_OP_TIMEOUT':
                    # it still runs: a miss before this one is no miss in a row
                    misses = 0
                    continue
                if e.status == 404:
                    return {'gone': True}
                misses += 1
                if misses >= WAIT_MISSES:
                    return None
                self.stop_event.wait(min(5.0, float(misses)))

    def _rmt_cancel_source(self, client, st, hide):
        """Cancel the source operation of the move, once (it ends after 30 s without a target
        anyway)."""
        op_id, st.src_op = st.src_op, None
        if not op_id or client is None:
            return
        try:
            client.cancel(op_id)
        except IncusError as e:
            if e.status != 404:
                self.logger.info(hide(f'The source operation of a move was not cancelled: {e.message}'))
        except Exception as e:
            # refused at the exit: it ends after 30 s without a target anyway
            self.logger.info(hide(f'The source operation of a move was not cancelled: {type(e).__name__}: {e}'))

    def _rmt_source_lost(self, client, ref, before, hide):
        """The source half got no answer: its secrets came with it only, so the operation it
        may have made is of no use. It is cancelled, nothing is sent again."""
        what = f"{_kind(ref['itype'])} {ref['vmid']}"
        self.logger.warning(f"Move of {ref['project']}/{ref['name']} to another cluster: the source did not answer, "
                            f"it is not sent again")
        op = self._mig_find_op(client, ref, before)
        if op is not None and (op_code(op) or 0) < 200:
            hide.add(op.get('id'))
            try:
                client.cancel(op['id'])
            except IncusError as e:
                self.logger.info(hide(f'The lost source operation was not cancelled (it ends by itself): {e.message}'))
        return dict(_failure(f'The source did not answer the start of the move of {what}: nothing went to the target '
                             f'and it was not sent again. {what} stays as it was, try once more', 504), code=MOVE_LOST)

    def _rmt_target_lost(self, tgt, client, look, st):
        """The create on the target got no answer: (operation id, None) when Incus took it
        (it is waited for), (None, None) when the copy is there and its operation gone, else
        (None, failure). Never sent again."""
        what, name, project = look['what'], look['tname'], look['project']
        self.logger.warning(f'Move of {what}: the target did not answer the copy {project}/{name}, it is not sent '
                            f'again')
        op = tgt._lc_create_op(client, project, name)
        if op is not None:
            st.made = True
            return op['id'], None
        try:
            inst = client.get(instance_path(name), project=project)
        except IncusError as e:
            if e.status == 404:
                return None, dict(_failure(f'The target did not answer the copy of {what}, and no copy is there: it '
                                           f'was not sent again. {what} stays as it was, try once more', 504),
                                  code=MOVE_LOST)
            st.unknown = True
            return None, dict(_failure(f'The target did not answer the copy of {what}, and what it holds cannot be '
                                       f'read now: nothing was deleted, look at both clusters before you retry', 504),
                              code=MOVE_UNKNOWN)
        cfg = inst.get('config') if isinstance(inst, dict) and isinstance(inst.get('config'), dict) else {}
        if str(cfg.get('volatile.uuid') or '').lower() == st.uid:
            st.made = True
            return None, None
        return None, dict(_failure(f'The target did not answer the copy of {what}, and {name} there is another '
                                   f'guest: nothing was sent again', 409), code='INCUS_NAME_TAKEN')

    def _rmt_landed(self, tgt, client, look, st):
        """{'vmid', 'node'} of the copy, read back by its name and the uuid of the move, its
        vmid handed out (on the active only); a failure dict when it is not (st.unknown when
        it cannot be read)."""
        name, project = look['tname'], look['project']
        try:
            inst = client.get(instance_path(name), project=project)
        except IncusError as e:
            st.unknown = e.status != 404
            st.made = st.unknown
            return dict(_failure(f'The copy {project}/{name} could not be read back on the target ({e.message}): the '
                                 f'source stays, look at the target', 502), code=MOVE_UNKNOWN)
        cfg = inst.get('config') if isinstance(inst, dict) and isinstance(inst.get('config'), dict) else {}
        if str(cfg.get('volatile.uuid') or '').lower() != st.uid or inst.get('type') != look['itype']:
            st.made = False
            return dict(_failure(f'{name} on the target is not the copy this move made: the source stays', 502),
                        code=MOVE_UNKNOWN)
        from pegaprox.core import ha
        from pegaprox.core.db import get_db
        vmid = None
        try:
            vmid = get_db().incus_get_vmid(tgt.id, st.uid, project, name, look['itype'], create=ha.is_active())
        except Exception as e:
            self.logger.warning(f'No vmid read for the copy {project}/{name}: {type(e).__name__}')
        tgt.refresh_now('instances')
        return {'vmid': vmid, 'node': tgt.node_of(inst.get('location'))}

    def _rmt_start(self, client, look):
        """Start the copy and see it run: None, else why not."""
        name, project = look['tname'], look['project']
        try:
            resp = client.put(instance_path(name, 'state'), {'action': 'start'}, project=project)
            if resp.kind == 'async':
                op = client.wait(resp, timeout=START_WAIT, check=False)
                if (op_code(op) or 0) != 200:
                    return _text(op.get('err'), 300) or 'its start failed'
            inst = client.get(instance_path(name), project=project)
        except IncusError as e:
            return e.message
        status = _text(inst.get('status') if isinstance(inst, dict) else '', 32)
        return None if status in _UP else f'it is {status.lower() or "in no known state"} after its start'

    def _rmt_backups_now(self, ref, dropped):
        """Why the source may not go for its backups, read again right before: one the move
        did not let go (a schedule made it during the pull), or they could not be read. None
        when it may. MK Dec 2026 - they were read before the pull only."""
        client = self._client
        if client is None:
            return 'the source cluster is not connected'
        try:
            now = self._mig_backups(client, ref)
        except IncusError as e:
            return f'its backups could not be read again: {e.message}'
        new = [b for b in now if b not in dropped]
        return f'it has backups the move did not let go: {named(new)}' if new else None

    def _rmt_delete_source(self, ref, itype, caller):
        """Delete the source once the copy stands: (True, None) once it is gone, (False, why)
        when it stays, (None, why) when that is not known: a delete that got no answer is read
        back until it went (DELETE_WAIT) and never sent again, and one not seen to go, or not
        read back, is not known."""
        vm_type = 'qemu' if itype == 'virtual-machine' else 'lxc'
        r = self.delete_vm(None, ref['vmid'], vm_type, caller=caller)
        lost = None
        if not r.get('success'):
            lost = _text(r.get('error'), 300) or 'the delete was refused'
            if r.get('http_status') not in (502, 503, 504):
                return False, lost
        upid, end = r.get('task'), time.monotonic() + DELETE_WAIT
        while upid:
            with self._task_lock:
                ent = self._ops.get(upid)
                status = ent['status'] if ent is not None else None
            if status != 'running' or time.monotonic() >= end or self.stop_event.is_set():
                break
            self.stop_event.wait(WAIT_STEP)
        while True:
            gone = self._rmt_gone(ref)
            if gone is True:
                return True, None
            if not lost or time.monotonic() >= end or self.stop_event.is_set():
                if gone == '' and not lost:
                    return False, 'it is still there'
                return None, ' - '.join(x for x in (lost, gone or 'it was not seen to go') if x)
            self.stop_event.wait(1.0)

    def _rmt_gone(self, ref):
        """True once the source is gone (its name holds no guest of its uuid), else '' while
        it is there or the text of why it was not read."""
        client = self._client
        if client is None:
            # a reconnect under way: not read, which is no "gone" and no "there"
            return 'the source cluster is not connected'
        try:
            inst = client.get(instance_path(ref['name']), project=ref['project'])
        except IncusError as e:
            return True if e.status == 404 else e.message
        cfg = inst.get('config') if isinstance(inst, dict) and isinstance(inst.get('config'), dict) else {}
        return str(cfg.get('volatile.uuid') or '').lower() != ref['uuid'] or ''

    def _rmt_undo(self, look, tgt, st, hide, caller, target_caller, ip):
        """What a move that failed made goes again: the source operation, the copy (only one
        of its uuid), and a source shut down for it starts again. The texts of what stays."""
        left = []
        if st.src_op:
            self._rmt_cancel_source(self._client, st, hide)
        if st.deleting:
            # the delete of the source may have gone out: the copy is the guest now, maybe the only one
            left.append(f'the source of {look["what"]} may be deleted, so the copy {look["project"]}/'
                        f'{look["tname"]} on the target stays: look at both clusters before you start or delete either')
            return [hide(x) for x in left]
        if st.made and not st.gone and not st.unknown and st.uid:
            why = self._rmt_take_back(tgt, look, st.uid, target_caller)
            if why:
                left.append(f'the copy {look["project"]}/{look["tname"]} on the target could not be deleted ({why}): '
                            f'delete it before anyone starts it')
        elif st.unknown:
            left.append(f'what the target holds as {look["project"]}/{look["tname"]} was not seen: look before you '
                        f'retry')
        if st.stopped and not st.gone:
            st.stopped = False
            if self._mig_start_again(look['ref'], getattr(caller, 'username', None), ip) is False:
                left.append(f'{look["what"]} was shut down for the move and did not start again on the source')
        return [hide(x) for x in left]

    def _rmt_take_back(self, tgt, look, uid, target_caller):
        """Delete the copy of uuid `uid` a failed move made: None once it is gone (or the name
        holds no copy of it), else why not."""
        client, name, project = tgt._client, look['tname'], look['project']
        if client is None:
            return 'the target is not connected'
        try:
            inst = client.get(instance_path(name), project=project)
            cfg = inst.get('config') if isinstance(inst, dict) and isinstance(inst.get('config'), dict) else {}
            if str(cfg.get('volatile.uuid') or '').lower() != uid:
                return None
            if inst.get('status') != 'Stopped':
                resp = client.put(instance_path(name, 'state'), {'action': 'stop', 'force': True}, project=project)
                if resp.kind == 'async':
                    client.wait(resp, timeout=START_WAIT, check=False)
            resp = client.delete(instance_path(name), project=project)
            if resp.kind == 'async':
                op = client.wait(resp, timeout=DELETE_WAIT, check=False)
                if (op_code(op) or 0) != 200:
                    return _text(op.get('err'), 300) or 'its delete failed'
        except IncusError as e:
            return None if e.status == 404 else e.message
        except Exception as e:
            # MK Dec 2026 - refused at the exit (the lease of the target went): the undo goes on, the
            # source still starts again
            return _text(f'{type(e).__name__}: {e}', 300)
        from pegaprox.core.db import get_db
        try:
            # it may have its vmid already: retired with it, as a delete through PegaProx does
            vmid = get_db().incus_get_vmid(tgt.id, uid, project, name, look['itype'], create=False)
            if vmid is not None:
                tgt._lc_retire({'vmid': vmid, 'uuid': uid, 'project': project, 'name': name, 'itype': look['itype']},
                               getattr(target_caller, 'username', None))
        except Exception as e:
            self.logger.warning(f'The vmid of the copy {project}/{name} was not retired: {type(e).__name__}')
        tgt.invalidate('instances')
        return None
