# -*- coding: utf-8 -*-
"""
Incus snapshots - Layer 5
The snapshots of an Incus guest, in the shapes the PegaProx routes know from Proxmox VE.

MK Dec 2026 - Incus support, phase 2 (#542). Mixed into IncusManager:

  get_snapshots              rows of name, description, snaptime, vmstate, stateful,
                             expires_at and size, newest first, without the 'current' row of
                             Proxmox VE (GET /1.0/instances/<name>/snapshots?recursion=1)
  create_snapshot            POST .../snapshots {name, stateful, expires_at}: vmstate is a
                             stateful snapshot, which needs migration.stateful on the guest
                             and the guest running (said before anything is sent, Incus
                             would fail the operation). Without expires_at Incus takes
                             snapshots.expiry.manual, else snapshots.expiry of the guest. Incus
                             keeps no description of a snapshot
  delete_snapshot            DELETE .../snapshots/<snap>
  rollback_snapshot          PUT /1.0/instances/<name> {restore, stateful} with If-Match, the
                             RAM of a stateful one with it. Incus puts the snapshot's config,
                             devices and profiles back: for a non-admin each change of them is
                             checked by incus_policy as a write of it
  check_snapshot_capability  whether the project lets snapshots be made, whether one with RAM
                             would go, and what a snapshot leaves out (custom volumes, a disk
                             of the host) or what it costs (a dir pool copies the guest whole)

Every write is refused without a Caller before anything is read (403, fail closed), the
guest is read with its uuid checked, and the operation is the task.
"""

from datetime import datetime, timezone

from pegaprox.core import incus_policy as pol
from pegaprox.core.incus_client import IncusError, api_path, instance_path, snapshot_path, valid_name
from pegaprox.core.incus_guests import VM_DEFAULT_MEM, _epoch, _failure, _requester, _text, parse_bytes

EXPIRY_MAX_S = 10 * 365 * 86400
_ON = (True, 1, '1', 'true', 'on', 'yes')
_OFF = (None, '', False, 0, '0', 'false', 'off', 'no')
_BLOCKED = "doesn't allow for snapshot creation"
SNAPSHOTS_BLOCKED = 'INCUS_SNAPSHOTS_BLOCKED'
STATEFUL_REFUSED = 'INCUS_STATEFUL_REFUSED'
# the room for the RAM of a VM on its root disk without size.state (lab, Incus 7.0.2: a VM of
# 400 MiB took a snapshot with RAM, one of 512 MiB was refused)
STATE_DEFAULT = 500 << 20


def expiry_of(value, now):
    """The expires_at Incus takes (RFC 3339, UTC) of a time given as Unix seconds or as RFC
    3339 text; None for none. ValueError for one in the past or more than ten years ahead."""
    if value in (None, ''):
        return None
    if isinstance(value, bool):
        raise ValueError('expires_at is a time')
    if isinstance(value, (int, float)):
        t = float(value)
    elif isinstance(value, str) and value.strip().isdigit():
        t = float(value.strip())
    else:
        t = _epoch(value) if isinstance(value, str) else None
        if t is None:
            raise ValueError('expires_at is a time: Unix seconds or RFC 3339')
    if not now < t <= now + EXPIRY_MAX_S:
        raise ValueError('expires_at lies ahead, ten years at most')
    return datetime.fromtimestamp(int(t), timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def snapshot_row(snap):
    """One snapshot as the PVE snapshot list has it, None for one that is not one."""
    if not isinstance(snap, dict) or not isinstance(snap.get('name'), str):
        return None
    name = snap['name'].rsplit('/', 1)[-1]
    if not valid_name(name):
        return None
    size = snap.get('size')
    expires = _epoch(snap.get('expires_at'))
    stateful = snap.get('stateful') is True
    return {'name': name, 'description': _text(snap.get('description'), 500),
            'snaptime': int(_epoch(snap.get('created_at')) or 0), 'vmstate': 1 if stateful else 0,
            'stateful': stateful, 'expires_at': int(expires) if expires else None,
            'size': size if isinstance(size, int) and not isinstance(size, bool) and size >= 0 else None,
            'created_at': _text(snap.get('created_at'), 40)}


def _fail(e, **more):
    status = e.status if e.status in (400, 403, 404, 409) else 502
    return dict(_failure(e.message, status), **more)


def _snap_failed(err):
    """A write's answer to what _snap_guest said: a 503 for the cluster not connected."""
    return _failure('The Incus cluster is not connected', 503) if getattr(err, 'unavailable', False) else err


class IncusSnapshotsMixin:
    """Snapshots of Incus guests (see the module docstring)."""

    def _snap_guest(self, vmid, vm_type):
        """_fetch_guest, with an UnreadDict (offline) while the cluster is not connected."""
        if self._client is None or not self.is_connected:
            from pegaprox.core.manager import UnreadDict
            return None, None, None, UnreadDict('the cluster is not connected', offline=True)
        return self._fetch_guest(vmid, vm_type)

    def get_snapshots(self, node, vmid, vm_type):
        """The snapshots of a guest, newest first (module docstring). An UnreadList when the
        cluster is not connected or did not answer, a failure dict for a guest that is gone
        or not this one any more."""
        from pegaprox.core.manager import UnreadList
        inst, _etag, ref, err = self._snap_guest(vmid, vm_type)
        if err is not None:
            return UnreadList(err.text, offline=True) if getattr(err, 'unavailable', False) else err
        try:
            got = self._client.get(instance_path(ref['name'], 'snapshots'), project=ref['project'], recursion=1)
        except IncusError as e:
            if e.status is None:
                return UnreadList(e.message, offline=e.code == 'INCUS_UNREACHABLE')
            return _fail(e)
        if not isinstance(got, list):
            return UnreadList('Incus answered the snapshot list with something else')
        rows = [r for r in map(snapshot_row, got) if r is not None]
        return sorted(rows, key=lambda r: (r['snaptime'], r['name']), reverse=True)

    def check_snapshot_capability(self, node, vmid, vm_type):
        """{'can_snapshot', 'reason', 'warnings', 'vmstate' (a snapshot with RAM would go),
        'vmstate_reason', 'expiry' (snapshots.expiry and .manual of the guest), 'pattern',
        'efficient_snapshot' (a feature of Proxmox VE, never eligible)}, or a failure dict
        (UnreadDict while not connected)."""
        inst, _etag, ref, err = self._snap_guest(vmid, vm_type)
        if err is not None:
            return err
        cfg = inst.get('expanded_config') if isinstance(inst.get('expanded_config'), dict) else {}
        devs = inst.get('expanded_devices') if isinstance(inst.get('expanded_devices'), dict) else {}
        out = {'can_snapshot': True, 'reason': None, 'warnings': [], 'vmstate': True, 'vmstate_reason': None,
               'expiry': {'snapshots.expiry': _text(cfg.get('snapshots.expiry'), 64) or None,
                          'snapshots.expiry.manual': _text(cfg.get('snapshots.expiry.manual'), 64) or None},
               'pattern': _text(cfg.get('snapshots.pattern'), 128) or 'snap%d',
               'efficient_snapshot': {'eligible': False}}
        try:
            project = self._client.get(api_path('projects', ref['project']))
        except IncusError:
            project = None          # a certificate that may not read its project: Incus says it on the create
        pcfg = project.get('config') if isinstance(project, dict) and isinstance(project.get('config'), dict) else {}
        if pcfg.get('restricted') == 'true' and pcfg.get('restricted.snapshots') == 'block':
            out['can_snapshot'] = False
            out['reason'] = f"Project {ref['project']} does not allow snapshots (restricted.snapshots=block)"
        why = self._snap_stateful_refusal(inst, cfg)
        if why:
            out['vmstate'], out['vmstate_reason'] = False, why
        pools = {p['name']: p for p in self._cache.get('pools') or () if isinstance(p, dict)}
        for name, dev in sorted(devs.items()):
            if not isinstance(dev, dict) or dev.get('type') != 'disk':
                continue
            if pol.is_root(dev):
                if (pools.get(dev.get('pool')) or {}).get('driver') == 'dir':
                    out['warnings'].append(f"The root disk is on the dir pool {dev.get('pool')}: a snapshot is a "
                                           f"full copy of the guest, slow and as large as it")
            elif dev.get('pool') and dev.get('source'):
                out['warnings'].append(f'{name} is a custom volume: a snapshot of the guest leaves it out')
            elif dev.get('source'):
                out['warnings'].append(f'{name} is a disk of the host: a snapshot of the guest leaves it out')
        if out['warnings'] and out['reason'] is None and out['can_snapshot']:
            out['reason'] = '; '.join(out['warnings'])
        return out

    @staticmethod
    def _snap_stateful_refusal(inst, cfg):
        kind = 'VM' if inst.get('type') == 'virtual-machine' else 'container'
        if str(cfg.get('migration.stateful') or '').lower() != 'true':
            return (f'A snapshot with RAM needs migration.stateful=true on the {kind} (set it while it is '
                    f'stopped, it takes effect at the next start)')
        if inst.get('status') not in ('Running', 'Ready'):
            return f'A snapshot with RAM needs the {kind} running'
        if kind == 'VM':
            # MK Dec 2026 - Incus writes the RAM to the root disk and fails the operation when
            # size.state is smaller than limits.memory (a share like 50% is left to Incus)
            devs = inst.get('expanded_devices') if isinstance(inst.get('expanded_devices'), dict) else {}
            root = next((d for d in devs.values() if pol.is_root(d)), {})
            mem = parse_bytes(cfg.get('limits.memory')) if cfg.get('limits.memory') else VM_DEFAULT_MEM
            room = parse_bytes(root.get('size.state')) if root.get('size.state') else STATE_DEFAULT
            if mem is not None and room is not None and room < mem:
                return (f'A snapshot with RAM of a VM needs room for its memory on the root disk: size.state of '
                        f'the root disk ({room >> 20} MiB) is smaller than limits.memory ({mem >> 20} MiB)')
        return None

    def create_snapshot(self, node, vmid, vm_type, snapname, description='', vmstate=False, *, caller=None,
                        expires_at=None):
        """Take a snapshot (module docstring), as PegaProxManager.create_snapshot. snapname
        empty: Incus names it by snapshots.pattern. expires_at: Unix seconds or RFC 3339.
        {'success': True, 'task', 'data' (the task), 'name', 'message', 'warnings'} or
        {'success': False, 'error', 'http_status', 'code'?}."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        if snapname not in (None, '') and not valid_name(snapname):
            return dict(_failure('A snapshot name is letters, digits, dot, dash and underscore, 63 at most', 400),
                        code=pol.BAD_REQUEST, field='snapname')
        if vmstate not in _ON and vmstate not in _OFF:
            return dict(_failure('vmstate is true or false', 400), code=pol.BAD_REQUEST, field='vmstate')
        stateful = vmstate in _ON
        try:
            expiry = expiry_of(expires_at, self._wall())
        except ValueError as e:
            return dict(_failure(str(e), 400), code=pol.BAD_REQUEST, field='expires_at')
        if vm_type in (None, '', 'vm'):
            # a scheduled task of old says vm: the type is the guest's
            ref, why = self.resolve_guest(vmid)
            if why:
                return _failure(*why)
            vm_type = 'qemu' if ref['itype'] == 'virtual-machine' else 'lxc'
        inst, _etag, ref, err = self._snap_guest(vmid, vm_type)
        if err is not None:
            return _snap_failed(err)
        if stateful:
            cfg = inst.get('expanded_config') if isinstance(inst.get('expanded_config'), dict) else {}
            refused = self._snap_stateful_refusal(inst, cfg)
            if refused:
                return dict(_failure(refused, 400), code=STATEFUL_REFUSED, field='vmstate')
        client = self._client
        if snapname:
            try:
                client.get(snapshot_path(ref['name'], snapname), project=ref['project'])
            except IncusError as e:
                if e.status != 404:
                    return _fail(e)
            else:
                return dict(_failure(f'Snapshot {snapname} of VM {vmid} exists already', 409),
                            code='INCUS_SNAPSHOT_EXISTS', field='snapname')
        body = {'name': snapname or '', 'stateful': stateful}
        if expiry:
            body['expires_at'] = expiry
        user, ip = _requester()
        try:
            resp = client.post(instance_path(ref['name'], 'snapshots'), body, project=ref['project'])
        except IncusError as e:
            if _BLOCKED in e.message:
                return dict(_failure(f"Project {ref['project']} does not allow snapshots "
                                     f"(restricted.snapshots=block)", 403), code=SNAPSHOTS_BLOCKED)
            return _fail(e)
        upid = self._track_op(resp, 'snapshot', ref, self.node_of(inst.get('location')), user=user, ip=ip,
                              extra={'snapshot': snapname or None})
        warnings = ['Incus keeps no description of a snapshot'] if description else []
        self.logger.info(f"Snapshot {snapname or '(pattern)'} of {vm_type}/{vmid} ({ref['project']}/{ref['name']})"
                         f"{' with RAM' if stateful else ''} -> operation {upid or 'done'}")
        return {'success': True, 'task': upid, 'data': upid, 'name': snapname or None, 'warnings': warnings,
                'message': f"Snapshot {snapname or 'of the guest'} started"}

    def delete_snapshot(self, node, vmid, vm_type, snapname, *, caller=None):
        """Delete a snapshot: {'success': True, 'task', 'message'} or a failure (404 for one
        that is not there)."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        if not valid_name(snapname):
            return dict(_failure(f'Snapshot {_text(snapname, 64)} not found', 404), field='snapname')
        inst, _etag, ref, err = self._snap_guest(vmid, vm_type)
        if err is not None:
            return _snap_failed(err)
        user, ip = _requester()
        try:
            resp = self._client.delete(snapshot_path(ref['name'], snapname), project=ref['project'])
        except IncusError as e:
            if e.status == 404:
                return dict(_failure(f'Snapshot {snapname} of VM {vmid} not found', 404), field='snapname')
            return _fail(e)
        upid = self._track_op(resp, 'delsnapshot', ref, self.node_of(inst.get('location')), user=user, ip=ip,
                              extra={'snapshot': snapname})
        return {'success': True, 'task': upid, 'data': upid, 'message': f'Delete of snapshot {snapname} started'}

    def _snap_rollback_refusal(self, caller, ref, inst, snap):
        """The failure dict of a non-admin's rollback to `snap`, None when it may go. Incus
        puts the config, the devices and the profiles of the snapshot back, so each change
        that makes to the guest as it is now is checked as a write of it would be
        (incus_policy: a foreign volume and an admin-only key alike), the volatile keys of
        Incus aside. MK Dec 2026"""
        from pegaprox.core.incus_config import _local, _profiles
        cfg = snap.get('config') if isinstance(snap, dict) else None
        devs = snap.get('devices') if isinstance(snap, dict) else None
        profiles = snap.get('profiles') if isinstance(snap, dict) else None
        if not isinstance(cfg, dict) or not isinstance(devs, dict) or not isinstance(profiles, list) \
                or not all(isinstance(d, dict) for d in devs.values()):
            return _failure('What the snapshot puts back could not be read, it is not restored', 502)
        now = {k: v for k, v in _local(inst)[0].items() if not str(k).startswith('volatile.')}
        then = {k: v for k, v in cfg.items() if not str(k).startswith('volatile.')}
        try:
            why = pol.check_config(caller, now, then, itype=ref['itype']) \
                or pol.check_profiles(caller, _profiles(inst), profiles) \
                or self._cfg_devices_refusal(caller, ref, inst, {k: dict(v) for k, v in devs.items()})
        except IncusError as e:
            return _failure(f'Could not check the rollback: {e.message}', 403 if e.status == 403 else 502)
        if why is None:
            return None
        self.logger.info(f"Rollback of VM {ref['vmid']} refused for {caller.username}: {why.message}")
        out = why.result()
        out['error'] = f"The snapshot puts back what you may not set: {out['error']}"
        return out

    def rollback_snapshot(self, node, vmid, vm_type, snapname, *, caller=None):
        """Restore the guest to a snapshot, its RAM with it for a stateful one: PUT with
        If-Match of the guest as read, so one changed meanwhile is a 409 INCUS_CHANGED and
        not restored. A non-admin's rollback is refused where the snapshot would put back
        what the policy refuses them (_snap_rollback_refusal). {'success': True, 'task',
        'message'} or a failure."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        if not valid_name(snapname):
            return dict(_failure(f'Snapshot {_text(snapname, 64)} not found', 404), field='snapname')
        inst, etag, ref, err = self._snap_guest(vmid, vm_type)
        if err is not None:
            return _snap_failed(err)
        client = self._client
        try:
            snap = client.get(snapshot_path(ref['name'], snapname), project=ref['project'])
        except IncusError as e:
            if e.status == 404:
                return dict(_failure(f'Snapshot {snapname} of VM {vmid} not found', 404), field='snapname')
            return _fail(e)
        if not caller.is_admin:
            refused = self._snap_rollback_refusal(caller, ref, inst, snap)
            if refused is not None:
                return refused
        stateful = isinstance(snap, dict) and snap.get('stateful') is True
        user, ip = _requester()
        try:
            resp = client.put(instance_path(ref['name']), {'restore': snapname, 'stateful': stateful},
                              project=ref['project'], etag=etag or None)
        except IncusError as e:
            if e.status == 412:
                return dict(_failure(f'VM {vmid} changed while it was being restored: read it again and retry', 409),
                            code='INCUS_CHANGED')
            return _fail(e)
        upid = self._track_op(resp, 'restore', ref, self.node_of(inst.get('location')), user=user, ip=ip,
                              extra={'snapshot': snapname})
        if not etag:
            # PEG-FD-42: by the name alone, the name is checked once it ended
            self.invalidate('instances')
        self.logger.info(f"Rollback of {vm_type}/{vmid} ({ref['project']}/{ref['name']}) to {snapname}"
                         f"{' with RAM' if stateful else ''} -> operation {upid or 'done'}")
        return {'success': True, 'task': upid, 'data': upid, 'message': f'Rollback to {snapname} started'}
